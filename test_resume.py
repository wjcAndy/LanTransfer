# -*- coding: utf-8 -*-
"""断点续传回归测试: 中断续传、头哈希不匹配回退、无部分文件首传、nc 兼容不受影响."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lan_transfer import fetch_file, serve_file  # noqa


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def make_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)
    s.settimeout(0.5)
    return s


def serve_once(port, src, logs, resume=True):
    server = make_server(port)

    def run():
        try:
            serve_file(server, src, log=lambda m: logs.append(m), resume=resume)
        except Exception as e:
            logs.append("send aborted: %s" % e)
        finally:
            server.close()

    t = threading.Thread(target=run)
    t.start()
    return t


def main():
    tmp = tempfile.mkdtemp(prefix="lt_resume_")
    src = os.path.join(tmp, "source.bin")
    size = 20 * 1024 * 1024
    with open(src, "wb") as f:
        f.write(os.urandom(size))
    expected = md5(src)

    # 1) 传输到约 5MB 时取消, 部分文件应保留
    dst = os.path.join(tmp, "resume.bin")
    stop = threading.Event()
    logs1 = []
    t1 = serve_once(11480, src, logs1)

    def on_progress(received, _total):
        if received >= 5 * 1024 * 1024:
            stop.set()

    try:
        fetch_file("127.0.0.1", 11480, dst, progress=on_progress,
                   stop_event=stop, resume=True, log=lambda m: logs1.append(m))
    except Exception as e:
        assert "取消" in str(e), "unexpected cancel error: %s" % e
    t1.join(timeout=30)
    partial_size = os.path.getsize(dst)
    assert 0 < partial_size < size, "partial file not preserved: %d" % partial_size
    print("[OK] interrupted at %d MB, partial file preserved" % (partial_size // 1024 // 1024))

    # 2) 重新连接续传, 最终 MD5 必须与源文件一致
    logs2 = []
    t2 = serve_once(11481, src, logs2)
    fetch_file("127.0.0.1", 11481, dst, resume=True, log=lambda m: logs2.append(m))
    t2.join(timeout=30)
    assert os.path.getsize(dst) == size, "size mismatch after resume"
    assert md5(dst) == expected, "MD5 mismatch after resume"
    assert any("断点续传" in m for m in logs2), "resume log missing"
    print("[OK] resume completed, MD5 match:", expected)
    print("     sender log:", [m for m in logs2 if "断点续传" in m])

    # 3) 头哈希不匹配 (同名不同内容) -> 自动回退重传
    bad = os.path.join(tmp, "badhead.bin")
    with open(bad, "wb") as f:
        f.write(b"X" * (5 * 1024 * 1024))  # 大小与上次部分文件相仿, 内容完全不同
    logs3 = []
    t3 = serve_once(11482, src, logs3)
    fetch_file("127.0.0.1", 11482, bad, resume=True, log=lambda m: logs3.append(m))
    t3.join(timeout=30)
    assert md5(bad) == expected, "hash-mismatch fallback failed"
    assert any("从头" in m for m in logs3), "fallback log missing"
    print("[OK] head hash mismatch -> full resend, MD5 match")

    # 4) 目标文件不存在时续传模式仍可首传
    fresh = os.path.join(tmp, "fresh.bin")
    logs4 = []
    t4 = serve_once(11483, src, logs4)
    fetch_file("127.0.0.1", 11483, fresh, resume=True, log=lambda m: logs4.append(m))
    t4.join(timeout=30)
    assert md5(fresh) == expected, "fresh transfer in resume mode failed"
    print("[OK] resume mode with no existing file works")

    # 5) 非续传模式行为不变: 已存在文件自动改名
    renamed = os.path.join(tmp, "rename.bin")
    with open(renamed, "wb") as f:
        f.write(b"old")
    logs5 = []
    t5 = serve_once(11484, src, logs5, resume=False)
    saved5 = fetch_file("127.0.0.1", 11484, renamed, resume=False)
    t5.join(timeout=30)
    assert saved5 != renamed, "non-resume mode should auto-rename"
    assert md5(saved5) == expected, "non-resume mode transfer failed"
    print("[OK] non-resume nc mode still auto-renames")

    print("\n全部断点续传测试通过。")


if __name__ == "__main__":
    main()
