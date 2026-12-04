# -*- coding: utf-8 -*-
"""GUI 端到端断点续传测试: 两页勾选状态传递 + 中断后重连续传."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lan_transfer as lt


def md5(p):
    h = hashlib.md5()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def server_task(port, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)
    s.settimeout(0.5)
    try:
        lt.serve_file(s, src, resume=True)
    except Exception:
        pass  # 模拟中断时发送端会收到连接关闭
    finally:
        s.close()


def main():
    tmp = tempfile.mkdtemp(prefix="lt_gui_resume_")
    src = os.path.join(tmp, "src.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(10 * 1024 * 1024))
    expected = md5(src)

    root = lt.TkinterDnD.Tk()
    app = lt.LanTransferApp(root)
    tabs = app.notebook.tabs()

    # A) 发送页勾选 -> serve_file(resume=True), 外部 nc 风格客户端接收
    captured = {}
    orig_serve = lt.serve_file

    def serve_wrap(*args, **kwargs):
        captured["resume"] = kwargs.get("resume")
        return orig_serve(*args, **kwargs)

    lt.serve_file = serve_wrap
    app.send_ip_var.set("127.0.0.1")
    app.send_port_var.set("11490")
    app._set_send_file(src)
    app.send_resume_var.set(True)
    app.notebook.select(tabs[0])
    root.update()
    app._start_send()
    time.sleep(0.4)
    out1 = os.path.join(tmp, "from_send_tab.bin")
    lt.fetch_file("127.0.0.1", 11490, out1, resume=True)
    assert md5(out1) == expected, "send tab transfer MD5 mismatch"
    assert captured.get("resume") is True, "send tab did not pass resume=True"
    print("[OK] send tab passes resume=True and transfers correctly")
    app._stop_send()
    time.sleep(0.3)

    # B) 接收页勾选 -> 第一次中断保留部分文件, 第二次续传完成
    lt.serve_file = orig_serve
    dst = os.path.join(tmp, "gui_resume.bin")
    app.recv_host_var.set("127.0.0.1")
    app.recv_port_var.set("11491")
    app.save_var.set(dst)
    app.recv_resume_var.set(True)
    app.notebook.select(tabs[1])
    root.update()

    orig_fetch = lt.fetch_file
    calls = []

    def fetch_wrap(*args, **kwargs):
        calls.append(kwargs.get("resume"))
        if len(calls) == 1:
            stop = threading.Event()

            def progress(received, _total):
                if received >= 3 * 1024 * 1024:
                    stop.set()

            kw = dict(kwargs)
            kw["progress"] = progress
            kw["stop_event"] = stop
            try:
                return orig_fetch(*args, **kw)
            except Exception:
                return None
        return orig_fetch(*args, **kwargs)

    lt.fetch_file = fetch_wrap
    t1 = threading.Thread(target=server_task, args=(11491, src))
    t1.start()
    time.sleep(0.3)
    app._start_recv()
    while app.recv_thread.is_alive():
        root.update()
        time.sleep(0.1)
    t1.join(timeout=30)
    partial = os.path.getsize(dst)
    assert 0 < partial < os.path.getsize(src), "partial file not kept on cancel"
    print("[OK] receive tab cancel kept partial file: %d bytes" % partial)

    t2 = threading.Thread(target=server_task, args=(11492, src))
    t2.start()
    time.sleep(0.3)
    app.recv_port_var.set("11492")
    root.update()
    app._start_recv()
    while app.recv_thread.is_alive():
        root.update()
        time.sleep(0.1)
    t2.join(timeout=30)
    assert md5(dst) == expected, "GUI resume MD5 mismatch"
    assert calls == [True, True], "receive tab did not pass resume=True both times"
    print("[OK] receive tab resumed and MD5 matched, resume flags:", calls)

    lt.fetch_file = orig_fetch
    app._on_close()
    print("\nGUI 断点续传测试全部通过。")


if __name__ == "__main__":
    main()
