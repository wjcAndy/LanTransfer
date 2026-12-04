# -*- coding: utf-8 -*-
"""MD5 显示链路测试: 发送前给出, 接收完成后自动给出."""
import hashlib
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lan_transfer as lt


def main():
    # 1) 核心函数正确性
    tmp = tempfile.mkdtemp(prefix="lt_md5_")
    src = os.path.join(tmp, "src.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(8 * 1024 * 1024))
    h = hashlib.md5()
    with open(src, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    expected = h.hexdigest()
    assert lt.md5_file(src) == expected
    print("[OK] md5_file core function correct:", expected)

    # 2) GUI: 发送页选文件后异步显示 MD5
    root = lt.TkinterDnD.Tk()
    app = lt.LanTransferApp(root)
    app.send_ip_var.set("127.0.0.1")
    app.send_port_var.set("11495")
    app.recv_host_var.set("127.0.0.1")
    app.recv_port_var.set("11495")
    dst = os.path.join(tmp, "out.bin")
    app.save_var.set(dst)

    app._set_send_file(src)
    for _ in range(100):
        root.update()
        time.sleep(0.05)
        text = app.send_md5_var.get()
        if "计算中" not in text and "未选择" not in text:
            break
    assert expected in app.send_md5_var.get(), "send tab MD5 not shown: %s" % app.send_md5_var.get()
    assert app.send_md5_cache == expected, "send MD5 cache not set"
    print("[OK] send tab pre-transfer MD5 displayed:", app.send_md5_var.get())

    # 3) GUI: 接收完成后自动计算并显示 MD5, 与发送端一致
    tabs = app.notebook.tabs()
    app.notebook.select(tabs[0])
    root.update()
    app._start_send()
    time.sleep(0.4)
    app.notebook.select(tabs[1])
    root.update()
    app._start_recv()
    for _ in range(200):
        root.update()
        time.sleep(0.05)
        if not app.recv_thread.is_alive():
            break
    assert not app.recv_thread.is_alive(), "recv thread still running"
    for _ in range(20):
        root.update()
        time.sleep(0.05)
    assert expected in app.recv_md5_var.get(), "recv tab MD5 not shown: %s" % app.recv_md5_var.get()
    log_text = app.log_text.get("1.0", "end")
    assert "文件 MD5 (发送前)" in log_text, "send MD5 log missing"
    assert "接收文件 MD5 (接收后)" in log_text, "recv MD5 log missing"
    print("[OK] recv tab post-transfer MD5 displayed, matches sender")
    print("     ", app.recv_md5_var.get())

    app._on_close()
    print("\nMD5 显示测试全部通过。")


if __name__ == "__main__":
    main()
