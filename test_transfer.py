# -*- coding: utf-8 -*-
"""回环测试: 验证发送端监听/接收端连接模型 (与 nc -l < file / nc ip port > file 一致)."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lan_transfer import fetch_file, serve_file, unique_path, _decode_console  # noqa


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


def main():
    tmp = tempfile.mkdtemp(prefix="lantransfer_test_")
    src = os.path.join(tmp, "source.bin")
    dst = os.path.join(tmp, "received.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(5 * 1024 * 1024))
    expected = md5(src)
    port = 11440

    # 1) 本工具发送(监听) <-> 本工具接收(连接)
    server = make_server(port)
    result = {}

    def sender():
        result["peer"] = serve_file(server, src, log=lambda m: print("[send]", m))

    t = threading.Thread(target=sender)
    t.start()
    time.sleep(0.2)
    saved = fetch_file("127.0.0.1", port, dst, log=lambda m: print("[recv]", m))
    t.join(timeout=30)
    server.close()
    assert result.get("peer"), "发送端未完成"
    assert md5(saved) == expected, "MD5 不一致"
    print("[OK] 发送端监听/接收端连接 5MB 回环 MD5 一致:", expected)

    # 2) 模拟 nc 接收端: 裸 socket 客户端 == `nc 发送端IP 1440 > file`
    server2 = make_server(port + 1)
    t2 = threading.Thread(target=lambda: serve_file(server2, src))
    t2.start()
    time.sleep(0.2)
    nc_data = b""
    with socket.create_connection(("127.0.0.1", port + 1), timeout=10) as c:
        while True:
            chunk = c.recv(65536)
            if not chunk:
                break
            nc_data += chunk
    t2.join(timeout=30)
    server2.close()
    assert hashlib.md5(nc_data).hexdigest() == expected, "nc 接收端数据不一致"
    print("[OK] 模拟 nc 接收端 (nc ip port > file) 数据一致")

    # 3) 模拟 nc 发送端: 裸 socket 监听 == `nc -l -p 1440 < file`
    server3 = make_server(port + 2)

    def fake_nc_sender():
        conn, _ = server3.accept()
        with open(src, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
        conn.close()

    t3 = threading.Thread(target=fake_nc_sender)
    t3.start()
    time.sleep(0.2)
    saved3 = fetch_file("127.0.0.1", port + 2, os.path.join(tmp, "from_nc.bin"))
    t3.join(timeout=30)
    server3.close()
    assert md5(saved3) == expected, "nc 发送端数据不一致"
    print("[OK] 模拟 nc 发送端 (nc -l -p port < file) 数据一致")

    # 4) 重名防覆盖
    assert unique_path(saved) != saved
    print("[OK] 重名自动加序号")

    # 5) 控制台输出解码 (修复防火墙日志乱码)
    assert _decode_console("完成。".encode("gbk")) == "完成。"
    assert _decode_console("完成。".encode("utf-8")) == "完成。"
    print("[OK] GBK/UTF-8 控制台输出均能正确解码")

    print("\n全部测试通过。")


if __name__ == "__main__":
    main()
