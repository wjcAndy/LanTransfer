# -*- coding: utf-8 -*-
"""批量多文件传输测试: 清单确认、原名保存、重名加序号、取消、MD5 校验、GUI 端到端."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lan_transfer as lt


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def make_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)
    s.settimeout(0.5)
    return s


def serve_in_thread(port, manifest, result):
    s = make_server(port)

    def run():
        try:
            result["ret"] = lt.serve_batch(s, manifest, log=lambda m: result["logs"].append(m))
        except Exception as e:
            result["err"] = str(e)
        finally:
            s.close()

    t = threading.Thread(target=run)
    t.start()
    return t


def main():
    tmp = tempfile.mkdtemp(prefix="lt_batch_")
    src_dir = os.path.join(tmp, "src")
    os.makedirs(src_dir)
    specs = [("report.txt", 1024 * 1024 + 13),
             ("中文 数据.bin", 2 * 1024 * 1024 + 7),
             ("empty.dat", 0)]
    files = []
    for name, size in specs:
        p = os.path.join(src_dir, name)
        with open(p, "wb") as f:
            if size:
                f.write(os.urandom(size))
        files.append((p, name, os.path.getsize(p), lt.md5_file(p)))
    expected = {name: digest for _p, name, _s, digest in files}

    # 1) 清单确认 + 自动原名保存 + 重名加序号 + MD5 校验
    dst = os.path.join(tmp, "out")
    os.makedirs(dst)
    with open(os.path.join(dst, "report.txt"), "wb") as f:
        f.write(b"original-keep")  # 预置同名文件, 不应被覆盖
    res = {"logs": []}
    t = serve_in_thread(11500, files, res)
    time.sleep(0.2)
    seen = []

    def confirm(items):
        seen.extend(items)
        return True

    results = lt.fetch_batch("127.0.0.1", 11500, dst, confirm=confirm)
    t.join(timeout=30)
    assert not res.get("err"), "sender error: %s" % res["err"]
    assert len(seen) == 3, "manifest count mismatch"
    assert [i["name"] for i in seen] == [name for _p, name, _s, _d in files]
    assert [i["size"] for i in seen] == [s for _p, _n, s, _d in files]
    assert [i["md5"] for i in seen] == [d for _p, _n, _s, d in files]
    assert all(r["ok"] for r in results), "MD5 check failed"
    assert open(os.path.join(dst, "report.txt"), "rb").read() == b"original-keep"
    assert md5(os.path.join(dst, "report_1.txt")) == expected["report.txt"]
    assert md5(os.path.join(dst, "中文 数据.bin")) == expected["中文 数据.bin"]
    assert os.path.getsize(os.path.join(dst, "empty.dat")) == 0
    print("[OK] batch manifest confirmed, 3 files saved by original name (dup renamed), MD5 all match")

    # 2) 取消清单: 不写入任何文件
    res2 = {"logs": []}
    t2 = serve_in_thread(11501, files, res2)
    time.sleep(0.2)
    out2 = os.path.join(tmp, "out2")
    assert lt.fetch_batch("127.0.0.1", 11501, out2, confirm=lambda items: False) == []
    t2.join(timeout=30)
    assert res2["ret"][1] == 0, "sender should stop on reject"
    assert not os.path.exists(out2), "no files should be written on cancel"
    print("[OK] manifest rejection transfers nothing")

    # 3) 路径穿越防护
    raw = lt.encode_manifest([("/etc/passwd", "../../evil.txt", 4, "")])
    assert b".." not in raw, "path traversal not stripped"
    print("[OK] manifest strips directory traversal")

    # 4) GUI 端到端: 两页勾选批量模式 + 弹窗确认 + 原名保存
    root = lt.TkinterDnD.Tk()
    app = lt.LanTransferApp(root)
    app.send_ip_var.set("127.0.0.1")
    app.send_port_var.set("11502")
    app._set_send_files([p for p, _n, _s, _d in files])
    gui_dst = os.path.join(tmp, "gui_out")
    app.recv_host_var.set("127.0.0.1")
    app.recv_port_var.set("11502")
    app.send_batch_var.set(True)
    app._on_send_batch_toggle()
    app.recv_batch_var.set(True)
    app._on_recv_batch_toggle()
    app.save_var.set(gui_dst)  # 需在切换批量模式之后设置, 避免被默认值重置
    assert not app.send_resume_var.get() and not app.recv_resume_var.get()
    assert str(app.send_resume_cb["state"]) == "disabled"
    assert str(app.recv_resume_cb["state"]) == "disabled"
    print("[OK] batch mode disables resume (mutually exclusive)")

    # 等待多文件 MD5 计算完成
    for _ in range(100):
        root.update()
        time.sleep(0.05)
        if "已就绪" in app.send_md5_var.get():
            break
    assert "已就绪" in app.send_md5_var.get(), app.send_md5_var.get()

    dialogs = []
    orig_askyesno = lt.messagebox.askyesno

    def fake_askyesno(title, message):
        dialogs.append((title, message))
        return True

    lt.messagebox.askyesno = fake_askyesno
    tabs = app.notebook.tabs()
    app.notebook.select(tabs[0])
    root.update()
    app._start_send()
    time.sleep(0.4)
    app.notebook.select(tabs[1])
    root.update()
    app._start_recv()
    for _ in range(300):
        root.update()
        time.sleep(0.05)
        if not app.recv_thread.is_alive():
            break
    assert not app.recv_thread.is_alive(), "GUI batch recv not finished"
    for _ in range(20):
        root.update()
        time.sleep(0.05)
    lt.messagebox.askyesno = orig_askyesno
    assert len(dialogs) == 1, "confirm dialog not shown"
    for _p, name, _s, _d in files:
        assert name in dialogs[0][1], "filename missing in confirm dialog: %s" % name
        assert md5(os.path.join(gui_dst, name)) == expected[name]
    assert "MD5 一致 3 个" in app.recv_md5_var.get(), app.recv_md5_var.get()
    print("[OK] GUI batch end-to-end: confirm dialog listed all filenames, saved by original name, MD5 all match")

    app._on_close()
    print("\n全部批量传输测试通过。")


if __name__ == "__main__":
    main()
