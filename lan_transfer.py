# -*- coding: utf-8 -*-
"""
LanTransfer - 局域网文件互传工具 (nc 兼容)

传输模型 (与 nc 一致, 发送端监听 / 接收端连接):
  发送端: 本工具[发送文件]页监听  <=>  nc -l -p 1440 < file
  接收端: 本工具[接收文件]页连接  <=>  nc <发送端IP> 1440 > file

依赖: Python 3.8+, 可选 tkinterdnd2 (拖拽支持)
"""

import hashlib
import os
import queue
import struct
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    DND_AVAILABLE = True
except ImportError:
    DND_AVAILABLE = False

APP_TITLE = "LanTransfer 局域网文件互传 (nc 兼容)"
DEFAULT_PORT = 1440
CHUNK_SIZE = 256 * 1024
RULE_PREFIX = "LanTransfer"

# 断点续传握手协议 (仅双方均勾选续传时启用; 默认关闭以保持 nc 兼容):
# 接收端 -> 发送端: b"LTRQ" + 本地大小(8字节大端) + 文件头哈希(8字节) = 20 字节
# 发送端 -> 接收端: b"LTOK"/b"LTRS" + 源文件总大小(8字节大端) = 12 字节
RESUME_REQ_MAGIC = b"LTRQ"
RESUME_OK_MAGIC = b"LTOK"
RESUME_RESET_MAGIC = b"LTRS"
RESUME_REQ_SIZE = 20
RESUME_RESP_SIZE = 12
HEAD_HASH_BYTES = 64 * 1024

# 批量多文件协议 (双方勾选批量模式时启用; 前置清单确认 + 按大小精确逐个传输):
# 接收端 -> 发送端: b"LTBH" (4字节模式标记)
# 发送端 -> 接收端: b"LTMF" + count(4B) + [name_len(2B)+name_utf8+size(8B)+md5(16B)]...
# 接收端 -> 发送端: b"\x01" 确认 / b"\x00" 取消
BATCH_HELLO_MAGIC = b"LTBH"
BATCH_MANIFEST_MAGIC = b"LTMF"
BATCH_ACCEPT = b"\x01"
BATCH_REJECT = b"\x00"


def is_admin():
    """检测当前是否以管理员权限运行 (仅 Windows)."""
    if sys.platform != "win32":
        return False
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def rule_name(port):
    return "%s_%d" % (RULE_PREFIX, port)


def _decode_console(raw):
    """netsh 输出编码自适应: 依次尝试 UTF-8 / GBK, 避免中文乱码."""
    if not raw:
        return ""
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("mbcs", errors="replace")


def run_netsh(args):
    """执行 netsh 命令, 返回 (成功, 输出)."""
    cmd = ["netsh", "advfirewall", "firewall"] + args
    try:
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        p = subprocess.run(cmd, capture_output=True, timeout=30, **kwargs)
        out = _decode_console(p.stdout) + _decode_console(p.stderr)
        return p.returncode == 0, out.strip()
    except Exception as e:
        return False, str(e)


def firewall_add(port):
    """添加(或重置)入站允许规则并启用."""
    run_netsh(["delete", "rule", "name=%s" % rule_name(port)])
    return run_netsh([
        "add", "rule", "name=%s" % rule_name(port),
        "dir=in", "action=allow", "protocol=TCP",
        "localport=%d" % port, "enable=yes",
    ])


def firewall_enable(port, enabled):
    return run_netsh([
        "set", "rule", "name=%s" % rule_name(port),
        "new", "enable=%s" % ("yes" if enabled else "no"),
    ])


def firewall_delete(port):
    return run_netsh(["delete", "rule", "name=%s" % rule_name(port)])


def list_local_ips():
    """枚举本机局域网 IPv4 地址."""
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect(("8.8.8.8", 80))
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except Exception:
        pass
    if not ips:
        ips = ["127.0.0.1"]
    return ips


def unique_path(path):
    """若文件已存在, 自动追加序号避免覆盖."""
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while True:
        candidate = "%s_%d%s" % (base, i, ext)
        if not os.path.exists(candidate):
            return candidate
        i += 1


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def _recv_exact(conn, size, timeout=15):
    """精确读取 size 字节; 对端提前关闭或超时则抛异常."""
    conn.settimeout(timeout)
    buf = b""
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("连接在对端握手完成前关闭")
        buf += chunk
    return buf


def _head_hash(path):
    """文件头哈希: 用于识别部分文件是否与源文件一致 (前 64KB 的 MD5 前 8 字节)."""
    h = hashlib.md5()
    with open(path, "rb") as f:
        h.update(f.read(HEAD_HASH_BYTES))
    return h.digest()[:8]


def md5_file(path):
    """流式计算文件 MD5 (32 位十六进制), 内存占用恒定."""
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------------
# 核心传输逻辑 (与 GUI 解耦, 可独立测试)
# 模型: 发送端监听, 接收端连接拉取 (与 nc -l < file / nc ip port > file 一致)
# ----------------------------------------------------------------------

def serve_file(server_sock, path, progress=None, log=None, stop_event=None, resume=False):
    """在已监听的 socket 上接受一个连接, 将文件字节流发给对端后关闭连接.

    resume=True 时先读取接收端握手, 校验通过后从断点继续发送; 否则保持 nc 兼容裸流.
    返回对端地址 (ip, port); 若用户停止监听则返回 None.
    """
    while True:
        if stop_event is not None and stop_event.is_set():
            return None
        try:
            conn, addr = server_sock.accept()
            break
        except socket.timeout:
            continue
    total = os.path.getsize(path)
    offset = 0
    digest = None
    start = time.time()
    if log:
        log("接收方 %s:%d 已连接, 开始发送 %s ..." % (addr[0], addr[1], os.path.basename(path)))
    try:
        if resume:
            req = _recv_exact(conn, RESUME_REQ_SIZE, timeout=15)
            if req[:4] != RESUME_REQ_MAGIC:
                raise RuntimeError("断点续传握手失败: 对方可能未启用续传")
            local_size, peer_hash = struct.unpack(">Q8s", req[4:])
            head = _head_hash(path)
            if 0 < local_size <= total and peer_hash == head:
                offset = local_size
                conn.sendall(RESUME_OK_MAGIC + struct.pack(">Q", total))
                if log:
                    log("断点续传: 从 %s 处继续 (源文件总大小 %s)" % (
                        fmt_size(offset), fmt_size(total)))
            else:
                conn.sendall(RESUME_RESET_MAGIC + struct.pack(">Q", total))
                if log:
                    reason = "部分文件大于源文件" if local_size > total else (
                        "文件头不匹配" if local_size else "无部分文件")
                    log("从头发送 (%s)" % reason)
        conn.settimeout(60)
        sent = offset
        with open(path, "rb") as f:
            if offset:
                f.seek(offset)
            while True:
                if stop_event is not None and stop_event.is_set():
                    raise RuntimeError("发送已被用户停止")
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                conn.sendall(chunk)
                sent += len(chunk)
                if progress:
                    progress(sent, total)
    finally:
        conn.close()
    elapsed = max(time.time() - start, 1e-6)
    transferred = total - offset
    if log:
        log("发送完成: %s -> %s:%d (本次 %s / 总 %s, 平均 %s/s)" % (
            os.path.basename(path), addr[0], addr[1],
            fmt_size(transferred), fmt_size(total), fmt_size(transferred / elapsed)))
    return addr


def fetch_file(host, port, save_path, progress=None, log=None, stop_event=None, resume=False):
    """主动连接发送端 host:port, 将字节流写入 save_path 直到对端关闭.

    resume=True 时: 保留原文件名, 上报已有部分文件大小与头哈希; 校验通过则追加, 否则覆盖.
    中断时保留部分文件供下次续传; 非续传模式保持原行为(自动改名 + 异常删除).
    返回实际保存路径.
    """
    if not resume:
        save_path = unique_path(save_path)
    received = 0
    initial_size = 0
    total_hint = None
    start = time.time()
    if log:
        log("正在连接发送端 %s:%d ..." % (host, port))
    try:
        with socket.create_connection((host, port), timeout=15) as conn:
            conn.settimeout(120)
            if log:
                log("已连接, 开始接收...")
            mode = "wb"
            if resume:
                local_size = os.path.getsize(save_path) if os.path.isfile(save_path) else 0
                head = _head_hash(save_path) if local_size else b"\0" * 8
                conn.sendall(RESUME_REQ_MAGIC + struct.pack(">Q", local_size) + head)
                resp = _recv_exact(conn, RESUME_RESP_SIZE, timeout=15)
                total_hint = struct.unpack(">Q", resp[4:])[0]
                if resp[:4] == RESUME_OK_MAGIC:
                    mode = "ab"
                    received = initial_size = local_size
                    if log:
                        log("断点续传: 已有 %s, 从该位置继续" % fmt_size(received))
                elif resp[:4] == RESUME_RESET_MAGIC:
                    if log:
                        log("部分文件不可用, 从头接收")
                else:
                    raise RuntimeError("断点续传握手失败: 对方响应无效")
            conn.settimeout(120)
            with open(save_path, mode) as f:
                while True:
                    if stop_event is not None and stop_event.is_set():
                        raise RuntimeError("接收已被用户取消")
                    try:
                        chunk = conn.recv(CHUNK_SIZE)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)
                    if progress:
                        progress(received, 0)
    except Exception:
        # 续传模式保留部分文件供下次继续; 非续传模式删除不完整文件
        if not resume:
            try:
                os.remove(save_path)
            except OSError:
                pass
        raise
    elapsed = max(time.time() - start, 1e-6)
    delta = received - initial_size
    if log:
        log("接收完成: %s (%s, 本次 %s, 平均 %s/s)" % (
            save_path, fmt_size(received), fmt_size(delta), fmt_size(delta / elapsed)))
    if total_hint is not None and received != total_hint:
        if log:
            log("警告: 文件总大小 %s 与发送端 %s 不一致, 请核对" % (
                fmt_size(received), fmt_size(total_hint)))
    return save_path


def encode_manifest(files):
    """编码文件清单. files: [(path, name, size, md5_hex), ...], md5_hex 可为空串."""
    buf = bytearray(BATCH_MANIFEST_MAGIC)
    buf += struct.pack(">I", len(files))
    for _path, name, size, digest in files:
        name_bytes = os.path.basename(name.replace("\\", "/")).encode("utf-8")
        buf += struct.pack(">H", len(name_bytes))
        buf += name_bytes
        buf += struct.pack(">Q", size)
        buf += bytes.fromhex(digest) if digest else b"\0" * 16
    return bytes(buf)


def _decode_manifest(conn):
    head = _recv_exact(conn, 8, timeout=30)
    if head[:4] != BATCH_MANIFEST_MAGIC:
        raise RuntimeError("文件清单协议错误")
    count = struct.unpack(">I", head[4:])[0]
    if count == 0 or count > 1000:
        raise RuntimeError("文件清单数量异常: %d" % count)
    items = []
    for _ in range(count):
        nlen = struct.unpack(">H", _recv_exact(conn, 2))[0]
        name = _recv_exact(conn, nlen).decode("utf-8")
        size, digest = struct.unpack(">Q16s", _recv_exact(conn, 24))
        items.append({"name": name, "size": size,
                      "md5": digest.hex() if any(digest) else ""})
    return items


def serve_batch(server_sock, files, progress=None, log=None, stop_event=None):
    """批量模式: 发送文件清单等待接收方确认, 确认后逐个发送文件.

    files: [(path, name, size, md5_hex), ...]
    返回 (对端地址, 已发送文件数); 接收方取消则返回 (addr, 0).
    """
    while True:
        if stop_event is not None and stop_event.is_set():
            return None
        try:
            conn, addr = server_sock.accept()
            break
        except socket.timeout:
            continue
    total_size = sum(f[2] for f in files)
    done = 0
    start = time.time()
    if log:
        log("接收方 %s:%d 已连接, 发送文件清单 (%d 个, 共 %s) 等待确认..." % (
            addr[0], addr[1], len(files), fmt_size(total_size)))
    try:
        hello = _recv_exact(conn, 4, timeout=30)
        if hello != BATCH_HELLO_MAGIC:
            raise RuntimeError("批量模式握手失败: 对方未启用批量模式")
        conn.sendall(encode_manifest(files))
        answer = _recv_exact(conn, 1, timeout=300)
        if answer != BATCH_ACCEPT:
            if log:
                log("接收方取消了文件清单")
            return addr, 0
        conn.settimeout(60)
        for path, name, size, _digest in files:
            item_sent = 0
            with open(path, "rb") as f:
                while True:
                    if stop_event is not None and stop_event.is_set():
                        raise RuntimeError("发送已被用户停止")
                    chunk = f.read(min(CHUNK_SIZE, max(1, size - item_sent)))
                    if not chunk:
                        break
                    conn.sendall(chunk)
                    item_sent += len(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total_size)
            if log:
                log("已发送: %s (%s)" % (name, fmt_size(item_sent)))
    finally:
        conn.close()
    elapsed = max(time.time() - start, 1e-6)
    if log:
        log("批量发送完成: %d 个文件, 共 %s, 平均 %s/s" % (
            len(files), fmt_size(done), fmt_size(done / elapsed)))
    return addr, len(files)


def fetch_batch(host, port, save_dir, confirm=None, progress=None, log=None, stop_event=None):
    """批量模式: 先接收文件清单并请用户确认, 确认后逐个按原文件名保存.

    confirm(items) -> bool; items 为 [{"name","size","md5"}, ...].
    返回 [{"name","path","size","md5","ok"}, ...]; 用户取消返回 [].
    """
    if log:
        log("正在连接发送端 %s:%d (批量模式) ..." % (host, port))
    results = []
    with socket.create_connection((host, port), timeout=15) as conn:
        conn.settimeout(60)
        conn.sendall(BATCH_HELLO_MAGIC)
        items = _decode_manifest(conn)
        if log:
            log("收到文件清单: %d 个文件, 共 %s" % (
                len(items), fmt_size(sum(i["size"] for i in items))))
        if confirm is not None and not confirm(items):
            conn.sendall(BATCH_REJECT)
            if log:
                log("已取消本次文件清单")
            return results
        conn.sendall(BATCH_ACCEPT)
        os.makedirs(save_dir, exist_ok=True)
        total_size = sum(i["size"] for i in items)
        done = 0
        for item in items:
            safe_name = os.path.basename(item["name"].replace("\\", "/"))
            if not safe_name or safe_name in (".", ".."):
                raise RuntimeError("文件名无效: %s" % item["name"])
            save_path = unique_path(os.path.join(save_dir, safe_name))
            h = hashlib.md5()
            left = item["size"]
            try:
                conn.settimeout(120)
                with open(save_path, "wb") as f:
                    while left > 0:
                        if stop_event is not None and stop_event.is_set():
                            raise RuntimeError("接收已被用户取消")
                        try:
                            chunk = conn.recv(min(CHUNK_SIZE, left))
                        except socket.timeout:
                            continue
                        if not chunk:
                            raise ConnectionError("传输提前中断: %s" % safe_name)
                        f.write(chunk)
                        h.update(chunk)
                        left -= len(chunk)
                        done += len(chunk)
                        if progress:
                            progress(done, total_size)
            except Exception:
                try:
                    os.remove(save_path)
                except OSError:
                    pass
                raise
            digest = h.hexdigest()
            ok = (not item["md5"]) or (digest == item["md5"])
            results.append({"name": safe_name, "path": save_path,
                            "size": item["size"], "md5": digest, "ok": ok})
            if log:
                log("接收: %s (%s, MD5 %s, 校验 %s)" % (
                    save_path, fmt_size(item["size"]), digest,
                    "一致" if ok else ("不一致!" if item["md5"] else "未校验")))
    return results


# ----------------------------------------------------------------------
# 图形界面: 单窗口两个功能区 (发送=监听模式, 接收=连接模式)
# ----------------------------------------------------------------------

class LanTransferApp(object):
    def __init__(self, root):
        self.root = root
        self.ui_queue = queue.Queue()
        self._closing = False
        self.fw_created = set()  # 本程序开启的防火墙端口, 退出时自动删除

        self.send_thread = None
        self.send_stop = threading.Event()
        self.send_sock = None
        self.send_files = []
        self.send_md5_map = {}
        self.send_md5_cache = ""
        self._md5_token = 0

        self.recv_thread = None
        self.recv_stop = threading.Event()

        root.title(APP_TITLE + (" [管理员]" if is_admin() else ""))
        root.geometry("780x620")
        root.minsize(740, 580)

        self.send_ip_var = tk.StringVar(value="0.0.0.0")
        self.send_port_var = tk.StringVar(value=str(DEFAULT_PORT))
        self.send_resume_var = tk.BooleanVar(value=False)
        self.send_batch_var = tk.BooleanVar(value=False)
        self.send_md5_var = tk.StringVar(value="文件 MD5: 未选择")
        self.recv_md5_var = tk.StringVar(value="接收文件 MD5: 待接收")
        self.recv_host_var = tk.StringVar()
        self.recv_port_var = tk.StringVar(value=str(DEFAULT_PORT))
        self.recv_resume_var = tk.BooleanVar(value=False)
        self.recv_batch_var = tk.BooleanVar(value=False)
        self.save_var = tk.StringVar(
            value=os.path.join(os.path.expanduser("~"), "Desktop", "received.bin"))

        self._build_notebook()
        self._build_log()
        self.root.after(100, self._poll_ui_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        if not DND_AVAILABLE:
            self.log("提示: 未安装 tkinterdnd2, 拖拽不可用。可执行 pip install tkinterdnd2 后重启。")
        self.log("本机 IP: %s | 默认端口 %d" % (", ".join(list_local_ips()), DEFAULT_PORT))
        self.log("模式: 发送端监听等待对方接收 (nc -l -p 端口 < 文件); 接收端主动连接 (nc 发送端IP 端口 > 文件)")

    # ---------------- UI 构建 ----------------

    def _build_notebook(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(10, 4))
        tab_send = ttk.Frame(self.notebook)
        tab_recv = ttk.Frame(self.notebook)
        self.notebook.add(tab_send, text="  发送文件  ")
        self.notebook.add(tab_recv, text="  接收文件  ")
        self._build_sender(tab_send)
        self._build_receiver(tab_recv)

    def _build_sender(self, parent):
        frm = ttk.Frame(parent, padding=8)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="本机监听, 等待接收方连接; 发送完成后继续监听 (对方: nc 本机IP 端口 > 文件名)",
                  foreground="#666").grid(row=9, column=0, columnspan=4, padx=6, pady=(0, 4), sticky="w")
        self.send_resume_cb = ttk.Checkbutton(
            frm, text="允许断点续传 (需双方勾选)", variable=self.send_resume_var)
        self.send_resume_cb.grid(row=9, column=4, columnspan=2, sticky="w")
        ttk.Checkbutton(frm, text="批量多文件: 先让接收方确认文件名清单, 再逐个传输并自动按原文件名保存",
                        variable=self.send_batch_var,
                        command=self._on_send_batch_toggle).grid(
            row=10, column=0, columnspan=6, sticky="w", padx=6, pady=(2, 0))

        ttk.Label(frm, text="监听接口:").grid(row=0, column=0, padx=6, pady=6, sticky="e")
        self.ip_combo = ttk.Combobox(frm, textvariable=self.send_ip_var,
                                     values=["0.0.0.0"] + list_local_ips(),
                                     state="readonly", width=18)
        self.ip_combo.grid(row=0, column=1, sticky="w")
        ttk.Button(frm, text="刷新", width=6, command=self._refresh_ips).grid(row=0, column=2)
        ttk.Label(frm, text="监听端口:").grid(row=0, column=3, padx=6, sticky="e")
        ttk.Entry(frm, textvariable=self.send_port_var, width=8).grid(row=0, column=4, sticky="w")
        ttk.Button(frm, text="选择文件...", command=self._pick_files).grid(row=0, column=5, padx=6)

        self.file_list = tk.Listbox(frm, height=4, activestyle="none")
        self.file_list.grid(row=1, column=0, columnspan=6, padx=6, pady=4, sticky="ew")
        self.file_list.bind("<Delete>", lambda _e: self._remove_selected())
        frm.columnconfigure(5, weight=1)
        ttk.Label(frm, textvariable=self.send_md5_var, foreground="#005a9e",
                  font=("Consolas", 9)).grid(row=2, column=0, columnspan=4, sticky="w", padx=6)
        ttk.Button(frm, text="移除选中", width=10, command=self._remove_selected).grid(
            row=2, column=4, padx=4, sticky="e")
        ttk.Button(frm, text="清空", width=6, command=self._clear_files).grid(
            row=2, column=5, padx=4, sticky="w")
        drop_text = ("可拖拽多个文件到上方列表 (未勾选批量模式时只发送第一个文件)" if DND_AVAILABLE
                     else "文件列表 (拖拽需安装 tkinterdnd2)")
        ttk.Label(frm, text=drop_text, foreground="#666").grid(
            row=5, column=0, columnspan=6, sticky="w", padx=6, pady=(2, 0))
        if DND_AVAILABLE:
            self.file_list.drop_target_register(DND_FILES)
            self.file_list.dnd_bind("<<Drop>>", self._on_drop)

        self.send_btn = ttk.Button(frm, text="开始监听发送", command=self._start_send)
        self.send_btn.grid(row=3, column=0, padx=6, pady=6, sticky="w")
        self.send_stop_btn = ttk.Button(frm, text="停止", state="disabled",
                                        command=lambda: self._stop_send(log=True))
        self.send_stop_btn.grid(row=3, column=1, sticky="w", padx=4)
        self.send_progress = ttk.Progressbar(frm, maximum=100, length=280)
        self.send_progress.grid(row=3, column=2, columnspan=3, padx=8, sticky="ew")
        self.send_status = ttk.Label(frm, text="空闲")
        self.send_status.grid(row=3, column=5, padx=6, sticky="e")

        # 防火墙 (仅发送端监听需要入站放行)
        fw = ttk.LabelFrame(frm, text="防火墙 (仅发送端需要, 退出程序自动删除本程序创建的规则)")
        fw.grid(row=4, column=0, columnspan=6, padx=6, pady=(2, 6), sticky="ew")
        ttk.Button(fw, text="开启端口(添加并启用)",
                   command=lambda: self._fw_op("add")).grid(row=0, column=0, padx=4, pady=6)
        ttk.Button(fw, text="禁用规则",
                   command=lambda: self._fw_op("disable")).grid(row=0, column=1, padx=4)
        ttk.Button(fw, text="启用规则",
                   command=lambda: self._fw_op("enable")).grid(row=0, column=2, padx=4)
        ttk.Button(fw, text="删除规则",
                   command=lambda: self._fw_op("delete")).grid(row=0, column=3, padx=4)
        ttk.Label(fw, text="当前: 管理员" if is_admin() else "当前: 非管理员",
                  foreground="#080" if is_admin() else "#a60").grid(row=0, column=4, padx=8)
        if sys.platform == "win32" and not is_admin():
            ttk.Button(fw, text="以管理员重启", command=self._relaunch_admin).grid(
                row=0, column=5, padx=4)

    def _build_receiver(self, parent):
        frm = ttk.Frame(parent, padding=8)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="主动连接发送端拉取文件; 无需防火墙设置 (等同: nc 发送端IP 端口 > 文件名)",
                  foreground="#666").grid(row=9, column=0, columnspan=5, padx=6, pady=(4, 0), sticky="w")
        self.recv_resume_cb = ttk.Checkbutton(
            frm, text="断点续传 (保留未完成文件, 需双方勾选)", variable=self.recv_resume_var)
        self.recv_resume_cb.grid(row=9, column=5, columnspan=2, sticky="w")
        ttk.Checkbutton(frm, text="批量多文件: 先确认发送方给出的文件名清单, 再逐个自动按原文件名保存",
                        variable=self.recv_batch_var,
                        command=self._on_recv_batch_toggle).grid(
            row=10, column=0, columnspan=7, sticky="w", padx=6, pady=(2, 0))

        ttk.Label(frm, text="发送端 IP:").grid(row=0, column=0, padx=6, pady=6, sticky="e")
        ttk.Entry(frm, textvariable=self.recv_host_var, width=20).grid(row=0, column=1, sticky="w")
        ttk.Label(frm, text="发送端监听端口:").grid(row=0, column=2, padx=6, sticky="e")
        ttk.Entry(frm, textvariable=self.recv_port_var, width=8).grid(row=0, column=3, sticky="w")
        self.save_label = ttk.Label(frm, text="保存为:")
        self.save_label.grid(row=0, column=4, padx=6, sticky="e")
        ttk.Entry(frm, textvariable=self.save_var, width=30).grid(row=0, column=5, sticky="ew")
        ttk.Button(frm, text="浏览...", command=self._pick_save).grid(row=0, column=6, padx=6)
        frm.columnconfigure(5, weight=1)
        ttk.Label(frm, textvariable=self.recv_md5_var, foreground="#005a9e",
                  font=("Consolas", 9)).grid(row=2, column=0, columnspan=7, sticky="w", padx=6, pady=(2, 0))

        self.recv_btn = ttk.Button(frm, text="开始接收", command=self._start_recv)
        self.recv_btn.grid(row=1, column=0, padx=6, pady=6, sticky="w")
        self.recv_cancel_btn = ttk.Button(frm, text="取消", state="disabled",
                                          command=self.recv_stop.set)
        self.recv_cancel_btn.grid(row=1, column=1, sticky="w", padx=4)
        self.recv_progress = ttk.Progressbar(frm, mode="indeterminate", length=280)
        self.recv_progress.grid(row=1, column=2, columnspan=3, padx=8, sticky="ew")
        self.recv_status = ttk.Label(frm, text="空闲")
        self.recv_status.grid(row=1, column=5, columnspan=2, padx=6, sticky="e")

    def _build_log(self):
        log_frm = ttk.LabelFrame(self.root, text="运行日志")
        log_frm.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.log_text = tk.Text(log_frm, height=9, state="disabled", wrap="word")
        scroll = ttk.Scrollbar(log_frm, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        scroll.pack(side="right", fill="y", pady=6)

    # ---------------- 工具方法 ----------------

    def _refresh_ips(self):
        self.ip_combo["values"] = ["0.0.0.0"] + list_local_ips()

    @staticmethod
    def _valid_port(text):
        try:
            p = int(text)
            return p if 1 <= p <= 65535 else None
        except ValueError:
            return None

    def log(self, msg):
        if self._closing:
            return
        line = "[%s] %s\n" % (datetime.now().strftime("%H:%M:%S"), msg)
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def ui(self, fn, *args):
        """从工作线程安全调度 UI 更新."""
        if not self._closing:
            self.ui_queue.put((fn, args))

    def _poll_ui_queue(self):
        if self._closing:
            return
        try:
            while True:
                fn, args = self.ui_queue.get_nowait()
                fn(*args)
        except queue.Empty:
            pass
        self._after_id = self.root.after(100, self._poll_ui_queue)

    # ---------------- 发送 (监听模式) ----------------

    def _set_send_file(self, path):
        """兼容单文件入口: 用指定文件替换列表."""
        self._set_send_files([path])

    def _set_send_files(self, paths):
        self.send_files = []
        self.file_list.delete(0, "end")
        for p in paths:
            if os.path.isfile(p) and p not in self.send_files:
                self.send_files.append(p)
                self.file_list.insert("end", p)
        self.send_md5_map = {}
        self.send_md5_cache = ""
        self._md5_token += 1
        token = self._md5_token
        if not self.send_files:
            self.send_md5_var.set("文件 MD5: 未选择")
            return
        snapshot = list(self.send_files)
        self.send_md5_var.set("文件 MD5: 计算中 (0/%d)..." % len(snapshot))
        self.log("正在计算 %d 个文件的 MD5..." % len(snapshot))

        def calc():
            digest_map = {}
            for idx, path in enumerate(snapshot, 1):
                if token != self._md5_token or self._closing:
                    return
                try:
                    digest = md5_file(path)
                except Exception as e:
                    digest = "计算失败: %s" % e
                digest_map[path] = digest
                self.ui(self.send_md5_var.set,
                        "文件 MD5: 计算中 (%d/%d)..." % (idx, len(snapshot)))
            if token != self._md5_token or self._closing:
                return
            self.send_md5_map = digest_map
            first = digest_map.get(snapshot[0], "")
            if len(snapshot) == 1:
                self.ui(self.send_md5_var.set, "文件 MD5: %s" % first)
                self.send_md5_cache = first
            else:
                self.ui(self.send_md5_var.set,
                        "%d 个文件 MD5 已就绪 | 首个: %s" % (len(snapshot), first))
            for p, d in digest_map.items():
                if not d.startswith("计算失败"):
                    self.ui(self.log, "文件 MD5 (发送前): %s  [%s]" % (
                        d, os.path.basename(p)))

        threading.Thread(target=calc, daemon=True).start()

    def _pick_files(self):
        paths = filedialog.askopenfilenames(title="选择要发送的文件 (可多选)")
        if paths:
            self._set_send_files(paths)

    def _pick_file(self):
        self._pick_files()

    def _remove_selected(self):
        sel = set(self.file_list.curselection())
        if sel:
            self._set_send_files([p for i, p in enumerate(self.send_files) if i not in sel])

    def _clear_files(self):
        self._set_send_files([])

    def _on_drop(self, event):
        files = []
        for f in self.root.tk.splitlist(event.data):
            f = f.strip("{}")
            if os.path.isfile(f):
                files.append(f)
            elif os.path.isdir(f):
                self.log("暂不支持直接发送文件夹: %s (可先压缩为 zip)" % f)
        if files:
            self._set_send_files(self.send_files + files)

    def _on_send_batch_toggle(self):
        if self.send_batch_var.get():
            self.send_resume_var.set(False)
            self.send_resume_cb.configure(state="disabled")
        else:
            self.send_resume_cb.configure(state="normal")

    def _start_send(self):
        if self.send_thread and self.send_thread.is_alive():
            return
        bind_ip = self.send_ip_var.get().strip() or "0.0.0.0"
        port = self._valid_port(self.send_port_var.get())
        if port is None:
            messagebox.showwarning("提示", "监听端口无效 (1-65535)")
            return
        files = [p for p in self.send_files if os.path.isfile(p)]
        if not files:
            messagebox.showwarning("提示", "请先选择或拖拽要发送的文件")
            return
        batch = self.send_batch_var.get()
        resume = self.send_resume_var.get()
        self.send_stop.clear()
        self.send_btn.configure(state="disabled")
        self.send_stop_btn.configure(state="normal")
        self.send_status.configure(text="等待对方连接...")
        self.send_thread = threading.Thread(
            target=self._send_worker,
            args=(bind_ip, port, files, resume, batch), daemon=True)
        self.send_thread.start()
        if batch:
            self.log("发送端开始监听 %s:%d [批量模式, %d 个文件], 等待接收方确认清单..." % (
                bind_ip, port, len(files)))
            self.log("批量模式已启用: 接收方先确认文件名清单, 再逐个自动按原名保存; 与 nc / 断点续传不兼容")
        else:
            self.log("发送端开始监听 %s:%d, 等待接收方连接 (对方执行: nc 本机IP %d > 文件名)" % (
                bind_ip, port, port))
            self.log("发送文件 MD5 (传输前): %s" % (self.send_md5_cache or "计算中, 完成后见日志"))
            if resume:
                self.log("断点续传已启用: 仅双方均勾选本工具时可连接, 与 nc 客户端不兼容")

    def _send_worker(self, bind_ip, port, files, resume=False, batch=False):
        def progress(sent, total):
            pct = sent * 100.0 / total if total else 0
            self.ui(self.send_progress.configure, {"value": pct})
            self.ui(self.send_status.configure, {"text": "%s / %s" % (fmt_size(sent), fmt_size(total))})

        if batch:
            manifest = []
            for path in files:
                digest = self.send_md5_map.get(path)
                if digest is None or digest.startswith("计算失败"):
                    try:
                        digest = md5_file(path)
                    except Exception:
                        digest = ""
                manifest.append((path, os.path.basename(path), os.path.getsize(path), digest))
                self.ui(self.log, "文件 MD5 (发送前): %s  [%s]" % (
                    digest or "计算失败", os.path.basename(path)))
        else:
            manifest = None

        try:
            self.send_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.send_sock.bind((bind_ip, port))
            self.send_sock.listen(5)
            self.send_sock.settimeout(0.5)
            while not self.send_stop.is_set():
                if batch:
                    result = serve_batch(self.send_sock, manifest, progress=progress,
                                         log=lambda m: self.ui(self.log, m),
                                         stop_event=self.send_stop)
                else:
                    result = serve_file(self.send_sock, files[0], progress=progress,
                                        log=lambda m: self.ui(self.log, m),
                                        stop_event=self.send_stop, resume=resume)
                if result is None:
                    break
                self.ui(self.send_progress.configure, {"value": 0})
                self.ui(self.send_status.configure, {"text": "等待对方连接..."})
        except Exception as e:
            if not self.send_stop.is_set():
                self.ui(self.log, "发送错误: %s" % e)
                self.ui(self.send_status.configure, {"text": "错误"})
        finally:
            self._close_send_sock()
            self.ui(self._send_ui_idle)

    def _close_send_sock(self):
        if self.send_sock is not None:
            try:
                self.send_sock.close()
            except OSError:
                pass
            self.send_sock = None

    def _send_ui_idle(self):
        if self._closing:
            return
        self.send_btn.configure(state="normal")
        self.send_stop_btn.configure(state="disabled")
        self.send_status.configure(text="空闲")

    def _stop_send(self, log=False):
        self.send_stop.set()
        self._close_send_sock()
        if log:
            self.log("已停止发送监听")

    # ---------------- 接收 (连接模式) ----------------

    def _pick_save(self):
        if self.recv_batch_var.get():
            d = filedialog.askdirectory(
                title="选择批量文件保存目录",
                initialdir=self.save_var.get() or os.path.expanduser("~"))
            if d:
                self.save_var.set(d)
        else:
            path = filedialog.asksaveasfilename(
                title="接收文件保存为", initialfile=os.path.basename(self.save_var.get()),
                initialdir=os.path.dirname(self.save_var.get()) or os.path.expanduser("~"))
            if path:
                self.save_var.set(path)

    def _on_recv_batch_toggle(self):
        batch = self.recv_batch_var.get()
        self.save_label.configure(text="保存目录:" if batch else "保存为:")
        if batch:
            self.save_var.set(os.path.join(os.path.expanduser("~"), "Desktop"))
            self.recv_resume_var.set(False)
            self.recv_resume_cb.configure(state="disabled")
        else:
            self.save_var.set(os.path.join(os.path.expanduser("~"), "Desktop", "received.bin"))
            self.recv_resume_cb.configure(state="normal")

    def _ask_batch_confirm(self, items, save_dir, result, done_evt):
        """在主线程弹出文件清单确认框 (保存目录由接收页预先设置)."""
        try:
            lines = ["发送端请求传输以下 %d 个文件 (共 %s):" % (
                len(items), fmt_size(sum(i["size"] for i in items))), ""]
            for idx, item in enumerate(items, 1):
                md5_short = item["md5"][:8] if item["md5"] else "未提供"
                lines.append("%d. %s  (%s, MD5 %s...)" % (
                    idx, item["name"], fmt_size(item["size"]), md5_short))
            lines += ["", "保存目录: %s" % save_dir, "", "确认接收以上文件吗？"]
            result["ok"] = bool(messagebox.askyesno("确认接收文件清单", "\n".join(lines)))
        except Exception as e:
            result["ok"] = False
            result["error"] = str(e)
        finally:
            done_evt.set()

    def _start_recv(self):
        if self.recv_thread and self.recv_thread.is_alive():
            return
        host = self.recv_host_var.get().strip()
        port = self._valid_port(self.recv_port_var.get())
        save_path = self.save_var.get().strip()
        if not host:
            messagebox.showwarning("提示", "请填写发送端 IP 地址")
            return
        if port is None:
            messagebox.showwarning("提示", "发送端监听端口无效 (1-65535)")
            return
        if not save_path:
            messagebox.showwarning("提示", "请设置接收文件的保存路径")
            return
        batch = self.recv_batch_var.get()
        resume = self.recv_resume_var.get()
        os.makedirs(save_path if batch else os.path.dirname(os.path.abspath(save_path)), exist_ok=True)
        self.recv_stop.clear()
        self.recv_btn.configure(state="disabled")
        self.recv_cancel_btn.configure(state="normal")
        self.recv_progress.start(80)
        self.recv_status.configure(text="等待文件清单..." if batch else "连接中...")
        self.recv_md5_var.set("批量接收: 等待文件清单..." if batch else "接收文件 MD5: 接收中...")
        self.recv_thread = threading.Thread(
            target=self._recv_worker, args=(host, port, save_path, resume, batch), daemon=True)
        self.recv_thread.start()
        if batch:
            self.log("批量接收已启用: 收到文件清单后需确认文件名和保存目录, 然后自动按原名保存")
        elif resume:
            self.log("断点续传已启用: 保存路径不会被自动改名; 中断后重连同一路径即可继续")

    def _recv_worker(self, host, port, save_path, resume=False, batch=False):
        def progress(received, total):
            text = ("已收 %s / %s" % (fmt_size(received), fmt_size(total))
                    if total else "已收 %s" % fmt_size(received))
            self.ui(self.recv_status.configure, {"text": text})

        try:
            if batch:
                def confirm(items):
                    result = {}
                    done = threading.Event()
                    self.ui(self._ask_batch_confirm, items, save_path, result, done)
                    if not done.wait(timeout=300) or self._closing or self.recv_stop.is_set():
                        return False
                    if result.get("ok"):
                        self.ui(self.log, "用户确认接收 %d 个文件, 保存目录: %s" % (
                            len(items), save_path))
                    else:
                        self.ui(self.log, "用户取消了文件清单")
                    return bool(result.get("ok"))

                results = fetch_batch(host, port, save_path, confirm=confirm,
                                      progress=progress,
                                      log=lambda m: self.ui(self.log, m),
                                      stop_event=self.recv_stop)
                ok_count = sum(1 for r in results if r["ok"])
                bad = len(results) - ok_count
                self.ui(self.recv_md5_var.set,
                        "批量完成: %d 个文件, MD5 一致 %d 个%s" % (
                            len(results), ok_count, ", 不一致 %d 个!" % bad if bad else ""))
                self.ui(self.log, "批量接收完成: %d 个文件, MD5 一致 %d 个, 不一致 %d 个" % (
                    len(results), ok_count, bad))
                self.ui(self.recv_status.configure, {"text": "接收完成"})
            else:
                result = fetch_file(host, port, save_path, progress=progress,
                                    log=lambda m: self.ui(self.log, m),
                                    stop_event=self.recv_stop, resume=resume)
                if result:
                    self.ui(self.recv_status.configure, {"text": "计算 MD5..."})
                    try:
                        digest = md5_file(result)
                        self.ui(self.recv_md5_var.set, "接收文件 MD5: %s" % digest)
                        self.ui(self.log, "接收文件 MD5 (接收后): %s  [%s]" % (
                            digest, os.path.basename(result)))
                    except Exception as e:
                        self.ui(self.recv_md5_var.set, "接收文件 MD5: 计算失败")
                        self.ui(self.log, "MD5 计算失败: %s" % e)
                    self.ui(self.recv_status.configure, {"text": "接收完成"})
        except Exception as e:
            if not self.recv_stop.is_set():
                self.ui(self.log, "接收失败: %s" % e)
            else:
                hint = " (部分文件已保留, 可勾选断点续传继续)" if resume and not batch else ""
                self.ui(self.log, "接收已取消" + hint)
            self.ui(self.recv_status.configure, {"text": "失败/已取消"})
        finally:
            self.ui(self._recv_ui_idle)

    def _recv_ui_idle(self):
        if self._closing:
            return
        self.recv_btn.configure(state="normal")
        self.recv_cancel_btn.configure(state="disabled")
        self.recv_progress.stop()

    # ---------------- 防火墙 (发送端) ----------------

    def _fw_op(self, op):
        if sys.platform != "win32":
            messagebox.showinfo("提示", "防火墙管理仅支持 Windows; macOS 请在系统设置中放行。")
            return
        if not is_admin():
            messagebox.showwarning("需要管理员", "防火墙操作需要管理员权限。\n请点击「以管理员重启」。")
            return
        port = self._valid_port(self.send_port_var.get())
        if port is None:
            messagebox.showwarning("提示", "监听端口无效 (1-65535)")
            return

        def worker():
            if op == "add":
                ok, out = firewall_add(port)
                action = "开启端口"
                if ok:
                    self.fw_created.add(port)
            elif op == "enable":
                ok, out = firewall_enable(port, True)
                action = "启用规则"
            elif op == "disable":
                ok, out = firewall_enable(port, False)
                action = "禁用规则"
            else:
                ok, out = firewall_delete(port)
                action = "删除规则"
                if ok:
                    self.fw_created.discard(port)
            self.ui(self.log, "防火墙[%s] 端口 %d: %s %s" % (
                action, port, "成功" if ok else "失败", out.replace("\r", " ").replace("\n", " ")))

        threading.Thread(target=worker, daemon=True).start()

    def cleanup_firewall(self):
        """退出时删除本程序创建的防火墙规则 (mainloop 结束后调用)."""
        for port in list(self.fw_created):
            firewall_delete(port)
            self.fw_created.discard(port)

    def _relaunch_admin(self):
        import ctypes
        try:
            if getattr(sys, "frozen", False):
                exe, params = sys.executable, ""
            else:
                exe, params = sys.executable, '"%s"' % os.path.abspath(__file__)
            ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
            self._on_close()
        except Exception as e:
            self.log("管理员重启失败: %s" % e)

    # ---------------- 关闭 ----------------

    def _on_close(self):
        if self._closing:
            return
        self._closing = True
        self.recv_stop.set()
        self._stop_send(log=False)
        after_id = getattr(self, "_after_id", None)
        if after_id:
            try:
                self.root.after_cancel(after_id)
            except Exception:
                pass
        self.root.destroy()


def main():
    root = TkinterDnD.Tk() if DND_AVAILABLE else tk.Tk()
    app = LanTransferApp(root)
    root.mainloop()
    # 窗口销毁后清理: 删除本程序创建的防火墙规则
    app.cleanup_firewall()


if __name__ == "__main__":
    main()
