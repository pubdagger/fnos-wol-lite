#!/usr/bin/env python3
# wol-lite — 极简 Wake-on-LAN 后端（仅标准库，零周期扫描）
# 监听 127.0.0.1，只允许飞牛门户 index.cgi 反代访问
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.path.join(APP_DIR, "ui")
MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
LOCK = threading.Lock()  # devices.json 读改写互斥

# 首次运行且 TRIM_PKGVAR/devices.json 不存在时播种空清单，由界面“添加主机”维护。
# 条目格式示例：{"ip": "192.168.1.204", "mac": "AA:BB:CC:DD:EE:FF", "hostname": "PC-02"}
DEFAULT_DEVICES: list = []


def devices_file():
    base = os.environ.get("TRIM_PKGVAR") or APP_DIR
    return os.path.join(base, "devices.json")


def load_devices():
    try:
        with open(devices_file(), encoding="utf-8") as f:
            devs = json.load(f)
        if isinstance(devs, list):  # 空清单也是合法状态（界面可删到空）
            return devs
        print("devices.json not a list, fallback to defaults", flush=True)
    except FileNotFoundError:
        try:  # 播种默认清单，之后以文件为准
            with open(devices_file(), "w", encoding="utf-8") as f:
                json.dump(DEFAULT_DEVICES, f, ensure_ascii=False)
        except OSError:
            pass
    except Exception as e:
        print(f"devices.json error: {e}", flush=True)
    return [dict(d) for d in DEFAULT_DEVICES]


def normalize_mac(raw):
    """兼容 aa:bb:cc:dd:ee:ff / aa-bb-... / aabb.ccdd.eeff / 12位连续 → 大写冒号标准格式；非法返回 None。"""
    core = re.sub(r"[:\-\.\s]", "", str(raw or "").strip().upper())
    if not re.fullmatch(r"[0-9A-F]{12}", core):
        return None
    return ":".join(core[i:i + 2] for i in range(0, 12, 2))


def valid_ip(s):
    p = str(s or "").split(".")
    return len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p)


def save_devices(devs):
    path = devices_file()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(devs, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)  # 原子替换，避免写一半时读到坏 JSON


def arp_tables():
    """被动读 /proc/net/arp，返回 (在线MAC集合, FAILED且无MAC的IP集合)。绝不主动发包。"""
    online, failed = set(), set()
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 4:
                    if p[3] == "00:00:00:00:00:00":
                        failed.add(p[0])
                    else:
                        online.add(p[3].lower())
    except OSError:
        pass
    return online, failed


def arp_mac_set():
    return arp_tables()[0]


def send_magic(mac):
    """标准魔法包：FF*6 + MAC*16，广播 9 与 7 端口各发一次。"""
    macb = bytes.fromhex(mac.replace(":", ""))
    pkt = b"\xff" * 6 + macb * 16
    sent = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(2)
    try:
        for port in (9, 7):
            s.sendto(pkt, ("255.255.255.255", port))
            sent.append(f"255.255.255.255:{port}")
    finally:
        s.close()
    return sent


def probe(devs):
    """手动刷新专用：只给清单内设备各发 1 个 UDP 探测包（触发 ARP 解析），扫的是设备不是全网段。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        for d in devs:
            ip = d.get("ip")
            if ip:
                try:
                    s.sendto(b"\0", (ip, 9))
                except OSError:
                    pass
    finally:
        s.close()


def shutdown_cmd(has_pass):
    """关机候选链：先试免密（NOPASSWD sudo / polkit），失败且有密码时用 stdin 喂 sudo -S；
    末条不重定向，让最终失败原因（如 sudo 报错）能进 stderr 传回界面。"""
    steps = ["systemctl poweroff", "sudo -n systemctl poweroff"]
    if has_pass:
        steps.append('sudo -S -p "" systemctl poweroff')
    steps += ["poweroff", "sudo -n poweroff"]
    if has_pass:
        steps.append('sudo -S -p "" poweroff')
    return "sh -c '" + " || ".join(f"{s} 2>/dev/null" for s in steps[:-1]) + " || " + steps[-1] + "'"


def ssh_poweroff(dev):
    """SSH 执行关机；成功返回 None，失败返回错误文本。

    rc=255 且 stderr 无认证/主机密钥/连接类报错时视为成功——会话常被关机掐断。
    """
    ip = dev["ip"]
    user = str(dev.get("ssh_user") or "").strip() or "root"
    pwd = str(dev.get("ssh_pass") or "")
    base = os.environ.get("TRIM_PKGVAR") or APP_DIR
    cmd = ["ssh", "-o", "BatchMode=" + ("no" if pwd else "yes"),
           "-o", "StrictHostKeyChecking=accept-new",
           "-o", "UserKnownHostsFile=" + os.path.join(base, "known_hosts"),
           "-o", "ConnectTimeout=6", "-o", "NumberOfPasswordPrompts=1"]
    env = dict(os.environ)
    if pwd:
        if not shutil.which("sshpass"):
            return "NAS 上未安装 sshpass，无法用密码关机"
        cmd = ["sshpass", "-e"] + cmd  # 密码经 SSH_PASS 环境变量传递，不落命令行
        env["SSHPASS"] = pwd
    cmd += [f"{user}@{ip}", shutdown_cmd(bool(pwd))]
    try:
        r = subprocess.run(cmd, timeout=25, capture_output=True, text=True, env=env,
                           input=(pwd + "\n") if pwd else None)
    except subprocess.TimeoutExpired:
        return "SSH 超时（25 秒）：主机可能没电或网络不通"
    except OSError as e:
        return f"无法执行 ssh：{e}"
    err = (r.stderr or "").strip()
    if r.returncode == 0:
        return None
    low = err.lower()
    if "permission denied" in low or "authentication failed" in low or "too many failures" in low:
        return "SSH 认证失败：请检查用户名/密码"
    if "incorrect password" in low or "not in the sudoers" in low or "a password is required" in low or "try again" in low:
        return "sudo 校验失败：sudo 密码不对或该用户无关机权限（sudo 密码一般与 SSH 登录密码相同）"
    if "identification has changed" in low:
        return "主机密钥已变化（known_hosts 冲突），需清理该条目后重试"
    if r.returncode == 255:
        for k in ("connection refused", "timed out", "timeout", "no route", "not known", "host key verification failed"):
            if k in low:
                return err[:200]
        return None  # 会话被关机掐断，视为已执行
    return err[:200] or f"ssh 退出码 {r.returncode}"


def sanitize(d):
    """出 API 前脱敏：SSH 密码只进不出，界面靠 ssh_pass_set 布尔值判断。"""
    o = dict(d)
    o["ssh_pass_set"] = bool(o.pop("ssh_pass", ""))
    return o


def devices_with_status():
    online = arp_mac_set()
    out = []
    for d in load_devices():
        o = sanitize(d)
        o["online"] = str(d.get("mac", "")).lower() in online
        out.append(o)
    return out


MIME = {
    "html": "text/html; charset=utf-8",
    "js": "application/javascript; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "png": "image/png",
    "svg": "image/svg+xml",
    "json": "application/json; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "wol-lite/1.2"

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _static(self, rel):
        rel = rel.strip("/") or "index.html"
        path = os.path.normpath(os.path.join(UI_DIR, rel))
        if not path.startswith(UI_DIR) or not os.path.isfile(path):
            self.send_error(404)
            return
        ext = path.rsplit(".", 1)[-1].lower()
        with open(path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", MIME.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/api/devices":
            self._json(200, devices_with_status())
        elif p.startswith("/api/"):
            self._json(404, {"error": "not found"})
        else:
            self._static(p)

    def do_POST(self):
        p = self.path.split("?", 1)[0]
        try:
            ln = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            ln = 0
        raw = self.rfile.read(ln) if ln > 0 else b"{}"
        try:
            req = json.loads(raw or b"{}")
        except Exception:
            req = {}
        if p == "/api/wake":
            mac = str(req.get("mac") or "").strip()
            if not MAC_RE.match(mac):
                self._json(400, {"error": "bad mac"})
                return
            sent = send_magic(mac)
            print(f"WOL sent to {mac} via {sent}", flush=True)
            self._json(200, {"ok": True, "mac": mac, "sent": sent})
        elif p == "/api/shutdown":
            mac = normalize_mac(req.get("mac"))
            if not mac:
                self._json(400, {"error": "MAC 地址格式不正确"})
                return
            dev = next((d for d in load_devices() if str(d.get("mac", "")).upper() == mac), None)
            if dev is None:
                self._json(404, {"error": "设备不在清单中"})
                return
            ip = str(dev.get("ip") or "")
            if not valid_ip(ip):
                self._json(400, {"error": "该设备未填 IP，无法 SSH 关机"})
                return
            err = ssh_poweroff(dev)
            if err:
                self._json(502, {"error": err})
            else:
                print(f"shutdown sent to {dev.get('hostname', '')} {ip}", flush=True)
                self._json(200, {"ok": True})
        elif p == "/api/refresh":
            devs = load_devices()
            probe(devs)
            # 探测后智能短轮询：等 ARP 解析成功(在线)或转 FAILED(确认离线)即返回，最长 3.5s
            targets = [d for d in devs if d.get("ip")]
            deadline = time.time() + 3.5
            while targets and time.time() < deadline:
                online, failed = arp_tables()
                targets = [d for d in targets
                           if str(d.get("mac", "")).lower() not in online and d["ip"] not in failed]
                if not targets:
                    break
                time.sleep(0.4)
            self._json(200, devices_with_status())
        elif p == "/api/add":
            mac = normalize_mac(req.get("mac"))
            if not mac:
                self._json(400, {"error": "MAC 地址格式不正确"})
                return
            name = str(req.get("hostname") or req.get("name") or "").strip()[:40] or mac
            ip = str(req.get("ip") or "").strip()
            if ip and not valid_ip(ip):
                self._json(400, {"error": "IP 地址格式不正确"})
                return
            with LOCK:
                devs = load_devices()
                if any(str(d.get("mac", "")).upper() == mac for d in devs):
                    self._json(409, {"error": "该 MAC 已在清单中"})
                    return
                entry = {"ip": ip, "mac": mac, "hostname": name}
                ssh_user = str(req.get("ssh_user") or "").strip()[:30]
                ssh_pass = str(req.get("ssh_pass") or "")[:128]
                if ssh_user:
                    entry["ssh_user"] = ssh_user
                if ssh_pass:
                    entry["ssh_pass"] = ssh_pass
                devs.append(entry)
                save_devices(devs)
            print(f"device added: {name} {ip} {mac}", flush=True)
            self._json(200, devices_with_status())
        elif p == "/api/update":
            old = normalize_mac(req.get("old_mac"))
            if not old:
                self._json(400, {"error": "缺少原 MAC（定位用）"})
                return
            mac = normalize_mac(req.get("mac")) if req.get("mac") else old
            if not mac:
                self._json(400, {"error": "MAC 地址格式不正确"})
                return
            name = str(req.get("hostname") or req.get("name") or "").strip()[:40] or mac
            ip = str(req.get("ip") or "").strip()
            if ip and not valid_ip(ip):
                self._json(400, {"error": "IP 地址格式不正确"})
                return
            with LOCK:
                devs = load_devices()
                idx = next((i for i, d in enumerate(devs) if str(d.get("mac", "")).upper() == old), None)
                if idx is None:
                    self._json(404, {"error": "设备不在清单中"})
                    return
                if mac != old and any(str(d.get("mac", "")).upper() == mac for i, d in enumerate(devs) if i != idx):
                    self._json(409, {"error": "新 MAC 已被另一台设备占用"})
                    return
                old_d = devs[idx]
                entry = {"ip": ip, "mac": mac, "hostname": name}
                ssh_user = str(req.get("ssh_user") or "").strip()[:30] or str(old_d.get("ssh_user") or "")
                if req.get("clear_pass"):
                    ssh_pass = ""
                elif str(req.get("ssh_pass") or ""):
                    ssh_pass = str(req["ssh_pass"])[:128]
                else:
                    ssh_pass = str(old_d.get("ssh_pass") or "")  # 留空=保留已存密码
                if ssh_user:
                    entry["ssh_user"] = ssh_user
                if ssh_pass:
                    entry["ssh_pass"] = ssh_pass
                devs[idx] = entry
                save_devices(devs)
            print(f"device updated: {old} -> {name} {ip} {mac}", flush=True)
            self._json(200, devices_with_status())
        elif p == "/api/delete":
            mac = normalize_mac(req.get("mac"))
            if not mac:
                self._json(400, {"error": "MAC 地址格式不正确"})
                return
            with LOCK:
                devs = load_devices()
                keep = [d for d in devs if str(d.get("mac", "")).upper() != mac]
                if len(keep) == len(devs):
                    self._json(404, {"error": "设备不在清单中"})
                    return
                save_devices(keep)
            print(f"device deleted: {mac}", flush=True)
            self._json(200, devices_with_status())
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *a):
        print(f"{self.log_date_time_string()} {fmt % a}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=58101)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"=== wol-lite listening on 127.0.0.1:{args.port} ===", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
