#!/usr/bin/env python3
# wol-lite — 极简 Wake-on-LAN 后端（仅标准库，零周期扫描）
# 监听 127.0.0.1，只允许飞牛门户 index.cgi 反代访问
#
# 在线判定（v1.3.0）：TCP 连接探测（判断主机是否“活着”）+ 后台读 /proc/net/arp（算 MAC、抓新开机）。
# 不用 ARP 缓存判定在线——Linux 对已失效的邻居条目会把旧 MAC 报成 REACHABLE，
# 设备关机后绿灯会一直挂着（v1.2 的 bug）。
import argparse
import json
import os
import re
import select
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.path.join(APP_DIR, "ui")
MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
LOCK = threading.Lock()          # devices.json 读改写互斥
CACHE_LOCK = threading.Lock()
CACHE = {}                       # mac -> {"online": bool, "ts": float}
BG = {"started": False, "last": 0.0}
PORT = 58101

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
    """被动读 /proc/net/arp，返回 (在线MAC集合, FAILED且无MAC的IP集合)。绝不主动发包。

    只用于“MAC ↔ IP”对应关系和发现新开机设备；不能用来判定在线（见文件头说明）。
    """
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


TCP_CANDIDATE_PORTS = (22, 445, 3389, 5900, 139, 80, 8000, 8080, 3000, 5000,
                       8123, 9090, 32400, 5700, 5800, 8888)
SYN_SENT_WAIT = 2.2   # 丢包时最长等多久


def tcp_probe(ip, port):
    """探测单个 TCP 端口。返回 "open" / "refused"(主机在，端口关) / "timeout" / "unreachable"。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    t0 = time.time()
    try:
        err = s.connect_ex((ip, port))       # 非阻塞连接，立刻返回 EINPROGRESS
        if err in (111,):
            return "refused"
        if err in (113, 101, 100):
            return "unreachable"
        deadline = t0 + SYN_SENT_WAIT
        while time.time() < deadline:
            try:
                _, w, x = select.select([], [s], [s], 0.05)
            except (OSError, ValueError):
                return "timeout"
            if w or x:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    return "open"
                if err == 111:
                    return "refused"
                if err in (113, 101, 100):
                    return "unreachable"
                return "timeout"
        return "timeout"
    finally:
        s.close()


def tcp_alive(ip, ports=None):
    """在线判定：连着清单顺序试若干 TCP 端口，得出结论即返回。返回 (alive, reason)。

    - 连上 = 活着
    - 被拒(ECONNREFUSED) = 主机活着但端口没开
    - 不可达(ENETUNREACH) = 不在线
    - 超时 = 不可判定，换下一个端口；试满几个都是超时则判离线
    真开着的主机即使过滤端口也会立刻回 RST / ICMP，不会拖满 2.2 秒；
    丢包关机的机器则是 SYN_SENT 一直挂到超时。
    """
    todo = list(ports or []) + [p for p in TCP_CANDIDATE_PORTS if p not in (ports or [])]
    timeouts = 0
    tried = 0
    for port in todo[:8]:
        tried += 1
        r = tcp_probe(ip, port)
        if r == "open":
            return True, f"tcp {port} 可连"
        if r == "refused":
            return True, f"tcp {port} 被拒（主机在线）"
        if r == "unreachable":
            return False, "网络不可达"
        timeouts += 1
        if timeouts >= 3:
            break
    if tried and timeouts == tried:
        return False, f"探测包无响应（{tried} 个端口超时）"
    return False, "无响应"


def online_of(dev):
    """给定设备条目，实际探测其在线状态。"""
    ip = str(dev.get("ip") or "")
    if not valid_ip(ip):
        return False
    ok, _why = tcp_alive(ip)
    return ok


def statuses(devs=None):
    """返回 {mac: online}；后台字段每 10 秒刷新一次，不随请求即时探测。"""
    devs = load_devices() if devs is None else devs
    _ensure_background(devs)
    now = time.time()
    out = {}
    with CACHE_LOCK:
        for d in devs:
            mac = str(d.get("mac", "")).lower()
            ent = CACHE.get(mac)
            out[mac] = bool(ent and ent["online"] and now - ent["ts"] < 120)
    return out


def probe(devs):
    """手动刷新用：只给清单内设备各发 1 个 UDP 探测包（唤醒后加速 ARP 解析）。扫的是设备，不是全网段。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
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


def _refresh_cache(devs):
    devs = [d for d in devs if valid_ip(d.get("ip"))]
    if not devs:
        return
    res = {}

    def work(d):
        res[str(d.get("mac", "")).lower()] = online_of(d)

    threads = [threading.Thread(target=work, args=(d,), daemon=True) for d in devs]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=SYN_SENT_WAIT * 4 + 5)
    now = time.time()
    with CACHE_LOCK:
        for mac, ok in res.items():
            CACHE[mac] = {"online": ok, "ts": now}


def _bg_loop():
    """后台巡检：每 10 秒探测一次清单设备，顺带读 ARP 发现新开机（把 MAC 挂回 IP）。"""
    while True:
        try:
            devs = load_devices()
            if devs:
                _refresh_cache(devs)
            arp_tables()
        except Exception as e:  # 后台线程不得死
            print(f"bg loop error: {e}", flush=True)
        time.sleep(10)


def _ensure_background(devs):
    if BG["started"] or not any(valid_ip(d.get("ip")) for d in devs):
        return
    BG["started"] = True
    threading.Thread(target=_bg_loop, daemon=True).start()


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
    devs = load_devices()
    st = statuses(devs)
    out = []
    for d in devs:
        o = sanitize(d)
        o["online"] = st.get(str(d.get("mac", "")).lower(), False)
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
    server_version = "wol-lite/1.3"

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
            threading.Thread(target=_refresh_cache, args=(devs,), daemon=True).start()
            self._json(200, devices_with_status())
        elif p == "/api/probe":
            # 单台设备的即时探测（前端追踪用）
            mac = normalize_mac(req.get("mac"))
            dev = next((d for d in load_devices() if str(d.get("mac", "")).upper() == mac), None)
            if dev is None:
                self._json(404, {"error": "设备不在清单中"})
                return
            ok = online_of(dev)
            with CACHE_LOCK:
                CACHE[str(dev.get("mac", "")).lower()] = {"online": ok, "ts": time.time()}
            self._json(200, {"mac": dev.get("mac"), "online": ok})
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
            with CACHE_LOCK:
                CACHE.pop(mac.lower(), None)
            print(f"device deleted: {mac}", flush=True)
            self._json(200, devices_with_status())
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *a):
        print(f"{self.log_date_time_string()} {fmt % a}", flush=True)


def main():
    global PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=58101)
    args = ap.parse_args()
    PORT = args.port
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"=== wol-lite listening on 127.0.0.1:{args.port} ===", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
