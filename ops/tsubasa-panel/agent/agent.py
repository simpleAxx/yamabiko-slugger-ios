#!/usr/bin/env python3
import asyncio
import base64
import datetime as dt
import fcntl
import hashlib
import ipaddress
import secrets
import hmac
import urllib.parse
import http.client
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import concurrent.futures
import struct
import threading
import urllib.request

CONF_PATH = "/etc/tsubasa/agent.json"
TUN_ENV = "/etc/tsubasa/tun.env"
PEERS_PATH = "/etc/tsubasa/peers.toml"
PEERS_NEXT_PATH = "/etc/tsubasa/peers-next.toml"
PORTHOP_NFT = "/etc/tsubasa/porthop.nft"
QUOTA_CONF = "/etc/tsubasa/quota.conf"
QUOTA_STATE_DIR = "/var/lib/tsubasa-quota"
QUOTA_STATE = "/var/lib/tsubasa-quota/state.json"
QUOTA_LOCK = "/var/lib/tsubasa-quota/LOCKED"
AGENT_STATE = "/var/lib/tsubasa-quota/agent_state.json"
DONE_TASKS_PATH = "/var/lib/tsubasa-quota/done_tasks.json"
# Task types that must never run twice for the same task id. If the result
# report to the panel fails, the panel redelivers the task; without this
# record an upgrade/quota_reset would execute again.
NON_IDEMPOTENT_TASKS = {
    "quota_reset", "quota_unlock", "update_config",
    "upgrade_same_gen", "stage_major_upgrade", "close_old_port",
    "finalize_major_upgrade", "abort_major_upgrade", "self_update_agent",
    "restart", "stop", "disable", "mesh_join",
}
MESH_DIR = "/etc/tsubasa/mesh"
CTL_SOCK = "/run/tsubasa/control.sock"
CTL_NEXT_SOCK = "/run/tsubasa-next/control.sock"
MAIN_BIN = "/usr/local/bin/tsubasa-tun"
NEXT_BIN = "/usr/local/bin/tsubasa-tun-next"
NEXT_ENV = "/etc/tsubasa/tun-next.env"
NEXT_SVC = "/etc/systemd/system/tsubasa-tun-next.service"
REPO = "AFK-in-RL/tsubasa"
AGENT_VERSION = "2.16"
PROXY_EXIT_PORT = 10888
PROXY_EXIT_NFT = "/etc/tsubasa/proxy_exit.nft"
OUTBOUND_DNS_BIND = "127.0.0.153"
OUTBOUND_DNS_PORT = 53
OUTBOUND_RESOLV = "/etc/tsubasa/resolv.outbound.conf"
OUTBOUND_NFT = "/etc/tsubasa/outbound.nft"
OUTBOUND_DROPIN = "/etc/systemd/system/tsubasa-tun.service.d/outbound.conf"
OUTBOUND_NEXT_DROPIN = "/etc/systemd/system/tsubasa-tun-next.service.d/outbound.conf"
VALID_OUTBOUND_POLICIES = ("auto", "ipv4_first", "ipv6_first", "ipv4_only", "ipv6_only")
AGENT_PY = "/usr/local/sbin/tsubasa-agent.py"
EXIT_TOML = "/etc/tsubasa/exit.toml"
PORTHOP_SVC = "/etc/systemd/system/tsubasa-porthop.service"


def log(msg):
    print(f"[{dt.datetime.now().isoformat(timespec='seconds')}] {msg}", flush=True)


def load_json(path, default=None):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def atomic_save_text(path, text, mode=0o600):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def atomic_save_json(path, data, mode=0o600):
    atomic_save_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=mode)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock


def unix_req(sock_path, method, path, timeout=5):
    if not os.path.exists(sock_path):
        return None, None
    try:
        conn = UnixHTTPConnection(sock_path, timeout=timeout)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        return resp.status, body
    except Exception:
        return None, None


def read_env_file(path):
    res = {}
    if not os.path.exists(path):
        return res
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            s = raw.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            res[k.strip()] = v.strip().strip('"').strip("'")
    return res


_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_HOP_RE = re.compile(r"^(\d{1,5})-(\d{1,5})$")


def valid_hop_range(v):
    m = _HOP_RE.match(str(v or "").strip())
    if not m:
        return ""
    a, b = int(m.group(1)), int(m.group(2))
    if not (1 <= a <= b <= 65535):
        return ""
    return f"{a}-{b}"


def valid_tun_addr(v):
    v = str(v or "").strip()
    try:
        net = ipaddress.IPv4Network(v, strict=False)
    except Exception:
        return ""
    if "/" not in v:
        return ""
    return f"{v.split('/')[0]}/{net.prefixlen}"


def write_env_file(path, data):
    # Reject newline/control injection into systemd EnvironmentFile values
    # (a panel field must not be able to add e.g. LD_PRELOAD=...).
    lines = []
    for k, v in data.items():
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(k)):
            raise ValueError(f"invalid env key {k!r}")
        v = str(v)
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError(f"invalid env value for {k}")
        lines.append(f"{k}={v}")
    atomic_save_text(path, "\n".join(lines) + "\n", mode=0o600)


def read_nic_bytes(iface):
    """Return (rx, tx) or None on read failure.

    Returning 0 on failure poisoned the quota baseline: the next good read
    computed delta = full since-boot counter and instantly blew the quota.
    Callers must treat None as "keep previous values, count nothing".
    """
    base = f"/sys/class/net/{iface}/statistics"
    try:
        with open(f"{base}/rx_bytes", "r", encoding="utf-8") as f:
            rx = int(f.read().strip())
        with open(f"{base}/tx_bytes", "r", encoding="utf-8") as f:
            tx = int(f.read().strip())
        if rx < 0 or tx < 0:
            return None
        return rx, tx
    except Exception:
        return None


# Plausible upper bound for NIC byte counters between two samples.
# 20 Gbit/s covers any VPS NIC we run on; anything above it in one interval
# is a counter reset / interface swap / corrupt baseline, not real traffic.
QUOTA_MAX_RATE_BPS = 2_500_000_000  # bytes/sec
QUOTA_DELTA_SLACK = 64 * 1024 * 1024


def counter_delta(prev, cur, elapsed_s):
    """Delta between two cumulative NIC counters.

    Returns (delta, anomaly). First sighting (prev None) only establishes a
    baseline and counts nothing, so pre-install history is never billed to
    the current cycle. Counter going backwards is treated as a reboot/reset:
    traffic since the reset (cur) counts if plausible. Implausibly large
    deltas are dropped (delta=0, anomaly=True) and the caller re-baselines.
    """
    if prev is None or cur is None:
        return 0, False
    cap = QUOTA_MAX_RATE_BPS * max(1.0, float(elapsed_s or 0)) + QUOTA_DELTA_SLACK
    if cur >= prev:
        delta = cur - prev
        if delta > cap:
            return 0, True
        return delta, False
    # cur < prev: reboot or counter reset
    if cur > cap:
        return 0, True
    return cur, False


def detect_default_iface():
    for args in (["ip", "-4", "route", "show", "default"], ["ip", "-6", "route", "show", "default"]):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=5)
            m = re.search(r"\bdev\s+(\S+)", r.stdout or "")
            if m and os.path.isdir(f"/sys/class/net/{m.group(1)}"):
                return m.group(1)
        except Exception:
            pass
    return "eth0"


def resolve_iface(iface):
    if iface and os.path.isdir(f"/sys/class/net/{iface}"):
        return iface, False
    return detect_default_iface(), True


def detect_main_port():
    env = read_env_file(TUN_ENV)
    if env.get("YAMABIKO_PORT"):
        try:
            return int(env["YAMABIKO_PORT"])
        except ValueError:
            pass
    flags = env.get("TSUBASA_FLAGS", "")
    m = re.search(r"-listen\s+\S*:(\d+)", flags)
    if m:
        return int(m.group(1))
    if os.path.exists(EXIT_TOML):
        try:
            txt = open(EXIT_TOML, "r", encoding="utf-8").read()
            m2 = re.search(r'^\s*listen\s*=\s*"[^"]*:(\d+)"', txt, re.MULTILINE)
            if m2:
                return int(m2.group(1))
        except Exception:
            pass
    return 15300


def detect_stage_port():
    if not os.path.exists(NEXT_ENV):
        return 0
    env = read_env_file(NEXT_ENV)
    if env.get("YAMABIKO_STAGE_PORT"):
        try:
            return int(env["YAMABIKO_STAGE_PORT"])
        except ValueError:
            pass
    flags = env.get("TSUBASA_FLAGS", "")
    m = re.search(r"-listen\s+\S*:(\d+)", flags)
    if m:
        return int(m.group(1))
    return 0



def compute_mem_tuning():
    total_mb = 1024
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    total_mb = kb // 1024
                    break
    except Exception:
        pass
    if total_mb <= 768:
        return ("120MiB", "50", "16M")
    if total_mb <= 2048:
        return ("400MiB", "80", "32M")
    return ("600MiB", "100", "")


def bin_supports_flag(bin_path, flag_name):
    try:
        r = subprocess.run([bin_path, "-h"], capture_output=True, text=True, timeout=5)
        return flag_name in (r.stdout + r.stderr)
    except Exception:
        return False


def detect_mesh_dir(env_path=TUN_ENV):
    try:
        env = read_env_file(env_path)
        flags = env.get("TSUBASA_FLAGS", "")
        toks = shlex.split(flags) if flags else []
        i = 0
        while i < len(toks):
            if toks[i] == "-mesh" and i + 1 < len(toks):
                d = (toks[i + 1] or "").strip()
                if d:
                    return d
                i += 2
                continue
            i += 1
    except Exception:
        pass
    if os.path.isdir("/etc/tsubasa/mesh"):
        return "/etc/tsubasa/mesh"
    return ""


def build_server_flags(bin_path, port, tun_addr, peers_path, ctl_sock, obfs="tls", look_mode="", look_name="", tun_iface="", mesh_dir="", exit_out=""):
    lm = (look_mode or "").strip().lower()
    ln = (look_name or "").strip()  # empty = follow client's chosen site
    if ln and not _HOSTNAME_RE.match(ln):
        raise ValueError(f"invalid look_name {ln!r}")
    obfs = obfs if obfs in ("tls", "none", "off") else "tls"
    port = int(port)
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid port {port}")
    tun_addr = valid_tun_addr(tun_addr)
    if not tun_addr:
        raise ValueError("invalid tun_addr")
    if tun_iface and not _IFACE_RE.match(str(tun_iface).strip()):
        raise ValueError(f"invalid tun_iface {tun_iface!r}")
    for _path in (peers_path, ctl_sock, mesh_dir):
        if _path and (any(ord(c) <= 32 for c in str(_path)) or not str(_path).startswith("/")):
            raise ValueError(f"invalid path {_path!r}")
    if exit_out and not re.match(r"^[A-Za-z0-9._:>-]{1,120}$", str(exit_out).strip()):
        raise ValueError("invalid exit_out")
    parts = [f"-mode server -listen :{port}"]
    # True TCP fallback (314.03): -transport auto listens on UDP and
    # fake-TCP (TCP headers) on the same port. Without it a client
    # whose UDP data plane is carrier-blackholed escalates to TCP/TLS
    # and gets connection refused / handshake timeout forever
    # (field log id=47). The pre-312 -tcp-listen channel is retired;
    # this is its replacement. Only when the binary supports it.
    if bin_supports_flag(bin_path, "-transport"):
        parts.append("-transport auto")
    if tun_iface:
        parts.append(f"-tun {tun_iface}")
    parts.append(f"-tun-addr {tun_addr} -gateway -multi -peers {peers_path} -streams -fec")
    if lm == "quic" and bin_supports_flag(bin_path, "-look"):
        if ln:
            site = ln if ":" in ln else f"{ln}:443"
            parts.append(f"-look quic -look-site {site}")
        else:
            parts.append("-look quic")  # no -look-site: follow client SNI
    elif obfs != "off":
        parts.append(f"-obfs -obfs-prefix {obfs}")
    _, _, cw = compute_mem_tuning()
    if cw and bin_supports_flag(bin_path, "-conn-window"):
        parts.append(f"-conn-window {cw}")
    parts.append(f"-control unix:{ctl_sock}")
    md = (mesh_dir or "").strip()
    if md and bin_supports_flag(bin_path, "-mesh"):
        parts.append(f"-mesh {md}")
        eo = (exit_out or "").strip()
        if eo and bin_supports_flag(bin_path, "-out"):
            parts.append(f"-out {eo}")
    return " ".join(parts)


def detect_obfs_prefix():
    env = read_env_file(TUN_ENV)
    if env.get("YAMABIKO_OBFS_PREFIX") in ("tls", "none", "off"):
        return env["YAMABIKO_OBFS_PREFIX"]
    flags = env.get("TSUBASA_FLAGS", "")
    if "-obfs" in flags:
        m = re.search(r"-obfs-prefix\s+(\S+)", flags)
        if m and m.group(1) in ("tls", "none"):
            return m.group(1)
        return "tls"
    if os.path.exists(EXIT_TOML):
        try:
            txt = open(EXIT_TOML, "r", encoding="utf-8").read()
            if re.search(r'^\s*obfs\s*=\s*false', txt, re.MULTILINE):
                return "off"
            m = re.search(r'^\s*obfs-prefix\s*=\s*"([^"]+)"', txt, re.MULTILINE)
            if m and m.group(1) in ("tls", "none"):
                return m.group(1)
        except Exception:
            pass
    return "tls"


def parse_extra_udp_ports(raw, main_port=0, stage_port=0):
    """Extra UDP ports nft-redirected to the main port (dual-port
    migration, e.g. 443 -> 16100). Returns a sorted list of ints."""
    if isinstance(raw, (list, tuple)):
        parts = [str(x).strip() for x in raw]
    else:
        parts = [x.strip() for x in str(raw or "").replace("，", ",").split(",")]
    out = []
    for part in parts:
        if not part:
            continue
        try:
            n = int(part)
        except ValueError:
            continue
        if 1 <= n <= 65535 and n != int(main_port or 0) and n != int(stage_port or 0) and n not in out:
            out.append(n)
    return sorted(out)[:4]


def udp_port_vacant(port):
    """True when no program holds this UDP port. A redirect must never
    hijack another service's UDP traffic."""
    import socket as _socket
    for family, addr in ((_socket.AF_INET, ("0.0.0.0", port)), (_socket.AF_INET6, ("::", port))):
        s = None
        try:
            s = _socket.socket(family, _socket.SOCK_DGRAM)
            s.bind(addr)
        except OSError:
            return False
        finally:
            if s is not None:
                s.close()
    return True


def build_porthop_nft_text(iface, hop_range, main_port, stage_port=0, exclude_ports=None, extra_ports=None):
    hop_range = valid_hop_range(hop_range)
    extra = parse_extra_udp_ports(extra_ports, main_port, stage_port)
    if (not hop_range and not extra) or not _IFACE_RE.match(str(iface or "")):
        raise ValueError("invalid iface/hop_range for nft")
    lines = [
        "table inet tsubasa_hop {",
        "    chain prerouting {",
        "        type nat hook prerouting priority dstnat; policy accept;",
    ]
    if stage_port and int(stage_port) > 0 and int(stage_port) != int(main_port):
        lines.append(f'        iifname "{iface}" udp dport {int(stage_port)} accept')
    excl = sorted({int(p) for p in (exclude_ports or []) if int(p) > 0})
    if excl:
        pset = ", ".join(str(p) for p in excl)
        lines.append(f'        iifname "{iface}" udp dport {{ {pset} }} return')
    for ep in extra:
        lines.append(f'        iifname "{iface}" udp dport {ep} counter redirect to :{int(main_port)}')
    if hop_range:
        lines.append(f'        iifname "{iface}" udp dport {hop_range} counter redirect to :{int(main_port)}')
    lines.extend([
        "    }",
        "}",
    ])
    return "\n".join(lines) + "\n"


def sync_porthop_nft(iface, hop_range, main_port, stage_port=0, exclude_ports=None, extra_ports=None):
    hop_range = (hop_range or "").strip()
    iface, _ = resolve_iface(iface)
    if hop_range and hop_range.lower() != "none" and not valid_hop_range(hop_range):
        log(f"[PORTHOP] refusing invalid hop_range {hop_range!r}")
        return False
    hop_range = valid_hop_range(hop_range)
    extra = []
    for ep in parse_extra_udp_ports(extra_ports, main_port, stage_port):
        if udp_port_vacant(ep):
            extra.append(ep)
        else:
            log(f"[PORTHOP] extra UDP port {ep} is held by another program; not redirecting it")
    if not hop_range and not extra:
        if os.path.exists(PORTHOP_SVC):
            subprocess.run(["systemctl", "stop", "tsubasa-porthop.service"], check=False)
            subprocess.run(["systemctl", "disable", "tsubasa-porthop.service"], check=False)
        return False

    nft_txt = build_porthop_nft_text(iface, hop_range, int(main_port), int(stage_port or 0), exclude_ports=exclude_ports, extra_ports=extra)
    file_changed = (not os.path.exists(PORTHOP_NFT)) or open(PORTHOP_NFT, "r", encoding="utf-8").read() != nft_txt
    if file_changed:
        atomic_save_text(PORTHOP_NFT, nft_txt, mode=0o644)

    hop_unit = (
        "[Unit]\n"
        f"Description=Tsubasa UDP Port Hopping ({hop_range or '-'} extra={extra} -> {int(main_port)})\n"
        "After=network-online.target tsubasa-tun.service\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true; nft -f {PORTHOP_NFT}'\n"
        "ExecStop=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true'\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    unit_changed = (not os.path.exists(PORTHOP_SVC)) or open(PORTHOP_SVC, "r", encoding="utf-8").read() != hop_unit
    if unit_changed:
        atomic_save_text(PORTHOP_SVC, hop_unit, mode=0o644)
        os.makedirs(PORTHOP_SVC + ".d", exist_ok=True)
        atomic_save_text(
            PORTHOP_SVC + ".d/quota.conf",
            f"[Unit]\nConditionPathExists=!{QUOTA_LOCK}\n",
            mode=0o644,
        )
        subprocess.run(["systemctl", "daemon-reload"], check=False)

    need_live_apply = file_changed or unit_changed
    if not need_live_apply and not os.path.exists(QUOTA_LOCK):
        r = subprocess.run(["nft", "list", "table", "inet", "tsubasa_hop"], capture_output=True, text=True)
        live_out = r.stdout or ""
        if r.returncode != 0:
            need_live_apply = True
        elif stage_port and int(stage_port) > 0 and int(stage_port) != int(main_port):
            accept_pat = f"udp dport {int(stage_port)} accept"
            redir_pat = f"redirect to :{int(main_port)}"
            if accept_pat not in live_out or redir_pat not in live_out or live_out.find(accept_pat) > live_out.find(redir_pat):
                need_live_apply = True
        elif f"redirect to :{int(main_port)}" not in live_out:
            need_live_apply = True
        elif any(f"udp dport {ep} " not in live_out for ep in extra):
            need_live_apply = True

    if need_live_apply and not os.path.exists(QUOTA_LOCK):
        subprocess.run(["systemctl", "enable", "tsubasa-porthop.service"], check=False)
        subprocess.run(["sh", "-c", f"nft delete table inet tsubasa_hop 2>/dev/null || true; nft -f {PORTHOP_NFT}"], check=False)
        log(f"[PORTHOP] synced nftables ({iface}, hop={hop_range} extra={extra} -> :{main_port}, bypass_stage={stage_port or 0})")
        return True
    return False


def detect_ips():
    ipv4 = ""
    ipv6 = ""
    for url, is_v6 in (("https://api.ipify.org", False), ("https://api64.ipify.org", True)):
        cmd = ["curl", "-6" if is_v6 else "-4", "-fsSL", "--max-time", "4", url]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
            val = r.stdout.strip().strip("[]")
            if is_v6 and ":" in val:
                ipv6 = val
            elif (not is_v6) and val and ":" not in val:
                ipv4 = val
        except Exception:
            pass
    if not ipv4:
        r = subprocess.run(["ip", "-4", "addr", "show", "scope", "global"], capture_output=True, text=True)
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", r.stdout)
        if m:
            ipv4 = m.group(1)
    if not ipv6:
        r = subprocess.run(["ip", "-6", "addr", "show", "scope", "global"], capture_output=True, text=True)
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/", r.stdout)
        if m:
            ipv6 = m.group(1)
    return ipv4, ipv6


def get_bin_version(bin_path):
    if not os.path.exists(bin_path):
        return "", 0, 0
    try:
        r = subprocess.run([bin_path, "-version"], capture_output=True, text=True, timeout=5)
        out = (r.stdout + r.stderr).strip().splitlines()[0]
        m = re.search(r"(\d+)\.(\d+)", out)
        ver = f"{m.group(1)}.{m.group(2)}" if m else out
        gen = int(m.group(1)) if m else 0
        mw = re.search(r"wire protocol\s+(\d+)", out)
        wire = int(mw.group(1)) if mw else 0
        return ver, gen, wire
    except Exception:
        return "", 0, 0


def detect_arch():
    m = os.uname().machine
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    raise RuntimeError(f"unsupported arch: {m}")


def systemctl_state(unit):
    r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True)
    return (r.stdout or "").strip() or "inactive"


def get_cycle_start(date_obj, reset_day):
    reset_day = max(1, min(28, int(reset_day or 1)))
    year, month = date_obj.year, date_obj.month
    if date_obj.day < reset_day:
        if month == 1:
            year -= 1
            month = 12
        else:
            month -= 1
    return dt.date(year, month, reset_day)


def get_next_reset(cycle_start, reset_day):
    reset_day = max(1, min(28, int(reset_day or 1)))
    year, month = cycle_start.year, cycle_start.month
    if month == 12:
        year += 1
        month = 1
    else:
        month += 1
    return dt.date(year, month, reset_day)


def update_local_quota(quota_cfg):
    raw_iface = quota_cfg.get("interface") or "eth0"
    iface, _ = resolve_iface(raw_iface)
    limit_gb = float(quota_cfg.get("limit_gb", 1000))
    mode = (quota_cfg.get("mode") or "both").lower()
    reset_day = max(1, min(28, int(quota_cfg.get("reset_day", 1))))
    units = int(quota_cfg.get("units", 1000))
    limit_bytes = int(round(limit_gb * (units ** 3))) if limit_gb > 0 else 0

    now = dt.datetime.now()
    cycle_start = get_cycle_start(now.date(), reset_day)
    cycle_key = cycle_start.isoformat()
    next_reset = get_next_reset(cycle_start, reset_day).isoformat()
    reading = read_nic_bytes(iface)
    now_ts = time.time()

    st = load_json(QUOTA_STATE)
    state_corrupt = os.path.exists(QUOTA_STATE) and not isinstance(st, dict)
    if state_corrupt:
        # Conservative: never auto-unlock on corrupt state. Preserve the
        # corrupt file for forensics and rebuild a baseline; if a quota
        # lock was in force it stays in force until quota_reset/unlock
        # task or cycle rollover with a readable state.
        try:
            os.replace(QUOTA_STATE, f"{QUOTA_STATE}.corrupt-{int(now_ts)}")
        except OSError:
            pass
        log("[QUOTA] state file corrupt, rebuilt baseline; existing lock preserved")
        st = None
    if not st:
        # First install / rebuilt baseline: count nothing yet. Billing the
        # since-boot counter to this cycle instantly exhausted the quota.
        st = {
            "cycle_key": cycle_key,
            "next_reset": next_reset,
            "cycle_rx": 0,
            "cycle_tx": 0,
            "last_rx": reading[0] if reading else None,
            "last_tx": reading[1] if reading else None,
            "last_iface": iface,
            "last_counter_ts": now_ts if reading else 0,
            "stopped_by_quota": bool(state_corrupt and os.path.exists(QUOTA_LOCK)),
            "lock_unknown_usage": bool(state_corrupt and os.path.exists(QUOTA_LOCK)),
            "locked_at": now.isoformat(timespec="seconds") if state_corrupt and os.path.exists(QUOTA_LOCK) else "",
            "updated_at": now.isoformat(timespec="seconds"),
            "history": [],
        }
    else:
        if reading is None:
            # Read failure: keep previous counters, count nothing, and keep
            # last_counter_ts so the next good delta gets a wider cap window.
            delta_rx = delta_tx = 0
            log("[QUOTA] NIC counter read failed, keeping previous baseline")
        elif st.get("last_iface") and st.get("last_iface") != iface:
            delta_rx = delta_tx = 0
            st["last_rx"], st["last_tx"] = reading
            st["last_counter_ts"] = now_ts
            log(f"[QUOTA] interface changed {st.get('last_iface')}->{iface}, re-baselined")
        else:
            elapsed = now_ts - float(st.get("last_counter_ts") or now_ts)
            delta_rx, anom_rx = counter_delta(st.get("last_rx"), reading[0], elapsed)
            delta_tx, anom_tx = counter_delta(st.get("last_tx"), reading[1], elapsed)
            if anom_rx or anom_tx:
                log(f"[QUOTA] implausible counter delta dropped (rx_anom={anom_rx} tx_anom={anom_tx}), re-baselined")
            st["last_rx"], st["last_tx"] = reading
            st["last_counter_ts"] = now_ts
        st["last_iface"] = iface
        if st.get("cycle_key") != cycle_key:
            hist = list(st.get("history", []))
            hist.append({
                "cycle_key": st.get("cycle_key"),
                "rx_bytes": st.get("cycle_rx", 0),
                "tx_bytes": st.get("cycle_tx", 0),
                "stopped_by_quota": bool(st.get("stopped_by_quota", False)),
                "archived_at": now.isoformat(timespec="seconds"),
            })
            st["history"] = hist[-24:]
            was_locked = bool(st.get("stopped_by_quota", False)) or os.path.exists(QUOTA_LOCK)
            st["cycle_key"] = cycle_key
            st["next_reset"] = next_reset
            st["cycle_rx"] = delta_rx
            st["cycle_tx"] = delta_tx
            st["stopped_by_quota"] = False
            st["locked_at"] = ""
            st["lock_unknown_usage"] = False
            if was_locked:
                if os.path.exists(QUOTA_LOCK):
                    os.unlink(QUOTA_LOCK)
                subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=False)
                if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
                    subprocess.run(["systemctl", "start", "tsubasa-porthop.service"], check=False)
                log(f"[QUOTA] cycle rolled over to {cycle_key}, unlocked and started")
        else:
            st["next_reset"] = next_reset
            st["cycle_rx"] = int(st.get("cycle_rx", 0)) + delta_rx
            st["cycle_tx"] = int(st.get("cycle_tx", 0)) + delta_tx
        st["updated_at"] = now.isoformat(timespec="seconds")

    used = st["cycle_rx"] if mode == "rx" else (st["cycle_tx"] if mode == "tx" else st["cycle_rx"] + st["cycle_tx"])
    exceeded = (limit_bytes > 0) and (used >= limit_bytes)
    if exceeded:
        need_stop = (not st.get("stopped_by_quota", False)) or (not os.path.exists(QUOTA_LOCK))
        st["stopped_by_quota"] = True
        if not st.get("locked_at"):
            st["locked_at"] = now.isoformat(timespec="seconds")
        atomic_save_text(QUOTA_LOCK, f"quota exceeded at {st['locked_at']}\n", mode=0o600)
        if need_stop:
            subprocess.run(["systemctl", "stop", "tsubasa-porthop.service", "tsubasa-tun.service", "tsubasa-tun-next.service"], check=False)
            log(f"[QUOTA] limit exceeded ({used}/{limit_bytes}), locked and stopped services")
    elif st.get("lock_unknown_usage") and os.path.exists(QUOTA_LOCK):
        # Usage is unknown after state loss; do not auto-unlock.
        st["stopped_by_quota"] = True
        log("[QUOTA] state was corrupt and lock present, staying locked")
    else:
        if st.get("stopped_by_quota", False) or os.path.exists(QUOTA_LOCK):
            if os.path.exists(QUOTA_LOCK):
                os.unlink(QUOTA_LOCK)
            st["stopped_by_quota"] = False
            st["locked_at"] = ""
            subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=False)
            if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
                subprocess.run(["systemctl", "start", "tsubasa-porthop.service"], check=False)
            log("[QUOTA] usage below limit, unlocked and started")

    atomic_save_json(QUOTA_STATE, st, mode=0o600)
    # Keep /etc/tsubasa/quota.conf aligned with panel settings
    qconf_txt = (
        f"INTERFACE={iface}\n"
        f"LIMIT_GB={limit_gb}\n"
        f"MODE={mode}\n"
        f"RESET_DAY={reset_day}\n"
        f"UNITS={units}\n"
        f'SERVICES="tsubasa-tun.service tsubasa-porthop.service"\n'
    )
    if (not os.path.exists(QUOTA_CONF)) or open(QUOTA_CONF, "r", encoding="utf-8").read() != qconf_txt:
        atomic_save_text(QUOTA_CONF, qconf_txt, mode=0o600)
    return st, iface


def collect_instance_metrics(sock_path):
    users = []
    code, body = unix_req(sock_path, "GET", "/v1/users")
    if code == 200 and body:
        try:
            rows = json.loads(body) or []
        except Exception:
            rows = []
        for r in rows:
            name = r.get("name") or ""
            if not name or name.startswith("_disabled_"):
                continue
            users.append({
                "name": name,
                "bytes_from_client": int(r.get("bytes_from_client", 0)),
                "bytes_to_client": int(r.get("bytes_to_client", 0)),
                "sessions": int(r.get("sessions", 0)),
                "flows": int(r.get("flows", 0)),
            })
    flows = 0
    code, body = unix_req(sock_path, "GET", "/v1/flows")
    if code == 200 and body:
        try:
            flows = len(json.loads(body) or [])
        except Exception:
            pass
    return users, flows


def apply_peers(peers_toml, peers_hash):
    # Recompute: a wrong hash from the panel must not make us skip a real
    # update forever or reload the same file every heartbeat.
    actual = hashlib.sha256((peers_toml or "").encode("utf-8")).hexdigest()
    if not peers_hash or not hmac.compare_digest(actual, str(peers_hash).lower()):
        log("[PEERS] peers_hash mismatch (panel bug or MITM); refusing to apply")
        return [], []
    ast = load_json(AGENT_STATE, {}) or {}
    if ast.get("peers_hash") == peers_hash and os.path.exists(PEERS_PATH):
        # Also verify the on-disk file still matches (tamper/drift).
        try:
            with open(PEERS_PATH, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() == actual:
                    return [], []
        except OSError:
            pass
    atomic_save_text(PEERS_PATH, peers_toml, mode=0o600)
    final_main = []
    final_stage = []
    if os.path.exists(NEXT_SVC):
        atomic_save_text(PEERS_NEXT_PATH, peers_toml, mode=0o600)
    reload_ok = True
    for sock, target in ((CTL_SOCK, final_main), (CTL_NEXT_SOCK, final_stage)):
        if sock == CTL_NEXT_SOCK and not os.path.exists(NEXT_SVC):
            continue
        code, body = unix_req(sock, "POST", "/v1/reload")
        if code == 200 and body:
            try:
                res = json.loads(body)
                for fn in (res.get("final") or []):
                    target.append(fn)
            except Exception:
                pass
            log(f"[PEERS] reloaded via {sock}: {body.strip()}")
        elif code is None and not os.path.exists(sock):
            # Service down (e.g. quota lock): peers file is already written
            # and will be loaded on next start, so this is not a failure.
            log(f"[PEERS] control socket {sock} absent, peers file staged for next start")
        else:
            reload_ok = False
            fails = int(ast.get("peers_reload_fails") or 0) + 1
            ast["peers_reload_fails"] = fails
            if fails == 1 or fails % 10 == 0:
                log(f"[PEERS] reload failed on {sock}: code={code} body={str(body)[:200]} (attempt {fails}, will retry next heartbeat)")
    if reload_ok:
        ast["peers_hash"] = peers_hash
        ast.pop("peers_reload_fails", None)
    # On failure peers_hash is intentionally NOT saved, so the next
    # heartbeat re-applies and retries the reload instead of silently
    # leaving deleted/disabled users active.
    atomic_save_json(AGENT_STATE, ast)
    return final_main, final_stage


def migrate_flags_for_bin(bin_path, flags_str):
    r = subprocess.run([bin_path, "-h"], capture_output=True, text=True, timeout=5)
    bh = r.stdout + r.stderr
    drop_tcp = ("-tcp-masquerade" not in bh)
    toks = shlex.split(flags_str)
    kept = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if drop_tcp and t in ("-tcp-listen", "-tcp-cert", "-tcp-key", "-tcp-masquerade"):
            i += 2
            continue
        if t == "-obfs-prefix" and i + 1 < len(toks) and toks[i + 1] not in ("tls", "none"):
            kept.extend(["-obfs-prefix", "tls"])
            i += 2
            continue
        kept.append(t)
        i += 1
    return " ".join(kept)


def ensure_peers_flag(env_path, peers_file, ctl_sock):
    env = read_env_file(env_path)
    flags = env.get("TSUBASA_FLAGS", "")
    toks = shlex.split(flags) if flags else []
    new_toks = []
    i = 0
    has_peers = False
    has_ctl = False
    has_multi = False
    while i < len(toks):
        t = toks[i]
        if t == "-peers" and i + 1 < len(toks):
            new_toks.extend(["-peers", peers_file])
            has_peers = True
            i += 2
            continue
        if t == "-control" and i + 1 < len(toks):
            new_toks.extend(["-control", f"unix:{ctl_sock}"])
            has_ctl = True
            i += 2
            continue
        if t == "-multi":
            has_multi = True
        new_toks.append(t)
        i += 1
    if not has_multi:
        new_toks.append("-multi")
    if not has_peers:
        new_toks.extend(["-peers", peers_file])
    if not has_ctl:
        new_toks.extend(["-control", f"unix:{ctl_sock}"])
    env["TSUBASA_FLAGS"] = " ".join(new_toks)
    write_env_file(env_path, env)


def parse_sha256sums(text, asset):
    """Return the expected hash for asset from a SHA256SUMS body, or "".

    Official releases use the GNU binary-mode marker: "<hash> *<filename>".
    Accept that and the plain "<hash>  <filename>" form (optionally with a
    directory prefix), but stay strict: the hash must be 64 hex chars and
    the filename must match the asset exactly, so look-alike entries
    (e.g. "<asset>.sig") never satisfy the check.
    """
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        digest, name = parts[0].lower(), parts[-1].lstrip("*")
        if name.rsplit("/", 1)[-1] != asset:
            continue
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            return digest
    return ""


def download_tsubasa_release(version_tag, dest_path):
    arch = detect_arch()
    if version_tag and version_tag != "latest":
        tag = version_tag if version_tag.startswith("v") else f"v{version_tag}"
    else:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest", headers={"User-Agent": "tsubasa-agent/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            tag = json.loads(resp.read(1024 * 1024).decode("utf-8"))["tag_name"]
    ver = tag.lstrip("v")
    asset = f"tsubasa-{ver}-linux-{arch}.tar.gz"
    url = f"https://github.com/{REPO}/releases/download/{tag}/{asset}"
    sums_url = f"https://github.com/{REPO}/releases/download/{tag}/SHA256SUMS-{ver}"

    tmpdir = tempfile.mkdtemp(prefix="tsb_dl_")
    try:
        arc = os.path.join(tmpdir, asset)
        subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "120", "--max-filesize", str(200 * 1024 * 1024), url, "-o", arc], check=True)
        # Integrity check is mandatory (fail closed): previously a failed
        # SHA256SUMS download silently skipped verification entirely.
        sums_p = os.path.join(tmpdir, "SHA256SUMS")
        subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "15", "--max-filesize", str(1024 * 1024), sums_url, "-o", sums_p], check=True)
        with open(sums_p, "r", encoding="utf-8") as sf:
            expected = parse_sha256sums(sf.read(), asset)
        if not expected:
            raise RuntimeError(f"SHA256SUMS has no entry for {asset}; refusing unverified binary")
        h = hashlib.sha256()
        with open(arc, "rb") as af:
            for chunk in iter(lambda: af.read(65536), b""):
                h.update(chunk)
        if h.hexdigest() != expected:
            raise RuntimeError(f"SHA256 mismatch: expected {expected}, got {h.hexdigest()}")
        # Safe extraction: reject absolute/parent paths and links.
        import tarfile
        with tarfile.open(arc, "r:gz") as tf:
            for m in tf.getmembers():
                if m.name.startswith("/") or ".." in m.name.split("/") or m.issym() or m.islnk():
                    raise RuntimeError(f"unsafe tar member: {m.name}")
                if m.size > 200 * 1024 * 1024:
                    raise RuntimeError("tar member too large")
            tf.extractall(tmpdir, filter="data")
        found = ""
        for root, _, files in os.walk(tmpdir):
            if "tsubasa-tun" in files:
                found = os.path.join(root, "tsubasa-tun")
                break
        if not found:
            raise RuntimeError("tsubasa-tun binary not found in archive")
        shutil.copy2(found, dest_path + ".new")
        os.chmod(dest_path + ".new", 0o755)
        os.replace(dest_path + ".new", dest_path)
        return ver
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)



def normalize_outbound_policy(val):
    s = str(val or "auto").strip().lower()
    return s if s in VALID_OUTBOUND_POLICIES else "auto"


def _read_host_nameservers():
    servers = []
    seen = set()
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    ns = parts[1].strip()
                    if ns == OUTBOUND_DNS_BIND or "%" in ns or ns in seen:
                        continue
                    try:
                        fam = socket.AF_INET6 if ":" in ns else socket.AF_INET
                        socket.inet_pton(fam, ns)
                    except OSError:
                        continue
                    seen.add(ns)
                    servers.append(ns)
    except Exception:
        pass
    if not servers:
        servers = ["1.1.1.1", "8.8.8.8"]
    return servers


def _parse_dns_question(pkt):
    if len(pkt) < 17:
        return None
    qdcount = struct.unpack("!H", pkt[4:6])[0]
    if qdcount < 1:
        return None
    idx = 12
    labels = []
    end = len(pkt)
    while idx < end:
        ln = pkt[idx]
        if ln == 0:
            idx += 1
            break
        if (ln & 0xC0) != 0:
            return None
        idx += 1
        if idx + ln > end:
            return None
        labels.append(pkt[idx:idx + ln].decode("ascii", errors="ignore").lower())
        idx += ln
    else:
        return None
    if idx + 4 > end:
        return None
    qtype, qclass = struct.unpack("!HH", pkt[idx:idx + 4])
    q_end = idx + 4
    return ".".join(labels), qtype, qclass, q_end


def _build_dns_empty_noerror(req_pkt, q_end):
    txid = req_pkt[0:2]
    req_flags = struct.unpack("!H", req_pkt[2:4])[0]
    rd = req_flags & 0x0100
    flags = 0x8080 | rd  # QR=1, RA=1, RCODE=0 (NOERROR), preserve RD
    hdr = txid + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
    return hdr + req_pkt[12:q_end]


def _build_dns_query(qname, qtype):
    txid = os.urandom(2)
    hdr = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    q = bytearray()
    for lbl in qname.strip(".").split("."):
        b = lbl.encode("ascii", errors="ignore")[:63]
        if not b:
            continue
        q.append(len(b))
        q.extend(b)
    q.append(0)
    q.extend(struct.pack("!HH", qtype, 1))
    return hdr + bytes(q)


def _skip_dns_name(pkt, idx):
    end = len(pkt)
    while idx < end:
        ln = pkt[idx]
        if ln == 0:
            return idx + 1
        if (ln & 0xC0) == 0xC0:
            if idx + 2 > end:
                return None
            return idx + 2
        if (ln & 0xC0) != 0:
            return None
        idx += 1 + ln
        if idx > end:
            return None
    return None


def _dns_answer_has_type(pkt, wanted_qtype):
    if not pkt or len(pkt) < 12:
        return False
    flags, qdcount, ancount = struct.unpack("!HHH", pkt[2:8])
    if (flags & 0x000F) != 0 or ancount == 0:
        return False
    idx = 12
    for _ in range(qdcount):
        idx = _skip_dns_name(pkt, idx)
        if idx is None or idx + 4 > len(pkt):
            return False
        idx += 4
    for _ in range(ancount):
        idx = _skip_dns_name(pkt, idx)
        if idx is None or idx + 10 > len(pkt):
            return False
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", pkt[idx:idx + 10])
        idx += 10
        if idx + rdlen > len(pkt):
            return False
        if rclass == 1 and rtype == wanted_qtype:
            return True
        idx += rdlen
    return False


class OutboundPolicyDNS:
    def __init__(self, bind_ip=OUTBOUND_DNS_BIND, bind_port=OUTBOUND_DNS_PORT):
        self.bind_ip = bind_ip
        self.bind_port = bind_port
        self.policy = "auto"
        self._lock = threading.Lock()
        self._running = False
        self._udp_sock = None
        self._tcp_sock = None
        self._threads = []
        self._pool = None
        self._cache = {}
        self._cache_ttl = 30.0
        self._cache_max = 2048

    def set_policy(self, policy):
        pol = normalize_outbound_policy(policy)
        with self._lock:
            changed = (pol != self.policy)
            self.policy = pol
            if changed:
                self._cache.clear()
        if pol == "auto":
            self.stop()
        else:
            self.start()

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="ob-dns")
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind((self.bind_ip, self.bind_port))
            udp.settimeout(0.5)
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((self.bind_ip, self.bind_port))
            tcp.listen(32)
            tcp.settimeout(0.5)
            self._udp_sock = udp
            self._tcp_sock = tcp
            t_udp = threading.Thread(target=self._udp_loop, name="ob-dns-udp", daemon=True)
            t_tcp = threading.Thread(target=self._tcp_loop, name="ob-dns-tcp", daemon=True)
            self._threads = [t_udp, t_tcp]
            t_udp.start()
            t_tcp.start()
            log(f"[OUTBOUND] local DNS proxy started on {self.bind_ip}:{self.bind_port} (policy={self.policy})")

    def stop(self):
        with self._lock:
            if not self._running:
                return
            self._running = False
            udp = self._udp_sock
            tcp = self._tcp_sock
            pool = self._pool
            threads = list(self._threads)
            self._udp_sock = None
            self._tcp_sock = None
            self._pool = None
            self._threads = []
            self._cache.clear()
        for s in (udp, tcp):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        for t in threads:
            try:
                t.join(timeout=1.5)
            except Exception:
                pass
        if pool is not None:
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        log("[OUTBOUND] local DNS proxy stopped")

    def _forward_udp(self, raw_pkt, timeout=1.5):
        nameservers = _read_host_nameservers()
        for ns in nameservers:
            fam = socket.AF_INET6 if ":" in ns else socket.AF_INET
            s = None
            try:
                s = socket.socket(fam, socket.SOCK_DGRAM)
                s.settimeout(timeout)
                s.sendto(raw_pkt, (ns, 53))
                resp, _ = s.recvfrom(4096)
                if len(resp) >= 12 and resp[0:2] == raw_pkt[0:2]:
                    return resp
            except Exception:
                continue
            finally:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
        return None

    def _has_records(self, qname, qtype):
        key = (qname, qtype)
        now = time.monotonic()
        with self._lock:
            ent = self._cache.get(key)
            if ent is not None and ent[1] > now:
                return ent[0]
        q_pkt = _build_dns_query(qname, qtype)
        resp = self._forward_udp(q_pkt, timeout=1.2)
        if not resp or len(resp) < 12:
            return False
        has = _dns_answer_has_type(resp, qtype)
        with self._lock:
            if len(self._cache) >= self._cache_max:
                self._cache.clear()
            self._cache[key] = (has, now + self._cache_ttl)
        return has

    def handle_query(self, raw_pkt):
        parsed = _parse_dns_question(raw_pkt)
        if not parsed:
            return self._forward_udp(raw_pkt)
        qname, qtype, qclass, q_end = parsed
        with self._lock:
            pol = self.policy
        if qclass == 1 and pol != "auto":
            if qtype in (64, 65):
                return _build_dns_empty_noerror(raw_pkt, q_end)
            if qtype in (1, 28):
                if pol == "ipv4_only" and qtype == 28:
                    return _build_dns_empty_noerror(raw_pkt, q_end)
                if pol == "ipv6_only" and qtype == 1:
                    return _build_dns_empty_noerror(raw_pkt, q_end)
                if pol == "ipv4_first" and qtype == 28:
                    if self._has_records(qname, 1):
                        return _build_dns_empty_noerror(raw_pkt, q_end)
                if pol == "ipv6_first" and qtype == 1:
                    if self._has_records(qname, 28):
                        return _build_dns_empty_noerror(raw_pkt, q_end)
        resp = self._forward_udp(raw_pkt)
        if resp and qclass == 1 and qtype in (1, 28) and len(resp) >= 12:
            flags = struct.unpack("!H", resp[2:4])[0]
            if (flags & 0x000F) == 0:
                now = time.monotonic()
                with self._lock:
                    if len(self._cache) >= self._cache_max:
                        self._cache.clear()
                    self._cache[(qname, qtype)] = (_dns_answer_has_type(resp, qtype), now + self._cache_ttl)
        return resp

    def _udp_loop(self):
        while self._running:
            sock = self._udp_sock
            pool = self._pool
            if sock is None or pool is None:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    break
                continue
            try:
                pool.submit(self._serve_udp, sock, data, addr)
            except RuntimeError:
                break

    def _serve_udp(self, sock, data, addr):
        try:
            resp = self.handle_query(data)
            if resp:
                sock.sendto(resp, addr)
        except Exception:
            pass

    def _tcp_loop(self):
        while self._running:
            sock = self._tcp_sock
            pool = self._pool
            if sock is None or pool is None:
                break
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    break
                continue
            try:
                pool.submit(self._serve_tcp, conn)
            except RuntimeError:
                try:
                    conn.close()
                except Exception:
                    pass
                break

    def _recv_exact(self, conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _serve_tcp(self, conn):
        try:
            conn.settimeout(3.0)
            ln_raw = self._recv_exact(conn, 2)
            if not ln_raw:
                return
            ln = struct.unpack("!H", ln_raw)[0]
            if ln < 12 or ln > 4096:
                return
            data = self._recv_exact(conn, ln)
            if not data:
                return
            resp = self.handle_query(data)
            if resp:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


_OUTBOUND_DNS = OutboundPolicyDNS()


def _build_outbound_nft_text(policy):
    if policy not in ("ipv4_only", "ipv6_only"):
        return ""
    has_next = os.path.exists(NEXT_SVC)
    if policy == "ipv4_only":
        rules_out = [
            '    socket cgroupv2 level 2 "system.slice/tsubasa-tun.service" meta l4proto tcp ct state new ip6 daddr != { ::1, fe80::/10, fc00::/7 } reject with tcp reset',
        ]
        if has_next:
            rules_out.append(
                '    socket cgroupv2 level 2 "system.slice/tsubasa-tun-next.service" meta l4proto tcp ct state new ip6 daddr != { ::1, fe80::/10, fc00::/7 } reject with tcp reset'
            )
        rules_fwd = [
            '    iifname "tsub*" ip6 daddr != { fe80::/10, fc00::/7 } reject with icmpv6 admin-prohibited',
        ]
    else:  # ipv6_only
        rules_out = [
            '    socket cgroupv2 level 2 "system.slice/tsubasa-tun.service" meta l4proto tcp ct state new ip daddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } reject with tcp reset',
        ]
        if has_next:
            rules_out.append(
                '    socket cgroupv2 level 2 "system.slice/tsubasa-tun-next.service" meta l4proto tcp ct state new ip daddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } reject with tcp reset'
            )
        rules_fwd = [
            '    iifname "tsub*" ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } reject with icmp host-prohibited',
        ]
    return (
        "table inet tsubasa_outbound {\n"
        "  chain output {\n"
        "    type filter hook output priority 0; policy accept;\n"
        + "\n".join(rules_out) + "\n"
        "  }\n"
        "  chain forward {\n"
        "    type filter hook forward priority 0; policy accept;\n"
        + "\n".join(rules_fwd) + "\n"
        "  }\n"
        "}\n"
    )


def _current_tun_cgroup_inode():
    for p in ("/sys/fs/cgroup/system.slice/tsubasa-tun.service",):
        try:
            return os.stat(p).st_ino
        except OSError:
            pass
    return 0


_LAST_TUN_CG_INODE = 0


class OutboundProxyForwarder:
    """Lightweight stdlib asyncio transparent TCP redirector for custom SOCKS5/HTTP exits."""

    def __init__(self, port=PROXY_EXIT_PORT):
        self.port = port
        self._lock = threading.Lock()
        self._proxy = None
        self._thread = None
        self._loop = None
        self._server = None
        self._started = False

    def set_proxy(self, proxy_cfg):
        with self._lock:
            self._proxy = dict(proxy_cfg) if proxy_cfg else None
            need_start = (self._proxy is not None and not self._started)
            if need_start:
                self._started = True
        if need_start:
            self._thread = threading.Thread(target=self._run, name="proxy-exit", daemon=True)
            self._thread.start()

    def _run(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            srv = loop.run_until_complete(asyncio.start_server(self._handle, "127.0.0.1", self.port, reuse_address=True))
            self._server = srv
            log(f"[PROXY-EXIT] transparent TCP forwarder listening on 127.0.0.1:{self.port}")
            loop.run_forever()
        except Exception as e:
            log(f"[PROXY-EXIT] forwarder failed: {e}")
            with self._lock:
                self._started = False

    @staticmethod
    def _orig_dst(sock):
        try:
            raw = sock.getsockopt(socket.SOL_IP, 80, 16)
            port = struct.unpack("!H", raw[2:4])[0]
            ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
            if ip and port > 0:
                return ip, port
        except OSError:
            pass
        try:
            raw = sock.getsockopt(socket.IPPROTO_IPV6, 80, 28)
            port = struct.unpack("!H", raw[2:4])[0]
            ip = socket.inet_ntop(socket.AF_INET6, raw[8:24])
            if ip and port > 0:
                return ip, port
        except OSError:
            pass
        return None, 0

    async def _pipe(self, reader, writer):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _dial_socks5(self, p, dst_ip, dst_port):
        ur, uw = await asyncio.wait_for(asyncio.open_connection(p["host"], int(p["port"])), timeout=10)
        user = (p.get("username") or "").encode("utf-8")
        pw = (p.get("password") or "").encode("utf-8")
        if len(user) > 255 or len(pw) > 255:
            raise RuntimeError("SOCKS5 username/password exceeds 255 bytes")
        if user:
            uw.write(b"\x05\x02\x00\x02")
        else:
            uw.write(b"\x05\x01\x00")
        await uw.drain()
        resp = await asyncio.wait_for(ur.readexactly(2), timeout=10)
        if resp[0] != 5 or resp[1] == 0xFF:
            raise RuntimeError("SOCKS5 method rejected")
        if resp[1] == 2:
            uw.write(bytes([1, len(user)]) + user + bytes([len(pw)]) + pw)
            await uw.drain()
            aresp = await asyncio.wait_for(ur.readexactly(2), timeout=10)
            if aresp[1] != 0:
                raise RuntimeError("SOCKS5 auth failed")
        if ":" in dst_ip:
            addr_part = b"\x04" + socket.inet_pton(socket.AF_INET6, dst_ip)
        else:
            addr_part = b"\x01" + socket.inet_pton(socket.AF_INET, dst_ip)
        uw.write(b"\x05\x01\x00" + addr_part + struct.pack("!H", dst_port))
        await uw.drain()
        h = await asyncio.wait_for(ur.readexactly(4), timeout=10)
        if h[1] != 0:
            raise RuntimeError(f"SOCKS5 connect rep={h[1]}")
        atyp = h[3]
        if atyp == 1:
            await ur.readexactly(6)
        elif atyp == 4:
            await ur.readexactly(18)
        elif atyp == 3:
            ln = (await ur.readexactly(1))[0]
            await ur.readexactly(ln + 2)
        return ur, uw

    async def _dial_http(self, p, dst_ip, dst_port):
        ur, uw = await asyncio.wait_for(asyncio.open_connection(p["host"], int(p["port"])), timeout=10)
        target = f"[{dst_ip}]:{dst_port}" if ":" in dst_ip else f"{dst_ip}:{dst_port}"
        hdr = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        user = p.get("username") or ""
        pw = p.get("password") or ""
        if user:
            tok = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            hdr += f"Proxy-Authorization: Basic {tok}\r\n"
        hdr += "\r\n"
        uw.write(hdr.encode("latin-1"))
        await uw.drain()
        head = await asyncio.wait_for(ur.readuntil(b"\r\n\r\n"), timeout=10)
        first = head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        if " 200 " not in first and not first.endswith(" 200"):
            raise RuntimeError(f"HTTP CONNECT failed: {first}")
        return ur, uw

    async def _handle(self, reader, writer):
        ur = uw = None
        try:
            sock = writer.get_extra_info("socket")
            dst_ip, dst_port = self._orig_dst(sock)
            with self._lock:
                p = self._proxy
            if not p or not dst_ip or dst_port <= 0:
                writer.close()
                return
            try:
                _dst = ipaddress.ip_address(dst_ip)
            except ValueError:
                writer.close()
                return
            if not _dst.is_global:
                # Redirected tun traffic targets public addresses; a
                # loopback/private dst means a local process is trying to
                # borrow the proxy credentials, or SSRF into the LAN.
                writer.close()
                return
            if (p.get("protocol") or "socks5").lower() == "http":
                ur, uw = await self._dial_http(p, dst_ip, dst_port)
            else:
                ur, uw = await self._dial_socks5(p, dst_ip, dst_port)
            await asyncio.gather(self._pipe(reader, uw), self._pipe(ur, writer))
        except Exception:
            for w in (uw, writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass


_PROXY_EXIT = OutboundProxyForwarder(PROXY_EXIT_PORT)


def _resolve_proxy_ips(host):
    """IPs to add to the nft bypass set. A DNS name resolving to private/
    reserved addresses must not punch LAN holes in the bypass set; an
    admin-configured literal private IP is honoured as-is."""
    host = (host or "").strip().strip("[]")
    try:
        return [str(ipaddress.IPv4Address(host))]
    except Exception:
        pass
    v4 = set()
    try:
        for res in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
            try:
                ip = ipaddress.IPv4Address(res[4][0])
            except Exception:
                continue
            if ip.is_global:
                v4.add(str(ip))
    except Exception:
        pass
    return sorted(v4)[:16]


_USER_PROXY_FORWARDERS = {}
_LAST_PEXIT_CG_INODES = {}


def _current_unit_cgroup_inode(unit_name):
    for p in (
        f"/sys/fs/cgroup/system.slice/{unit_name}",
        f"/sys/fs/cgroup/unified/system.slice/{unit_name}",
    ):
        try:
            return os.stat(p).st_ino
        except OSError:
            pass
    return 0


def _pexit_unit_name(pid):
    return f"tsubasa-pexit-{int(pid)}.service"


def _pexit_peers_path(pid):
    return f"/etc/tsubasa/peers-pexit-{int(pid)}.toml"


def _pexit_sock_path(pid):
    return f"/run/tsubasa/pexit-{int(pid)}.sock"


def _pexit_unit_text(pid, flags):
    """systemd unit for a per-user proxy-exit sidecar.

    ExecStart must include the binary path: build_server_flags() returns
    flags only. (Previously ExecStart was flags-only, so the unit could
    never start.)
    """
    return (
        "[Unit]\n"
        f"Description=Tsubasa Per-User Proxy Exit Sidecar (proxy #{int(pid)})\n"
        "After=network-online.target tsubasa-tun.service\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "RuntimeDirectory=tsubasa\n"
        "RuntimeDirectoryMode=0750\n"
        "Environment=GOMEMLIMIT=48MiB\n"
        "Environment=GOGC=50\n"
        f"ExecStart={MAIN_BIN} {flags}\n"
        "ExecReload=/bin/kill -HUP $MAINPID\n"
        "Restart=on-failure\n"
        "RestartSec=5s\n"
        "LimitNOFILE=65536\n"
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _rewrite_proxy_exit_nft(server_exit_mode, server_exit_proxy, user_proxy_exits):
    rules = []
    bypass = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]

    srv_mode = (server_exit_mode or "direct").strip().lower()
    if srv_mode == "proxy" and server_exit_proxy and server_exit_proxy.get("host") and int(server_exit_proxy.get("port") or 0):
        for ip4 in _resolve_proxy_ips(server_exit_proxy["host"]):
            if ip4 not in bypass:
                bypass.append(ip4)
        rules.append(f'    socket cgroupv2 level 2 "system.slice/tsubasa-tun.service" meta l4proto tcp redirect to :{PROXY_EXIT_PORT}')

    for item in (user_proxy_exits or []):
        pid = int(item.get("proxy_id") or 0)
        p = item.get("proxy") or {}
        fwd_port = int(item.get("local_fwd_port") or 0)
        if pid <= 0 or fwd_port <= 0 or not p.get("host") or not int(p.get("port") or 0):
            continue
        for ip4 in _resolve_proxy_ips(p["host"]):
            if ip4 not in bypass:
                bypass.append(ip4)
        unit = _pexit_unit_name(pid)
        rules.append(f'    socket cgroupv2 level 2 "system.slice/{unit}" meta l4proto tcp redirect to :{fwd_port}')

    if not rules:
        subprocess.run(["nft", "delete", "table", "inet", "tsubasa_proxy_exit"], check=False, capture_output=True)
        if os.path.exists(PROXY_EXIT_NFT):
            os.unlink(PROXY_EXIT_NFT)
        return

    bset = ", ".join(bypass)
    rules_txt = "\n".join(rules)
    nft_txt = (
        "table inet tsubasa_proxy_exit {\n"
        "  chain output {\n"
        "    type nat hook output priority -100; policy accept;\n"
        f"    ip daddr {{ {bset} }} return\n"
        f"{rules_txt}\n"
        "  }\n"
        "}\n"
    )
    cur_nft = open(PROXY_EXIT_NFT, "r", encoding="utf-8").read() if os.path.exists(PROXY_EXIT_NFT) else ""
    need_apply = (cur_nft != nft_txt)
    if not need_apply:
        r = subprocess.run(["nft", "list", "table", "inet", "tsubasa_proxy_exit"], capture_output=True, text=True)
        need_apply = (r.returncode != 0)
    if need_apply:
        atomic_save_text(PROXY_EXIT_NFT, nft_txt, mode=0o644)
        subprocess.run(
            ["sh", "-c", f"nft delete table inet tsubasa_proxy_exit 2>/dev/null || true; nft -f {PROXY_EXIT_NFT}"],
            check=False,
        )


def sync_proxy_exit(exit_mode, exit_proxy, user_proxy_exits=None):
    mode = (exit_mode or "direct").strip().lower()
    if mode != "proxy" or not exit_proxy or not exit_proxy.get("host") or not int(exit_proxy.get("port") or 0):
        _PROXY_EXIT.set_proxy(None)
    else:
        _PROXY_EXIT.set_proxy(exit_proxy)
    _rewrite_proxy_exit_nft(mode, exit_proxy, user_proxy_exits)


def sync_user_proxy_exits(server_cfg, user_proxy_exits):
    items = user_proxy_exits or []
    active_pids = set()
    daemon_reload = False

    sc = server_cfg or {}
    obfs = (sc.get("obfs_prefix") or detect_obfs_prefix() or "tls").strip()
    look_mode = (sc.get("look_mode") or "").strip().lower()
    look_name = (sc.get("look_name") or "").strip() if look_mode == "quic" else ""

    for item in items:
        pid = int(item.get("proxy_id") or 0)
        port = int(item.get("port") or 0)
        fwd_port = int(item.get("local_fwd_port") or 0)
        tun_iface = (item.get("tun_iface") or f"tsubp{pid}").strip()
        tun_addr = (item.get("tun_addr") or f"10.98.{(1 + pid % 250)}.1/24").strip()
        peers_toml = item.get("peers_toml") or ""
        proxy_cfg = item.get("proxy") or {}
        if pid <= 0 or not (1 <= port <= 65535) or not (1 <= fwd_port <= 65535) or not peers_toml or not proxy_cfg.get("host"):
            continue
        if not _IFACE_RE.match(tun_iface) or not valid_tun_addr(tun_addr):
            log(f"[PEXIT] refusing invalid tun_iface/tun_addr for proxy #{pid}")
            continue
        active_pids.add(pid)

        fwd = _USER_PROXY_FORWARDERS.get(pid)
        if fwd is None or fwd.port != fwd_port:
            fwd = OutboundProxyForwarder(fwd_port)
            _USER_PROXY_FORWARDERS[pid] = fwd
        fwd.set_proxy(proxy_cfg)

        ppath = _pexit_peers_path(pid)
        spath = _pexit_sock_path(pid)
        unit = _pexit_unit_name(pid)
        upath = f"/etc/systemd/system/{unit}"

        cur_peers = open(ppath, "r", encoding="utf-8").read() if os.path.exists(ppath) else ""
        peers_changed = (cur_peers != peers_toml)
        if peers_changed:
            atomic_save_text(ppath, peers_toml, mode=0o600)

        flags = build_server_flags(
            MAIN_BIN, port, tun_addr, ppath, spath,
            obfs=obfs, look_mode=look_mode, look_name=look_name,
            tun_iface=tun_iface, mesh_dir="", exit_out="",
        )
        # Keep sidecar memory footprint tight
        flags = re.sub(r"-conn-window\s+\S+", "-conn-window 8M", flags)
        if "-conn-window" not in flags:
            flags += " -conn-window 8M"

        unit_txt = _pexit_unit_text(pid, flags)
        cur_unit = open(upath, "r", encoding="utf-8").read() if os.path.exists(upath) else ""
        unit_changed = (cur_unit != unit_txt)
        if unit_changed:
            atomic_save_text(upath, unit_txt, mode=0o644)
            daemon_reload = True

        st = systemctl_state(unit)
        if daemon_reload:
            subprocess.run(["systemctl", "daemon-reload"], check=False)
            daemon_reload = False
        if unit_changed or st != "active":
            if not os.path.exists(QUOTA_LOCK):
                subprocess.run(["systemctl", "enable", "--now", unit], check=False)
                if unit_changed and st == "active":
                    subprocess.run(["systemctl", "restart", unit], check=False)
                log(f"[PEXIT] started {unit} listen=:{port} tun={tun_iface} fwd=:{fwd_port}")
        elif peers_changed:
            code, body = unix_req(spath, "POST", "/v1/reload")
            log(f"[PEXIT] reloaded peers on {unit}: code={code} body={str(body)[:120]}")

    # Cleanup stale sidecar units no longer needed
    for fname in os.listdir("/etc/systemd/system"):
        m = re.match(r"^tsubasa-pexit-(\d+)\.service$", fname)
        if not m:
            continue
        old_pid = int(m.group(1))
        if old_pid in active_pids:
            continue
        unit = f"tsubasa-pexit-{old_pid}.service"
        subprocess.run(["systemctl", "disable", "--now", unit], check=False)
        for fp in (f"/etc/systemd/system/{unit}", _pexit_peers_path(old_pid)):
            try:
                if os.path.exists(fp):
                    os.unlink(fp)
            except OSError:
                pass
        fwd = _USER_PROXY_FORWARDERS.pop(old_pid, None)
        if fwd is not None:
            fwd.set_proxy(None)
        _LAST_PEXIT_CG_INODES.pop(old_pid, None)
        daemon_reload = True
        log(f"[PEXIT] removed unused {unit}")
    if daemon_reload:
        subprocess.run(["systemctl", "daemon-reload"], check=False)

    _rewrite_proxy_exit_nft(sc.get("exit_mode") or "direct", sc.get("exit_proxy"), items)


def reload_cgroup_nft_if_changed():
    global _LAST_TUN_CG_INODE
    cur = _current_tun_cgroup_inode()
    changed = False
    if cur > 0 and cur != _LAST_TUN_CG_INODE:
        _LAST_TUN_CG_INODE = cur
        changed = True
    for fname in os.listdir("/etc/systemd/system"):
        m = re.match(r"^tsubasa-pexit-(\d+)\.service$", fname)
        if not m:
            continue
        pid = int(m.group(1))
        ino = _current_unit_cgroup_inode(fname)
        if ino > 0 and ino != _LAST_PEXIT_CG_INODES.get(pid, 0):
            _LAST_PEXIT_CG_INODES[pid] = ino
            changed = True
    if not changed:
        return
    if os.path.exists(OUTBOUND_NFT):
        subprocess.run(
            ["sh", "-c", f"nft delete table inet tsubasa_outbound 2>/dev/null || true; nft -f {OUTBOUND_NFT}"],
            check=False,
        )
        log(f"[OUTBOUND] reloaded outbound.nft for new cgroup inode {cur}")
    if os.path.exists(PROXY_EXIT_NFT):
        subprocess.run(
            ["sh", "-c", f"nft delete table inet tsubasa_proxy_exit 2>/dev/null || true; nft -f {PROXY_EXIT_NFT}"],
            check=False,
        )
        log(f"[PROXY-EXIT] reloaded proxy_exit.nft for new cgroup inode {cur}")


def sync_outbound_policy(policy, allow_restart=True):
    pol = normalize_outbound_policy(policy)
    real_resolv = os.path.realpath("/etc/resolv.conf")
    dropin_changed = False

    try:
        if pol == "auto":
            _OUTBOUND_DNS.set_policy("auto")
            subprocess.run(["nft", "delete", "table", "inet", "tsubasa_outbound"], check=False, capture_output=True)
            if os.path.exists(OUTBOUND_NFT):
                os.unlink(OUTBOUND_NFT)
            for dp in (OUTBOUND_DROPIN, OUTBOUND_NEXT_DROPIN):
                if os.path.exists(dp):
                    os.unlink(dp)
                    dropin_changed = True
            if dropin_changed:
                subprocess.run(["systemctl", "daemon-reload"], check=False)
                if allow_restart and not os.path.exists(QUOTA_LOCK):
                    subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
                    if os.path.exists(NEXT_SVC) and systemctl_state("tsubasa-tun-next.service") == "active":
                        subprocess.run(["systemctl", "restart", "tsubasa-tun-next.service"], check=False)
            return True, f"outbound_policy=auto (restarted={dropin_changed and allow_restart})"

        # Non-auto: ensure local DNS proxy is listening BEFORE service reads resolv.outbound.conf
        resolv_txt = f"nameserver {OUTBOUND_DNS_BIND}\noptions edns0\n"
        if (not os.path.exists(OUTBOUND_RESOLV)) or open(OUTBOUND_RESOLV, "r", encoding="utf-8").read() != resolv_txt:
            atomic_save_text(OUTBOUND_RESOLV, resolv_txt, mode=0o644)

        _OUTBOUND_DNS.set_policy(pol)

        # Apply or remove strict nftables table
        nft_txt = _build_outbound_nft_text(pol)
        if nft_txt:
            cur_nft = open(OUTBOUND_NFT, "r", encoding="utf-8").read() if os.path.exists(OUTBOUND_NFT) else ""
            need_nft_apply = (cur_nft != nft_txt)
            if not need_nft_apply:
                r = subprocess.run(["nft", "list", "table", "inet", "tsubasa_outbound"], capture_output=True, text=True)
                need_nft_apply = (r.returncode != 0)
            if need_nft_apply:
                atomic_save_text(OUTBOUND_NFT, nft_txt, mode=0o644)
                subprocess.run(
                    ["sh", "-c", f"nft delete table inet tsubasa_outbound 2>/dev/null || true; nft -f {OUTBOUND_NFT}"],
                    check=True,
                )
        else:
            subprocess.run(["nft", "delete", "table", "inet", "tsubasa_outbound"], check=False, capture_output=True)
            if os.path.exists(OUTBOUND_NFT):
                os.unlink(OUTBOUND_NFT)

        # Manage systemd BindReadOnlyPaths drop-in
        dropin_txt = (
            "[Service]\n"
            f"BindReadOnlyPaths={OUTBOUND_RESOLV}:{real_resolv}\n"
        )
        targets = [OUTBOUND_DROPIN]
        if os.path.exists(NEXT_SVC):
            targets.append(OUTBOUND_NEXT_DROPIN)
        for dp in targets:
            cur_dp = open(dp, "r", encoding="utf-8").read() if os.path.exists(dp) else ""
            if cur_dp != dropin_txt:
                atomic_save_text(dp, dropin_txt, mode=0o644)
                dropin_changed = True

        if dropin_changed:
            subprocess.run(["systemctl", "daemon-reload"], check=False)
            if allow_restart and not os.path.exists(QUOTA_LOCK):
                subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
                if os.path.exists(NEXT_SVC) and systemctl_state("tsubasa-tun-next.service") == "active":
                    subprocess.run(["systemctl", "restart", "tsubasa-tun-next.service"], check=False)
            log(f"[OUTBOUND] applied drop-in & restarted tsubasa-tun (policy={pol})")
        return True, f"outbound_policy={pol} (restarted={dropin_changed and allow_restart})"
    except Exception as e:
        log(f"[OUTBOUND] sync failed (policy={pol}): {e}")
        return False, str(e)


def _load_done_tasks():
    data = load_json(DONE_TASKS_PATH, {}) or {}
    if not isinstance(data, dict):
        return {}
    return data


def _record_done_task(task_id, status):
    """Persist a finished/started task id (bounded to the last 200)."""
    try:
        done = _load_done_tasks()
        done[str(task_id)] = {"status": status, "at": dt.datetime.now().isoformat(timespec="seconds")}
        if len(done) > 200:
            for k in sorted(done, key=lambda k: done[k].get("at", ""))[: len(done) - 200]:
                done.pop(k, None)
        atomic_save_json(DONE_TASKS_PATH, done)
    except Exception as e:
        log(f"[TASK] failed to persist done-task record: {e}")


def _ver_tuple(v):
    m = re.match(r"^(\d+)\.(\d+)$", str(v or "").strip().lstrip("v"))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _ctl_json(method, path, timeout=5):
    code, body = unix_req(CTL_SOCK, method, path, timeout=timeout)
    try:
        data = json.loads(body) if body else {}
    except Exception:
        data = {}
    return code, data if isinstance(data, dict) else {}


def seamless_upgrade(target_ver):
    """Scheme A: tsubasa's own in-place update via the unix control socket.

    Same PID exec handover keeps client connections/sockets; the new release
    runs on trial (~60s) and auto-rolls-back unless we POST keep after
    verifying /v1/about + /v1/users. Never falls back to stop-and-replace:
    any failure is reported and the running version is left untouched.
    Only the newest release can be installed this way; a pinned older
    target must use the legacy path (panel decides via payload mode).
    """
    if os.path.exists(QUOTA_LOCK):
        return False, "节点处于配额锁定停服状态，无法无中断升级（未做任何改动）"
    if systemctl_state("tsubasa-tun.service") != "active":
        return False, "tsubasa-tun 未运行，无法无中断升级（未做任何改动）"
    code, about = _ctl_json("GET", "/v1/about")
    if code != 200:
        return False, f"control socket /v1/about 无响应 ({code})，无法无中断升级（未做任何改动）"
    old_ver = str(about.get("version") or "")
    if about.get("on_trial"):
        return False, f"当前版本 {old_ver} 仍在试运行期，等试运行结束后再升级"
    code, upd = _ctl_json("GET", "/v1/update", timeout=30)
    if code != 200:
        return False, f"查询最新版本失败 ({code}: {upd.get('error') or ''})，未做任何改动"
    release = str(upd.get("release") or "")
    rel_t, old_t = _ver_tuple(release), _ver_tuple(old_ver)
    if not upd.get("newer") or not rel_t:
        return False, f"官方最新版 {release or '?'} 不比当前 {old_ver} 新（已是最新或跨代需双端口升级），未做任何改动"
    if old_t and rel_t[0] != old_t[0]:
        return False, f"最新版 {release} 与当前 {old_ver} 跨代，已阻止无中断原地升级，请用双端口升级"
    tgt_t = _ver_tuple(target_ver) if target_ver and target_ver != "latest" else None
    if tgt_t and rel_t < tgt_t:
        return False, f"官方最新版 {release} 低于面板目标 {target_ver}，未做任何改动"
    # POST downloads + signature-checks + -check + trial handover; may be slow.
    code, res = _ctl_json("POST", "/v1/update", timeout=240)
    if code != 200 or not res.get("release"):
        return False, f"自带升级未启动 ({code}: {res.get('error') or res})，旧版本继续运行"
    release = str(res["release"])
    trial_s = max(20.0, (res.get("trial_ms") or 60000) / 1000.0)
    deadline = time.time() + min(trial_s - 10, 50)
    verified = False
    while time.time() < deadline:
        code, about = _ctl_json("GET", "/v1/about", timeout=3)
        if code == 200 and str(about.get("version") or "") == release:
            ucode, _users = _ctl_json("GET", "/v1/users", timeout=3)
            if ucode == 200 and systemctl_state("tsubasa-tun.service") == "active":
                verified = True
                break
        time.sleep(0.5)
    if not verified:
        return False, (f"新版 {release} 试运行期内未通过验证，未确认保留，"
                       f"将自动回滚到 {old_ver}（连接由官方交接机制保留）")
    code, res = _ctl_json("POST", "/v1/settings/keep", timeout=10)
    if code != 200:
        return False, f"确认保留新版失败 ({code}: {res.get('error') or ''})，试运行到期将自动回滚到 {old_ver}"
    code, about = _ctl_json("GET", "/v1/about", timeout=5)
    if code != 200 or str(about.get("version") or "") != release or about.get("on_trial"):
        return False, f"已确认保留但复查异常 (about={code} {about})，请人工核查节点版本"
    return True, f"已无中断升级: {old_ver} -> {release}（同进程交接，连接保留）", {
        "new_version": release,
        "new_generation": rel_t[0],
        "seamless": True,
    }

def _mesh_identity_present():
    return (
        os.path.isfile(os.path.join(MESH_DIR, "key"))
        and os.path.isfile(os.path.join(MESH_DIR, "network"))
    )


def _mesh_flags_enabled():
    try:
        toks = shlex.split(read_env_file(TUN_ENV).get("TSUBASA_FLAGS", ""))
    except Exception:
        return False
    return any(toks[i] == "-mesh" and i + 1 < len(toks) and toks[i + 1] == MESH_DIR
               for i in range(len(toks)))


def _redact_invite(text, invite=""):
    out = str(text or "")
    if invite:
        out = out.replace(invite, "tsubasa-join:<redacted>")
    return re.sub(r"tsubasa-join:\S+", "tsubasa-join:<redacted>", out)


def execute_mesh_join(payload):
    """Join this server to the panel's Mesh network (auto-join, agent 2.14).

    The invite is a one-time bearer credential minted by the panel at task
    delivery time and carried only over the authenticated agent channel.
    It is never logged or persisted here. Idempotent: an existing mesh
    identity is kept as-is (the fresh invite is simply unused), so a
    redelivered/retried task can never create a duplicate member.
    """
    name = str(payload.get("name") or "").strip()
    invite = str(payload.get("invite") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
        return False, "mesh_join: 节点名非法，已拒绝"
    already = _mesh_identity_present()
    if not already:
        if not invite.startswith("tsubasa-join:") or len(invite) > 8192 or any(c.isspace() for c in invite):
            return False, "mesh_join: 邀请码缺失或格式非法，已拒绝"
        if os.path.isdir(MESH_DIR) and os.listdir(MESH_DIR):
            # Partial identity (e.g. key without network): joining over it
            # could fork the identity. Fail closed for manual inspection.
            return False, "mesh_join: mesh 目录存在残缺身份文件，已拒绝覆盖，请人工检查"
        os.makedirs(os.path.dirname(MESH_DIR), exist_ok=True)
        r = subprocess.run(
            [MAIN_BIN, "mesh", "join", MESH_DIR, invite, "-name", name],
            capture_output=True, text=True, timeout=60,
        )
        if r.returncode != 0 or not _mesh_identity_present():
            detail = _redact_invite((r.stderr or r.stdout or "").strip(), invite)[-300:]
            return False, f"mesh_join: 入网失败: {detail or 'join 后身份文件缺失'}"
    # Identity exists: make sure tun starts with -mesh (preserve all other
    # flags verbatim) and restart so membership takes effect.
    env = read_env_file(TUN_ENV)
    old_flags = env.get("TSUBASA_FLAGS", "")
    if not _mesh_flags_enabled():
        try:
            toks = shlex.split(old_flags)
        except Exception:
            return False, "mesh_join: 现有 TSUBASA_FLAGS 无法解析，已拒绝改动"
        # Drop any stale -mesh <other-dir> pair, then append ours.
        cleaned, i = [], 0
        while i < len(toks):
            if toks[i] == "-mesh" and i + 1 < len(toks):
                i += 2
                continue
            cleaned.append(toks[i])
            i += 1
        cleaned += ["-mesh", MESH_DIR]
        env["TSUBASA_FLAGS"] = " ".join(cleaned)
        write_env_file(TUN_ENV, env)
    if os.path.exists(QUOTA_LOCK):
        return True, f"mesh_join: {name} 已入网（超额锁定中，解锁启动后生效）"
    r = subprocess.run(["systemctl", "restart", "tsubasa-tun.service"],
                       capture_output=True, text=True, timeout=60)
    for _ in range(20):
        if systemctl_state("tsubasa-tun.service") == "active":
            break
        time.sleep(0.5)
    if systemctl_state("tsubasa-tun.service") != "active":
        # Roll back only the flag change so the proxy keeps serving; the
        # joined identity stays for a later retry.
        env2 = read_env_file(TUN_ENV)
        if env2.get("TSUBASA_FLAGS") != old_flags:
            env2["TSUBASA_FLAGS"] = old_flags
            write_env_file(TUN_ENV, env2)
            subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
        detail = _redact_invite((r.stderr or r.stdout or "").strip(), invite)[-200:]
        return False, f"mesh_join: 入网后 tun 重启失败，已回滚 -mesh 参数: {detail}"
    port = detect_main_port()
    listening = False
    # systemctl reports active before the UDP sockets are bound; poll a
    # few seconds instead of reporting a false "not listening".
    for _ in range(10):
        try:
            ss = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=10)
            listening = bool(re.search(rf"[:.]{port}\s", ss.stdout or ""))
        except Exception:
            listening = False
        if listening:
            break
        time.sleep(0.5)
    if not listening:
        # ss may be absent on minimal images; /proc/net/udp lists local
        # ports in hex (state 07 = unconnected/listening for UDP).
        try:
            hexport = f"{int(port):04X}"
            for proc in ("/proc/net/udp", "/proc/net/udp6"):
                try:
                    with open(proc, "r", encoding="utf-8") as f:
                        for line in f.readlines()[1:]:
                            parts = line.split()
                            if len(parts) > 3 and parts[1].rsplit(":", 1)[-1].upper() == hexport:
                                listening = True
                except OSError:
                    pass
        except Exception:
            pass
    verb = "此前已入网，确认 -mesh 已生效" if already else "已自动加入 Mesh 组网"
    return True, f"mesh_join: {name} {verb}，tun active，UDP {port} {'监听中' if listening else '监听未确认'}"


def execute_task(task):
    ttype = task.get("task_type", "")
    payload = json.loads(task.get("payload_json") or "{}")
    log(f"[TASK] #{task['id']} {ttype}")

    if ttype == "restart":
        if os.path.exists(QUOTA_LOCK):
            return False, "当前处于超额停服锁定状态"
        subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=True)
        if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
            subprocess.run(["systemctl", "restart", "tsubasa-porthop.service"], check=False)
        return True, "已重启 tsubasa-tun"

    if ttype == "start":
        if os.path.exists(QUOTA_LOCK):
            return False, "当前处于超额停服锁定状态"
        subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=True)
        if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
            subprocess.run(["systemctl", "start", "tsubasa-porthop.service"], check=False)
        return True, "已启动 tsubasa-tun"

    if ttype == "stop":
        subprocess.run(["systemctl", "stop", "tsubasa-porthop.service", "tsubasa-tun.service"], check=False)
        return True, "已停止 tsubasa-tun"

    if ttype == "disable":
        subprocess.run(["systemctl", "stop", "tsubasa-porthop.service", "tsubasa-tun.service"], check=False)
        subprocess.run(["systemctl", "disable", "tsubasa-porthop.service", "tsubasa-tun.service"], check=False)
        return True, "已停用服务并取消开机自启"

    if ttype == "enable":
        subprocess.run(["systemctl", "enable", "tsubasa-tun.service"], check=False)
        if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
            subprocess.run(["systemctl", "enable", "tsubasa-porthop.service"], check=False)
        if not os.path.exists(QUOTA_LOCK):
            subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=False)
            if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
                subprocess.run(["systemctl", "start", "tsubasa-porthop.service"], check=False)
        return True, "已启用开机自启"

    if ttype == "mesh_join":
        return execute_mesh_join(payload)

    if ttype == "reload_peers":
        code, body = unix_req(CTL_SOCK, "POST", "/v1/reload")
        return (code == 200), f"reload -> {code}: {body}"

    if ttype == "fetch_logs":
        try:
            lines = int(payload.get("lines", 80))
        except (TypeError, ValueError):
            lines = 80
        lines = max(1, min(500, lines))
        r = subprocess.run(["journalctl", "-u", "tsubasa-tun.service", "-n", str(lines), "--no-pager"],
                           capture_output=True, text=True, timeout=20)
        return True, (r.stdout or r.stderr)[-3500:]

    if ttype == "quota_reset":
        iface, _ = resolve_iface(payload.get("interface") or "eth0")
        reading = read_nic_bytes(iface)
        st = load_json(QUOTA_STATE, {}) or {}
        st["cycle_rx"] = 0
        st["cycle_tx"] = 0
        if reading is not None:
            st["last_rx"], st["last_tx"] = reading
            st["last_iface"] = iface
            st["last_counter_ts"] = time.time()
        st["stopped_by_quota"] = False
        st["lock_unknown_usage"] = False
        st["locked_at"] = ""
        st["updated_at"] = dt.datetime.now().isoformat(timespec="seconds")
        atomic_save_json(QUOTA_STATE, st, mode=0o600)
        if os.path.exists(QUOTA_LOCK):
            os.unlink(QUOTA_LOCK)
        subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=False)
        if os.path.exists("/etc/systemd/system/tsubasa-porthop.service"):
            subprocess.run(["systemctl", "start", "tsubasa-porthop.service"], check=False)
        return True, "本周期节点流量已清零并解除锁定"

    if ttype == "quota_unlock":
        if os.path.exists(QUOTA_LOCK):
            os.unlink(QUOTA_LOCK)
        st = load_json(QUOTA_STATE, {}) or {}
        st["stopped_by_quota"] = False
        st["lock_unknown_usage"] = False
        st["locked_at"] = ""
        atomic_save_json(QUOTA_STATE, st, mode=0o600)
        subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=False)
        return True, "已解除锁定并启动服务"

    if ttype == "update_config":
        port = int(payload.get("port", 15300))
        hop = (payload.get("hop_range") or "").strip()
        obfs = (payload.get("obfs_prefix") or "tls").strip()
        if obfs not in ("tls", "none", "off"):
            obfs = "tls"
        tun_addr = (payload.get("tun_addr") or "10.9.0.1/24").strip()
        iface = (payload.get("interface") or "eth0").strip()

        look_mode = (payload.get("look_mode") or "").strip().lower()
        look_name = (payload.get("look_name") or "").strip() if look_mode == "quic" else ""
        exit_mode = (payload.get("exit_mode") or "direct").strip().lower()
        exit_mesh_node = (payload.get("exit_mesh_node") or "").strip()
        exit_proxy = payload.get("exit_proxy")
        # Mesh exits (server-level inherit & user-level overrides) are enforced per-user via peers.toml `to =`
        exit_out = ""
        flags = build_server_flags(MAIN_BIN, port, tun_addr, PEERS_PATH, CTL_SOCK, obfs, look_mode, look_name, mesh_dir=detect_mesh_dir(TUN_ENV), exit_out=exit_out)
        gl, gc, _ = compute_mem_tuning()

        env = read_env_file(TUN_ENV)
        env.pop("TSUBASA_PASSWORD", None)
        env["GOMEMLIMIT"] = gl
        env["GOGC"] = gc
        env["TSUBASA_FLAGS"] = flags
        env["YAMABIKO_PORT"] = str(port)
        env["YAMABIKO_HOP"] = hop
        env["YAMABIKO_TUN_ADDR"] = tun_addr
        env["YAMABIKO_OBFS_PREFIX"] = obfs
        env["YAMABIKO_LOOK_MODE"] = look_mode
        env["YAMABIKO_LOOK_NAME"] = look_name
        write_env_file(TUN_ENV, env)

        cur_stage_port = detect_stage_port() if os.path.exists(NEXT_SVC) else 0
        sync_porthop_nft(iface, hop, port, stage_port=cur_stage_port)

        if "outbound_policy" in payload:
            sync_outbound_policy(payload.get("outbound_policy") or "auto", allow_restart=False)
        if "exit_mode" in payload:
            sync_proxy_exit(exit_mode, exit_proxy)
        ast = load_json(AGENT_STATE, {}) or {}
        sc = ast.get("server_cfg") or {}
        if "outbound_policy" in payload:
            sc["outbound_policy"] = normalize_outbound_policy(payload.get("outbound_policy"))
        if "exit_mode" in payload:
            sc["exit_mode"] = exit_mode
            sc["exit_mesh_node"] = exit_mesh_node
            sc["exit_proxy"] = exit_proxy
        ast["server_cfg"] = sc
        atomic_save_json(AGENT_STATE, ast)

        if not os.path.exists(QUOTA_LOCK):
            subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=True)
            time.sleep(0.5)
            reload_cgroup_nft_if_changed()
        return True, f"配置已更新 (port={port}, hop={hop or 'none'}, obfs={obfs}, outbound={normalize_outbound_policy(payload.get('outbound_policy'))}, exit={exit_mode})"

    if ttype == "upgrade_same_gen":
        target_ver = payload.get("version") or "latest"
        if (payload.get("mode") or "seamless") != "legacy":
            return seamless_upgrade(target_ver)
        bak = MAIN_BIN + ".bak"
        old_ver, old_gen, _ = get_bin_version(MAIN_BIN)
        if os.path.exists(MAIN_BIN):
            shutil.copy2(MAIN_BIN, bak)
        old_env_txt = open(TUN_ENV, "r", encoding="utf-8").read() if os.path.exists(TUN_ENV) else ""
        try:
            subprocess.run(["systemctl", "stop", "tsubasa-tun.service"], check=False)
            new_ver = download_tsubasa_release(target_ver, MAIN_BIN)
            env = read_env_file(TUN_ENV)
            env["TSUBASA_FLAGS"] = migrate_flags_for_bin(MAIN_BIN, env.get("TSUBASA_FLAGS", ""))
            write_env_file(TUN_ENV, env)
            if not os.path.exists(QUOTA_LOCK):
                subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=True)
                time.sleep(2.5)
                if systemctl_state("tsubasa-tun.service") != "active":
                    raise RuntimeError("新版本启动失败，执行自动回滚")
            return True, f"已升级（停服替换）: {old_ver} -> {new_ver}", {
                "new_version": new_ver,
                "new_generation": (_ver_tuple(new_ver) or (old_gen, 0))[0],
                "seamless": False,
            }
        except Exception as e:
            if os.path.exists(bak):
                shutil.copy2(bak, MAIN_BIN)
                os.chmod(MAIN_BIN, 0o755)
            if old_env_txt:
                atomic_save_text(TUN_ENV, old_env_txt, mode=0o600)
            if not os.path.exists(QUOTA_LOCK):
                subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
            return False, f"升级失败已回滚至 {old_ver}: {e}"

    if ttype == "stage_major_upgrade":
        target_ver = payload.get("version") or "latest"
        stage_port = int(payload.get("stage_port", 15400))
        stage_tun = payload.get("stage_tun_addr") or "10.99.0.1/24"
        ast = load_json(AGENT_STATE, {}) or {}
        srv_cfg = ast.get("server_cfg") or {}
        main_port = int(payload.get("main_port") or srv_cfg.get("port") or detect_main_port())
        hop_range = payload.get("hop_range") if "hop_range" in payload else (srv_cfg.get("hop_range") or "")
        iface = payload.get("interface") or srv_cfg.get("interface") or "eth0"

        new_ver = download_tsubasa_release(target_ver, NEXT_BIN)
        if os.path.exists(PEERS_PATH):
            shutil.copy2(PEERS_PATH, PEERS_NEXT_PATH)
            os.chmod(PEERS_NEXT_PATH, 0o600)
        obfs = payload.get("obfs_prefix") or detect_obfs_prefix()
        if obfs not in ("tls", "none", "off"):
            obfs = "tls"
        look_mode = (payload.get("look_mode") or srv_cfg.get("look_mode") or "").strip().lower()
        look_name = ((payload["look_name"] if "look_name" in payload else srv_cfg.get("look_name")) or "").strip() if look_mode == "quic" else ""
        flags = build_server_flags(NEXT_BIN, stage_port, stage_tun, PEERS_NEXT_PATH, CTL_NEXT_SOCK, obfs, look_mode, look_name, tun_iface="tsubnext0", mesh_dir="")
        gl, gc, _ = compute_mem_tuning()
        write_env_file(NEXT_ENV, {
            "GOMEMLIMIT": gl,
            "GOGC": gc,
            "YAMABIKO_STAGE_PORT": str(stage_port),
            "YAMABIKO_STAGE_TUN": stage_tun,
            "YAMABIKO_LOOK_MODE": look_mode,
            "YAMABIKO_LOOK_NAME": look_name,
            "TSUBASA_FLAGS": flags,
        })
        unit = (
            "[Unit]\n"
            f"Description=Tsubasa Next-Gen Staging Server (port {stage_port})\n"
            "After=network-online.target\n"
            f"ConditionPathExists=!{QUOTA_LOCK}\n\n"
            "[Service]\n"
            "Type=simple\n"
            "RuntimeDirectory=tsubasa-next\n"
            "RuntimeDirectoryMode=0750\n"
            f"EnvironmentFile={NEXT_ENV}\n"
            f"ExecStart=/bin/sh -c 'exec {NEXT_BIN} $TSUBASA_FLAGS'\n"
            "Restart=on-failure\n"
            "RestartSec=5s\n"
            "LimitNOFILE=65536\n"
            "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH\n"
            "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        atomic_save_text(NEXT_SVC, unit, mode=0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "enable", "--now", "tsubasa-tun-next.service"], check=True)
        time.sleep(2.5)
        if systemctl_state("tsubasa-tun-next.service") != "active":
            r = subprocess.run(["journalctl", "-u", "tsubasa-tun-next.service", "-n", "15", "--no-pager"], capture_output=True, text=True)
            subprocess.run(["systemctl", "disable", "--now", "tsubasa-tun-next.service"], check=False)
            return False, f"双端口新代实例启动失败: {r.stdout[-500:]}"
        # Bypass porthop redirection for stage_port so packets reach tsubasa-tun-next
        sync_porthop_nft(iface, hop_range, main_port, stage_port=stage_port)
        return True, f"已在端口 {stage_port} 并行启动新代实例 {new_ver}（已放行端口跳跃规则）"

    if ttype == "close_old_port":
        if not os.path.exists(NEXT_BIN):
            return False, "未找到待提升的新代二进制 tsubasa-tun-next"
        stage_port = int(payload.get("stage_port") or detect_stage_port())
        if stage_port <= 0:
            return False, "未检测到有效的新服务端口 stage_port"
        ast = load_json(AGENT_STATE, {}) or {}
        srv_cfg = ast.get("server_cfg") or {}
        tun_addr = payload.get("tun_addr") or srv_cfg.get("tun_addr") or read_env_file(TUN_ENV).get("YAMABIKO_TUN_ADDR") or "10.9.0.1/24"
        obfs = payload.get("obfs_prefix") or srv_cfg.get("obfs_prefix") or detect_obfs_prefix()
        if obfs not in ("tls", "none", "off"):
            obfs = "tls"
        hop_range = payload.get("hop_range") if "hop_range" in payload else (srv_cfg.get("hop_range") or "")
        iface = payload.get("interface") or srv_cfg.get("interface") or "eth0"
        old_port = int(srv_cfg.get("port") or detect_main_port())

        # Flush final metrics from both instances before stopping them
        final_main, _ = collect_instance_metrics(CTL_SOCK)
        final_stage, _ = collect_instance_metrics(CTL_NEXT_SOCK)

        bak = MAIN_BIN + ".bak"
        if os.path.exists(MAIN_BIN):
            shutil.copy2(MAIN_BIN, bak)
        old_env_txt = open(TUN_ENV, "r", encoding="utf-8").read() if os.path.exists(TUN_ENV) else ""

        subprocess.run(["systemctl", "stop", "tsubasa-tun.service"], check=False)
        subprocess.run(["systemctl", "stop", "tsubasa-tun-next.service"], check=False)
        subprocess.run(["systemctl", "disable", "tsubasa-tun-next.service"], check=False)
        shutil.move(NEXT_BIN, MAIN_BIN)
        os.chmod(MAIN_BIN, 0o755)

        look_mode = (payload.get("look_mode") or srv_cfg.get("look_mode") or "").strip().lower()
        look_name = ((payload["look_name"] if "look_name" in payload else srv_cfg.get("look_name")) or "").strip() if look_mode == "quic" else ""
        flags = build_server_flags(MAIN_BIN, stage_port, tun_addr, PEERS_PATH, CTL_SOCK, obfs, look_mode, look_name, mesh_dir=detect_mesh_dir(TUN_ENV))
        gl, gc, _ = compute_mem_tuning()
        env = read_env_file(TUN_ENV)
        env.pop("TSUBASA_PASSWORD", None)
        env["GOMEMLIMIT"] = gl
        env["GOGC"] = gc
        env["YAMABIKO_PORT"] = str(stage_port)
        env["YAMABIKO_HOP"] = hop_range
        env["YAMABIKO_TUN_ADDR"] = tun_addr
        env["YAMABIKO_OBFS_PREFIX"] = obfs
        env["YAMABIKO_LOOK_MODE"] = look_mode
        env["YAMABIKO_LOOK_NAME"] = look_name
        env["TSUBASA_FLAGS"] = flags
        write_env_file(TUN_ENV, env)

        for p in (NEXT_SVC, NEXT_ENV, PEERS_NEXT_PATH):
            if os.path.exists(p):
                os.unlink(p)
        subprocess.run(["systemctl", "daemon-reload"], check=False)

        if not os.path.exists(QUOTA_LOCK):
            subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=True)
            time.sleep(2.0)
            if systemctl_state("tsubasa-tun.service") != "active":
                if os.path.exists(bak):
                    shutil.copy2(bak, MAIN_BIN)
                    os.chmod(MAIN_BIN, 0o755)
                if old_env_txt:
                    atomic_save_text(TUN_ENV, old_env_txt, mode=0o600)
                subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
                return False, f"提升新端口 :{stage_port} 失败，已自动回滚到旧服务 :{old_port}", {
                    "final_main_users": final_main,
                    "final_stage_users": final_stage,
                }

        sync_porthop_nft(iface, hop_range, stage_port, stage_port=0)
        ver, gen, _ = get_bin_version(MAIN_BIN)
        return True, f"已关闭旧端口 :{old_port}，新版本 {ver} 已接管服务端口 :{stage_port}", {
            "new_port": stage_port,
            "new_version": ver,
            "new_generation": gen,
            "final_main_users": final_main,
            "final_stage_users": final_stage,
        }

    if ttype == "finalize_major_upgrade":
        if not os.path.exists(NEXT_BIN):
            return False, "未找到待切换的新代二进制 tsubasa-tun-next"
        ast = load_json(AGENT_STATE, {}) or {}
        srv_cfg = ast.get("server_cfg") or {}
        main_port = int(srv_cfg.get("port") or detect_main_port())
        hop_range = srv_cfg.get("hop_range") or ""
        iface = srv_cfg.get("interface") or "eth0"

        final_main, _ = collect_instance_metrics(CTL_SOCK)
        final_stage, _ = collect_instance_metrics(CTL_NEXT_SOCK)

        bak = MAIN_BIN + ".bak"
        if os.path.exists(MAIN_BIN):
            shutil.copy2(MAIN_BIN, bak)
        subprocess.run(["systemctl", "stop", "tsubasa-tun-next.service", "tsubasa-tun.service"], check=False)
        subprocess.run(["systemctl", "disable", "tsubasa-tun-next.service"], check=False)
        shutil.move(NEXT_BIN, MAIN_BIN)
        os.chmod(MAIN_BIN, 0o755)
        env = read_env_file(TUN_ENV)
        env["TSUBASA_FLAGS"] = migrate_flags_for_bin(MAIN_BIN, env.get("TSUBASA_FLAGS", ""))
        write_env_file(TUN_ENV, env)
        for p in (NEXT_SVC, NEXT_ENV, PEERS_NEXT_PATH):
            if os.path.exists(p):
                os.unlink(p)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        if not os.path.exists(QUOTA_LOCK):
            subprocess.run(["systemctl", "start", "tsubasa-tun.service"], check=True)
            time.sleep(2.0)
            if systemctl_state("tsubasa-tun.service") != "active":
                shutil.copy2(bak, MAIN_BIN)
                os.chmod(MAIN_BIN, 0o755)
                subprocess.run(["systemctl", "restart", "tsubasa-tun.service"], check=False)
                return False, "切回主端口失败，已自动回滚旧版本", {
                    "final_main_users": final_main,
                    "final_stage_users": final_stage,
                }
        sync_porthop_nft(iface, hop_range, main_port, stage_port=0)
        ver, gen, _ = get_bin_version(MAIN_BIN)
        return True, f"已完成跨代切换并下线临时实例，当前版本 {ver}", {
            "new_version": ver,
            "new_generation": gen,
            "final_main_users": final_main,
            "final_stage_users": final_stage,
        }

    if ttype == "abort_major_upgrade":
        ast = load_json(AGENT_STATE, {}) or {}
        srv_cfg = ast.get("server_cfg") or {}
        main_port = int(srv_cfg.get("port") or detect_main_port())
        hop_range = srv_cfg.get("hop_range") or ""
        iface = srv_cfg.get("interface") or "eth0"

        final_stage, _ = collect_instance_metrics(CTL_NEXT_SOCK)
        subprocess.run(["systemctl", "stop", "tsubasa-tun-next.service"], check=False)
        subprocess.run(["systemctl", "disable", "tsubasa-tun-next.service"], check=False)
        for p in (NEXT_SVC, NEXT_ENV, PEERS_NEXT_PATH, NEXT_BIN):
            if os.path.exists(p):
                os.unlink(p)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        sync_porthop_nft(iface, hop_range, main_port, stage_port=0)
        return True, "已中止跨代升级并清理临时实例", {
            "final_stage_users": final_stage,
        }

    if ttype == "self_update_agent":
        conf = load_json(CONF_PATH) or {}
        panel_url = (conf.get("panel_url") or "").rstrip("/")
        token = conf.get("agent_token") or ""
        if not panel_url or not token:
            return False, "缺少 panel_url/agent_token"
        # Trust root is the authenticated task channel: panel signs the exact
        # SHA256 with this node's agent token. Unsigned/legacy payloads and
        # any mismatch are refused, keeping the running agent untouched.
        expected_sha = str(payload.get("sha256") or "").strip().lower()
        sig = str(payload.get("hmac") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha) or not sig:
            return False, "自更新任务缺少签名（sha256/hmac），已拒绝"
        want_sig = hmac.new(token.encode(), f"self_update_agent:{expected_sha}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, want_sig):
            return False, "自更新签名校验失败，已拒绝"
        parsed = urllib.parse.urlparse(panel_url)
        if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            return False, "panel_url 非 HTTPS，已拒绝自更新"
        tmp = AGENT_PY + ".tmp"
        try:
            req = urllib.request.Request(
                f"{panel_url}/agent/agent.py",
                headers={"Authorization": f"Bearer {token}", "User-Agent": "tsubasa-agent/1.0"},
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = resp.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                return False, "下载的 agent.py 过大，已拒绝"
            if hashlib.sha256(data).hexdigest() != expected_sha:
                return False, "下载的 agent.py SHA256 与签名不一致，已拒绝（保留旧版）"
            with open(tmp, "wb") as f:
                f.write(data)
            subprocess.run([sys.executable, "-m", "py_compile", tmp], check=True)
            os.chmod(tmp, 0o755)
            os.replace(tmp, AGENT_PY)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return True, "Agent 脚本已更新（签名校验通过），即将重启", {"restart_agent": True}

    return False, f"未知任务类型: {ttype}"


def _require_https_panel(panel_url):
    parsed = urllib.parse.urlparse(panel_url or "")
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("panel_url 非 HTTPS，已拒绝（agent token/peers 密码/任务不得明文传输）")


def api_post(panel_url, token, path, payload, timeout=15):
    _require_https_panel(panel_url)
    url = panel_url.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "tsubasa-agent/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("panel response too large")
    return json.loads(raw.decode("utf-8"))


def _save_pending_final(final_id, main_list, stage_list):
    try:
        ast = load_json(AGENT_STATE, {}) or {}
        if final_id and (main_list or stage_list):
            ast["pending_final"] = {"id": final_id, "main": main_list, "stage": stage_list}
        else:
            ast.pop("pending_final", None)
        atomic_save_json(AGENT_STATE, ast)
    except Exception as e:
        log(f"[WARN] persist pending_final failed: {e}")


def _load_pending_final():
    try:
        pf = (load_json(AGENT_STATE, {}) or {}).get("pending_final") or {}
        if pf.get("id") and (pf.get("main") or pf.get("stage")):
            return pf.get("main") or [], pf.get("stage") or [], str(pf["id"])
    except Exception:
        pass
    return [], [], ""


def run_once(conf, pending_final_main=None, pending_final_stage=None, pending_final_id=""):
    panel_url = conf["panel_url"]
    token = conf["agent_token"]
    ast = load_json(AGENT_STATE, {}) or {}
    quota_cfg = ast.get("quota_cfg") or load_local_quota_conf()

    qst, resolved_iface = update_local_quota(quota_cfg)
    main_users, main_flows = collect_instance_metrics(CTL_SOCK)
    # Merge traffic metrics from active per-user proxy exit sidecars
    pexit_by_name = {u.get("name"): u for u in main_users if u.get("name")}
    for fname in os.listdir("/etc/systemd/system"):
        m = re.match(r"^tsubasa-pexit-(\d+)\.service$", fname)
        if not m:
            continue
        psock = _pexit_sock_path(int(m.group(1)))
        if not os.path.exists(psock):
            continue
        pu, pf = collect_instance_metrics(psock)
        main_flows += pf
        for u in pu:
            nm = u.get("name")
            if not nm:
                continue
            if nm in pexit_by_name:
                dst = pexit_by_name[nm]
                for k in ("bytes_from_client", "bytes_to_client", "flows", "sessions"):
                    dst[k] = int(dst.get(k) or 0) + int(u.get(k) or 0)
            else:
                pexit_by_name[nm] = dict(u)
                main_users.append(pexit_by_name[nm])
    stage_status = systemctl_state("tsubasa-tun-next.service") if os.path.exists(NEXT_SVC) else "none"
    stage_ver, stage_gen, _ = get_bin_version(NEXT_BIN) if os.path.exists(NEXT_BIN) else ("", 0, 0)
    stage_port = detect_stage_port() if os.path.exists(NEXT_SVC) else 0
    stage_users, stage_flows = collect_instance_metrics(CTL_NEXT_SOCK) if (stage_status == "active" or os.path.exists(CTL_NEXT_SOCK)) else ([], 0)

    ver, gen, wire = get_bin_version(MAIN_BIN)
    ipv4, ipv6 = detect_ips()
    env = read_env_file(TUN_ENV)
    svc_status = systemctl_state("tsubasa-tun.service")
    main_port = detect_main_port()

    payload = {
        "agent_version": AGENT_VERSION,
        "detected_interface": resolved_iface,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "version": ver,
        "generation": gen,
        "wire_protocol": wire,
        "service_status": svc_status,
        "stage_status": stage_status,
        "stage_version": stage_ver,
        "stage_generation": stage_gen,
        "stage_port": stage_port,
        "port": main_port,
        "hop_range": env.get("YAMABIKO_HOP") or "",
        "obfs_prefix": detect_obfs_prefix(),
        "look_mode": env.get("YAMABIKO_LOOK_MODE") or "",
        "look_name": env.get("YAMABIKO_LOOK_NAME") or "",
        "tun_addr": env.get("YAMABIKO_TUN_ADDR") or "10.9.0.1/24",
        "quota": {
            "cycle_key": qst.get("cycle_key", ""),
            "rx": qst.get("cycle_rx", 0),
            "tx": qst.get("cycle_tx", 0),
            "locked": bool(qst.get("stopped_by_quota", False)) or os.path.exists(QUOTA_LOCK),
            "history": qst.get("history", [])[-6:],
        },
        "users": main_users,
        "stage_users": stage_users,
        "final_users": pending_final_main or [],
        "final_stage_users": pending_final_stage or [],
        "final_id": pending_final_id or "",
        "active_flows": main_flows + stage_flows,
        "main_flows": main_flows,
        "stage_flows": stage_flows,
    }

    resp = api_post(panel_url, token, "/api/agent/heartbeat", payload)
    # Previous final batch was accepted (panel dedupes by final_id if this
    # response is a retry): clear the persisted copy.
    if pending_final_id:
        _save_pending_final("", [], [])
        ast.pop("pending_final", None)
    new_final_main = []
    new_final_stage = []
    new_final_id = ""
    if resp.get("quota_cfg"):
        ast["quota_cfg"] = resp["quota_cfg"]
    if resp.get("server_cfg"):
        ast["server_cfg"] = resp["server_cfg"]
        sc = resp["server_cfg"]
        u_pexits = resp.get("user_proxy_exits") or []
        excl_ports = resp.get("pexit_reserved_ports") or []
        extra_udp = sc.get("extra_udp_ports") or ""
        # Legacy hop redirect may still carry traffic even when the panel
        # hop_range is empty (env kept the old range); never let adding an
        # extra port silently drop it.
        hop_for_nft = sc.get("hop_range") or read_env_file(TUN_ENV).get("YAMABIKO_HOP") or ""
        if hop_for_nft or extra_udp or ast.get("extra_udp_ports"):
            sync_porthop_nft(resolved_iface, hop_for_nft, int(sc.get("port") or main_port), stage_port=stage_port, exclude_ports=excl_ports, extra_ports=extra_udp)
            ast["extra_udp_ports"] = extra_udp
        sync_outbound_policy(sc.get("outbound_policy") or "auto", allow_restart=True)
        sync_proxy_exit(sc.get("exit_mode") or "direct", sc.get("exit_proxy"), user_proxy_exits=u_pexits)
        sync_user_proxy_exits(sc, u_pexits)
        reload_cgroup_nft_if_changed()
        ast["user_proxy_exits"] = u_pexits
    if resp.get("quota_cfg") or resp.get("server_cfg"):
        atomic_save_json(AGENT_STATE, ast)
    if resp.get("peers_toml") and resp.get("peers_hash"):
        new_final_main, new_final_stage = apply_peers(resp["peers_toml"], resp["peers_hash"])
        if new_final_main or new_final_stage:
            new_final_id = secrets.token_hex(16)
            _save_pending_final(new_final_id, new_final_main, new_final_stage)

    need_restart_agent = False
    for task in (resp.get("tasks") or []):
        meta = {}
        ttype = task.get("task_type", "")
        if ttype in NON_IDEMPOTENT_TASKS and str(task.get("id")) in _load_done_tasks():
            # Redelivery after a lost result report: do not re-execute,
            # just re-report completion so the panel can close the task.
            log(f"[TASK] #{task.get('id')} {ttype} already executed, skipping duplicate")
            ok, out = True, "任务此前已执行（重复下发已跳过）"
        else:
            if ttype in NON_IDEMPOTENT_TASKS:
                # Record intent before executing: at-most-once semantics.
                # A crash mid-task must not cause a second upgrade/reset.
                _record_done_task(task.get("id"), "started")
            try:
                res = execute_task(task)
                if isinstance(res, tuple) and len(res) == 3:
                    ok, out, meta = res
                else:
                    ok, out = res
            except Exception as e:
                ok, out = False, str(e)
            if ttype in NON_IDEMPOTENT_TASKS:
                _record_done_task(task.get("id"), "done" if ok else "failed")
        if meta.get("restart_agent"):
            need_restart_agent = True
        try:
            api_post(panel_url, token, "/api/agent/task_result", {
                "task_id": task["id"],
                "status": "done" if ok else "failed",
                "output": out,
                "meta": meta,
            })
        except Exception as e:
            log(f"[ERR] report task #{task['id']} failed: {e}")

    if need_restart_agent:
        log("[AGENT] restarting self after update...")
        os.execv(sys.executable, [sys.executable, AGENT_PY])

    return new_final_main, new_final_stage, new_final_id


def load_local_quota_conf():
    env = read_env_file(QUOTA_CONF)
    return {
        "interface": env.get("INTERFACE", "eth0"),
        "limit_gb": float(env.get("LIMIT_GB", 1000)),
        "mode": env.get("MODE", "both"),
        "reset_day": int(env.get("RESET_DAY", 1)),
        "units": int(env.get("UNITS", 1000)),
    }


def main():
    os.makedirs(QUOTA_STATE_DIR, exist_ok=True)
    conf = load_json(CONF_PATH)
    if not conf:
        log(f"missing {CONF_PATH}")
        sys.exit(1)

    interval = int(conf.get("interval", 30))
    pending_final_main, pending_final_stage, pending_final_id = _load_pending_final()
    log(f"tsubasa-agent v{AGENT_VERSION} started -> {conf['panel_url']} (interval={interval}s)")
    try:
        _init_ast = load_json(AGENT_STATE, {}) or {}
        _init_sc = (_init_ast.get('server_cfg') or {})
        _init_pol = _init_sc.get('outbound_policy') or 'auto'
        if normalize_outbound_policy(_init_pol) != 'auto':
            sync_outbound_policy(_init_pol, allow_restart=False)
        if (_init_sc.get('exit_mode') or 'direct') == 'proxy':
            sync_proxy_exit('proxy', _init_sc.get('exit_proxy'))
        reload_cgroup_nft_if_changed()
    except Exception as _e:
        log(f'[OUTBOUND] startup restore failed: {_e}')

    while True:
        try:
            pending_final_main, pending_final_stage, pending_final_id = run_once(
                conf,
                pending_final_main=pending_final_main,
                pending_final_stage=pending_final_stage,
                pending_final_id=pending_final_id,
            )
        except urllib.error.HTTPError as e:
            log(f"[WARN] heartbeat HTTP {e.code}: {e.reason}")
            try:
                ast = load_json(AGENT_STATE, {}) or {}
                update_local_quota(ast.get("quota_cfg") or load_local_quota_conf())
            except Exception:
                pass
        except Exception as e:
            log(f"[WARN] heartbeat failed: {e}")
            try:
                ast = load_json(AGENT_STATE, {}) or {}
                update_local_quota(ast.get("quota_cfg") or load_local_quota_conf())
            except Exception:
                pass
        time.sleep(interval)


if __name__ == "__main__":
    main()
