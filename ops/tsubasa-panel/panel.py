#!/usr/bin/env python3
import base64
import datetime as dt
import hashlib
import hmac
import http.cookies
import ipaddress
import json
import math
import mimetypes
import plistlib
import posixpath
import shlex
import os
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import db
from contextlib import contextmanager


@contextmanager
def _db_lock_released():
    """Temporarily release the global DB lock around network/subprocess calls
    so a slow external call cannot stall agent heartbeats. No-op if the
    current thread does not hold the lock. Callers must not use their DB
    connection inside the block; re-read state after reacquiring if needed."""
    owned = getattr(db._db_lock, "_is_owned", lambda: False)()
    if owned:
        db._db_lock.release()
    try:
        yield
    finally:
        if owned:
            db._db_lock.acquire()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(BASE_DIR, "agent")
PANEL_PREFIX = "/233"
LISTEN_HOST = os.environ.get("TSUBASA_PANEL_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("TSUBASA_PANEL_PORT", "8780"))

_login_attempts = {}  # ip -> [timestamps]
_login_lock = threading.Lock()

PROTECTED_RELS = {
    "yamabiko-v2rayn.toml",
    ".state.json",
    "manager.ps1.bak",
    "yamabiko.exe.bak",
    "yamabiko.log",
    "yamabiko.log.err",
    "yamabiko.pid",
}


# ---- P0 hardening helpers (2027-01-01 boundary audit, panel items) ----
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SUB_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_VERSION_RE = re.compile(r"^[vV]?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$")

# Sliding-window rate limiter (in-memory; restart resets, audit/DB caps remain).
_rate_lock = threading.Lock()
_ota_lock = threading.Lock()
_client_log_lock = threading.Lock()
_rate_hits = {}


def rate_limit_hit(key, limit, window_s):
    """Record one hit; return True if within limit, False if exceeded."""
    now = time.time()
    with _rate_lock:
        arr = [t for t in _rate_hits.get(key, []) if now - t < window_s]
        if len(arr) >= limit:
            _rate_hits[key] = arr
            return False
        arr.append(now)
        _rate_hits[key] = arr
        if len(_rate_hits) > 10000:  # bound memory under key-spray
            for k in [k for k, v in _rate_hits.items() if not v or now - v[-1] >= window_s]:
                _rate_hits.pop(k, None)
        return True


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that leave the original host or downgrade to http.
    GitHub release assets legitimately redirect github.com ->
    objects.githubusercontent.com, so callers may allow extra hosts."""
    def __init__(self, allowed_hosts):
        self._allowed = allowed_hosts
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme != "https" or (u.hostname or "") not in self._allowed:
            raise urllib.error.URLError(f"refused redirect to {u.scheme}://{u.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_urlopen(req, timeout=15, extra_redirect_hosts=()):
    """urlopen for panel outbound fetches: https only (loopback exempt),
    redirects pinned to the original host (+ explicit extras)."""
    url = req.full_url if hasattr(req, "full_url") else str(req)
    u = urllib.parse.urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme != "https" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"refusing non-https outbound URL host={host}")
    allowed = {host} | {h.lower() for h in extra_redirect_hosts}
    opener = urllib.request.build_opener(_SameHostRedirectHandler(allowed))
    return opener.open(req, timeout=timeout)


def read_capped(resp, cap):
    body = resp.read(cap + 1)
    if len(body) > cap:
        raise ValueError(f"outbound response exceeds {cap} bytes")
    return body


_SECRET_PATTERNS = [
    (re.compile(r"(/sub/)[^/\s\"']+"), r"\1<redacted>"),
    (re.compile(r"(/ota/)(?!upload(?:[/?\s\"']|$)|snapshot(?:[/?\s\"']|$))[^/\s\"']+"), r"\1<redacted>"),
    (re.compile(r"(?<![A-Za-z0-9_/-])/([A-Za-z0-9_-]{20,})(?=/(?:nodes\.txt|manifest\.json|mesh-invite|error-logs|files/|geosite))"), "/<redacted>"),
    (re.compile(r"([?&](?:token|sub_token|password|passwd|key|slug|secret|auth)=)[^&\s\"']+", re.I), r"\1<redacted>"),
    (re.compile(r"(tsubasa://)[^@\s\"']+@"), r"\1<redacted>@"),
    (re.compile(r"tsubasa-join:\S+"), "tsubasa-join:<redacted>"),
    (re.compile(r"tsubasa-owner:\S+"), "tsubasa-owner:<redacted>"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~-]+", re.I), r"\1<redacted>"),
]


def redact_secrets(text):
    out = str(text or "")
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def parse_bool01(val, default=0):
    """Strict boolean: JSON "false" must not be truthy. Raises ValueError on garbage."""
    if val is None:
        return int(default)
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, (int, float)) and val in (0, 1):
        return int(val)
    if isinstance(val, str):
        v = val.strip().lower()
        if v in ("1", "true", "yes", "on"):
            return 1
        if v in ("0", "false", "no", "off", ""):
            return 0
    raise ValueError(f"布尔字段非法: {val!r}")


def truthy01(val):
    try:
        return parse_bool01(val, 0) == 1
    except Exception:
        return False


def valid_quota_gb(val):
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f < 0 or f > 10_000_000:
        return None
    return f


def valid_ipv4(val):
    try:
        return str(ipaddress.IPv4Address(str(val or "").strip()))
    except Exception:
        return ""


def valid_ipv6(val):
    try:
        return str(ipaddress.IPv6Address(str(val or "").strip().strip("[]")))
    except Exception:
        return ""


def valid_host(val):
    h = str(val or "").strip().strip("[]")
    return bool(h) and bool(valid_ipv4(h) or valid_ipv6(h) or _HOSTNAME_RE.match(h))


def valid_tun_ip(val):
    """'none' or a plain IPv4 (optionally /32). Returns normalized or ''."""
    v = str(val or "").strip()
    if v.lower() == "none":
        return "none"
    ip = valid_ipv4(v.split("/")[0])
    if not ip:
        return ""
    if "/" in v and v.split("/", 1)[1] not in ("32", "24"):
        return ""
    return ip


def valid_tun_addr(val):
    v = str(val or "").strip()
    try:
        net = ipaddress.IPv4Network(v, strict=False)
    except Exception:
        return ""
    if "/" not in v:
        return ""
    return f"{v.split('/')[0]}/{net.prefixlen}"


def valid_hop_range(val):
    v = str(val or "").strip()
    if v in ("", "none"):
        return v
    hr = parse_hop_range(v)
    if not hr or hr[0] < 1 or hr[1] > 65535 or hr[0] > hr[1]:
        return None
    return f"{hr[0]}-{hr[1]}"


def has_control_chars(val):
    return any(ord(c) < 32 or ord(c) == 127 for c in str(val or ""))


def valid_credential(val, min_len=1, max_len=256):
    v = str(val or "")
    return min_len <= len(v) <= max_len and not has_control_chars(v) and not v.startswith(("enc:v1:", "enc:v2:"))


def toml_escape(val):
    out = []
    for c in str(val or ""):
        if c == "\\":
            out.append("\\\\")
        elif c == '"':
            out.append('\\"')
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        elif ord(c) < 32 or ord(c) == 127:
            out.append(f"\\u{ord(c):04X}")
        else:
            out.append(c)
    return "".join(out)


def safe_join(base, name):
    """Join name under base, rejecting traversal via poisoned DB values."""
    base_r = os.path.realpath(base)
    dest = os.path.realpath(os.path.join(base_r, str(name or "")))
    if dest != base_r and not dest.startswith(base_r + os.sep):
        return None
    return dest


LOGIN_WINDOW_S = 300
LOGIN_MAX_PER_IP = 10
LOGIN_MAX_GLOBAL = 100  # bounds distributed guessing; per-IP cap is primary


def _prune_login_attempts(now):
    for k in [k for k, v in _login_attempts.items()
              if not [t for t in v if now - t < LOGIN_WINDOW_S]]:
        _login_attempts.pop(k, None)
    for k, v in list(_login_attempts.items()):
        _login_attempts[k] = [t for t in v if now - t < LOGIN_WINDOW_S]


def reserve_login_attempt(ip):
    """Atomically check AND record one login attempt before password
    verification. The old check-then-record-after-PBKDF2 let N parallel
    requests all pass the check. Returns a reservation timestamp, or
    None when rate-limited. Release it on success."""
    now = time.time()
    with _login_lock:
        _prune_login_attempts(now)
        if len(_login_attempts.get(ip, [])) >= LOGIN_MAX_PER_IP:
            return None
        if sum(len(v) for v in _login_attempts.values()) >= LOGIN_MAX_GLOBAL:
            return None
        _login_attempts.setdefault(ip, []).append(now)
        return now


def release_login_attempt(ip, reservation):
    with _login_lock:
        arr = _login_attempts.get(ip, [])
        if reservation in arr:
            arr.remove(reservation)
        if not arr:
            _login_attempts.pop(ip, None)


def check_rate_limit(ip):  # kept for compatibility; prefer reserve_*
    now = time.time()
    with _login_lock:
        _prune_login_attempts(now)
        return len(_login_attempts.get(ip, [])) < LOGIN_MAX_PER_IP


def record_login_fail(ip):
    with _login_lock:
        _login_attempts.setdefault(ip, []).append(time.time())


def clear_login_fail(ip):
    with _login_lock:
        _login_attempts.pop(ip, None)


def make_session_token(actor="admin"):
    secret = db.get_setting("session_secret").encode("utf-8")
    exp = int(time.time()) + 3 * 86400
    payload = f"{actor}.{exp}.{secrets.token_hex(16)}"
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token):
    if not token:
        return None
    parts = token.split(".")
    if len(parts) != 4:
        return None
    actor, exp_s, nonce, sig = parts
    if actor != "admin":
        return None
    try:
        if int(exp_s) < int(time.time()):
            return None
    except ValueError:
        return None
    secret = db.get_setting("session_secret").encode("utf-8")
    payload = f"{actor}.{exp_s}.{nonce}"
    expected = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    if db.is_session_revoked(nonce):
        return None
    return actor


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_rel_path(rel):
    rel = (rel or "").strip().replace("\\", "/").lstrip("/")
    if not rel or ".." in rel.split("/"):
        return None
    if re.search(r"[\x00-\x1f]", rel):
        return None
    # Normalize ./x, x/, x//y variants so protected-name and mesh-strip
    # exact matches cannot be bypassed with equivalent spellings.
    rel = posixpath.normpath(rel)
    if rel in (".", "") or rel.startswith("../") or rel == "..":
        return None
    return rel


def user_is_active(u_row):
    if not truthy01(u_row["enabled"]):
        return False
    if truthy01(u_row["quota_exceeded"]):
        return False
    exp = (u_row["expires_at"] or "").strip()
    if exp:
        try:
            exp_date = dt.date.fromisoformat(exp[:10])
        except ValueError:
            return False  # malformed expiry: fail closed, not forever-active
        if db.now_dt().date() > exp_date:
            return False
    return True


def server_upgrade_info(s_row):
    try:
        return json.loads(s_row["upgrade_json"] or "{}") or {}
    except Exception:
        return {}



VALID_OUTBOUND_POLICIES = ("auto", "ipv4_first", "ipv6_first", "ipv4_only", "ipv6_only")
MESH_COMPANION_BLOCK_RE = re.compile(
    r"[ \t]*# <MESH_COMPANION_BEGIN>.*?# <MESH_COMPANION_END>[ \t]*\r?\n?",
    re.S,
)


def normalize_outbound_policy(val):
    s = str(val or "auto").strip().lower()
    return s if s in VALID_OUTBOUND_POLICIES else "auto"


def normalize_exit_mode(val):
    s = str(val or "direct").strip().lower()
    return s if s in ("direct", "mesh", "proxy") else "direct"


def normalize_user_exit_mode(val):
    s = str(val or "inherit").strip().lower()
    return s if s in ("inherit", "direct", "mesh", "proxy") else "inherit"


def parse_user_node_exits(raw):
    if not raw:
        return {}
    if isinstance(raw, dict):
        data = raw
    else:
        try:
            data = json.loads(raw)
        except Exception:
            return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for k, v in data.items():
        ks = str(k).strip()
        if not ks.isdigit() or not isinstance(v, dict):
            continue
        mode = normalize_user_exit_mode(v.get("exit_mode"))
        if mode == "inherit":
            continue
        entry = {"exit_mode": mode, "exit_mesh_node": "", "exit_proxy_id": 0}
        if mode == "mesh":
            entry["exit_mesh_node"] = sanitize_exit_mesh_node(v.get("exit_mesh_node"))
            if not entry["exit_mesh_node"]:
                continue
        elif mode == "proxy":
            try:
                pid = int(v.get("exit_proxy_id") or 0)
            except Exception:
                pid = 0
            if pid <= 0:
                continue
            entry["exit_proxy_id"] = pid
        out[ks] = entry
    return out


def sanitize_user_node_exits(raw, conn):
    parsed = parse_user_node_exits(raw)
    if not parsed:
        return {}
    valid_sids = {str(r["id"]) for r in conn.execute("SELECT id FROM servers").fetchall()}
    valid_pids = {int(r["id"]) for r in conn.execute("SELECT id FROM custom_proxies WHERE enabled=1").fetchall()}
    clean = {}
    for ks, entry in parsed.items():
        if ks not in valid_sids:
            continue
        if entry["exit_mode"] == "proxy" and entry["exit_proxy_id"] not in valid_pids:
            continue
        clean[ks] = entry
    return clean


def build_proxy_uri_from_row(row):
    proto = (row["protocol"] or "socks5").strip().lower()
    if proto not in ("socks5", "http"):
        proto = "socks5"
    host = (row["host"] or "").strip().strip("[]")
    if not valid_host(host):
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    port = int(row["port"] or (1080 if proto == "socks5" else 8080))
    user = (row["username"] or "").strip()
    pw = db.decrypt_field("custom_proxies.password", row["password"]) or ""
    auth = ""
    if user:
        enc_u = urllib.parse.quote(user, safe="")
        enc_p = urllib.parse.quote(pw, safe="")
        auth = f"{enc_u}:{enc_p}@" if pw else f"{enc_u}@"
    return f"{proto}://{auth}{host_fmt}:{port}"


def build_mesh_ip_map(conn):
    ip_map = {}
    try:
        st = mesh_get_status(conn)
        for n in (st.get("nodes") or []):
            if n.get("rights") != "out" and n.get("name") and n.get("ip"):
                ip_map[str(n["name"]).strip()] = str(n["ip"]).strip()
    except Exception:
        pass
    return ip_map


def get_mesh_exit_nodes(conn):
    """Returns (canonical_names_by_lower_dict, fallback_used) for nodes with 'exit' right."""
    out = {}
    try:
        st = mesh_get_status(conn)
        nodes = st.get("nodes") or []
        if nodes:
            for n in nodes:
                rights = str(n.get("rights") or "").strip().lower()
                if rights == "out":
                    continue
                rset = {r.strip() for r in rights.split(",") if r.strip()}
                name = str(n.get("name") or "").strip()
                if name and "exit" in rset:
                    out[name.lower()] = name
            return out, False
    except Exception:
        pass
    for r in conn.execute("SELECT name FROM servers WHERE enabled=1").fetchall():
        nm = str(r["name"] or "").strip()
        if nm:
            out[nm.lower()] = nm
    return out, True


def validate_mesh_exit_target(conn, raw_spec):
    spec = sanitize_exit_mesh_node(raw_spec)
    if not spec:
        return False, "请指定有效的 Mesh 出口节点"
    if ">" in spec:
        parts = [p.strip() for p in spec.split(">")]
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return False, f"Mesh 出口格式无效: {spec}"
        by_name, target = parts[0], parts[1]
        if by_name.lower() == target.lower():
            return False, f"Mesh 中继与出口不能相同: {spec}"
    else:
        target = spec
    exit_nodes, _ = get_mesh_exit_nodes(conn)
    if target.lower() not in exit_nodes:
        return False, f"节点 {target} 没有 exit 出口权限或不存在（仅支持具备 exit 权限的节点）"
    return True, spec


def _pexit_slot(conn, proxy_id):
    """Stable (port_off, fwd_off, subnet_idx) for a proxy exit.

    Legacy formulas were pure modulo (proxy_id % 50 / % 800 / % 250), so
    ids 50/800/250 apart collided on port/fwd/subnet. Now seeded from the
    legacy values (existing deployments keep their addressing) and probed
    to the next free value on collision, persisted in pexit_proxy_slots."""
    pid = int(proxy_id or 0)
    seed = (pid % 50, pid % 800, pid % 250)
    if conn is None:
        return seed
    try:
        row = conn.execute("SELECT * FROM pexit_proxy_slots WHERE proxy_id=?", (pid,)).fetchone()
        if row:
            return int(row["port_off"]), int(row["fwd_off"]), int(row["subnet_idx"])
        taken = conn.execute("SELECT port_off, fwd_off, subnet_idx FROM pexit_proxy_slots").fetchall()
    except Exception:
        return seed  # table absent (minimal DB): legacy behaviour
    used_p = {int(r["port_off"]) for r in taken}
    used_f = {int(r["fwd_off"]) for r in taken}
    used_s = {int(r["subnet_idx"]) for r in taken}
    def probe(seed_v, used, mod):
        v = seed_v
        for _ in range(mod):
            if v not in used:
                return v
            v = (v + 1) % mod
        return seed_v  # space exhausted; caller scale is far below this
    slot = (probe(seed[0], used_p, 50), probe(seed[1], used_f, 800),
            probe(seed[2], used_s, 250 * 8))
    try:
        conn.execute(
            "INSERT OR IGNORE INTO pexit_proxy_slots(proxy_id, port_off, fwd_off, subnet_idx) VALUES(?,?,?,?)",
            (pid, slot[0], slot[1], slot[2]))
        row = conn.execute("SELECT * FROM pexit_proxy_slots WHERE proxy_id=?", (pid,)).fetchone()
        if row:
            return int(row["port_off"]), int(row["fwd_off"]), int(row["subnet_idx"])
    except Exception:
        pass
    return slot


def pexit_port_for_server(server_row, proxy_id, conn=None):
    keys = server_row.keys() if hasattr(server_row, "keys") else ()
    hop = (server_row["hop_range"] if "hop_range" in keys else "") or ""
    hr = parse_hop_range(hop)
    port_off, fwd_off, _ = _pexit_slot(conn, proxy_id)
    if hr and (hr[1] - hr[0] >= 100):
        return hr[1] - port_off
    return 16200 + fwd_off


def pexit_local_fwd_port(proxy_id, conn=None):
    return 19100 + _pexit_slot(conn, proxy_id)[1]


def pexit_tun_subnet_octet(proxy_id, conn=None):
    return 1 + (_pexit_slot(conn, proxy_id)[2] % 250)


def pexit_tun_addr(proxy_id, conn=None):
    idx = _pexit_slot(conn, proxy_id)[2]
    return f"10.{98 + idx // 250}.{1 + idx % 250}.1/24"


def pexit_user_ip(proxy_id, user_id, conn=None):
    """Unique host octet per (proxy, user); seeded from legacy modulo."""
    pid, uid = int(proxy_id or 0), int(user_id or 0)
    idx = _pexit_slot(conn, pid)[2]
    prefix = f"10.{98 + idx // 250}.{1 + idx % 250}"
    seed = 2 + (uid % 250)
    if conn is None:
        return f"{prefix}.{seed}"
    try:
        row = conn.execute(
            "SELECT host_octet FROM pexit_user_hosts WHERE proxy_id=? AND user_id=?",
            (pid, uid)).fetchone()
        if row:
            return f"{prefix}.{int(row['host_octet'])}"
        used = {int(r["host_octet"]) for r in conn.execute(
            "SELECT host_octet FROM pexit_user_hosts WHERE proxy_id=?", (pid,)).fetchall()}
    except Exception:
        return f"{prefix}.{seed}"
    host = seed
    for _ in range(253):
        if host not in used and 2 <= host <= 254:
            break
        host = 2 + (host - 1) % 253
    else:
        return "none"  # >253 users on one proxy exit: fail closed, no collision
    try:
        conn.execute(
            "INSERT OR IGNORE INTO pexit_user_hosts(proxy_id, user_id, host_octet) VALUES(?,?,?)",
            (pid, uid, host))
        row = conn.execute(
            "SELECT host_octet FROM pexit_user_hosts WHERE proxy_id=? AND user_id=?",
            (pid, uid)).fetchone()
        if row:
            host = int(row["host_octet"])
    except Exception:
        pass
    return f"{prefix}.{host}"


def resolve_effective_user_server_exit(conn, u_row, s_row, mesh_ip_map=None):
    """Returns (source, exit_mode, exit_mesh_node, exit_proxy_dict, exit_ip, exit_name).
    exit_ip is always the real public IPv4 (or proxy host), never a 10.x.x.x Mesh inside IP.
    """
    u_keys = u_row.keys() if hasattr(u_row, "keys") else ()
    node_exits = parse_user_node_exits(u_row["node_exits_json"] if "node_exits_json" in u_keys else "{}")
    sid_key = str(s_row["id"])
    override = node_exits.get(sid_key)

    source = "server"
    mode = "inherit"
    mesh_node = ""
    proxy_id = 0

    if override and override.get("exit_mode") != "inherit":
        source = "user"
        mode = override["exit_mode"]
        mesh_node = override.get("exit_mesh_node") or ""
        proxy_id = int(override.get("exit_proxy_id") or 0)
    else:
        g_mode = normalize_user_exit_mode(u_row["exit_mode"] if "exit_mode" in u_keys else "inherit")
        if g_mode != "inherit":
            source = "user"
            mode = g_mode
            mesh_node = sanitize_exit_mesh_node(u_row["exit_mesh_node"] if "exit_mesh_node" in u_keys else "")
            proxy_id = int((u_row["exit_proxy_id"] if "exit_proxy_id" in u_keys else 0) or 0)

    exit_proxy = None
    if source == "user":
        if mode == "proxy" and proxy_id > 0:
            row = conn.execute("SELECT * FROM custom_proxies WHERE id=? AND enabled=1", (proxy_id,)).fetchone()
            if row:
                exit_proxy = {
                    "id": int(row["id"]),
                    "name": row["name"],
                    "protocol": (row["protocol"] or "socks5").strip().lower(),
                    "host": (row["host"] or "").strip(),
                    "port": int(row["port"] or 0),
                    "username": row["username"] or "",
                    "password": db.decrypt_field("custom_proxies.password", row["password"]) or "",
                    "uri": build_proxy_uri_from_row(row),
                }
            else:
                mode = "direct"
        elif mode == "mesh" and not mesh_node:
            mode = "direct"
    else:
        mode, mesh_node, proxy_id, exit_proxy = resolve_server_exit_cfg(conn, s_row)

    exit_ip = ""
    exit_name = ""
    if mode == "mesh" and mesh_node:
        target = mesh_node.split(">")[-1].strip()
        exit_name = target
        srow = conn.execute("SELECT ipv4 FROM servers WHERE lower(name)=?", (target.lower(),)).fetchone()
        if srow and srow["ipv4"]:
            exit_ip = str(srow["ipv4"]).strip()
    elif mode == "proxy" and exit_proxy:
        exit_ip = (exit_proxy.get("host") or "").strip()
        exit_name = (exit_proxy.get("name") or exit_ip).strip()
    return source, mode, mesh_node, exit_proxy, exit_ip, exit_name


def sanitize_exit_mesh_node(val):
    s = str(val or "").strip()
    if s.lower().endswith(".internal"):
        s = s[:-9]
    return re.sub(r"[^A-Za-z0-9._>-]", "", s)[:120]


def resolve_server_exit_cfg(conn, srv):
    keys = srv.keys() if hasattr(srv, "keys") else ()
    exit_mode = normalize_exit_mode(srv["exit_mode"] if "exit_mode" in keys else "direct")
    exit_mesh = sanitize_exit_mesh_node(srv["exit_mesh_node"] if "exit_mesh_node" in keys else "")
    exit_pid = int((srv["exit_proxy_id"] if "exit_proxy_id" in keys else 0) or 0)
    exit_proxy = None
    if exit_mode == "proxy" and exit_pid > 0:
        row = conn.execute("SELECT * FROM custom_proxies WHERE id=? AND enabled=1", (exit_pid,)).fetchone()
        if row:
            exit_proxy = {
                "id": int(row["id"]),
                "name": row["name"],
                "protocol": (row["protocol"] or "socks5").strip().lower(),
                "host": (row["host"] or "").strip(),
                "port": int(row["port"] or 0),
                "username": row["username"] or "",
                "password": db.decrypt_field("custom_proxies.password", row["password"]) or "",
            }
        else:
            exit_mode = "direct"
    elif exit_mode == "mesh" and not exit_mesh:
        exit_mode = "direct"
    return exit_mode, exit_mesh, exit_pid, exit_proxy


def enqueue_server_config_update(conn, srv):
    keys = srv.keys() if hasattr(srv, "keys") else ()
    exit_mode, exit_mesh, exit_pid, exit_proxy = resolve_server_exit_cfg(conn, srv)
    pl = {
        "port": int(srv["port"] or 15300),
        "hop_range": srv["hop_range"] or "",
        "obfs_prefix": srv["obfs_prefix"] or "tls",
        "look_mode": (srv["look_mode"] if "look_mode" in keys else "") or "",
        "look_name": (srv["look_name"] if "look_name" in keys else "") or "",
        "tun_addr": srv["tun_addr"] or "10.9.0.1/24",
        "interface": srv["interface"] or "eth0",
        "outbound_policy": normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in keys else "auto"),
        "exit_mode": exit_mode,
        "exit_mesh_node": exit_mesh,
        "exit_proxy_id": exit_pid,
        "exit_proxy": exit_proxy,
    }
    conn.execute(
        "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
        (srv["id"], "update_config", json.dumps(pl, ensure_ascii=False), db.now_iso()),
    )


def user_allows_mesh(u_row):
    if u_row is None:
        return False
    keys = u_row.keys() if hasattr(u_row, "keys") else ()
    raw_m = u_row["allow_mesh"] if "allow_mesh" in keys else None
    if raw_m is None:
        uname = (u_row["username"] if "username" in keys else "") or ""
        return uname.strip().lower() == "admin"
    try:
        return int(raw_m or 0) != 0
    except Exception:
        return False


def is_mesh_release_file(rel_path):
    low = (rel_path or "").replace("\\", "/").strip().lower()
    base = os.path.basename(low)
    return (
        low.startswith("tsubasa-mesh/")
        or "/tsubasa-mesh/" in low
        or "start-mesh" in base
        or base == "mesh.toml"
    )


def render_client_file_bytes(rel_path, raw_bytes, allow_mesh):
    if allow_mesh or (rel_path or "").strip().lower() != "manager.ps1":
        return raw_bytes
    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    stripped = MESH_COMPANION_BLOCK_RE.sub("", text)
    return (b"\xef\xbb\xbf" if has_bom else b"") + stripped.encode("utf-8")


def version_tuple(v):
    if not v:
        return None
    m = re.match(r"^[vV]?(\d+)\.(\d+)", str(v).strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def parse_hop_range(hop_range):
    s = (hop_range or "").strip()
    m = re.match(r"^(\d+)\s*-\s*(\d+)$", s)
    if not m:
        return None
    a, b = int(m.group(1)), int(m.group(2))
    return (min(a, b), max(a, b))


def suggest_stage_port(port, hop_range=""):
    p = int(port or 15300)
    cand = p + 100
    hr = parse_hop_range(hop_range)
    if hr and hr[0] <= cand <= hr[1]:
        cand = hr[1] + 101
    if cand > 64999:
        cand = max(1024, (hr[0] - 101) if hr and hr[0] > 1200 else p - 100)
    return int(cand)


def client_matches_stage(s_row, upg, client_gen=0, client_ver=""):
    if not upg or upg.get("stage_status") != "active":
        return False
    stage_gen = int(upg.get("stage_generation") or 0)
    main_gen = int(s_row["generation"] or 0)
    stage_ver = (upg.get("stage_version") or "").strip()
    c_ver = (client_ver or "").strip()
    c_gen = int(client_gen or 0) or db.parse_generation(c_ver)

    if stage_gen and main_gen and stage_gen != main_gen:
        return bool(c_gen and c_gen == stage_gen)
    if stage_ver and c_ver:
        sv = version_tuple(stage_ver)
        cv = version_tuple(c_ver)
        if sv and cv:
            return cv >= sv
        return c_ver == stage_ver
    return False


def get_eligible_users_for_server(conn, s_row):
    roll_all_user_cycles(conn)
    users = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    return [u for u in users if user_is_active(u) and user_can_use_server(u, s_row)]


def record_user_migration(conn, srv_row, upg, u_row, via, client_ver="", stage_bytes=None, stage_sessions=None, ip=""):
    mig = upg.setdefault("migrated_users", {})
    uname = u_row["username"]
    now = db.now_iso()
    entry = mig.get(uname)
    is_new = entry is None
    if is_new:
        entry = {
            "user_id": u_row["id"],
            "switched_at": now,
            "last_stage_seen": now,
            "via": via,
            "client_version": client_ver or u_row["last_client_version"] or upg.get("stage_version") or "",
            "stage_bytes": int(stage_bytes or 0),
            "stage_sessions": int(stage_sessions or 0),
        }
        mig[uname] = entry
        db.log_audit(
            conn,
            "system",
            "user_migrated_stage",
            f"{srv_row['name']}:{uname}",
            f"via={via} ver={entry['client_version']} port={upg.get('stage_port')}",
            ip,
        )
    else:
        if via == "stage_port":
            entry["via"] = "stage_port"
            entry["last_stage_seen"] = now
        if client_ver:
            entry["client_version"] = client_ver
        elif not entry.get("client_version") and u_row["last_client_version"]:
            entry["client_version"] = u_row["last_client_version"]
        if stage_bytes is not None:
            entry["stage_bytes"] = max(int(entry.get("stage_bytes") or 0), int(stage_bytes))
        if stage_sessions is not None:
            entry["stage_sessions"] = int(stage_sessions)
    return is_new


def get_allowed_server_ids(u_row):
    try:
        arr = json.loads(u_row["allowed_server_ids"] or "[]")
        if not isinstance(arr, list):
            return [-1]
        return [int(x) for x in arr]
    except Exception:
        return [-1]  # corrupt allowlist: no servers, not all servers


def get_disabled_endpoints(u_row):
    try:
        arr = json.loads(u_row["disabled_endpoints"] or "[]")
        if not isinstance(arr, list):
            return {"*"}
        return {str(x).strip().lower() for x in arr if str(x).strip()}
    except Exception:
        return {"*"}  # corrupt: all endpoints disabled, not all enabled


def get_bound_devices(u_row):
    try:
        raw = u_row["bound_devices"] if "bound_devices" in u_row.keys() else "[]"
        arr = json.loads(raw or "[]")
        return arr if isinstance(arr, list) else []
    except Exception:
        return []


def bound_devices_corrupt(u_row):
    try:
        raw = u_row["bound_devices"] if "bound_devices" in u_row.keys() else "[]"
        if not raw:
            return False
        return not isinstance(json.loads(raw), list)
    except Exception:
        return True


def parse_iso_dt(val):
    if not val:
        return None
    try:
        ts = dt.datetime.fromisoformat(str(val))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone(dt.timedelta(hours=8)))
        return ts
    except Exception:
        return None


def has_active_prev_password(u_row):
    keys = u_row.keys() if hasattr(u_row, "keys") else ()
    prev_pw = (u_row["prev_password"] if "prev_password" in keys else "") or ""
    if not prev_pw or prev_pw == u_row["password"]:
        return False
    until_s = (u_row["prev_password_until"] if "prev_password_until" in keys else "") or ""
    if not until_s:
        return False  # no deadline recorded: grace must not be permanent
    until_dt = parse_iso_dt(until_s)
    if until_dt is None:
        return False
    return db.now_dt() < until_dt


def rotate_user_password(conn, u_row, grace_hours=6, actor="system", reason="", ip=""):
    new_pw = secrets.token_urlsafe(18)
    now = db.now_dt()
    now_s = now.isoformat(timespec="seconds")
    if grace_hours and int(grace_hours) > 0:
        prev_pw = u_row["password"]
        prev_until = (now + dt.timedelta(hours=int(grace_hours))).isoformat(timespec="seconds")
    else:
        prev_pw = ""
        prev_until = ""
    conn.execute(
        "UPDATE users SET password=?, prev_password=?, prev_password_until=?, pw_rotated_at=? WHERE id=?",
        (db.encrypt_field("users.password", new_pw), prev_pw, prev_until, now_s, u_row["id"]),
    )
    db.log_audit(
        conn,
        actor,
        "rotate_password",
        u_row["username"],
        f"reason={reason or 'manual'} grace={int(grace_hours or 0)}h",
        ip,
    )
    return new_pw


def is_public_ipv4(ip_str):
    s = (ip_str or "").strip()
    if not s:
        return ""
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    try:
        addr = ipaddress.IPv4Address(s)
    except Exception:
        return ""
    if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return ""
    if addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return ""
    return str(addr)


def get_known_server_ips(conn):
    ips = set()
    try:
        for r in conn.execute("SELECT ipv4, ipv6 FROM servers").fetchall():
            v4 = (r["ipv4"] or "").strip()
            v6 = (r["ipv6"] or "").strip().strip("[]").lower()
            if v4:
                ips.add(v4)
            if v6:
                ips.add(v6)
    except Exception:
        pass
    return ips


def resolve_real_ipv4(conn, req_ip, header_ipv4=""):
    srv_ips = get_known_server_ips(conn)
    h = is_public_ipv4(header_ipv4)
    if h and h not in srv_ips:
        return h
    r = is_public_ipv4(req_ip)
    if r and r not in srv_ips:
        return r
    return ""


def lookup_ipv4_region(conn, ip_str):
    ip = is_public_ipv4(ip_str)
    if not ip:
        return ""
    try:
        cache_raw = db._get_setting(conn, "ip_geo_cache", "{}")
        geo_cache = json.loads(cache_raw or "{}")
        if not isinstance(geo_cache, dict):
            geo_cache = {}
    except Exception:
        geo_cache = {}

    now_ts = int(time.time())
    ent = geo_cache.get(ip)
    if isinstance(ent, dict) and ent.get("region") and (now_ts - int(ent.get("ts") or 0)) < 14 * 86400:
        return str(ent["region"])
    if isinstance(ent, dict) and not ent.get("region") and (now_ts - int(ent.get("ts") or 0)) < 3600:
        return ""  # negative cache: spoofed header IPs must not re-trigger lookups
    if not rate_limit_hit("ip-geo:miss", 120, 60):
        return ""

    region = ""
    # Primary: pconline (accurate China province/city + ISP)
    try:
        req = urllib.request.Request(
            f"https://whois.pconline.com.cn/ipJson.jsp?ip={urllib.parse.quote(ip)}&json=true",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        with _db_lock_released(), safe_urlopen(req, timeout=2.5) as resp:
            raw_b = read_capped(resp, 65536)
        txt = raw_b.decode("gb18030", errors="ignore").strip()
        j = json.loads(txt)
        pro = (j.get("pro") or "").strip()
        city = (j.get("city") or "").strip()
        addr = (j.get("addr") or "").strip()
        isp = addr.split()[-1].strip() if len(addr.split()) >= 2 else ""
        parts = []
        if pro:
            parts.append(pro)
        if city and city != pro:
            parts.append(city)
        loc = " ".join(parts).strip()
        if loc:
            region = f"{loc} · {isp}" if isp and isp not in loc else loc
    except Exception:
        pass

    # Fallback: ipwho.is over HTTPS (ip-api free tier is http-only)
    if not region:
        try:
            req = urllib.request.Request(
                f"https://ipwho.is/{urllib.parse.quote(ip)}?lang=zh-CN",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            with _db_lock_released(), safe_urlopen(req, timeout=2.5) as resp:
                j = json.loads(read_capped(resp, 65536).decode("utf-8", errors="ignore"))
            if j.get("success"):
                country = (j.get("country") or "").strip()
                prov = (j.get("region") or "").strip()
                city = (j.get("city") or "").strip()
                parts = []
                if country and country not in ("中国", "China"):
                    parts.append(country)
                if prov and prov not in parts:
                    parts.append(prov)
                if city and city not in parts:
                    parts.append(city)
                region = " ".join(parts).strip()
        except Exception:
            pass

    if True:  # cache misses too (negative cache, see above)
        geo_cache[ip] = {"region": region, "ts": now_ts}
        if len(geo_cache) > 500:
            oldest = sorted(geo_cache.items(), key=lambda kv: int((kv[1] or {}).get("ts") or 0))
            for k, _ in oldest[:len(geo_cache) - 500]:
                geo_cache.pop(k, None)
        try:
            db._set_setting(conn, "ip_geo_cache", json.dumps(geo_cache, ensure_ascii=False))
        except Exception:
            pass
    return region


def _extract_host_only(addr_str):
    s = (addr_str or "").strip()
    if not s:
        return ""
    if s.startswith("["):
        idx = s.find("]")
        return s[1:idx].strip().lower() if idx > 1 else s.strip("[]").lower()
    if s.count(":") == 1:
        return s.rsplit(":", 1)[0].strip().lower()
    return s.lower()


def resolve_active_inbound_server(conn, active_node="", active_family="", active_addr=""):
    an = (active_node or "").strip()[:80]
    af = (active_family or "").strip().lower()
    aa = (active_addr or "").strip()[:120]
    if not an and not aa:
        return 0, "", ""
    if af not in ("ipv4", "ipv6"):
        if aa.startswith("[") or aa.count(":") >= 2:
            af = "ipv6"
        elif aa:
            af = "ipv4"
        elif an.lower().endswith("-v6"):
            af = "ipv6"
        else:
            af = ""
    host = _extract_host_only(aa)
    srvs = conn.execute("SELECT id, name, ipv4, ipv6 FROM servers").fetchall()
    if host:
        for s in srvs:
            v4 = (s["ipv4"] or "").strip().lower()
            v6 = (s["ipv6"] or "").strip().strip("[]").lower()
            if v4 and host == v4:
                return int(s["id"]), s["name"], "ipv4"
            if v6 and host == v6:
                return int(s["id"]), s["name"], "ipv6"
    an_lo = an.lower()
    for s in srvs:
        sn_lo = (s["name"] or "").strip().lower()
        if not sn_lo:
            continue
        if an_lo == sn_lo:
            return int(s["id"]), s["name"], (af or "ipv4")
        if an_lo == f"{sn_lo}-v6":
            return int(s["id"]), s["name"], "ipv6"
    return 0, an, af


def infer_user_server_family(u_row, s_row, bound_devices=None):
    sid = int(s_row["id"])
    sname_lo = (s_row["name"] or "").strip().lower()
    cutoff = (db.now_dt() - dt.timedelta(hours=24)).isoformat(timespec="seconds")
    fams = set()
    for d in (bound_devices or []):
        if not isinstance(d, dict):
            continue
        d_seen = str(d.get("active_reported_at") or d.get("last_seen") or "")
        if d_seen and d_seen < cutoff:
            continue
        d_sid = int(d.get("active_server_id") or 0)
        d_sname = str(d.get("active_server_name") or "").strip().lower()
        d_fam = str(d.get("active_family") or "").strip().lower()
        if d_fam in ("ipv4", "ipv6") and (d_sid == sid or (d_sname and d_sname == sname_lo)):
            fams.add(d_fam)
    if fams:
        if "ipv4" in fams and "ipv6" in fams:
            return "v4+v6", "reported"
        if "ipv6" in fams:
            return "ipv6", "reported"
        return "ipv4", "reported"

    s_keys = s_row.keys() if hasattr(s_row, "keys") else ()
    u_keys = u_row.keys() if hasattr(u_row, "keys") else ()
    en_v4 = bool((s_row["ipv4"] or "").strip()) and bool(int(s_row["enable_ipv4"] if "enable_ipv4" in s_keys and s_row["enable_ipv4"] is not None else 1))
    en_v6 = bool((s_row["ipv6"] or "").strip()) and bool(int(s_row["enable_ipv6"] if "enable_ipv6" in s_keys and s_row["enable_ipv6"] is not None else 1))
    ip_mode = ((u_row["ip_mode"] if "ip_mode" in u_keys else "both") or "both").lower()
    if ip_mode == "ipv4":
        en_v6 = False
    elif ip_mode == "ipv6":
        en_v4 = False
    dis = get_disabled_endpoints(u_row) if "disabled_endpoints" in u_keys else set()
    if "*" in dis or f"{sid}:ipv4" in dis:
        en_v4 = False
    if "*" in dis or f"{sid}:ipv6" in dis:
        en_v6 = False
    if en_v4 and not en_v6:
        return "ipv4", "inferred"
    if en_v6 and not en_v4:
        return "ipv6", "inferred"
    if en_v4 and en_v6:
        return "v4/v6", "dual"
    return "", ""


def check_and_bind_device(conn, u_row, device_id, host, ip, real_ipv4="", manager_ver="", client_ver="", active_node="", active_family="", active_addr="", update_status="", update_at=""):
    # Serialize bind decisions: re-read the user row inside BEGIN IMMEDIATE so
    # concurrent subscription fetches cannot both pass the max_devices check
    # on a stale bound_devices snapshot (previously no lock/txn at all here).
    # IP-region lookup (network) happens before taking the write lock.
    eff_ip = resolve_real_ipv4(conn, ip, real_ipv4)
    eff_region = lookup_ipv4_region(conn, eff_ip) if eff_ip else ""
    own_txn = not conn.in_transaction
    if own_txn:
        conn.execute("BEGIN IMMEDIATE")
    try:
        fresh = conn.execute("SELECT * FROM users WHERE id=?", (u_row["id"],)).fetchone()
        result = _check_and_bind_device_locked(
            conn, fresh or u_row, device_id, host, ip, real_ipv4=real_ipv4,
            manager_ver=manager_ver, client_ver=client_ver, active_node=active_node,
            active_family=active_family, active_addr=active_addr,
            update_status=update_status, update_at=update_at,
            _eff_ip=eff_ip, _eff_region=eff_region,
        )
        if own_txn:
            conn.execute("COMMIT")
        return result
    except Exception:
        if own_txn and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _check_and_bind_device_locked(conn, u_row, device_id, host, ip, real_ipv4="", manager_ver="", client_ver="", active_node="", active_family="", active_addr="", update_status="", update_at="", _eff_ip=None, _eff_region=None):
    keys = u_row.keys() if hasattr(u_row, "keys") else ()
    max_dev = int((u_row["max_devices"] if "max_devices" in keys else 0) or 0)
    dev_id = (device_id or "").strip()[:80]
    host_s = (host or "").strip()[:80]
    mgr_s = (manager_ver or "").strip()[:32]
    cli_s = (client_ver or "").strip()[:32]
    # Client update health (manager >=2.18 X-Update-Status header):
    # ok:* / error:* / rollback:* plus its local timestamp.
    upd_s = "".join(ch for ch in (update_status or "") if 32 <= ord(ch) < 127).strip()[:200]
    upd_at_s = "".join(ch for ch in (update_at or "") if 32 <= ord(ch) < 127).strip()[:40]
    act_sid, act_sname, act_fam = resolve_active_inbound_server(conn, active_node, active_family, active_addr)
    act_node_s = (active_node or act_sname or "").strip()[:80]
    act_addr_s = (active_addr or "").strip()[:120]
    now_s = db.now_iso()
    devices = get_bound_devices(u_row)
    if max_dev != 0 and bound_devices_corrupt(u_row):
        return "device_limit_exceeded", "该账号设备绑定数据异常，已暂停新设备接入，请联系管理员处理"
    eff_ip = resolve_real_ipv4(conn, ip, real_ipv4) if _eff_ip is None else _eff_ip
    eff_region = (lookup_ipv4_region(conn, eff_ip) if eff_ip else "") if _eff_region is None else _eff_region

    if dev_id:
        for d in devices:
            if d.get("id") == dev_id:
                if host_s:
                    d["host"] = host_s
                if mgr_s:
                    d["manager_version"] = mgr_s
                if cli_s:
                    d["client_version"] = cli_s
                if upd_s:
                    d["update_status"] = upd_s
                    d["update_status_at"] = upd_at_s
                if act_sname or act_fam:
                    d["active_server_id"] = act_sid
                    d["active_server_name"] = act_sname
                    d["active_node"] = act_node_s
                    d["active_family"] = act_fam
                    d["active_addr"] = act_addr_s
                    d["active_reported_at"] = now_s
                if eff_ip:
                    d["ip"] = eff_ip
                    if eff_region:
                        d["ip_region"] = eff_region
                else:
                    existing_clean = resolve_real_ipv4(conn, d.get("ip") or "", "")
                    if not existing_clean:
                        d["ip"] = ""
                        d["ip_region"] = ""
                d["last_seen"] = now_s
                d["synced_at"] = now_s
                conn.execute("UPDATE users SET bound_devices=? WHERE id=?", (json.dumps(devices, ensure_ascii=False), u_row["id"]))
                return "ok", ""

    if max_dev == 0:
        if dev_id:
            devices.append({
                "id": dev_id,
                "host": host_s,
                "ip": eff_ip,
                "ip_region": eff_region,
                "manager_version": mgr_s,
                "client_version": cli_s,
                "update_status": upd_s,
                "update_status_at": upd_at_s,
                "active_server_id": act_sid,
                "active_server_name": act_sname,
                "active_node": act_node_s,
                "active_family": act_fam,
                "active_addr": act_addr_s,
                "active_reported_at": now_s if (act_sname or act_fam) else "",
                "bound_at": now_s,
                "last_seen": now_s,
                "synced_at": now_s,
            })
            if len(devices) > 10:
                devices = devices[-10:]
            conn.execute("UPDATE users SET bound_devices=? WHERE id=?", (json.dumps(devices, ensure_ascii=False), u_row["id"]))
        return "ok", ""

    if not dev_id or not re.match(r"^[A-Za-z0-9._-]{8,80}$", dev_id):
        return "upgrade_required", "请先升级管理脚本后重试（该账号已开启设备绑定校验）"
    if not rate_limit_hit(f"device-bind:user:{u_row['id']}", 20, 86400):
        return "device_limit_exceeded", "新设备绑定过于频繁，请稍后再试或联系管理员"

    if len(devices) < max_dev:
        devices.append({
            "id": dev_id,
            "host": host_s,
            "ip": eff_ip,
            "ip_region": eff_region,
            "manager_version": mgr_s,
            "client_version": cli_s,
            "update_status": upd_s,
            "update_status_at": upd_at_s,
            "active_server_id": act_sid,
            "active_server_name": act_sname,
            "active_node": act_node_s,
            "active_family": act_fam,
            "active_addr": act_addr_s,
            "active_reported_at": now_s if (act_sname or act_fam) else "",
            "bound_at": now_s,
            "last_seen": now_s,
            "synced_at": now_s,
        })
        conn.execute("UPDATE users SET bound_devices=? WHERE id=?", (json.dumps(devices, ensure_ascii=False), u_row["id"]))
        db.log_audit(conn, "system", "device_bound", u_row["username"], f"device={dev_id[:16]} host={host_s} ({len(devices)}/{max_dev})", eff_ip or ip)
        return "ok", ""

    db.log_audit(conn, "system", "device_rejected", u_row["username"], f"device={dev_id[:16]} host={host_s} limit={max_dev}", eff_ip or ip)
    return "device_limit_exceeded", f"该账号已绑定 {len(devices)}/{max_dev} 台设备，禁止在其他设备使用，请联系管理员解绑"


def user_can_use_server(u_row, s_row):
    if not s_row["enabled"] or s_row["quota_locked"]:
        return False
    allowed = get_allowed_server_ids(u_row)
    if allowed and s_row["id"] not in allowed:
        return False
    return True


def server_is_online(s_row):
    if not s_row["last_seen"]:
        return False
    try:
        ts = dt.datetime.fromisoformat(s_row["last_seen"])
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone(dt.timedelta(hours=8)))
        return (db.now_dt() - ts).total_seconds() < 180
    except Exception:
        return False



def user_device_pool_info(conn, user_id):
    """Return (base_octet, pool_cidr) for a user's /27 device IP pool.

    Assignment is persisted in user_tun_pools (seeded from the legacy
    index order on first sight) so deleting a user no longer shifts every
    later user's pool into collisions with live device IPs. Only 7 pools
    fit in 10.9.0.0/24; further users get (None, None) and fall back to
    globally-unique single device IPs (see _get_or_alloc...)."""
    try:
        row = conn.execute("SELECT base_octet FROM user_tun_pools WHERE user_id=?",
                           (user_id,)).fetchone()
        if row:
            base = int(row["base_octet"])
            return base, f"10.9.0.{base}/27"
        ids = [r["id"] for r in conn.execute("SELECT id FROM users ORDER BY id ASC").fetchall()]
        if user_id not in ids:
            return None, None
        taken = {int(r["base_octet"]) for r in
                 conn.execute("SELECT base_octet FROM user_tun_pools").fetchall()}
        # Seed preference: legacy index pool if free, else lowest free pool.
        pref = (ids.index(user_id) + 1) * 32
        candidates = [pref] + [b for b in range(32, 256, 32) if b != pref]
        for base in candidates:
            if base > 224 or base in taken:
                continue
            conn.execute("INSERT OR IGNORE INTO user_tun_pools(user_id, base_octet) VALUES(?,?)",
                         (user_id, base))
            row = conn.execute("SELECT base_octet FROM user_tun_pools WHERE user_id=?",
                               (user_id,)).fetchone()
            if row:
                base = int(row["base_octet"])
                return base, f"10.9.0.{base}/27"
        return None, None
    except Exception:
        return None, None  # table absent (minimal DB)


def get_or_alloc_device_tun_ip(conn, u_row, device_id, host=""):
    """Return a persistent unique 10.9.0.X IP for (user_id, device_id), or fallback to u_row['tun_ip']."""
    dev = (device_id or "").strip()[:120]
    fallback = (u_row["tun_ip"] or "").strip()
    if not dev:
        return fallback
    own_txn = not conn.in_transaction
    if own_txn:
        conn.execute("BEGIN IMMEDIATE")
    try:
        result = _get_or_alloc_device_tun_ip_locked(conn, u_row, dev, host, fallback)
    except Exception:
        if own_txn and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    if own_txn and conn.in_transaction:
        conn.execute("COMMIT")
    return result


def _get_or_alloc_device_tun_ip_locked(conn, u_row, dev, host, fallback):
    row = conn.execute(
        "SELECT id, tun_ip FROM user_device_ips WHERE user_id=? AND device_id=?",
        (u_row["id"], dev),
    ).fetchone()
    now_ts = db.now_iso()
    if row:
        conn.execute(
            "UPDATE user_device_ips SET host=CASE WHEN ?!='' THEN ? ELSE host END, last_seen=? WHERE id=?",
            (host, host, now_ts, row["id"]),
        )
        return row["tun_ip"]
    # Global uniqueness: never hand out an IP another user/device holds,
    # nor any user's primary tun_ip, nor the gateway.
    used = {r["tun_ip"] for r in conn.execute("SELECT tun_ip FROM user_device_ips").fetchall()}
    for r in conn.execute("SELECT tun_ip FROM users").fetchall():
        tip = (r["tun_ip"] or "").strip().split("/")[0]
        if tip and tip != "none":
            used.add(tip)
    used.add("10.9.0.1")
    base_octet, _ = user_device_pool_info(conn, u_row["id"])
    chosen = None
    if base_octet is not None:
        for off in range(1, 31):
            cand = f"10.9.0.{base_octet + off}"
            if cand not in used:
                chosen = cand
                break
    if not chosen:
        # No pool (8th+ user) or pool full: single globally-unique IP
        # outside every assigned pool range; peers.toml lists it as /32.
        try:
            pool_bases = [int(r["base_octet"]) for r in
                          conn.execute("SELECT base_octet FROM user_tun_pools").fetchall()]
        except Exception:
            pool_bases = []
        for host_octet in range(2, 255):
            if any(b <= host_octet <= b + 31 for b in pool_bases):
                continue
            cand = f"10.9.0.{host_octet}"
            if cand not in used:
                chosen = cand
                break
    if not chosen:
        return fallback
    conn.execute(
        "INSERT INTO user_device_ips (user_id, device_id, host, tun_ip, last_seen) VALUES (?, ?, ?, ?, ?)",
        (u_row["id"], dev, (host or "")[:80], chosen, now_ts),
    )
    return chosen


def build_user_proxy_exits_for_server(conn, server_row):
    """Builds per-proxy sidecar configs for users whose effective exit is a user-level custom proxy
    different from server_row's own exit proxy."""
    srv_mode, _, srv_pid, _ = resolve_server_exit_cfg(conn, server_row)
    users = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    groups = {}
    for u in users:
        if not user_is_active(u) or not user_can_use_server(u, server_row):
            continue
        ex_src, ex_mode, _, ex_proxy, _, _ = resolve_effective_user_server_exit(conn, u, server_row)
        if ex_src == "user" and ex_mode == "proxy" and ex_proxy:
            pid = int(ex_proxy["id"])
            if srv_mode == "proxy" and pid == srv_pid:
                continue
            groups.setdefault(pid, {"proxy": ex_proxy, "users": []})["users"].append(u)

    result = []
    for pid in sorted(groups.keys()):
        g = groups[pid]
        lines = []
        for u in g["users"]:
            uname = re.sub(r"[^a-zA-Z0-9._-]", "_", u["username"])
            pw_esc = toml_escape(db.decrypt_field("users.password", u["password"]))
            uip = pexit_user_ip(pid, u["id"], conn)
            lines.append(f"[{uname}]")
            lines.append(f'password = "{pw_esc}"')
            lines.append(f'ips = ["{uip}/32"]')
            lines.append("")
            if has_active_prev_password(u):
                prev_esc = toml_escape(db.decrypt_field("users.password", u["prev_password"]))
                lines.append(f"[{uname}__prev]")
                lines.append(f'password = "{prev_esc}"')
                lines.append('ips = "none"')
                lines.append("")
        ptxt = "\n".join(lines).rstrip() + "\n"
        result.append({
            "proxy_id": pid,
            "port": pexit_port_for_server(server_row, pid, conn),
            "local_fwd_port": pexit_local_fwd_port(pid, conn),
            "tun_iface": f"tsubp{pid}",
            "tun_addr": pexit_tun_addr(pid, conn),
            "peers_toml": ptxt,
            "peers_hash": sha256_bytes(ptxt.encode("utf-8")),
            "proxy": g["proxy"],
        })
    return result


def build_peers_toml_for_server(conn, server_row):
    users = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    enabled_servers = conn.execute("SELECT * FROM servers WHERE enabled=1").fetchall()
    srv_name_lc = (server_row["name"] or "").strip().lower()
    srv_mode, _, srv_pid, _ = resolve_server_exit_cfg(conn, server_row)
    lines = []
    count = 0
    seen_unames = set()

    def append_ips_peer(uname, pw_esc, u, u_prev_esc=None):
        tip = valid_tun_ip(u["tun_ip"] or "none") or "none"
        if tip != "none":
            tip = f"{tip}/32"
        _, pool_cidr = user_device_pool_info(conn, u["id"])
        lines.append(f"[{uname}]")
        lines.append(f'password = "{pw_esc}"')
        ip_list = []
        if tip != "none":
            ip_list.append(tip)
        if pool_cidr:
            ip_list.append(pool_cidr)
        else:
            # Pool-less user: whitelist each allocated device IP as /32.
            try:
                for r in conn.execute(
                        "SELECT tun_ip FROM user_device_ips WHERE user_id=? ORDER BY id ASC LIMIT 30",
                        (u["id"],)).fetchall():
                    dv = valid_tun_ip(r["tun_ip"] or "")
                    if dv and dv != "none":
                        ip_list.append(f"{dv}/32")
            except Exception:
                pass
        if len(ip_list) > 1:
            lines.append("ips = [" + ", ".join(f'"{x}"' for x in ip_list) + "]")
        elif ip_list:
            lines.append(f'ips = "{ip_list[0]}"')
        else:
            lines.append('ips = "none"')
        lines.append("")
        if u_prev_esc is not None:
            lines.append(f"[{uname}__prev]")
            lines.append(f'password = "{u_prev_esc}"')
            lines.append('ips = "none"')
            lines.append("")

    for u in users:
        if not user_is_active(u):
            continue
        uname = re.sub(r"[^a-zA-Z0-9._-]", "_", u["username"])
        if uname in seen_unames or uname.endswith("__prev"):
            continue  # sanitized collision: fail closed, no duplicate section
        seen_unames.add(uname)
        pw_esc = toml_escape(db.decrypt_field("users.password", u["password"]))
        prev_esc = toml_escape(db.decrypt_field("users.password", u["prev_password"])) if has_active_prev_password(u) else None

        if user_can_use_server(u, server_row):
            ex_src, ex_mode, ex_mesh, ex_proxy, _, _ = resolve_effective_user_server_exit(conn, u, server_row)
            # Users assigned a per-user custom proxy exit connect to that proxy's sidecar port only.
            if ex_src == "user" and ex_mode == "proxy" and ex_proxy and (srv_mode != "proxy" or int(ex_proxy["id"]) != srv_pid):
                continue
            # Mesh exits (server-level inherit OR user-level override) are enforced per-user via native `to =`.
            if ex_mode == "mesh" and ex_mesh:
                target = ex_mesh.split(">")[-1].strip()
                if target.lower() != srv_name_lc:
                    to_esc = toml_escape(sanitize_exit_mesh_node(ex_mesh))
                    lines.append(f"[{uname}]")
                    lines.append(f'password = "{pw_esc}"')
                    lines.append(f'to = "{to_esc}"')
                    lines.append("")
                    if prev_esc is not None:
                        lines.append(f"[{uname}__prev]")
                        lines.append(f'password = "{prev_esc}"')
                        lines.append(f'to = "{to_esc}"')
                        lines.append("")
                    count += 1
                    continue
            append_ips_peer(uname, pw_esc, u, prev_esc)
            count += 1
        else:
            # Allow exit server to terminate sealed packets handed on from another authorized entry server.
            is_exit_target = False
            for s_entry in enabled_servers:
                if int(s_entry["id"]) == int(server_row["id"]):
                    continue
                if not user_can_use_server(u, s_entry):
                    continue
                _, e_mode, e_mesh, _, _, _ = resolve_effective_user_server_exit(conn, u, s_entry)
                if e_mode == "mesh" and e_mesh:
                    if e_mesh.split(">")[-1].strip().lower() == srv_name_lc:
                        is_exit_target = True
                        break
            if is_exit_target:
                append_ips_peer(uname, pw_esc, u, prev_esc)
                count += 1

    if count == 0:
        # tsubasa-tun rejects empty peers.toml
        dummy_pw = secrets.token_urlsafe(32)
        lines.append("[_disabled_placeholder]")
        lines.append(f'password = "{dummy_pw}"')
        lines.append('ips = "none"')
        lines.append("")
    text = "\n".join(lines).rstrip() + "\n"
    return text, sha256_bytes(text.encode("utf-8"))


def normalize_client_cfg(b, cur=None, server_port=None):
    """Validate per-server client config pushed in subscription links.

    Mirrors App NodeConfig.parseImport keys: paths=1..8, transport=
    auto|udp|tcp, hello=browser|legacy, pq=0|1, ports=a,b (<=8).
    Sentinels (paths 0, transport/hello/ports "", pq -1) mean "do not
    push" so existing subscriptions keep App defaults unchanged.
    Creating a server (cur is None) defaults to the current optimal
    client config; explicit sentinel values are still respected, and
    editing (cur given) keeps the stored values when fields are omitted.
    Returns (dict, error_message).
    """
    creating = cur is None
    cur = cur or {}
    def pick(key, default):
        value = b.get(key, cur.get(key, default))
        return default if value is None else value
    try:
        paths = int(pick("client_paths", 2 if creating else 0) or 0)
    except (TypeError, ValueError):
        return None, "多路径并发必须是 0（不下发）或 1-8"
    if paths != 0 and not (1 <= paths <= 8):
        return None, "多路径并发必须是 0（不下发）或 1-8"
    transport = str(pick("client_transport", "auto" if creating else "") or "").strip().lower()
    if transport not in ("", "auto", "udp", "tcp"):
        return None, "传输策略必须是 auto / udp / tcp 或留空不下发"
    hello = str(pick("client_hello", "browser" if creating else "") or "").strip().lower()
    if hello not in ("", "browser", "legacy"):
        return None, "hello 必须是 browser / legacy 或留空不下发"
    try:
        pq = int(pick("client_pq", 1 if creating else -1))
    except (TypeError, ValueError):
        return None, "抗量子 pq 必须是 -1（不下发）/ 0 / 1"
    if pq not in (-1, 0, 1):
        return None, "抗量子 pq 必须是 -1（不下发）/ 0 / 1"
    main_port = server_port or 16100
    ports_default = f"443,{main_port}" if creating and main_port != 443 else ""
    ports_raw = str(pick("client_ports", ports_default) or "").strip()
    ports = ""
    if ports_raw:
        parts = [x.strip() for x in ports_raw.replace("，", ",").split(",") if x.strip()]
        try:
            nums = [int(x) for x in parts]
        except ValueError:
            return None, "多端口 ports 必须是逗号分隔的端口号"
        if not nums or len(nums) > 8 or len(set(nums)) != len(nums) or any(n < 1 or n > 65535 for n in nums):
            return None, "多端口 ports 需 1-8 个不重复的 1-65535 端口"
        if transport == "tcp":
            return None, "ports= 仅支持 UDP / auto 传输，不能与 transport=tcp 同下发"
        ports = ",".join(str(n) for n in nums)
    return {"client_paths": paths, "client_transport": transport,
            "client_hello": hello, "client_pq": pq, "client_ports": ports}, ""


def server_client_cfg(s):
    keys = s.keys() if hasattr(s, "keys") else ()
    cfg, _ = normalize_client_cfg({}, {
        "client_paths": s["client_paths"] if "client_paths" in keys else 0,
        "client_transport": s["client_transport"] if "client_transport" in keys else "",
        "client_hello": s["client_hello"] if "client_hello" in keys else "",
        "client_pq": s["client_pq"] if "client_pq" in keys else -1,
        "client_ports": s["client_ports"] if "client_ports" in keys else "",
    })
    return cfg or {"client_paths": 0, "client_transport": "", "client_hello": "",
                   "client_pq": -1, "client_ports": ""}


def format_tsubasa_link(password, host, port, name, obfs_prefix="tls", tun_ip="", is_ipv6=False, hop_range="", look_mode="", look_name="", exit_spec="", exit_ip="", server_exit_ip="", server_exit_name="", client_cfg=None):
    enc_pw = urllib.parse.quote(password, safe="")
    enc_name = urllib.parse.quote(name, safe="")
    h = str(host or "").strip().strip("[]")
    if not valid_host(h):
        return ""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return ""
    if not (1 <= port <= 65535):
        return ""
    host_part = f"[{h}]" if (is_ipv6 or ":" in h) else h
    q_parts = []
    tip = valid_tun_ip(tun_ip or "none")
    if tip and tip != "none":
        tip_cidr = f"{tip}/24"
        q_parts.append(f"ip={urllib.parse.quote(tip_cidr, safe='')}")
    lm = (look_mode or "").strip().lower()
    ln = (look_name or "").strip()
    cc = client_cfg or {}
    if lm == "quic":
        q_parts.append("look=quic")
        if cc.get("client_hello"):
            q_parts.append(f"hello={cc['client_hello']}")
        if ln:  # empty = client rotates the built-in site pool; omit sni=
            q_parts.append(f"sni={urllib.parse.quote(ln, safe='')}")
    elif obfs_prefix and obfs_prefix != "off":
        q_parts.append(f"obfs={urllib.parse.quote(obfs_prefix, safe='')}")
    if cc.get("client_transport"):
        q_parts.append(f"transport={cc['client_transport']}")
    if cc.get("client_paths"):
        q_parts.append(f"paths={int(cc['client_paths'])}")
    if cc.get("client_ports"):
        q_parts.append(f"ports={urllib.parse.quote(cc['client_ports'], safe=',')}")
    if cc.get("client_pq") in (0, 1):
        q_parts.append(f"pq={int(cc['client_pq'])}")
    hr = parse_hop_range(hop_range)
    if hr:
        q_parts.append(f"hop={hr[0]}-{hr[1]}")
    if exit_spec:
        q_parts.append(f"exit={urllib.parse.quote(exit_spec, safe='')}")
    if exit_ip:
        q_parts.append(f"exit_ip={urllib.parse.quote(exit_ip, safe='')}")
    else:
        if server_exit_ip:
            q_parts.append(f"server_exit_ip={urllib.parse.quote(server_exit_ip, safe='')}")
        if server_exit_name:
            q_parts.append(f"server_exit_name={urllib.parse.quote(server_exit_name, safe='')}")
    qs = ("?" + "&".join(q_parts)) if q_parts else ""
    return f"tsubasa://{enc_pw}@{host_part}:{int(port)}{qs}#{enc_name}"


def build_user_links(conn, u_row, client_gen=0, client_ver="", tun_ip_override=""):
    servers = conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()
    mesh_ip_map = build_mesh_ip_map(conn)
    ip_mode = ((u_row["ip_mode"] if "ip_mode" in u_row.keys() else "both") or "both").lower()
    if ip_mode not in ("both", "ipv4", "ipv6"):
        ip_mode = "both"
    disabled_eps = get_disabled_endpoints(u_row) if "disabled_endpoints" in u_row.keys() else set()
    preferred_key = ((u_row["preferred_node"] if "preferred_node" in u_row.keys() else "") or "").strip().lower()
    eff_ver = (client_ver or u_row["last_client_version"] or "").strip()

    links = []
    for s in servers:
        if not user_can_use_server(u_row, s):
            continue
        upg = server_upgrade_info(s)
        use_port = s["port"]
        use_gen = s["generation"]
        use_ver = s["version"]
        use_hop = (s["hop_range"] or "").strip()
        use_tun_ip = (tun_ip_override or u_row["tun_ip"])
        # Generation / version-aware routing during dual-port upgrade staging
        if upg.get("stage_status") == "active" and client_matches_stage(s, upg, client_gen=client_gen, client_ver=eff_ver):
            use_port = int(upg.get("stage_port") or s["port"])
            use_gen = int(upg.get("stage_generation") or s["generation"] or 0)
            use_ver = upg.get("stage_version") or str(use_gen)
            use_hop = (upg.get("stage_hop_range") or "").strip()

        srv_mode, _, srv_pid, _ = resolve_server_exit_cfg(conn, s)
        ex_src, ex_mode, ex_mesh, ex_proxy, ex_ip, ex_name = resolve_effective_user_server_exit(conn, u_row, s, mesh_ip_map)
        # All panel-configured exits are now enforced server-side (never leak exit= or proxy creds to clients).
        exit_spec_val = ""
        exit_ip_val = ""
        server_exit_ip_val = ex_ip if ex_mode in ("mesh", "proxy") else ""
        server_exit_name_val = ex_name if ex_mode in ("mesh", "proxy") else ""

        if ex_src == "user" and ex_mode == "proxy" and ex_proxy and (srv_mode != "proxy" or int(ex_proxy["id"]) != srv_pid):
            use_port = pexit_port_for_server(s, ex_proxy["id"], conn)
            use_hop = ""
            use_tun_ip = pexit_user_ip(ex_proxy["id"], u_row["id"], conn)
        else:
            p_exits = build_user_proxy_exits_for_server(conn, s)
            if p_exits and use_hop:
                hr = parse_hop_range(use_hop)
                if hr and (hr[1] - hr[0] >= 100):
                    if any(hr[0] <= pe["port"] <= hr[1] for pe in p_exits):
                        use_hop = f"{hr[0]}-{hr[1] - 50}"

        en_v4 = bool(int(s["enable_ipv4"]) if "enable_ipv4" in s.keys() and s["enable_ipv4"] is not None else 1)
        en_v6 = bool(int(s["enable_ipv6"]) if "enable_ipv6" in s.keys() and s["enable_ipv6"] is not None else 1)

        ep_v4 = f"{s['id']}:ipv4"
        if s["ipv4"] and valid_ipv4(s["ipv4"]) and en_v4 and ip_mode in ("both", "ipv4") and "*" not in disabled_eps and ep_v4 not in disabled_eps:
            links.append({
                "server_id": s["id"],
                "server_name": s["name"],
                "label": s["name"],
                "family": "ipv4",
                "endpoint_key": ep_v4,
                "host": s["ipv4"],
                "port": use_port,
                "generation": use_gen,
                "version": use_ver,
                "exit_source": ex_src,
                "exit_mode": ex_mode,
                "exit_ip": server_exit_ip_val,
                "exit_name": server_exit_name_val,
                "link": format_tsubasa_link(db.decrypt_field("users.password", u_row["password"]), s["ipv4"], use_port, s["name"], s["obfs_prefix"], use_tun_ip, is_ipv6=False, hop_range=use_hop, look_mode=(s["look_mode"] if "look_mode" in s.keys() else ""), look_name=(s["look_name"] if "look_name" in s.keys() else ""), exit_spec=exit_spec_val, exit_ip=exit_ip_val, server_exit_ip=server_exit_ip_val, server_exit_name=server_exit_name_val, client_cfg=server_client_cfg(s)),
            })

        ep_v6 = f"{s['id']}:ipv6"
        if s["ipv6"] and valid_ipv6(s["ipv6"]) and en_v6 and ip_mode in ("both", "ipv6") and "*" not in disabled_eps and ep_v6 not in disabled_eps:
            label = f"{s['name']}-v6" if s["ipv4"] else s["name"]
            links.append({
                "server_id": s["id"],
                "server_name": s["name"],
                "label": label,
                "family": "ipv6",
                "endpoint_key": ep_v6,
                "host": s["ipv6"],
                "port": use_port,
                "generation": use_gen,
                "version": use_ver,
                "exit_source": ex_src,
                "exit_mode": ex_mode,
                "exit_ip": server_exit_ip_val,
                "exit_name": server_exit_name_val,
                "link": format_tsubasa_link(db.decrypt_field("users.password", u_row["password"]), s["ipv6"], use_port, label, s["obfs_prefix"], use_tun_ip, is_ipv6=True, hop_range=use_hop, look_mode=(s["look_mode"] if "look_mode" in s.keys() else ""), look_name=(s["look_name"] if "look_name" in s.keys() else ""), exit_spec=exit_spec_val, exit_ip=exit_ip_val, server_exit_ip=server_exit_ip_val, server_exit_name=server_exit_name_val, client_cfg=server_client_cfg(s)),
            })

    if preferred_key:
        links.sort(key=lambda x: 0 if x.get("endpoint_key", "").lower() == preferred_key else 1)
    return links



MESH_DIR = "/etc/tsubasa/mesh"
MESH_OWNER_KEY_FILE = "/etc/tsubasa/mesh-owner.key"


def _read_mesh_owner_key():
    if not os.path.isfile(MESH_OWNER_KEY_FILE):
        return ""
    try:
        with open(MESH_OWNER_KEY_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def _mesh_socket_blocked():
    """True when the running tsubasa-tun mesh control socket exists but the
    panel user cannot connect to it (permission denied).

    The `tsubasa-tun mesh` CLI falls back to editing the mesh directory
    directly when the socket is unreachable. Against a running server that
    fallback is silently destructive: an invitation written straight to the
    `map` file is not in the server's in-memory map, gets overwritten on
    its next keep, and the invitee can then never be admitted (joins with
    0 peers). Fail closed instead so the permission problem is visible.
    A stale socket (connection refused, server down) is not blocked: the
    direct-directory path is the intended one then.
    """
    sock_path = os.path.join(MESH_DIR, "control.sock")
    if not os.path.exists(sock_path):
        return False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(sock_path)
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    finally:
        s.close()


def _run_mesh_cmd(args, timeout=15):
    import subprocess
    if _mesh_socket_blocked():
        return False, (
            "Mesh 控制套接字权限不足：面板用户连不上运行中 tsubasa-tun 的 "
            f"{MESH_DIR}/control.sock（需 root:tspanel 0660）。"
            "已拒绝直写 mesh 目录生成无效邀请码，请修复套接字权限后重试。"
        )
    try:
        with _db_lock_released():
            r = subprocess.run(
                ["/usr/local/bin/tsubasa-tun", "mesh"] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        out = (r.stdout or "").strip()
        err = (r.stderr or "").strip()
        if r.returncode != 0:
            return False, err or out or f"exit {r.returncode}"
        return True, out
    except Exception as e:
        return False, str(e)


def _parse_mesh_show(raw):
    nodes = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split(None, 2)
        if len(parts) < 2:
            continue
        name = parts[0]
        # `mesh show` renders a revoked tombstone as just "<name> out" (two columns),
        # while active rows are "<name> <inside-ip> <rights> ...".
        if len(parts) == 2 and parts[1] == "out":
            nodes.append({"name": name, "ip": "", "rights": "out", "addrs": "", "runs": ""})
            continue
        ip = parts[1]
        rest = parts[2] if len(parts) > 2 else ""
        rights, addrs, runs = "", "", ""
        if ", at " in rest:
            rights, after_at = rest.split(", at ", 1)
            if ", runs " in after_at:
                addrs, runs = after_at.split(", runs ", 1)
            else:
                addrs = after_at
        elif ", runs " in rest:
            rights, runs = rest.split(", runs ", 1)
        else:
            rights = rest
        nodes.append({
            "name": name,
            "ip": ip,
            "rights": rights.strip(),
            "addrs": addrs.strip(),
            "runs": runs.strip(),
        })
    return nodes


def _mesh_hidden_tombstones(conn):
    """Names whose revoked (out) tombstones are hidden from the panel list.

    Mesh revocations are append-only signed tombstones: forgetting them locally would only
    make peers gossip them back. The control plane therefore keeps them for protocol
    correctness and tracks an administrator cleanup list for display.
    """
    if conn is None:
        return set()
    try:
        items = json.loads(db._get_setting(conn, "mesh_hidden_tombstones", "[]") or "[]")
        if not isinstance(items, list):
            return set()
        return {str(x).strip() for x in items if isinstance(x, str) and re.match(r"^[a-zA-Z0-9._-]{1,64}$", x.strip())}
    except Exception:
        return set()


def mesh_get_status(conn=None, include_hidden=False):
    initialized = os.path.isdir(MESH_DIR) and os.path.isfile(MESH_OWNER_KEY_FILE)
    if not initialized:
        return {"initialized": False, "nodes": [], "raw": "", "hidden_tombstones": 0}
    ok, out = _run_mesh_cmd(["show", MESH_DIR])
    if not ok:
        return {"initialized": True, "nodes": [], "raw": out, "error": out, "hidden_tombstones": 0}
    all_nodes = _parse_mesh_show(out)
    hidden = set() if include_hidden else _mesh_hidden_tombstones(conn)
    visible = [n for n in all_nodes if not (n.get("rights") == "out" and n.get("name") in hidden)]
    return {"initialized": True, "nodes": visible, "raw": out, "hidden_tombstones": len(all_nodes) - len(visible)}


def _mesh_ask_socket(ask):
    """POST an Ask to the running tsubasa-tun control socket.

    The owner key travels in the JSON body over the unix socket instead of
    in a child process argv (visible in /proc/<pid>/cmdline). Returns
    (handled, ok, line_or_error): handled=False only when the socket is
    absent/refused (server down), so the caller may fall back to the CLI
    direct-directory path; an HTTP error from a live server is final and
    must not be retried via CLI (would double-mint)."""
    sock_path = os.path.join(MESH_DIR, "control.sock")
    if not os.path.exists(sock_path):
        return False, False, ""
    body = json.dumps(ask).encode("utf-8")
    req = (
        b"POST /v1/map HTTP/1.1\r\nHost: localhost\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode()
        + b"Connection: close\r\n\r\n" + body
    )
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        with _db_lock_released():
            s.connect(sock_path)
            s.sendall(req)
            chunks = []
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
    except (FileNotFoundError, ConnectionRefusedError):
        return False, False, ""
    except PermissionError:
        return True, False, (
            "Mesh 控制套接字权限不足：面板用户连不上运行中 tsubasa-tun 的 "
            f"{sock_path}（需 root:tspanel 0660）。已拒绝直写 mesh 目录生成无效邀请码，请修复套接字权限后重试。"
        )
    except OSError as e:
        return True, False, f"Mesh 控制套接字通信失败: {e}"
    finally:
        s.close()
    raw = b"".join(chunks)
    head, _, payload = raw.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        decoded = b""
        rest = payload
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            try:
                size = int(size_line.strip() or b"0", 16)
            except ValueError:
                break
            if size == 0:
                break
            decoded += rest[:size]
            rest = rest[size + 2:]
        payload = decoded
    status_line = head.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    try:
        data = json.loads(payload.decode("utf-8")) if payload.strip() else {}
    except Exception:
        data = {}
    if " 200" in status_line:
        return True, True, str(data.get("Line") or "")
    err = str(data.get("Error") or data.get("error") or status_line or "mesh ask failed")
    return True, False, redact_secrets(err)


def _mesh_ask(ask, cli_args):
    handled, ok, out = _mesh_ask_socket(ask)
    if handled:
        return ok, out
    # Server down: CLI direct-directory path is the intended one then.
    # Residual: owner key is in argv for this fallback only.
    return _run_mesh_cmd(cli_args)


def mesh_generate_invite(rights="open,leave,manage"):
    key = _read_mesh_owner_key()
    if not key:
        print("[mesh-invite] failed: mesh not initialized or owner key unreadable", file=sys.stderr, flush=True)
        return False, "Mesh 未初始化或主密钥缺失"
    ok, out = _mesh_ask(
        {"Do": "invite", "Can": rights, "Key": key},
        ["invite", MESH_DIR, "-can", rights, "-key", key],
    )
    if not ok:
        print(f"[mesh-invite] failed rights={rights}: {redact_secrets(out)}", file=sys.stderr, flush=True)
        return False, out
    m = re.search(r"tsubasa-join:\S+", out)
    if m:
        return True, m.group(0)
    return (True, out) if out.startswith("tsubasa-join:") else (False, redact_secrets(out) or "未生成邀请码")


def mesh_generate_share(thing):
    key = _read_mesh_owner_key()
    if not key:
        return False, "Mesh 未初始化或主密钥缺失"
    only = []
    for part in str(thing).split(","):
        part = part.strip()
        if not part:
            continue
        of, _, what = part.partition(":")
        if what == "*":
            what = ""
        elif what.startswith("udp:") and what[4:].isdigit():
            what = "udp::" + what[4:]
        elif what.isdigit():
            what = ":" + what
        only.append({"Of": of, "What": what})
    ok, out = _mesh_ask(
        {"Do": "share", "Only": only, "Key": key},
        ["share", MESH_DIR, thing, "-key", key],
    )
    if not ok:
        return False, out
    m = re.search(r"tsubasa-join:\S+", out)
    if m:
        return True, m.group(0)
    return (True, out) if out.startswith("tsubasa-join:") else (False, redact_secrets(out) or "未生成分享码")


# --- Mesh auto-join for server nodes ---------------------------------------
# A panel server is only a proxy node until it redeems a mesh invite; the
# original five were joined by hand, so new nodes silently stayed outside
# the mesh. The background loop below closes that gap: any enabled, online
# server whose agent understands mesh_join (>= 2.14) and whose name is not
# an active mesh member gets a placeholder mesh_join task. The invite
# itself is minted at task-delivery time (heartbeat) with server rights
# only and is never stored in the DB, audit log, or subscription.
MESH_AUTOJOIN_MIN_AGENT = (2, 14)
MESH_SERVER_RIGHTS = "relay,exit,leave"
_MESH_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def mesh_active_member_names(conn=None):
    """Active (non-revoked) mesh member names, or None if status unknown.

    None means "do not act": minting invites against an unreadable mesh
    state could duplicate members.
    """
    st = mesh_get_status(conn, include_hidden=True)
    if not st.get("initialized") or st.get("error"):
        return None
    return {n["name"] for n in st.get("nodes", []) if n.get("rights") != "out"}


def _mesh_autojoin_due(conn, srv, members):
    name = (srv["name"] or "").strip()
    if name in members or not _MESH_NAME_RE.match(name):
        return False
    if not int(srv["enabled"] or 0) or int(srv["quota_locked"] or 0):
        return False
    agent_ver = ""
    if "agent_version" in srv.keys():
        agent_ver = srv["agent_version"] or ""
    vt = version_tuple(agent_ver)
    if vt is None or vt < MESH_AUTOJOIN_MIN_AGENT:
        return False
    # Online = heartbeat within the last 3 minutes.
    last_seen = parse_iso_dt(srv["last_seen"] or "")
    if last_seen is None or (db.now_dt() - last_seen).total_seconds() > 180:
        return False
    rows = conn.execute(
        "SELECT status, created_at, finished_at FROM server_tasks "
        "WHERE server_id=? AND task_type='mesh_join' ORDER BY id DESC LIMIT 10",
        (srv["id"],),
    ).fetchall()
    now = db.now_dt()
    recent = 0
    for r in rows:
        if r["status"] in ("pending", "running"):
            return False
        ts = parse_iso_dt(r["finished_at"] or r["created_at"] or "")
        if ts is None:
            continue
        age = (now - ts).total_seconds()
        if age < 86400:
            recent += 1
        # Backoff: failed joins retry after 30 min; a reported success
        # that still is not visible in mesh show retries after 10 min
        # (gossip delay), never in a tight loop.
        if r is rows[0]:
            if r["status"] == "failed" and age < 1800:
                return False
            if r["status"] == "done" and age < 600:
                return False
    if recent >= 5:
        return False
    return True


def mesh_ensure_public_at(conn, srv, node):
    """NAT'd servers (e.g. GCP) join with only private/IPv6 places in the
    mesh map, so peers cannot dial their public IPv4. Assert the panel's
    known public endpoint into the member cert via owner change; the node
    keeps owner-asserted At across its own keeps."""
    ipv4 = valid_ipv4(srv["ipv4"])
    if not ipv4:
        return
    port = int(srv["port"] or 16100)
    want = f"{ipv4}:{port}"
    addrs = (node.get("addrs") or "").split()
    if want in addrs:
        return
    at = [want]
    ipv6 = valid_ipv6(srv["ipv6"] if "ipv6" in srv.keys() else "")
    if ipv6:
        at.append(f"[{ipv6}]:{port}")
    for a in addrs:
        # Keep already-advertised public IPv6 places.
        if a.startswith("[") and a not in at:
            try:
                ip = ipaddress.IPv6Address(a[1:a.index("]")])
                if ip.is_global:
                    at.append(a)
            except Exception:
                pass
    key = _read_mesh_owner_key()
    if not key:
        return
    ok, out = _mesh_ask(
        {"Do": "change", "Who": srv["name"], "At": at, "Key": key},
        ["change", MESH_DIR, srv["name"], "-at", ",".join(at), "-key", key],
    )
    db.log_audit(conn, "system", "mesh_autojoin_public_at", srv["name"],
                 f"at={','.join(at)} ok={bool(ok)}" + ("" if ok else f" err={redact_secrets(str(out))[:200]}"), "")


def sanitize_task_row(row):
    d = dict(row)
    if d.get("task_type") == "mesh_join":
        # Placeholder payload carries no invite, but never echo one if a
        # legacy/manual row somehow contains it.
        d["payload_json"] = redact_secrets(d.get("payload_json") or "")
    if d.get("output"):
        d["output"] = redact_secrets(d["output"])
    return d


def run_mesh_autojoin_tick():
    with db._db_lock:
        conn = db.get_conn()
        try:
            st = mesh_get_status(conn, include_hidden=True)
            if not st.get("initialized") or st.get("error"):
                return
            nodes = {n["name"]: n for n in st.get("nodes", []) if n.get("rights") != "out"}
            members = set(nodes)
            for srv in conn.execute("SELECT * FROM servers ORDER BY id ASC").fetchall():
                if srv["name"] in nodes:
                    mesh_ensure_public_at(conn, srv, nodes[srv["name"]])
                    continue
                if not _mesh_autojoin_due(conn, srv, members):
                    continue
                # Placeholder only: no invite at rest. The heartbeat
                # handler mints a fresh server-rights invite at delivery.
                payload = {"name": srv["name"], "auto": True}
                cur = conn.execute(
                    "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                    (srv["id"], "mesh_join", json.dumps(payload, ensure_ascii=False), db.now_iso()),
                )
                db.log_audit(conn, "system", "mesh_autojoin_enqueue", srv["name"],
                             f"task={cur.lastrowid} rights={MESH_SERVER_RIGHTS}", "")
        finally:
            conn.close()


def mesh_autojoin_loop():
    time.sleep(20)
    while True:
        try:
            run_mesh_autojoin_tick()
        except Exception as e:
            sys.stderr.write(f"[{db.now_iso()}] [mesh-autojoin] error: {redact_secrets(str(e))}\n")
        time.sleep(60)


# --- Geosite category file proxy -------------------------------------------
# iOS resolves geosite categories through the v2fly include graph (cn alone
# pulls 363 files). Fetching those straight from raw.githubusercontent.com
# is unreliable from the client network, so the panel proxies and caches
# each category file for 24h; the client asks here first (same subscription
# token, host already direct-routed) and falls back to public mirrors.
GEOSITE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_!-]{0,63}$")
GEOSITE_UPSTREAMS = (
    "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{name}",
    "https://testingcf.jsdelivr.net/gh/v2fly/domain-list-community@master/data/{name}",
    "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/{name}",
)
# Per-name locks: one global lock serialized every uncached category fetch,
# so resolving `cn` (363 files) through the proxy took 363 sequential
# upstream round trips and clients timed out long before it finished.
_geosite_locks_guard = threading.Lock()
_geosite_locks = {}  # name -> [lock, refcount]; entries removed at refcount 0
GEOSITE_NEG_TTL_S = 600        # negative cache: unknown names stop amplifying
GEOSITE_STALE_MAX_S = 7 * 86400  # stale cache served at most a week
GEOSITE_UPSTREAM_BUDGET = (900, 60)  # uncached upstream fetches per minute, global


@contextmanager
def _geosite_lock(name):
    with _geosite_locks_guard:
        ent = _geosite_locks.get(name)
        if ent is None:
            ent = [threading.Lock(), 0]
            _geosite_locks[name] = ent
        ent[1] += 1
        lock = ent[0]
    lock.acquire()
    try:
        yield
    finally:
        lock.release()
        with _geosite_locks_guard:
            ent[1] -= 1
            if ent[1] <= 0 and _geosite_locks.get(name) is ent:
                _geosite_locks.pop(name, None)


def _geosite_cache_read(cache_path, max_age_s, cap=4 * 1024 * 1024):
    try:
        if os.path.isfile(cache_path) and time.time() - os.path.getmtime(cache_path) < max_age_s:
            with open(cache_path, "rb") as f:
                return f.read(cap + 1)
    except OSError:
        pass
    return None


def _geosite_cache_write(cache_dir, cache_path, body):
    try:
        os.makedirs(cache_dir, exist_ok=True)
        tmp = cache_path + f".tmp{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        os.replace(tmp, cache_path)
    except OSError:
        pass


def geosite_category_bytes(name):
    """Returns (bytes, error) for one v2fly category file, 24h disk cache
    under the panel data dir. Stale cache (<=7d) is served when upstream
    fails; failures are negative-cached 10min so random category names
    cannot amplify into 3 upstream fetches per request."""
    if not GEOSITE_NAME_RE.match(name or ""):
        return None, "invalid geosite category"
    cache_dir = os.path.join(db.DATA_DIR, "geosite-cache")
    cache_path = os.path.join(cache_dir, name)
    neg_path = cache_path + ".neg"
    body = _geosite_cache_read(cache_path, 24 * 3600)
    if body is not None:
        return body, ""
    if _geosite_cache_read(neg_path, GEOSITE_NEG_TTL_S) is not None:
        stale = _geosite_cache_read(cache_path, GEOSITE_STALE_MAX_S)
        return (stale, "") if stale is not None else (None, "geosite category not found (negative cache)")
    with _geosite_lock(name):
        body = _geosite_cache_read(cache_path, 24 * 3600)
        if body is not None:
            return body, ""
        if _geosite_cache_read(neg_path, GEOSITE_NEG_TTL_S) is not None:
            stale = _geosite_cache_read(cache_path, GEOSITE_STALE_MAX_S)
            return (stale, "") if stale is not None else (None, "geosite category not found (negative cache)")
        if not rate_limit_hit("geosite:upstream", *GEOSITE_UPSTREAM_BUDGET):
            stale = _geosite_cache_read(cache_path, GEOSITE_STALE_MAX_S)
            return (stale, "") if stale is not None else (None, "geosite upstream budget exhausted, retry later")
        last_err = "upstream unavailable"
        for tpl in GEOSITE_UPSTREAMS:
            url = tpl.format(name=urllib.parse.quote(name, safe=""))
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "yamabiko-panel"})
                with safe_urlopen(req, timeout=10) as resp:
                    body = read_capped(resp, 4 * 1024 * 1024)
                if resp.status != 200 or not body:
                    last_err = f"upstream HTTP {resp.status}"
                    continue
                # Sanity: category files are plain text lines; refuse binary
                # junk so a poisoned mirror cannot pin garbage for 24h.
                if b"\x00" in body:
                    last_err = "upstream returned non-text content"
                    continue
            except Exception as e:
                last_err = str(e)
                continue
            _geosite_cache_write(cache_dir, cache_path, body)
            try:
                os.unlink(neg_path)
            except OSError:
                pass
            return body, ""
        _geosite_cache_write(cache_dir, neg_path, b"")
        stale = _geosite_cache_read(cache_path, GEOSITE_STALE_MAX_S)
        if stale is not None:
            return stale, ""
        return None, last_err


GEOSITE_RESOLVED_MAX_FILES = 512
GEOSITE_RESOLVED_MAX_DEPTH = 8
GEOSITE_RESOLVED_MAX_ENTRIES = 400_000
GEOSITE_RESOLVED_MAX_BYTES = 16 * 1024 * 1024
GEOSITE_RESOLVED_CONCURRENCY = 8


def _parse_geosite_file(text):
    """Mirror of the client's v2fly parser: returns (entries, includes)
    where entries are (head, frozenset(attrs)) and includes are
    (name, required frozenset, excluded frozenset)."""
    entries = []
    includes = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0]
        tokens = line.split()
        if not tokens:
            continue
        head = tokens[0]
        attr_tokens = [t for t in tokens[1:] if t.startswith("@")]
        if head.startswith("include:"):
            name = head[len("include:"):].lower()
            if not GEOSITE_NAME_RE.match(name):
                continue
            required, excluded = set(), set()
            for t in attr_tokens:
                attr = t[1:].lower()
                if attr[:1] in ("-", "!"):
                    excluded.add(attr[1:])
                elif attr:
                    required.add(attr)
            includes.append((name, frozenset(required), frozenset(excluded)))
        else:
            attrs = frozenset(t[1:].lower() for t in attr_tokens if len(t) > 1)
            entries.append((head, attrs))
    return entries, includes


def geosite_resolved_bytes(name):
    """Returns (bytes, error, missing_count): the category with its whole
    include: graph resolved server-side into one flat v2fly-format file
    (attributes preserved, exact duplicates removed), so the client makes
    a single request instead of hundreds. 24h disk cache; stale cache is
    served when resolution fails. A partial result (some include files
    unreachable) is returned but not cached, so the next request retries
    the missing files instead of pinning a truncated category for a day."""
    if not GEOSITE_NAME_RE.match(name or ""):
        return None, "invalid geosite category", 0
    cache_dir = os.path.join(db.DATA_DIR, "geosite-resolved-cache")
    cache_path = os.path.join(cache_dir, name)

    def _fresh():
        try:
            if os.path.isfile(cache_path) and time.time() - os.path.getmtime(cache_path) < 24 * 3600:
                with open(cache_path, "rb") as f:
                    return f.read(GEOSITE_RESOLVED_MAX_BYTES + 1)
        except OSError:
            pass
        return None

    body = _fresh()
    if body is not None:
        return body, "", 0
    with _geosite_lock("resolved:" + name):
        body = _fresh()
        if body is not None:
            return body, "", 0
        from concurrent.futures import ThreadPoolExecutor

        file_cache = {}  # name -> parsed | None (fetch failed)
        seen_jobs = set()
        level = [(name, frozenset(), frozenset(), 0)]
        out_lines = []
        seen_entries = set()
        missing_names = set()
        root_error = ""
        fetched = 0
        while level:
            jobs = []
            for job in level:
                sig = (job[0], job[1], job[2])
                if sig in seen_jobs or job[3] > GEOSITE_RESOLVED_MAX_DEPTH:
                    continue
                seen_jobs.add(sig)
                jobs.append(job)
            if not jobs:
                break
            want = []
            for job in jobs:
                if job[0] not in file_cache and job[0] not in want:
                    if fetched + len(want) >= GEOSITE_RESOLVED_MAX_FILES:
                        break
                    want.append(job[0])
            if want:
                fetched += len(want)
                with ThreadPoolExecutor(max_workers=GEOSITE_RESOLVED_CONCURRENCY) as pool:
                    results = list(pool.map(geosite_category_bytes, want))
                for fname, (fbody, ferr) in zip(want, results):
                    if fbody is None:
                        file_cache[fname] = None
                        if fname == name:
                            root_error = ferr
                    else:
                        file_cache[fname] = _parse_geosite_file(
                            fbody.decode("utf-8", "replace"))
            nxt = []
            for jname, required, excluded, depth in jobs:
                parsed = file_cache.get(jname)
                if parsed is None:
                    if depth > 0:
                        missing_names.add(jname)
                    continue
                entries, includes = parsed
                for head, attrs in entries:
                    if not required.issubset(attrs) or excluded & attrs:
                        continue
                    key = (head, attrs)
                    if key in seen_entries:
                        continue
                    seen_entries.add(key)
                    line = head + "".join(" @" + a for a in sorted(attrs))
                    out_lines.append(line)
                    if len(out_lines) >= GEOSITE_RESOLVED_MAX_ENTRIES:
                        break
                for inc_name, inc_req, inc_excl in includes:
                    nxt.append((inc_name, required | inc_req,
                                excluded | inc_excl, depth + 1))
                if len(out_lines) >= GEOSITE_RESOLVED_MAX_ENTRIES:
                    break
            if len(out_lines) >= GEOSITE_RESOLVED_MAX_ENTRIES:
                break
            level = nxt
        if not out_lines:
            stale = _geosite_cache_read(cache_path, GEOSITE_STALE_MAX_S, cap=GEOSITE_RESOLVED_MAX_BYTES)
            if stale is not None and len(stale) <= GEOSITE_RESOLVED_MAX_BYTES:
                return stale, "", len(missing_names)
            return None, root_error or "geosite resolution produced no entries", len(missing_names)
        body = ("\n".join(out_lines) + "\n").encode("utf-8")
        if len(body) > GEOSITE_RESOLVED_MAX_BYTES:
            return None, "resolved geosite category too large", len(missing_names)
        if not missing_names:
            _geosite_cache_write(cache_dir, cache_path, body)
        return body, "", len(missing_names)


def mesh_revoke_machine(machine):
    key = _read_mesh_owner_key()
    if not key:
        return False, "Mesh 未初始化或主密钥缺失"
    return _mesh_ask(
        {"Do": "out", "Who": machine, "Key": key},
        ["out", MESH_DIR, machine, "-key", key],
    )


def load_emergency_switches(conn):
    raw = db._get_setting(conn, "emergency_switches", "[]")
    try:
        items = json.loads(raw or "[]")
        return items if isinstance(items, list) else []
    except Exception:
        return []


def save_emergency_switches(conn, items):
    # Active records are never evicted (an evicted active switch could
    # never be rolled back); keep all active + newest 20 inactive.
    items = list(items)
    active = [x for x in items if isinstance(x, dict) and x.get("active")]
    inactive = [x for x in items if not (isinstance(x, dict) and x.get("active"))]
    keep_ids = {id(x) for x in active + inactive[:20]}
    kept = [x for x in items if id(x) in keep_ids]
    db._set_setting(conn, "emergency_switches", json.dumps(kept, ensure_ascii=False))


def get_active_emergency_switches(conn):
    return [x for x in load_emergency_switches(conn) if isinstance(x, dict) and x.get("active")]


def pick_target_endpoint(s_row, family_pref="auto"):
    fam = (family_pref or "auto").strip().lower()
    keys = s_row.keys() if hasattr(s_row, "keys") else ()
    en_v4 = bool((s_row["ipv4"] or "").strip()) and bool(int(s_row["enable_ipv4"] if "enable_ipv4" in keys and s_row["enable_ipv4"] is not None else 1))
    en_v6 = bool((s_row["ipv6"] or "").strip()) and bool(int(s_row["enable_ipv6"] if "enable_ipv6" in keys and s_row["enable_ipv6"] is not None else 1))
    if fam == "ipv4":
        return f"{s_row['id']}:ipv4" if en_v4 else ""
    if fam == "ipv6":
        return f"{s_row['id']}:ipv6" if en_v6 else ""
    if en_v4:
        return f"{s_row['id']}:ipv4"
    if en_v6:
        return f"{s_row['id']}:ipv6"
    return ""


def build_nodes_txt(conn, u_row, sub_prefix, client_gen=0, client_ver="", status_override="", message_override="", tun_ip_override=""):
    public_url = db.get_setting("public_url", "https://serve-sub.999330.xyz").rstrip("/")
    lines = [
        f"# user={u_row['username']}",
        f"# autostart={'true' if u_row['autostart'] else 'false'}",
        f"# allow-mesh={'true' if user_allows_mesh(u_row) else 'false'}",
    ]
    tip = valid_tun_ip(u_row["tun_ip"] or "none")
    if tip and tip != "none":
        lines.append(f"# tun-addr={tip}/24")
    lines.append(f"# manifest-url={public_url}{sub_prefix}/manifest.json")

    keys = u_row.keys() if hasattr(u_row, "keys") else ()
    rot_h = int((u_row["pw_rotate_hours"] if "pw_rotate_hours" in keys else 0) or 0)
    active_esw = [sw for sw in get_active_emergency_switches(conn) if u_row["id"] in (sw.get("affected_user_ids") or [])]
    try:
        base_min = max(1, min(1440, int(db._get_setting(conn, "client_check_minutes", "5") or 5)))
    except Exception:
        base_min = 5
    eff_min = base_min
    for sw in active_esw:
        try:
            fp = int(sw.get("fast_poll_minutes") or 0)
        except Exception:
            fp = 0
        if fp > 0:
            eff_min = min(eff_min, max(1, min(60, fp)))
    lines.append(f"# check-interval-minutes={eff_min}")
    if active_esw:
        lines.append("# check-interval-hours=1")
        lines.append(f"# emergency-switch={active_esw[0].get('id', '')}")
    elif rot_h > 0:
        lines.append("# check-interval-hours=2")

    if status_override:
        lines.append(f"# status={status_override}")
        if message_override:
            lines.append(f"# message={message_override}")
        return "\n".join(lines) + "\n"

    if not user_is_active(u_row):
        lines.append("# status=disabled_or_quota_exceeded")
        lines.append("# message=该账号已禁用、过期或流量超额")
        return "\n".join(lines) + "\n"

    links = build_user_links(conn, u_row, client_gen=client_gen, client_ver=client_ver, tun_ip_override=tun_ip_override)
    for lk in links:
        lines.append(lk["link"])
    return "\n".join(lines) + "\n"


def get_user_sub_urls(u_row):
    pub = db.get_setting("public_url", "https://serve-sub.999330.xyz").rstrip("/")
    legacy_tok = db.get_setting("legacy_sub_token", "")
    _sub_tok = db.decrypt_field("users.sub_token", u_row["sub_token"])
    sub_prefix = f"/{_sub_tok}" if (legacy_tok and _sub_tok == legacy_tok) else f"/sub/{_sub_tok}"
    sub_url = f"{pub}{sub_prefix}/nodes.txt"
    manifest_url = f"{pub}{sub_prefix}/manifest.json"
    return sub_prefix, sub_url, manifest_url


def build_user_toml(u_row, sub_url, crlf=False):
    tip_val = valid_tun_ip(u_row["tun_ip"] or "none")
    tun_line = f'tun-addr = "{tip_val}/24"\n' if (tip_val and tip_val != "none") else ""
    text = (
        'password = ""\n'
        'exits = []\n'
        'active = ""\n\n'
        f'{tun_line}'
        'socks-listen = "127.0.0.1:1081"\n'
        'control = "127.0.0.1:9301"\n\n'
        'transport = "udp"\npaths = 4\n\n'
        '[fec]\nenabled = true\n\n[obfs]\nenabled = true\n\n'
        '[streams]\ntcp = true\n\n[route]\ndomestic = "none"\n\n'
        f'[subscription]\nurl = "{toml_escape(sub_url)}"\n'
    )
    if crlf:
        return text.replace("\n", "\r\n")
    return text


def build_customer_readme(u_row):
    return (
        "yamabiko Windows 客户端使用说明\n"
        "================================\n\n"
        f"专属账号：{u_row['username']}\n"
        "本地代理：SOCKS5 / HTTP  127.0.0.1:1081\n"
        "控制端口：127.0.0.1:9301\n\n"
        "一、快速开始\n"
        "1. 将本压缩包完整解压到一个固定文件夹（建议纯英文路径，如 D:\\yamabiko）。\n"
        "2. 双击运行「启动.bat」。首次启动会自动拉取你的专属节点并弹出连接结果提示。\n"
        "3. 启动后可在浏览器或 v2rayN 中配置 SOCKS5 代理指向 127.0.0.1:1081。\n"
        "4. 脚本会每 24 小时自动检查节点及客户端更新。\n\n"
        "二、常用脚本\n"
        "- 启动.bat：启动服务并立即同步最新节点与更新文件。\n"
        "- Switch-Exit.bat：交互式选择并切换节点（无需重启）。\n"
        "- 停止并清理环境.bat：终止服务、删除定时检查任务并取消开机自启。\n\n"
        "三、安全提醒\n"
        "- yamabiko-v2rayn.toml 内含你的专属订阅地址，请勿转发或公开分享。\n"
        "- 如需重置订阅或更换设备，请联系管理员重新下发安装包。\n"
    )


def can_push_generation_to_user(conn, u_row, target_gen):
    """Safety gate: only push a new major yamabiko.exe generation when at least one
    eligible server already runs that generation (either main or staging dual-port)."""
    if not target_gen:
        return True
    servers = conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()
    for s in servers:
        if not user_can_use_server(u_row, s):
            continue
        if int(s["generation"] or 0) == int(target_gen):
            return True
        upg = server_upgrade_info(s)
        if upg.get("stage_status") == "active" and int(upg.get("stage_generation") or 0) == int(target_gen):
            return True
    return False


def build_canary_summary(conn):
    all_rows = conn.execute("SELECT * FROM client_releases WHERE enabled=1 ORDER BY channel ASC, rel_path ASC").fetchall()
    stable_map = {}
    canary_rows = []
    for r in all_rows:
        if (r["channel"] or "").lower() == "stable":
            stable_map[r["rel_path"]] = dict(r)
        elif (r["channel"] or "").lower() == "canary":
            canary_rows.append(dict(r))
    pending = []
    for cr in canary_rows:
        sr = stable_map.get(cr["rel_path"])
        if (not sr) or (sr["sha256"] != cr["sha256"]):
            pending.append({
                "id": cr["id"],
                "rel_path": cr["rel_path"],
                "canary_version": cr.get("version") or "",
                "canary_generation": int(cr.get("generation") or 0),
                "stable_version": (sr.get("version") or "") if sr else "",
                "stable_generation": int((sr.get("generation") or 0)) if sr else 0,
                "size": int(cr.get("size") or 0),
                "sha256": cr.get("sha256") or "",
                "updated_at": cr.get("updated_at") or "",
            })
    c_users = [
        dict(u) for u in conn.execute(
            """SELECT id, username, last_client_version, last_client_gen, last_manager_version, last_client_seen
               FROM users WHERE enabled=1 AND LOWER(channel)='canary' ORDER BY id ASC"""
        ).fetchall()
    ]
    return {
        "canary_users": c_users,
        "pending_files": pending,
        "pending_count": len(pending),
    }


def build_manifest_for_user(conn, u_row, sub_prefix):
    public_url = db.get_setting("public_url", "https://serve-sub.999330.xyz").rstrip("/")
    channel = (u_row["channel"] or "stable").lower()
    if channel == "pinned":
        return {"files": [], "delete": [], "channel": "pinned"}

    # Start with stable files, overlay canary files if user is in canary channel
    selected = {}
    rows = conn.execute("SELECT * FROM client_releases WHERE enabled=1 AND channel='stable' ORDER BY id ASC").fetchall()
    for r in rows:
        selected[r["rel_path"]] = dict(r)
    if channel == "canary":
        crows = conn.execute("SELECT * FROM client_releases WHERE enabled=1 AND channel='canary' ORDER BY id ASC").fetchall()
        for r in crows:
            selected[r["rel_path"]] = dict(r)

    allow_mesh = user_allows_mesh(u_row)
    files = []
    for rel, r in sorted(selected.items()):
        if not allow_mesh and is_mesh_release_file(rel):
            continue
        # Cross-generation safety gate for yamabiko.exe
        if rel.lower() == "yamabiko.exe" and r.get("generation"):
            if not can_push_generation_to_user(conn, u_row, int(r["generation"])):
                continue
        file_sha = r["sha256"]
        if not allow_mesh and rel.lower() == "manager.ps1":
            fpath = safe_join(db.FILES_DIR, r["storage_name"])
            if fpath and os.path.isfile(fpath):
                with open(fpath, "rb") as rf:
                    rendered = render_client_file_bytes(rel, rf.read(), allow_mesh=False)
                file_sha = sha256_bytes(rendered)
        url = f"{public_url}{sub_prefix}/files/{urllib.parse.quote(rel, safe='/')}"
        entry = {
            "path": rel,
            "url": url,
            "sha256": file_sha,
        }
        if r.get("version"):
            entry["version"] = r["version"]
        if r.get("generation"):
            entry["generation"] = int(r["generation"])
        files.append(entry)

    dels = [r["rel_path"] for r in conn.execute("SELECT rel_path FROM client_deletes ORDER BY rel_path ASC").fetchall()]
    return {"channel": channel, "files": files, "delete": dels}


def fetch_github_latest(repo):
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "tsubasa-panel/1.0"})
    with _db_lock_released(), safe_urlopen(req, timeout=15) as resp:
        data = json.loads(read_capped(resp, 2 * 1024 * 1024).decode("utf-8"))
    tag = data.get("tag_name", "")
    ver = tag.lstrip("v")
    assets = []
    for a in (data.get("assets") or []):
        # Asset URLs come from the API response: only accept https URLs on
        # GitHub-owned hosts so a poisoned response cannot point the panel
        # (and then every client) at an arbitrary download.
        au = urllib.parse.urlparse(str(a.get("browser_download_url") or ""))
        if au.scheme != "https" or (au.hostname or "") not in (
                "github.com", "objects.githubusercontent.com",
                "release-assets.githubusercontent.com"):
            continue
        assets.append({"name": a["name"], "size": a.get("size", 0),
                       "url": a["browser_download_url"]})
    return {
        "repo": repo,
        "tag": tag,
        "version": ver,
        "generation": db.parse_generation(ver),
        "published_at": data.get("published_at", ""),
        "body": (data.get("body") or "")[:1200],
        "assets": assets,
        "checked_at": db.now_iso(),
    }


def plan_same_gen_upgrade(srv, target_ver):
    """Decide seamless (tsubasa self-update, newest only) vs legacy pinned.

    Returns (payload, error). Seamless is the default when the target is
    empty/latest/equal to GitHub latest; a pinned non-latest version keeps
    the old stop-and-replace path and is flagged mode=legacy so the UI can
    warn it interrupts. Cross-generation is always rejected here.
    """
    gh = get_github_cache()
    latest = str((gh.get("tsubasa") or {}).get("version") or "")
    target = str(target_ver or "").strip().lstrip("v")
    if not target or target == "latest":
        target = latest
    if target and not _VERSION_RE.match(target):
        return None, f"目标版本格式不正确: {target}"
    tgen = db.parse_generation(target)
    if srv["generation"] and tgen and tgen != int(srv["generation"]):
        return None, f"检测到跨代升级 ({srv['generation']} -> {tgen})，已阻止原地覆盖！请使用“跨代双端口升级”向导。"
    mode = "seamless" if (not latest or target == latest) else "legacy"
    return {"version": target, "mode": mode}, ""


def get_github_cache(force=False):
    raw = db.get_setting("github_cache_json", "{}")
    try:
        cache = json.loads(raw) or {}
    except Exception:
        cache = {}
    if not force and cache.get("checked_at"):
        try:
            ts = dt.datetime.fromisoformat(cache["checked_at"])
            if (db.now_dt() - ts).total_seconds() < 1800:
                return cache
        except Exception:
            pass
    try:
        tsb = fetch_github_latest("AFK-in-RL/tsubasa")
        cache["tsubasa"] = tsb
        try:
            cache["yamabiko"] = fetch_github_latest("AFK-in-RL/yamabiko")
        except Exception:
            pass
        cache["checked_at"] = db.now_iso()
        db.set_setting("github_cache_json", json.dumps(cache, ensure_ascii=False))
    except Exception as e:
        cache["error"] = str(e)
    return cache


def import_client_file_bytes(conn, channel, rel_path, raw_bytes, version="", generation=0):
    rel = safe_rel_path(rel_path)
    if not rel:
        raise ValueError("非法相对路径")
    if channel not in ("stable", "canary"):
        raise ValueError("非法通道")
    os.makedirs(db.FILES_DIR, exist_ok=True)
    digest = sha256_bytes(raw_bytes)
    # Content-addressed storage name: a/b.txt vs a__b.txt cannot collide,
    # and a new import never overwrites the file the DB still points at —
    # the row flips to the new name only after the bytes are durable, so
    # a concurrent download gets old-file+old-sha or new-file+new-sha.
    rel_hash = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:10]
    storage_name = f"{channel}__{rel.replace('/', '__')}__{rel_hash}__{digest[:16]}"
    dest = safe_join(db.FILES_DIR, storage_name)
    if not dest:
        raise ValueError("非法存储路径")
    tmp = dest + f".tmp{os.getpid()}.{secrets.token_hex(4)}"
    with open(tmp, "wb") as f:
        f.write(raw_bytes)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, dest)
    if version and not generation:
        generation = db.parse_generation(version)
    prev_row = conn.execute(
        "SELECT storage_name FROM client_releases WHERE channel=? AND rel_path=?",
        (channel, rel)).fetchone()
    conn.execute(
        """INSERT INTO client_releases(channel, rel_path, storage_name, version, generation, sha256, size, enabled, updated_at)
           VALUES(?,?,?,?,?,?,?,1,?)
           ON CONFLICT(channel, rel_path) DO UPDATE SET
             storage_name=excluded.storage_name,
             version=excluded.version,
             generation=excluded.generation,
             sha256=excluded.sha256,
             size=excluded.size,
             enabled=1,
             updated_at=excluded.updated_at""",
        (channel, rel, storage_name, version, int(generation or 0), digest, len(raw_bytes), db.now_iso()),
    )
    # Best-effort cleanup of the superseded file once no row references it.
    if prev_row and prev_row["storage_name"] != storage_name:
        still = conn.execute("SELECT 1 FROM client_releases WHERE storage_name=?",
                             (prev_row["storage_name"],)).fetchone()
        if not still:
            old_path = safe_join(db.FILES_DIR, prev_row["storage_name"])
            if old_path:
                try:
                    os.unlink(old_path)
                except OSError:
                    pass
    return {"channel": channel, "rel_path": rel, "storage_name": storage_name, "sha256": digest, "size": len(raw_bytes), "version": version, "generation": generation}


def roll_user_cycle_if_needed(conn, u_row):
    """Atomically roll one user's quota cycle.

    Conditional UPDATE ... WHERE quota_cycle_key=<old> is the claim:
    exactly one concurrent caller archives + resets; losers observe the
    new key and do nothing. Previously two subscription fetches (or a
    fetch racing heartbeat billing) could double-archive and zero out
    freshly billed usage."""
    today = db.now_dt().date()
    rday = int(u_row["quota_reset_day"] or 1)
    ck = db.get_cycle_start(today, rday).isoformat()
    old_ck = u_row["quota_cycle_key"]
    if old_ck == ck:
        return ck
    cur = conn.execute(
        "UPDATE users SET quota_cycle_key=?, quota_used_bytes=0, quota_exceeded=0 "
        "WHERE id=? AND quota_cycle_key IS ?",
        (ck, u_row["id"], old_ck),
    )
    if cur.rowcount == 0:
        # Another caller rolled first (or the row changed): report current.
        row = conn.execute("SELECT quota_cycle_key FROM users WHERE id=?",
                           (u_row["id"],)).fetchone()
        return row["quota_cycle_key"] if row else ck
    if old_ck:
        tot = conn.execute(
            "SELECT COALESCE(SUM(bytes_up),0) AS up, COALESCE(SUM(bytes_down),0) AS down FROM user_server_traffic WHERE user_id=? AND cycle_key=?",
            (u_row["id"], old_ck),
        ).fetchone()
        # Archive once per (user, cycle): guard against any legacy dupes.
        exists = conn.execute(
            "SELECT 1 FROM traffic_history WHERE entity_type='user' AND entity_id=? AND cycle_key=?",
            (u_row["id"], old_ck)).fetchone()
        if not exists:
            conn.execute(
                "INSERT INTO traffic_history(entity_type, entity_id, entity_name, cycle_key, bytes_rx, bytes_tx, exceeded, archived_at) VALUES('user',?,?,?,?,?,?,?)",
                (u_row["id"], u_row["username"], old_ck, tot["down"], tot["up"], u_row["quota_exceeded"], db.now_iso()),
            )
    return ck


def roll_all_user_cycles(conn):
    """Roll every user's quota cycle if the reset day has passed.

    Previously a cycle only rolled when that user generated traffic, so a
    quota-exceeded user (excluded from peers, hence no traffic) stayed
    exceeded forever into the new cycle. Called from the heartbeat path
    (before peers are computed) so exceeded users recover automatically.
    Returns number of users rolled.
    """
    rolled = 0
    for u in conn.execute("SELECT * FROM users").fetchall():
        before = u["quota_cycle_key"]
        if roll_user_cycle_if_needed(conn, u) != before:
            rolled += 1
    return rolled


def run_retention_cleanup(conn):
    """Low-frequency retention: audit/tasks/client errors 90d, traffic
    history and per-cycle traffic rows 13 months. Runs at most once per
    day (guarded by a settings marker), never on every heartbeat scan.
    Pending/running tasks are never deleted."""
    today = db.now_dt().date().isoformat()
    row = conn.execute("SELECT value FROM settings WHERE key='last_retention_cleanup'").fetchone()
    if row and row["value"] == today:
        return
    conn.execute(
        "INSERT INTO settings(key, value) VALUES('last_retention_cleanup', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (today,))
    cutoff_90d = (db.now_dt() - dt.timedelta(days=90)).isoformat(timespec="seconds")
    cutoff_13m = (db.now_dt() - dt.timedelta(days=396)).date().isoformat()
    conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (cutoff_90d,))
    conn.execute("DELETE FROM client_error_logs WHERE created_at < ?", (cutoff_90d,))
    conn.execute(
        "DELETE FROM server_tasks WHERE created_at < ? AND status NOT IN ('pending','running')",
        (cutoff_90d,),
    )
    conn.execute("DELETE FROM processed_reports WHERE created_at < ?", (cutoff_90d,))
    conn.execute("DELETE FROM traffic_history WHERE cycle_key < ?", (cutoff_13m,))
    conn.execute("DELETE FROM user_server_traffic WHERE cycle_key < ?", (cutoff_13m,))


def _counter_val(v):
    if isinstance(v, bool):
        return None
    try:
        iv = int(v)
    except (TypeError, ValueError):
        return None
    if isinstance(v, float) and not float(v).is_integer():
        return None
    if iv < 0 or iv > (1 << 62):
        return None
    return iv


def authorized_usernames_for_server(conn, srv):
    """Usernames whose traffic this server may report: exactly the peers
    the panel would put on it (main + per-user proxy-exit sidecars).
    A leaked agent token for one node cannot bill users who are not
    authorized/active on that node."""
    names = set()
    try:
        peers_toml, _ = build_peers_toml_for_server(conn, srv)
        for m in re.finditer(r"^\[([^\]]+)\]", peers_toml, re.MULTILINE):
            nm = m.group(1)
            if nm.endswith("__prev"):
                nm = nm[:-6]
            if nm != "_disabled_placeholder":
                names.add(nm)
    except Exception:
        pass
    try:
        for item in build_user_proxy_exits_for_server(conn, srv):
            for m in re.finditer(r"^\[([^\]]+)\]", item.get("peers_toml") or "", re.MULTILINE):
                nm = m.group(1)
                names.add(nm[:-6] if nm.endswith("__prev") else nm)
    except Exception:
        pass
    return names


def _delta_cap_bytes(prev_updated_at):
    """Plausibility cap for one counter delta (20 Gbit/s + slack), based on
    time since the baseline was recorded. Bounds replay/rollback double
    counting and forged jumps; genuine long-offline accumulation still fits
    because the window grows with elapsed time."""
    elapsed = 120.0
    prev_dt = parse_iso_dt(prev_updated_at)
    if prev_dt is not None:
        elapsed = max(120.0, (db.now_dt() - prev_dt).total_seconds())
    return int(2_500_000_000 * elapsed) + 64 * 1024 * 1024


def apply_user_traffic_delta(conn, server_id, name, raw_up, raw_down, sessions=0, flows=0, is_final=False, instance="main", update_presence=True, authorized=None):
    if not isinstance(name, str) or not name or len(name) > 80 or has_control_chars(name):
        return 0, 0
    is_prev = bool(name and name.endswith("__prev"))
    if is_prev:
        name = name[:-6]
    if authorized is not None and name not in authorized:
        return 0, 0
    ru_v = _counter_val(raw_up)
    rd_v = _counter_val(raw_down)
    if ru_v is None or rd_v is None:
        return 0, 0
    u = conn.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
    if not u:
        return 0, 0
    ck = roll_user_cycle_if_needed(conn, u)
    row = conn.execute(
        "SELECT * FROM user_server_traffic WHERE user_id=? AND server_id=? AND cycle_key=?",
        (u["id"], server_id, ck),
    ).fetchone()
    ru = ru_v
    rd = rd_v
    sess = min(100000, max(0, _counter_val(sessions) or 0))
    flw = min(1000000, max(0, _counter_val(flows) or 0))
    now = db.now_iso()

    if instance == "stage":
        up_col = "last_stage_prev_raw_up" if is_prev else "last_stage_raw_up"
        down_col = "last_stage_prev_raw_down" if is_prev else "last_stage_raw_down"
    else:
        up_col = "last_prev_raw_up" if is_prev else "last_raw_up"
        down_col = "last_prev_raw_down" if is_prev else "last_raw_down"
    next_raw_up = 0 if is_final else ru
    next_raw_down = 0 if is_final else rd

    if not row:
        # New cycle row: carry the raw-counter baseline from the most recent
        # previous cycle on this server. The agent reports cumulative tun
        # counters, so counting the full raw value here would re-charge the
        # whole history to the new cycle (instant quota exceed). Only a
        # genuinely first-ever row counts from zero.
        prev = conn.execute(
            "SELECT * FROM user_server_traffic WHERE user_id=? AND server_id=? AND cycle_key<? ORDER BY cycle_key DESC LIMIT 1",
            (u["id"], server_id, ck),
        ).fetchone()
        if prev:
            pkeys = prev.keys()
            base_up = int((prev[up_col] if up_col in pkeys else 0) or 0)
            base_down = int((prev[down_col] if down_col in pkeys else 0) or 0)
            d_up = (ru - base_up) if ru >= base_up else ru
            d_down = (rd - base_down) if rd >= base_down else rd
            cap = _delta_cap_bytes(prev["updated_at"] if "updated_at" in pkeys else "")
            d_up = min(d_up, cap)
            d_down = min(d_down, cap)
        else:
            d_up = min(ru, 10 * 1000 ** 4)
            d_down = min(rd, 10 * 1000 ** 4)
        init_cols = {
            "last_raw_up": 0, "last_raw_down": 0,
            "last_prev_raw_up": 0, "last_prev_raw_down": 0,
            "last_stage_raw_up": 0, "last_stage_raw_down": 0,
            "last_stage_prev_raw_up": 0, "last_stage_prev_raw_down": 0,
        }
        init_cols[up_col] = next_raw_up
        init_cols[down_col] = next_raw_down
        m_sess = (sess if (update_presence and instance != "stage") else 0)
        m_flw = (flw if (update_presence and instance != "stage") else 0)
        s_sess = (sess if (update_presence and instance == "stage") else 0)
        s_flw = (flw if (update_presence and instance == "stage") else 0)
        s_up = d_up if instance == "stage" else 0
        s_down = d_down if instance == "stage" else 0
        conn.execute(
            """INSERT INTO user_server_traffic(
                 user_id, server_id, cycle_key, bytes_up, bytes_down,
                 last_raw_up, last_raw_down, last_prev_raw_up, last_prev_raw_down,
                 sessions, flows,
                 stage_bytes_up, stage_bytes_down,
                 last_stage_raw_up, last_stage_raw_down, last_stage_prev_raw_up, last_stage_prev_raw_down,
                 stage_sessions, stage_flows, updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                u["id"], server_id, ck, d_up, d_down,
                init_cols["last_raw_up"], init_cols["last_raw_down"],
                init_cols["last_prev_raw_up"], init_cols["last_prev_raw_down"],
                m_sess, m_flw,
                s_up, s_down,
                init_cols["last_stage_raw_up"], init_cols["last_stage_raw_down"],
                init_cols["last_stage_prev_raw_up"], init_cols["last_stage_prev_raw_down"],
                s_sess, s_flw, now,
            ),
        )
    else:
        rkeys = row.keys()
        last_up = int((row[up_col] if up_col in rkeys else 0) or 0)
        last_down = int((row[down_col] if down_col in rkeys else 0) or 0)
        d_up = (ru - last_up) if ru >= last_up else ru
        d_down = (rd - last_down) if rd >= last_down else rd
        cap = _delta_cap_bytes(row["updated_at"] if "updated_at" in rkeys else "")
        d_up = min(d_up, cap)
        d_down = min(d_down, cap)
        if instance == "stage":
            if update_presence:
                conn.execute(
                    f"""UPDATE user_server_traffic
                       SET bytes_up=bytes_up+?, bytes_down=bytes_down+?,
                           stage_bytes_up=COALESCE(stage_bytes_up,0)+?,
                           stage_bytes_down=COALESCE(stage_bytes_down,0)+?,
                           {up_col}=?, {down_col}=?,
                           stage_sessions=?, stage_flows=?, updated_at=?
                       WHERE user_id=? AND server_id=? AND cycle_key=?""",
                    (d_up, d_down, d_up, d_down, next_raw_up, next_raw_down, sess, flw, now, u["id"], server_id, ck),
                )
            else:
                conn.execute(
                    f"""UPDATE user_server_traffic
                       SET bytes_up=bytes_up+?, bytes_down=bytes_down+?,
                           stage_bytes_up=COALESCE(stage_bytes_up,0)+?,
                           stage_bytes_down=COALESCE(stage_bytes_down,0)+?,
                           {up_col}=?, {down_col}=?, updated_at=?
                       WHERE user_id=? AND server_id=? AND cycle_key=?""",
                    (d_up, d_down, d_up, d_down, next_raw_up, next_raw_down, now, u["id"], server_id, ck),
                )
        else:
            if update_presence:
                conn.execute(
                    f"""UPDATE user_server_traffic
                       SET bytes_up=bytes_up+?, bytes_down=bytes_down+?,
                           {up_col}=?, {down_col}=?, sessions=?, flows=?, updated_at=?
                       WHERE user_id=? AND server_id=? AND cycle_key=?""",
                    (d_up, d_down, next_raw_up, next_raw_down, sess, flw, now, u["id"], server_id, ck),
                )
            else:
                conn.execute(
                    f"""UPDATE user_server_traffic
                       SET bytes_up=bytes_up+?, bytes_down=bytes_down+?,
                           {up_col}=?, {down_col}=?, updated_at=?
                       WHERE user_id=? AND server_id=? AND cycle_key=?""",
                    (d_up, d_down, next_raw_up, next_raw_down, now, u["id"], server_id, ck),
                )

    tot = conn.execute(
        "SELECT COALESCE(SUM(bytes_up + bytes_down), 0) AS total FROM user_server_traffic WHERE user_id=? AND cycle_key=?",
        (u["id"], ck),
    ).fetchone()["total"]
    limit_gb = valid_quota_gb(u["quota_limit_gb"] or 0) or 0
    limit_bytes = int(round(limit_gb * (1000 ** 3))) if limit_gb > 0 else 0
    exceeded = 1 if (limit_bytes > 0 and tot >= limit_bytes) else 0
    conn.execute("UPDATE users SET quota_used_bytes=?, quota_exceeded=? WHERE id=?", (tot, exceeded, u["id"]))
    return d_up, d_down


def build_migration_summary(conn, s_row, upg):
    if not upg or upg.get("stage_status") != "active":
        return None
    eligible = get_eligible_users_for_server(conn, s_row)
    mig_map = upg.get("migrated_users") or {}
    # Load current session counts per user on this server (latest cycle row)
    sess_rows = conn.execute(
        """SELECT u.username, t.sessions, COALESCE(t.stage_sessions,0) AS stage_sessions,
                  COALESCE(t.stage_bytes_up,0) + COALESCE(t.stage_bytes_down,0) AS stage_bytes
           FROM user_server_traffic t
           JOIN users u ON u.id = t.user_id
           WHERE t.server_id = ? AND t.cycle_key = u.quota_cycle_key""",
        (s_row["id"],),
    ).fetchall()
    sess_map = {r["username"]: dict(r) for r in sess_rows}

    users_status = []
    migrated_count = 0
    main_active_total = 0
    for u in eligible:
        uname = u["username"]
        m_info = mig_map.get(uname)
        sm = sess_map.get(uname) or {}
        ms = int(sm.get("sessions") or 0)
        ss = int(sm.get("stage_sessions") or 0)
        sb = int(sm.get("stage_bytes") or 0)
        main_active_total += ms
        is_mig = m_info is not None
        if is_mig:
            migrated_count += 1
        users_status.append({
            "user_id": u["id"],
            "username": uname,
            "migrated": is_mig,
            "via": (m_info or {}).get("via", ""),
            "switched_at": (m_info or {}).get("switched_at", ""),
            "last_stage_seen": (m_info or {}).get("last_stage_seen", ""),
            "client_version": (m_info or {}).get("client_version") or u["last_client_version"] or "",
            "stage_bytes": max(int((m_info or {}).get("stage_bytes") or 0), sb),
            "stage_sessions": ss,
            "main_sessions": ms,
        })
    return {
        "eligible_total": len(eligible),
        "migrated_count": migrated_count,
        "all_migrated": len(eligible) > 0 and migrated_count == len(eligible),
        "auto_close_old_port": bool(upg.get("auto_close_old_port", True)),
        "auto_close_error": upg.get("auto_close_error", ""),
        "main_active_sessions": main_active_total,
        "stage_bytes_total": int(upg.get("stage_bytes_up") or 0) + int(upg.get("stage_bytes_down") or 0),
        "users": users_status,
    }


def serialize_server(conn, s):
    d = dict(s)
    d.pop("agent_token", None)
    d["online"] = server_is_online(s)
    upg = server_upgrade_info(s)
    d["upgrade"] = upg
    d["migration"] = build_migration_summary(conn, s, upg)
    d["suggested_stage_port"] = suggest_stage_port(s["port"], s["hop_range"])
    d.update(server_client_cfg(s))
    d["enable_ipv4"] = 1 if d.get("enable_ipv4") is None else int(d["enable_ipv4"])
    d["enable_ipv6"] = 1 if d.get("enable_ipv6") is None else int(d["enable_ipv6"])
    d["outbound_policy"] = normalize_outbound_policy(d.get("outbound_policy"))
    exit_mode, exit_mesh, exit_pid, exit_proxy = resolve_server_exit_cfg(conn, s)
    d["exit_mode"] = exit_mode
    d["exit_mesh_node"] = exit_mesh
    d["exit_proxy_id"] = exit_pid
    d["exit_proxy_name"] = exit_proxy["name"] if exit_proxy else ""
    d["exit_proxy_protocol"] = exit_proxy["protocol"] if exit_proxy else ""
    d["used_bytes"] = (d["quota_rx"] or 0) if d["quota_mode"] == "rx" else ((d["quota_tx"] or 0) if d["quota_mode"] == "tx" else (d["quota_rx"] or 0) + (d["quota_tx"] or 0))
    return d


def serialize_user(u, conn=None, include_secrets=False):
    """User dict for the admin UI. Plaintext password/sub_token are NOT
    included by default (they used to sit in browser memory for every
    user); fetch one user's via GET /users/<id>/secrets when needed."""
    d = dict(u)
    d.pop("prev_password", None)
    d["has_password"] = bool(d.get("password"))
    if include_secrets:
        if d.get("password"):
            d["password"] = db.decrypt_field("users.password", d["password"])
        if d.get("sub_token"):
            d["sub_token"] = db.decrypt_field("users.sub_token", d["sub_token"])
    else:
        d["password"] = ""
        d["sub_token"] = ""
    d["allowed_server_ids"] = get_allowed_server_ids(u)
    d["disabled_endpoints"] = sorted(get_disabled_endpoints(u)) if "disabled_endpoints" in u.keys() else []
    bdevs = get_bound_devices(u)
    if conn is not None:
        for bd in bdevs:
            if not isinstance(bd, dict):
                continue
            clean_ip = resolve_real_ipv4(conn, bd.get("ip") or "", "")
            bd["display_ip"] = clean_ip
            if clean_ip:
                if not bd.get("ip_region"):
                    bd["ip_region"] = lookup_ipv4_region(conn, clean_ip)
            else:
                bd["ip_region"] = ""
    else:
        for bd in bdevs:
            if isinstance(bd, dict):
                bd["display_ip"] = is_public_ipv4(bd.get("ip") or "")
    d["bound_devices"] = bdevs
    d.pop("allow_tailscale", None)
    d["max_devices"] = int(d.get("max_devices") or 0)
    raw_allow_mesh = d.get("allow_mesh")
    if raw_allow_mesh is None:
        d["allow_mesh"] = 1 if (d.get("username") or "").strip().lower() == "admin" else 0
    else:
        d["allow_mesh"] = 1 if int(raw_allow_mesh or 0) != 0 else 0
    d["pw_rotate_hours"] = int(d.get("pw_rotate_hours") or 0)
    d["pw_rotated_at"] = d.get("pw_rotated_at") or ""
    d["has_prev_password"] = has_active_prev_password(u)
    d["prev_password_until"] = d.get("prev_password_until") or ""
    d["ip_mode"] = (d.get("ip_mode") or "both").lower()
    d["preferred_node"] = d.get("preferred_node") or ""
    d["exit_mode"] = normalize_user_exit_mode(d.get("exit_mode"))
    d["exit_mesh_node"] = sanitize_exit_mesh_node(d.get("exit_mesh_node"))
    d["exit_proxy_id"] = int(d.get("exit_proxy_id") or 0)
    d["exit_proxy_name"] = ""
    if conn is not None and d["exit_mode"] == "proxy" and d["exit_proxy_id"] > 0:
        prow = conn.execute("SELECT name FROM custom_proxies WHERE id=?", (d["exit_proxy_id"],)).fetchone()
        if prow:
            d["exit_proxy_name"] = prow["name"]
    d["node_exits"] = parse_user_node_exits(d.get("node_exits_json"))
    d["active"] = user_is_active(u)
    d["active_sessions"] = 0
    d["last_traffic_seen"] = ""
    if conn is not None:
        cutoff = (db.now_dt() - dt.timedelta(seconds=180)).isoformat(timespec="seconds")
        row = conn.execute(
            """SELECT COALESCE(SUM(CASE WHEN s.last_seen >= ? THEN (t.sessions + COALESCE(t.stage_sessions, 0)) ELSE 0 END), 0) AS sess,
                      COALESCE(MAX(t.updated_at), '') AS seen
               FROM user_server_traffic t
               JOIN servers s ON s.id = t.server_id
               WHERE t.user_id = ?""",
            (cutoff, u["id"]),
        ).fetchone()
        if row:
            d["active_sessions"] = int(row["sess"] or 0)
            d["last_traffic_seen"] = row["seen"] or ""
        inb_rows = conn.execute(
            """SELECT s.id, s.name, s.ipv4, s.ipv6, s.enable_ipv4, s.enable_ipv6,
                      SUM(t.sessions + COALESCE(t.stage_sessions, 0)) AS sess,
                      SUM(t.flows + COALESCE(t.stage_flows, 0)) AS flw
               FROM user_server_traffic t
               JOIN servers s ON s.id = t.server_id
               WHERE t.user_id = ? AND s.last_seen >= ?
               GROUP BY s.id
               HAVING sess > 0
               ORDER BY sess DESC, s.id ASC""",
            (u["id"], cutoff),
        ).fetchall()
        inbounds = []
        for ir in inb_rows:
            fam, src_kind = infer_user_server_family(u, ir, bdevs)
            inbounds.append({
                "server_id": int(ir["id"]),
                "server_name": ir["name"],
                "family": fam,
                "source": src_kind,
                "sessions": int(ir["sess"] or 0),
                "flows": int(ir["flw"] or 0),
            })
        d["active_inbounds"] = inbounds
    else:
        d["active_inbounds"] = []
    return d


def mesh_invite_rate_ok(conn, username):
    """Durable invite cap from audit log: 12/hour and 48/day per user.
    (Clients fetch an invite on every tunnel start as a permission check,
    so the cap must tolerate reconnect churn while bounding minting.)"""
    now = db.now_dt()
    for hours, limit in ((1, 12), (24, 48)):
        since = (now - dt.timedelta(hours=hours)).isoformat(timespec="seconds")
        row = conn.execute(
            """SELECT COUNT(*) AS c FROM audit_logs
               WHERE created_at>=? AND (
                 (action='sub_mesh_invite' AND actor=?)
                 OR (action='mesh_invite' AND target=?))""",
            (since, username, username),
        ).fetchone()
        if int(row["c"] or 0) >= limit:
            return False
    return True


def sanitize_agent_users(raw):
    """Cap + type-check agent-reported user entries (heartbeat amplification)."""
    out = []
    if not isinstance(raw, list):
        return out
    for e in raw[:1000]:
        if not isinstance(e, dict):
            continue
        name = e.get("name")
        if not isinstance(name, str) or not name or len(name) > 80 or has_control_chars(name):
            continue
        up = _counter_val(e.get("bytes_from_client", 0))
        down = _counter_val(e.get("bytes_to_client", 0))
        if up is None or down is None:
            continue
        out.append({
            "name": name, "bytes_from_client": up, "bytes_to_client": down,
            "sessions": min(100000, _counter_val(e.get("sessions", 0)) or 0),
            "flows": min(1000000, _counter_val(e.get("flows", 0)) or 0),
        })
    return out


def claim_final_batch(conn, server_id, instance, final_id, entries):
    """True exactly once per final-traffic batch. New agents send final_id;
    old agents get a content fingerprint (identical replay within the
    retention window is dropped)."""
    if not entries:
        return False
    fid = str(final_id or "").strip()
    if fid and re.match(r"^[A-Za-z0-9_-]{8,64}$", fid):
        key = f"final:{server_id}:{instance}:{fid}"
    else:
        fp = hashlib.sha256(json.dumps(
            sorted((e["name"], e["bytes_from_client"], e["bytes_to_client"]) for e in entries),
            separators=(",", ":")).encode()).hexdigest()
        key = f"finalfp:{server_id}:{instance}:{fp}"
    cur = conn.execute(
        "INSERT OR IGNORE INTO processed_reports(report_key, server_id, created_at) VALUES(?,?,?)",
        (key, server_id, db.now_iso()),
    )
    return cur.rowcount > 0


def validate_server_fields(b, cur=None):
    """Validate/normalize server fields. Returns (dict, error).

    Creating a server (cur is None) defaults to the current optimal
    config (16100, hop off, QUIC look with empty look_name so clients
    rotate the built-in site pool, subscription enabled). Editing keeps stored
    values for omitted fields; explicit values always win.
    """
    creating = cur is None
    cur = cur or {}
    def pick(k, default=""):
        return b.get(k, cur.get(k, default))
    name = str(pick("name") or "").strip()
    if not name or len(name) > 64 or has_control_chars(name) or '"' in name:
        return None, "节点名称非法"
    ipv4 = str(pick("ipv4") or "").strip()
    if ipv4 and not valid_ipv4(ipv4):
        return None, "IPv4 地址非法"
    ipv6 = str(pick("ipv6") or "").strip().strip("[]")
    if ipv6 and not valid_ipv6(ipv6):
        return None, "IPv6 地址非法"
    default_port = 16100 if creating else 15300
    try:
        port = int(pick("port", default_port) or default_port)
    except (TypeError, ValueError):
        return None, "端口非法"
    if not (1 <= port <= 65535):
        return None, "端口非法"
    hop = valid_hop_range(pick("hop_range", "" if creating else "15000-15999"))
    if hop is None:
        return None, "hop_range 非法（应为 起-止 端口范围或 none）"
    # New servers default to dual-port 443,16100: UDP 443 redirected to
    # the main port server-side, clients dial 443 first with 16100 fallback.
    # Explicit "" opts out; main port 443 needs no redirect.
    extra_default = "443" if creating and port != 443 else ""
    extra_raw = str(pick("extra_udp_ports", extra_default) or "").strip()
    extra_ports = ""
    if extra_raw:
        parts = [x.strip() for x in extra_raw.replace("，", ",").split(",") if x.strip()]
        try:
            nums = [int(x) for x in parts]
        except ValueError:
            return None, "额外 UDP 端口必须是逗号分隔的端口号"
        if not nums or len(nums) > 4 or len(set(nums)) != len(nums) or any(n < 1 or n > 65535 for n in nums):
            return None, "额外 UDP 端口需 1-4 个不重复的 1-65535 端口"
        if port in nums:
            return None, "额外 UDP 端口不能与主端口相同"
        extra_ports = ",".join(str(n) for n in nums)
    obfs = str(pick("obfs_prefix", "tls") or "tls").strip().lower()
    if obfs not in ("tls", "none", "off"):
        return None, "obfs_prefix 必须是 tls/none/off"
    raw_look_mode = pick("look_mode", "quic" if creating else "")
    if raw_look_mode is None:
        raw_look_mode = "quic" if creating else ""
    look_mode = "quic" if str(raw_look_mode or "").strip().lower() == "quic" else ""
    # Empty look_name is meaningful (auto-rotate site pool): never refill
    # a fixed domain. Omitted on edit keeps the stored value via pick();
    # an explicit "" clears it.
    look_name = str(pick("look_name") or "").strip() if look_mode == "quic" else ""
    if look_name and not _HOSTNAME_RE.match(look_name):
        return None, "look_name 必须是合法域名"
    tun_addr = valid_tun_addr(pick("tun_addr", "10.9.0.1/24") or "10.9.0.1/24")
    if not tun_addr:
        return None, "tun_addr 必须是 IPv4 CIDR"
    iface = str(pick("interface", "eth0") or "eth0").strip()
    if not _IFACE_RE.match(iface):
        return None, "interface 名称非法"
    quota = valid_quota_gb(pick("quota_limit_gb", 1000))
    if quota is None:
        return None, "quota_limit_gb 必须是有限非负数"
    qmode = str(pick("quota_mode", "both") or "both").strip().lower()
    if qmode not in ("rx", "tx", "both"):
        return None, "quota_mode 必须是 rx/tx/both"
    try:
        qunits = int(pick("quota_units", 1000) or 1000)
        sort_order = int(pick("sort_order", 100) or 0)
        reset_day = int(pick("quota_reset_day", 1) or 1)
        enable_ipv4 = parse_bool01(pick("enable_ipv4", 1), 1)
        enable_ipv6 = parse_bool01(pick("enable_ipv6", 1), 1)
        enabled = parse_bool01(pick("enabled", 1), 1)
    except (TypeError, ValueError) as e:
        return None, str(e)
    if qunits not in (1000, 1024):
        return None, "quota_units 必须是 1000 或 1024"
    group_tag = str(pick("group_tag") or "").strip()
    notes = str(pick("notes") or "").strip()
    if has_control_chars(group_tag) or len(group_tag) > 64 or len(notes) > 500:
        return None, "group_tag/notes 非法"
    return {
        "name": name, "ipv4": ipv4, "ipv6": ipv6, "port": port, "hop_range": hop,
        "extra_udp_ports": extra_ports,
        "obfs_prefix": obfs, "look_mode": look_mode, "look_name": look_name,
        "tun_addr": tun_addr, "interface": iface, "quota_limit_gb": quota,
        "quota_mode": qmode, "quota_units": qunits, "sort_order": sort_order,
        "quota_reset_day": max(1, min(28, reset_day)),
        "enable_ipv4": enable_ipv4, "enable_ipv6": enable_ipv6, "enabled": enabled,
        "group_tag": group_tag, "notes": notes,
    }, ""


def validate_user_fields(b, cur=None):
    """Validate/normalize user fields present in b (or cur). Returns (dict, error)."""
    cur = cur or {}
    def pick(k, default=""):
        return b.get(k, cur.get(k, default))
    out = {}
    if "password" in b and str(b.get("password") or "").strip():
        pw = str(b["password"]).strip()
        if not valid_credential(pw, min_len=8, max_len=128):
            return None, "密码非法（至少 8 位、无控制字符、不能以 enc:v1:/enc:v2: 开头）"
        out["password"] = pw
    if "sub_token" in b and str(b.get("sub_token") or "").strip():
        tok = str(b["sub_token"]).strip()
        if not _SUB_TOKEN_RE.match(tok):
            return None, "sub_token 非法（16-128 位字母/数字/_/-）"
        out["sub_token"] = tok
    tip = valid_tun_ip(pick("tun_ip", "none") or "none")
    if not tip:
        return None, "tun_ip 非法"
    out["tun_ip"] = tip
    exp = str(pick("expires_at") or "").strip()
    if exp:
        try:
            dt.date.fromisoformat(exp[:10])
        except ValueError:
            return None, "expires_at 必须是 YYYY-MM-DD 或留空"
        exp = exp[:10]
    out["expires_at"] = exp
    quota = valid_quota_gb(pick("quota_limit_gb", 0))
    if quota is None:
        return None, "quota_limit_gb 必须是有限非负数"
    out["quota_limit_gb"] = quota
    channel = str(pick("channel", "stable") or "stable").strip().lower()
    if channel not in ("stable", "canary", "pinned"):
        return None, "channel 必须是 stable/canary/pinned"
    out["channel"] = channel
    try:
        max_dev = int(pick("max_devices", 1))
        rot = int(pick("pw_rotate_hours", 0) or 0)
        out["enabled"] = parse_bool01(pick("enabled", 1), 1)
        out["autostart"] = parse_bool01(pick("autostart", 1), 1)
        if "allow_mesh" in b or "allow_mesh" in cur:
            out["allow_mesh"] = parse_bool01(pick("allow_mesh", 0), 0)
    except (TypeError, ValueError) as e:
        return None, str(e)
    if max_dev < 0 or max_dev > 50:
        return None, "max_devices 必须是 0-50（0=不限）"
    if rot < 0 or rot > 24 * 365:
        return None, "pw_rotate_hours 非法"
    out["max_devices"] = max_dev
    out["pw_rotate_hours"] = rot
    notes = str(pick("notes") or "").strip()
    if len(notes) > 500:
        return None, "notes 过长"
    out["notes"] = notes
    return out, ""


def build_install_cmd(pub, tok, port, hop, obfs, look_mode="", look_name="", node_name=""):
    parts = [
        f"curl -fsSL {shlex.quote(pub + '/agent/install.sh')} | env",
        f"PANEL_URL={shlex.quote(pub)}",
        f"AGENT_TOKEN={shlex.quote(tok)}",
        f"PORT={int(port)}",
        f"HOP={shlex.quote(str(hop or 'none'))}",
        f"OBFS_PREFIX={shlex.quote(str(obfs or 'tls'))}",
    ]
    if look_mode == "quic":
        parts.append("LOOK_MODE=quic")
        parts.append(f"LOOK_NAME={shlex.quote(str(look_name or ''))}")
    # Mesh auto-join: the install script waits for the panel/agent
    # mesh_join flow to finish. The invite itself is never in the command;
    # it is minted at task delivery over the authenticated agent channel.
    if _MESH_NAME_RE.match(str(node_name or "").strip()):
        parts.append(f"NODE_NAME={shlex.quote(str(node_name).strip())}")
        parts.append("MESH_AUTOJOIN=1")
    parts.append("bash")
    return " ".join(parts)


def append_client_error_jsonl(entry):
    """Append with size rotation: keep current + one rotated file (~5MB each)."""
    data_root = os.environ.get("TSUBASA_PANEL_DATA", os.path.join(BASE_DIR, "data"))
    jsonl_path = os.path.join(data_root, "client-errors.jsonl")
    with _client_log_lock:
        try:
            if os.path.isfile(jsonl_path) and os.path.getsize(jsonl_path) > 5 * 1024 * 1024:
                os.replace(jsonl_path, jsonl_path + ".1")
        except OSError:
            pass
        fd = os.open(jsonl_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as jf:
            jf.write(json.dumps(entry, ensure_ascii=False) + "\n")


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "panel"
    sys_version = ""
    timeout = 30  # socket timeout: slow-trickle bodies/downloads cannot pin a thread forever
    _json_body_cache = None
    _json_body_read = False

    def log_message(self, fmt, *args):
        # Subscription tokens / OTA slugs live in URL paths: never log them.
        sys.stderr.write(f"[{db.now_iso()}] {self.client_address[0]} {redact_secrets(fmt % args)}\n")

    def _security_headers(self, csp=None):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp or "frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def client_ip(self):
        # Only trust forwarded headers from the local reverse proxy (Caddy),
        # which overwrites X-Real-IP with the verified client IP.
        if self.client_address[0] in ("127.0.0.1", "::1"):
            xri = (self.headers.get("X-Real-IP") or "").strip()
            # Only a syntactically valid IP may override; anything else is
            # ignored so a misconfigured forwarder cannot mint rate-limit
            # identities / poison audit IPs with arbitrary strings.
            try:
                return str(ipaddress.ip_address(xri))
            except ValueError:
                return self.client_address[0]
        return self.client_address[0]

    def _allowed_hosts(self):
        hosts = {"127.0.0.1", "localhost", "::1"}
        try:
            pub = db.get_setting("public_url", "")
            h = urllib.parse.urlparse(pub).hostname
            if h:
                hosts.add(h.lower())
        except Exception:
            pass
        for h in os.environ.get("TSUBASA_PANEL_ALLOWED_HOSTS", "").split(","):
            if h.strip():
                hosts.add(h.strip().lower())
        return hosts

    def _origin_ok(self, required=True):
        """CSRF: Origin must be same-host AND the Host must be an allowed
        panel host (public_url host / loopback / env allowlist), so a
        rebinding or Host-passthrough proxy cannot fabricate same-origin."""
        host = (self.headers.get("Host") or "").strip().lower()
        hostname = host.rsplit(":", 1)[0].strip("[]") if host else ""
        if hostname not in self._allowed_hosts():
            return False
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return not required
        ou = urllib.parse.urlparse(origin)
        return (ou.netloc or "").lower() == host and ou.scheme in ("https", "http")

    def send_json(self, code, obj, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._security_headers()
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            with _db_lock_released():
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return
        try:
            if code < 400 and self.command in ("POST", "PUT", "DELETE"):
                p = self.path.split("?", 1)[0]
                if p not in (PANEL_PREFIX + "/api/login", PANEL_PREFIX + "/api/logout"):
                    bump_state_rev(p)
        except Exception:
            pass

    def send_text(self, code, text, content_type="text/plain; charset=utf-8", headers=None):
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self._security_headers()
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        with _db_lock_released():
            self.wfile.write(body)

    def read_json_body(self, max_bytes=32 * 1024 * 1024):
        # Cached: admin/agent handlers pre-read the body BEFORE taking the
        # global DB lock, so a slow client cannot stall heartbeats.
        if self._json_body_read:
            return self._json_body_cache if isinstance(self._json_body_cache, dict) else {}
        try:
            cl = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("Content-Length 非法")
        if cl < 0:
            raise ValueError("Content-Length 非法")
        if cl == 0:
            self._json_body_cache = {}
            self._json_body_read = True
            return {}
        if cl > max_bytes:
            raise ValueError("请求体过大")
        raw = self.rfile.read(cl)
        if len(raw) < cl:
            raise ValueError("请求体不完整")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON 对象必填")
        self._json_body_cache = data
        self._json_body_read = True
        return data

    def get_admin_actor(self):
        ck_header = self.headers.get("Cookie", "")
        if not ck_header:
            return None
        ck = http.cookies.SimpleCookie()
        try:
            ck.load(ck_header)
        except Exception:
            return None
        m = ck.get("tsb_session")
        if not m:
            return None
        return verify_session_token(m.value)

    def get_agent_server(self, conn):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        tok = auth[7:].strip()
        if not tok:
            return None
        rows = conn.execute("SELECT * FROM servers").fetchall()
        for r in rows:
            if hmac.compare_digest(r["agent_token"], db.encrypt_field("servers.agent_token", tok)):  # deterministic enc, equality lookup
                return r
        return None

    def do_HEAD(self):
        self._dispatch(is_head=True)

    def do_GET(self):
        self._dispatch(is_head=False)

    def do_POST(self):
        self._dispatch(is_head=False)

    def do_PUT(self):
        self._dispatch(is_head=False)

    def do_DELETE(self):
        self._dispatch(is_head=False)

    def _dispatch(self, is_head=False):
        parsed = urllib.parse.urlparse(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)

        # Agent static assets
        if path == "/agent/install.sh":
            return self._serve_local_file(os.path.join(AGENT_DIR, "agent_install.sh"), "text/x-shellscript; charset=utf-8", is_head)
        if path == "/agent/agent.py":
            return self._serve_local_file(os.path.join(AGENT_DIR, "agent.py"), "text/x-python; charset=utf-8", is_head)
        if path == "/agent/agent.py.sha256":
            try:
                digest = sha256_file(os.path.join(AGENT_DIR, "agent.py"))
            except OSError:
                return self.send_text(404, "Not Found")
            return self.send_text(200, digest + "  agent.py\n")

        # Agent API
        if path.startswith("/api/agent/"):
            return self._handle_agent_api(path)

        # Panel UI
        if path in (PANEL_PREFIX, PANEL_PREFIX + "/"):
            return self._serve_local_file(os.path.join(BASE_DIR, "index.html"), "text/html; charset=utf-8", is_head)

        # Panel Admin API
        if path.startswith(PANEL_PREFIX + "/api/"):
            # CSRF defence-in-depth: state-changing admin calls (login
            # excepted) must carry a same-origin Origin header. Bearer
            # routes (agent/sub/ota) are handled elsewhere, unaffected.
            if self.command in ("POST", "PUT", "DELETE"):
                # Login included: Origin required when present (login CSRF);
                # other mutations always require a same-origin Origin.
                is_login = path == PANEL_PREFIX + "/api/login"
                if not self._origin_ok(required=not is_login):
                    return self.send_json(403, {"error": "CSRF check failed: missing or cross-origin Origin"})
            return self._handle_admin_api(path[len(PANEL_PREFIX + "/api"):], qs)

        # OTA iOS install & upload routes: /ota/upload and /ota/<slug>/...
        if path.startswith("/ota/"):
            return self._handle_ota(path[5:], is_head)

        # Subscription routes: /sub/<token>/... and legacy /<legacy_token>/...
        if path.startswith("/sub/"):
            rest = path[5:]
            parts = rest.split("/", 1)
            if len(parts) == 2:
                return self._handle_subscription(parts[0], parts[1], f"/sub/{parts[0]}", is_head)

        legacy_token = db.get_setting("legacy_sub_token", "")
        if legacy_token and path.startswith(f"/{legacy_token}/"):
            rest = path[len(legacy_token) + 2:]
            return self._handle_subscription(legacy_token, rest, f"/{legacy_token}", is_head)

        self.send_text(404, "Not Found")

    def _serve_local_file(self, filepath, content_type, is_head=False, etag="", extra_headers=None):
        if not filepath or not os.path.isfile(filepath):
            return self.send_text(404, "Not Found")
        st = os.stat(filepath)
        size = st.st_size
        if not etag:
            etag = f'"{size:x}-{st.st_mtime_ns:x}"'
        inm = self.headers.get("If-None-Match", "")
        if inm and inm == etag:
            self.send_response(304)
            self._security_headers()
            self.send_header("ETag", etag)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if content_type.startswith("text/html") and not (extra_headers or {}).get("Content-Security-Policy"):
            # Panel UI: inline script/style are used, but no external origins,
            # no framing, no plugins/base hijack.
            self._security_headers(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; font-src 'self' data:; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        else:
            self._security_headers(csp=(extra_headers or {}).get("Content-Security-Policy"))
        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() == "content-security-policy":
                    continue  # already sent via _security_headers
                self.send_header(k, v)
        self.send_header("Cache-Control", "no-store")
        self.send_header("ETag", etag)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        if not is_head:
            with open(filepath, "rb") as f, _db_lock_released():
                shutil.copyfileobj(f, self.wfile)

    def _handle_ota(self, rest, is_head=False):
        data_root = os.environ.get("TSUBASA_PANEL_DATA", os.path.join(BASE_DIR, "data"))
        cfg_file = os.path.join(data_root, "ota_config.json")
        if not os.path.isfile(cfg_file):
            return self.send_text(404, "Not Found")
        try:
            with open(cfg_file, "r", encoding="utf-8") as cf:
                cfg = json.load(cf)
        except Exception:
            return self.send_text(500, "OTA config error")
        slug = str(cfg.get("slug") or "")
        if not re.match(r"^[A-Za-z0-9_-]{8,128}$", slug):
            return self.send_text(404, "Not Found")
        token = str(cfg.get("token") or "")
        if not slug or not token:
            return self.send_text(404, "Not Found")
        ota_dir = os.path.join(data_root, "ota", slug)
        os.makedirs(ota_dir, exist_ok=True)

        # Authenticated snapshot endpoint: POST /ota/snapshot (keep current as .prev)
        if rest == "snapshot" and self.command == "POST":
            auth = (self.headers.get("Authorization") or "").strip()
            if not hmac.compare_digest(auth, f"Bearer {token}"):
                return self.send_json(401, {"error": "Unauthorized"})
            if not os.path.isfile(os.path.join(ota_dir, "Yamabiko.ipa")):
                return self.send_json(200, {"ok": True, "snapshot": False, "reason": "no current IPA"})
            if not rate_limit_hit(f"ota-snapshot:{self.client_ip()}", 30, 3600):
                return self.send_json(429, {"error": "Too many requests"})
            with _ota_lock:
                prev_dir = ota_dir + ".prev"
                tmp_dir = prev_dir + f".tmp{os.getpid()}.{secrets.token_hex(4)}"
                os.makedirs(tmp_dir, exist_ok=True)
                try:
                    for fn in ("Yamabiko.ipa", "manifest.plist", "index.html", "icon.png"):
                        src = os.path.join(ota_dir, fn)
                        if os.path.isfile(src):
                            shutil.copy2(src, os.path.join(tmp_dir, fn))
                    shutil.rmtree(prev_dir, ignore_errors=True)
                    os.replace(tmp_dir, prev_dir)
                finally:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
            return self.send_json(200, {"ok": True, "snapshot": True})

        # Authenticated upload endpoint: POST /ota/upload?name=<filename>
        if rest == "upload" and self.command == "POST":
            auth = (self.headers.get("Authorization") or "").strip()
            expected = f"Bearer {token}"
            if not hmac.compare_digest(auth, expected):
                return self.send_json(401, {"error": "Unauthorized"})
            parsed_q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            fname = os.path.basename((parsed_q.get("name", [""])[0] or "").strip())
            if fname not in ("Yamabiko.ipa", "manifest.plist", "index.html", "icon.png"):
                return self.send_json(400, {"error": "Invalid filename"})
            try:
                raw_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return self.send_json(400, {"error": "Invalid Content-Length"})
            caps = {"Yamabiko.ipa": 200 * 1024 * 1024, "manifest.plist": 1024 * 1024,
                    "index.html": 1024 * 1024, "icon.png": 5 * 1024 * 1024}
            if raw_len <= 0 or raw_len > caps[fname]:
                return self.send_json(413, {"error": "File size out of bounds"})
            if not rate_limit_hit(f"ota-upload:{self.client_ip()}", 60, 3600):
                return self.send_json(429, {"error": "Too many requests"})
            dst = os.path.join(ota_dir, fname)
            tmp_dst = dst + f".tmp{os.getpid()}.{secrets.token_hex(4)}"
            remaining = raw_len
            with open(tmp_dst, "wb") as out_f:
                while remaining > 0:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    out_f.write(chunk)
                    remaining -= len(chunk)
            if remaining != 0:
                try:
                    os.remove(tmp_dst)
                except OSError:
                    pass
                return self.send_json(400, {"error": "Incomplete upload"})
            # Content sanity: an OTA token must not turn the panel origin
            # into arbitrary hosted content beyond the install page shape.
            try:
                with open(tmp_dst, "rb") as vf:
                    head = vf.read(8)
                if fname == "Yamabiko.ipa" and not head.startswith(b"PK\x03\x04"):
                    raise ValueError("ipa must be a zip")
                if fname == "icon.png" and not head.startswith(b"\x89PNG"):
                    raise ValueError("icon must be png")
                if fname == "manifest.plist":
                    with open(tmp_dst, "rb") as vf:
                        plistlib.load(vf)
            except Exception as e:
                try:
                    os.remove(tmp_dst)
                except OSError:
                    pass
                return self.send_json(400, {"error": f"Invalid OTA file: {e}"})
            with _ota_lock:
                os.replace(tmp_dst, dst)
            return self.send_json(200, {"ok": True, "file": fname, "size": raw_len})

        # Public unguessable slug serving
        prefix = slug + "/"
        if rest == slug or rest == prefix:
            target = "index.html"
        elif rest.startswith(prefix):
            target = os.path.basename(rest[len(prefix):])
        else:
            return self.send_text(404, "Not Found")
        if target not in ("Yamabiko.ipa", "manifest.plist", "index.html", "icon.png"):
            return self.send_text(404, "Not Found")
        ctype_map = {
            "index.html": "text/html; charset=utf-8",
            "manifest.plist": "application/xml; charset=utf-8",
            "Yamabiko.ipa": "application/octet-stream",
            "icon.png": "image/png",
        }
        extra = None
        if target == "index.html":
            extra = {"Content-Security-Policy": "sandbox allow-scripts; frame-ancestors 'none'"}
        return self._serve_local_file(os.path.join(ota_dir, target), ctype_map[target], is_head, extra_headers=extra)

    def _handle_subscription(self, token, rest, sub_prefix, is_head=False):
        # Pre-read the only request body (error-logs) before the DB lock so
        # a slow uploader cannot stall heartbeats; then serialize all
        # subscription DB work with agent/admin writers (cycle roll vs
        # billing, device binding, file import vs download). Network
        # fetches and response writes release the lock internally.
        self._pre_read_raw = None
        if rest in ("error-logs", "error_logs") and self.command == "POST":
            try:
                raw_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return self.send_json(400, {"error": "Invalid Content-Length"})
            if raw_len <= 0 or raw_len > 262144:
                return self.send_json(413, {"error": "Report size must be between 1 and 262144 bytes"})
            self._pre_read_raw = self.rfile.read(raw_len)
        with db._db_lock:
            return self._handle_subscription_locked(token, rest, sub_prefix, is_head)

    def _handle_subscription_locked(self, token, rest, sub_prefix, is_head=False):
        conn = db.get_conn()
        try:
            u = conn.execute("SELECT * FROM users WHERE sub_token=?", (db.encrypt_field("users.sub_token", token),)).fetchone()
            if not u:
                return self.send_text(404, "Not Found")
            # Roll quota cycle first so an exceeded user recovers in the
            # new cycle even before any agent heartbeat arrives.
            roll_user_cycle_if_needed(conn, u)
            u = conn.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()

            # Record client version headers (or fallback to User-Agent)
            ua = (self.headers.get("User-Agent") or "").strip()[:120]
            c_ver = (self.headers.get("X-Yamabiko-Version") or "").strip()[:40]
            c_gen_s = (self.headers.get("X-Yamabiko-Gen") or "").strip()
            c_mgr = (self.headers.get("X-Manager-Version") or "").strip()[:40]
            c_host = (self.headers.get("X-Client-Host") or "").strip()[:80]
            c_dev = (self.headers.get("X-Device-Id") or "").strip()[:80]
            if not c_ver and ua:
                m_ua = re.search(r"yamabiko[/\s_-]*(\d+\.\d+)", ua, re.IGNORECASE)
                if m_ua:
                    c_ver = m_ua.group(1)
            if not c_mgr and ua:
                m_mg = re.search(r"yamabiko-manager[/\s_-]*(\d+\.\d+)", ua, re.IGNORECASE)
                if m_mg:
                    c_mgr = m_mg.group(1)
            if not c_host and ua:
                c_host = ua[:40]
            try:
                c_gen = int(c_gen_s) if c_gen_s else db.parse_generation(c_ver)
            except ValueError:
                c_gen = db.parse_generation(c_ver)
            conn.execute(
                """UPDATE users SET
                     last_client_version=CASE WHEN ?!='' THEN ? ELSE last_client_version END,
                     last_client_gen=CASE WHEN ?>0 THEN ? ELSE last_client_gen END,
                     last_manager_version=CASE WHEN ?!='' THEN ? ELSE last_manager_version END,
                     last_client_host=CASE WHEN ?!='' THEN ? ELSE last_client_host END,
                     last_client_seen=?
                   WHERE id=?""",
                (c_ver, c_ver, c_gen, c_gen, c_mgr, c_mgr, c_host, c_host, db.now_iso(), u["id"]),
            )
            u = conn.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()

            if rest in ("mesh-invite", "mesh_invite") and self.command in ("GET", "POST"):
                if not user_is_active(u):
                    return self.send_json(403, {"error": "用户已禁用或过期"})
                keys = u.keys()
                is_adm = ((u["username"] or "").strip().lower() == "admin")
                raw_m = u["allow_mesh"] if "allow_mesh" in keys else None
                allow_m = (1 if is_adm else 0) if raw_m is None else (1 if int(raw_m or 0) != 0 else 0)
                if not allow_m:
                    return self.send_json(403, {"error": "该用户未开启 Tsubasa Mesh 组网权限"})
                if not mesh_invite_rate_ok(conn, u["username"]):
                    return self.send_json(429, {"error": "邀请码生成过于频繁，请稍后再试"})
                # A subscription token never mints manage rights (not even
                # for the admin user); manage invites go through the
                # authenticated admin panel only.
                rights = "leave,open"
                ok_m, out_m = mesh_generate_invite(rights)
                if not ok_m:
                    return self.send_json(500, {"error": out_m})
                fresh = conn.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
                if not fresh or not user_is_active(fresh) or not user_allows_mesh(fresh):
                    return self.send_json(403, {"error": "用户状态已变更，邀请码已作废"})
                db.log_audit(conn, u["username"], "sub_mesh_invite", u["username"], f"rights={rights}", self.client_ip())
                return self.send_json(200, {"invite": out_m, "rights": rights, "expires_hours": 24, "username": u["username"]})

            if rest in ("error-logs", "error_logs") and self.command == "POST":
                if not user_is_active(u):
                    return self.send_json(403, {"error": "用户已禁用或过期"})
                if not rate_limit_hit(f"error-logs:user:{u['id']}", 30, 3600) or \
                        not rate_limit_hit(f"error-logs:ip:{self.client_ip()}", 60, 3600):
                    return self.send_json(429, {"error": "日志上传过于频繁，请稍后再试"})
                try:
                    raw_body = getattr(self, "_pre_read_raw", None)
                    if raw_body is None:
                        raw_len = int(self.headers.get("Content-Length") or "0")
                        if raw_len <= 0 or raw_len > 262144:
                            return self.send_json(413, {"error": "Report size must be between 1 and 262144 bytes"})
                        raw_body = self.rfile.read(raw_len)
                    body = json.loads(raw_body.decode("utf-8", errors="replace"))
                    if not isinstance(body, dict):
                        return self.send_json(400, {"error": "JSON object required"})
                except Exception as e:
                    return self.send_json(400, {"error": f"Invalid JSON: {e}"})
                device_id = str(body.get("device_id") or c_dev or "")[:120]
                host = str(body.get("host") or c_host or "")[:120]
                report = redact_secrets(str(body.get("report") or "").strip())[:200000]
                if token:
                    report = report.replace(token, "<redacted>")
                if not report:
                    return self.send_json(400, {"error": "Missing report"})
                now_ts = db.now_iso()
                client_ip = self.client_ip()
                cur = conn.execute(
                    """INSERT INTO client_error_logs
                       (user_id, username, device_id, host, client_version, ip, report, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (u["id"], u["username"], device_id, host, c_ver, client_ip, report, now_ts),
                )
                row_id = cur.lastrowid
                # Keep latest ~500 error reports (id-threshold prune, no scan)
                conn.execute("DELETE FROM client_error_logs WHERE id <= ?", (row_id - 500,))
                db.log_audit(conn, u["username"], "client_error_log", device_id or host, f"id={row_id} len={len(report)}", client_ip)
                conn.commit()
                try:
                    append_client_error_jsonl({
                        "id": row_id, "user_id": u["id"], "username": u["username"],
                        "device_id": device_id, "host": host, "client_version": c_ver,
                        "ip": client_ip, "created_at": now_ts, "report": report,
                    })
                except Exception:
                    pass
                return self.send_json(200, {"ok": True, "id": row_id})

            if rest == "nodes.txt":
                effective_gen = c_gen if c_gen else int(u["last_client_gen"] or 0)
                effective_ver = c_ver or (u["last_client_version"] or "")
                c_real_ipv4 = (self.headers.get("X-Real-Client-IPv4") or "").strip()[:64]
                c_act_node = (self.headers.get("X-Active-Node") or "").strip()[:80]
                c_act_fam = (self.headers.get("X-Active-Family") or "").strip()[:16]
                c_act_addr = (self.headers.get("X-Active-Addr") or "").strip()[:120]
                c_upd_status = (self.headers.get("X-Update-Status") or "").strip()[:200]
                c_upd_at = (self.headers.get("X-Update-At") or "").strip()[:40]
                if user_is_active(u):
                    dev_status, dev_msg = check_and_bind_device(conn, u, c_dev, c_host, self.client_ip(), real_ipv4=c_real_ipv4, manager_ver=c_mgr, client_ver=c_ver, active_node=c_act_node, active_family=c_act_fam, active_addr=c_act_addr, update_status=c_upd_status, update_at=c_upd_at)
                else:
                    dev_status, dev_msg = "ok", ""  # build_nodes_txt renders disabled status; no binding side effects
                bump_state_rev("sub")
                u = conn.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
                if dev_status != "ok":
                    body = build_nodes_txt(conn, u, sub_prefix, client_gen=effective_gen, client_ver=effective_ver, status_override=dev_status, message_override=dev_msg)
                    raw = body.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Autostart", "true" if u["autostart"] else "false")
                    self.send_header("X-Tsubasa-Status", dev_status)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    if not is_head:
                        self.wfile.write(raw)
                    return
                # Record migration when a client fetching nodes.txt matches a server's active staging version
                if user_is_active(u) and effective_ver:
                    all_srvs = conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()
                    for s_row in all_srvs:
                        if not user_can_use_server(u, s_row):
                            continue
                        upg = server_upgrade_info(s_row)
                        if upg.get("stage_status") == "active" and client_matches_stage(s_row, upg, client_gen=effective_gen, client_ver=effective_ver):
                            if record_user_migration(conn, s_row, upg, u, "subscription", client_ver=effective_ver, ip=self.client_ip()):
                                conn.execute("UPDATE servers SET upgrade_json=? WHERE id=?", (json.dumps(upg, ensure_ascii=False), s_row["id"]))
                eff_tun_ip = get_or_alloc_device_tun_ip(conn, u, c_dev, c_host) if c_dev else (u["tun_ip"] or "")
                body = build_nodes_txt(conn, u, sub_prefix, client_gen=effective_gen, client_ver=effective_ver, tun_ip_override=eff_tun_ip)
                # Old managers (<=2.14) check manifest at most every 6h when nodes
                # returns 304, so a script update can sit unpulled for hours.
                # If the client's manager is older than stable, append a marker
                # line: body/ETag changes -> 200 -> client syncs manifest now.
                if c_mgr:
                    _mgr_row = conn.execute(
                        "SELECT version, sha256 FROM client_releases WHERE channel='stable' AND rel_path='manager.ps1' AND enabled=1"
                    ).fetchone()
                    if _mgr_row and version_tuple(c_mgr) < version_tuple(_mgr_row["version"] or ""):
                        body += f"# force-manifest-sync={(_mgr_row['sha256'] or '')[:16]}\n"
                etag = f'"{sha256_bytes(body.encode("utf-8"))[:16]}"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                raw = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self._security_headers()
                self.send_header("Cache-Control", "no-store")
                self.send_header("ETag", etag)
                self.send_header("X-Autostart", "true" if u["autostart"] else "false")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(raw)
                return

            def _device_gate(strict_device=True):
                """Active + device-limit gate for manifest/file downloads.
                Manifest fetchers send X-Device-Id, so omission must not
                bypass the limit there (same as nodes.txt). File downloads
                from the current Windows manager do NOT send the header
                yet, so files enforce the limit only when a device id is
                presented; strict file gating waits on a manager update
                adding the header (manager changes need user confirmation)."""
                if not user_is_active(u):
                    return 403, {"error": "用户已禁用、过期或流量超额"}
                max_dev = int(u["max_devices"] or 0) if "max_devices" in u.keys() else 0
                if max_dev != 0 and (strict_device or c_dev):
                    if c_dev and any(isinstance(d, dict) and d.get("id") == c_dev for d in get_bound_devices(u)):
                        return None
                    st, msg = check_and_bind_device(conn, u, c_dev, c_host, self.client_ip(), manager_ver=c_mgr, client_ver=c_ver)
                    if st != "ok":
                        return 403, {"error": msg, "status": st}
                return None

            if rest == "manifest.json":
                gate = _device_gate()
                if gate:
                    return self.send_json(gate[0], gate[1])
                manifest = build_manifest_for_user(conn, u, sub_prefix)
                raw = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
                etag = f'"{sha256_bytes(raw)[:16]}"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(raw)
                return

            # Geosite resolved category: /sub/<token>/geosite-resolved/<name>
            # Whole include: graph flattened server-side into one file, so
            # the client needs a single request (cn = 363 files otherwise).
            if rest.startswith("geosite-resolved/") and self.command in ("GET", "HEAD"):
                if not user_is_active(u):
                    return self.send_json(403, {"error": "用户已禁用或过期"})
                if not rate_limit_hit(f"geosite:user:{u['id']}", 2000, 3600):
                    return self.send_json(429, {"error": "请求过于频繁"})
                gname = urllib.parse.unquote(rest[len("geosite-resolved/"):]).strip().lower()
                with _db_lock_released():
                    body, gerr, gmissing = geosite_resolved_bytes(gname)
                if body is None:
                    return self.send_json(502, {"error": f"geosite-resolved {gname}: {gerr}"})
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self._security_headers()
                self.send_header("Cache-Control", "no-store")
                if gmissing:
                    self.send_header("X-Geosite-Missing-Files", str(gmissing))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(body)
                return

            # Geosite category proxy: /sub/<token>/geosite/<name>
            if rest.startswith("geosite/") and self.command in ("GET", "HEAD"):
                if not user_is_active(u):
                    return self.send_json(403, {"error": "用户已禁用或过期"})
                if not rate_limit_hit(f"geosite:user:{u['id']}", 2000, 3600):
                    return self.send_json(429, {"error": "请求过于频繁"})
                gname = urllib.parse.unquote(rest[len("geosite/"):]).strip().lower()
                with _db_lock_released():
                    body, gerr = geosite_category_bytes(gname)
                if body is None:
                    return self.send_json(502, {"error": f"geosite {gname}: {gerr}"})
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self._security_headers()
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(body)
                return

            # File download: /sub/<token>/files/<rel> or legacy direct /<token>/<rel>
            rel = rest[6:] if rest.startswith("files/") else rest
            rel = safe_rel_path(rel)
            if not rel:
                return self.send_text(404, "Not Found")
            if "/" not in rel and (rel in ("rules.json", "china-ip.txt") or rel.endswith((".sgmodule", ".js"))):
                if not user_is_active(u):
                    return self.send_json(403, {"error": "用户已禁用、过期或流量超额"})
                rule_path = safe_join(os.path.join(db.DATA_DIR, "rules"), rel)
                if os.path.isfile(rule_path):
                    if rel.endswith(".json"):
                        ctype = "application/json; charset=utf-8"
                    elif rel.endswith(".js"):
                        ctype = "application/javascript; charset=utf-8"
                    else:
                        ctype = "text/plain; charset=utf-8"
                    if rel == "china-ip.txt":
                        return self._serve_local_file(rule_path, ctype, is_head=is_head)
                    # Module/script/rules files embed derived subscription URLs
                    # (script-path, geoip_cn_url). Render them per requester so a
                    # token rotation cannot strand a dead token in the file and
                    # one user never receives another user's token.
                    with open(rule_path, "r", encoding="utf-8") as rf:
                        rendered = rf.read()
                    public_url = db.get_setting("public_url", "https://serve-sub.999330.xyz").rstrip("/")
                    # Any scheme/host carrying a /sub/<token>/ segment, and
                    # the panel host carrying a legacy /<token>/ segment,
                    # is rewritten to the requester's own prefix. A stale
                    # or foreign token must never ride along in a module.
                    rendered = re.sub(
                        r"https?://[^\s\"'<>]+?/sub/[A-Za-z0-9._~-]+/",
                        public_url + sub_prefix + "/",
                        rendered,
                    )
                    pub_host = urllib.parse.urlparse(public_url).netloc
                    if pub_host:
                        rendered = re.sub(
                            r"https?://" + re.escape(pub_host) + r"/[A-Za-z0-9._~-]{8,}/",
                            public_url + sub_prefix + "/",
                            rendered,
                        )
                    # Exact sweep: any other user's token appearing anywhere
                    # (bare, encoded forms aside) becomes the requester's.
                    try:
                        for trow in conn.execute("SELECT sub_token FROM users").fetchall():
                            other = db.decrypt_field("users.sub_token", trow["sub_token"]) or ""
                            if other and other != token and len(other) >= 8 and other in rendered:
                                rendered = rendered.replace(other, token)
                    except Exception:
                        pass
                    rendered = rendered.replace("__SUB_PREFIX__", sub_prefix)
                    raw = rendered.encode("utf-8")
                    etag = f'"{sha256_bytes(raw)[:16]}"'
                    if self.headers.get("If-None-Match", "") == etag:
                        self.send_response(304)
                        self._security_headers()
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self._security_headers()
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    if not is_head:
                        self.wfile.write(raw)
                    return
                return self.send_text(404, "Not Found")

            gate = _device_gate(strict_device=False)
            if gate:
                return self.send_json(gate[0], gate[1])
            allow_mesh = user_allows_mesh(u)
            if not allow_mesh and is_mesh_release_file(rel):
                return self.send_text(404, "Not Found")

            channel = (u["channel"] or "stable").lower()
            if channel == "pinned":
                # Pinned = no client updates; direct file links must not
                # fall back to stable behind the empty manifest's back.
                return self.send_text(403, "Forbidden")
            r = None
            if channel == "canary":
                r = conn.execute("SELECT * FROM client_releases WHERE channel='canary' AND rel_path=? AND enabled=1", (rel,)).fetchone()
            if not r:
                r = conn.execute("SELECT * FROM client_releases WHERE channel='stable' AND rel_path=? AND enabled=1", (rel,)).fetchone()
            if not r:
                return self.send_text(404, "Not Found")
            if rel.lower() == "yamabiko.exe" and r["generation"]:
                if not can_push_generation_to_user(conn, u, int(r["generation"])):
                    return self.send_text(404, "Not Found")

            fpath = safe_join(db.FILES_DIR, r["storage_name"])
            if not fpath:
                return self.send_text(404, "Not Found")
            ctype = mimetypes.guess_type(rel)[0] or "application/octet-stream"
            if rel.lower().endswith((".ps1", ".bat", ".cmd", ".txt", ".toml")):
                ctype = "text/plain; charset=utf-8"
            if not allow_mesh and rel.lower() == "manager.ps1":
                if not os.path.isfile(fpath):
                    return self.send_text(404, "Not Found")
                with open(fpath, "rb") as rf:
                    rendered = render_client_file_bytes(rel, rf.read(), allow_mesh=False)
                etag = f'"{sha256_bytes(rendered)[:16]}"'
                if self.headers.get("If-None-Match", "") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self._security_headers()
                self.send_header("Cache-Control", "no-store")
                self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(rendered)))
                self.end_headers()
                if not is_head:
                    self.wfile.write(rendered)
                return
            return self._serve_local_file(fpath, ctype, is_head=is_head, etag=f'"{r["sha256"][:16]}"')
        finally:
            conn.close()

    def _handle_agent_api(self, path):
        # Read the network body BEFORE the global DB lock: a slow agent
        # must not stall every other heartbeat/admin write.
        try:
            body = self.read_json_body(max_bytes=4 * 1024 * 1024)
        except Exception as e:
            return self.send_json(400, {"error": str(e)})
        with db._db_lock:
            conn = db.get_conn()
            try:
                srv = self.get_agent_server(conn)
                if not srv:
                    return self.send_json(401, {"error": "unauthorized"})

                # All heartbeat/task_result writes commit atomically: a crash
                # or error mid-heartbeat must not leave traffic counters,
                # presence and task states half-applied (autocommit would).
                conn.execute("BEGIN IMMEDIATE")
                srv = conn.execute("SELECT * FROM servers WHERE id=?", (srv["id"],)).fetchone()

                if path == "/api/agent/heartbeat" and self.command == "POST":
                    roll_all_user_cycles(conn)
                    run_retention_cleanup(conn)
                    q = body.get("quota") if isinstance(body.get("quota"), dict) else {}
                    upg = server_upgrade_info(srv)
                    # Stage state is created by panel tasks, never by agent
                    # assertion: a forged stage_status must not fabricate a
                    # migration or trigger auto-close of the old port.
                    stage_active = upg.get("stage_status") == "active"
                    st_status = body.get("stage_status") or "none"
                    if stage_active and st_status == "none":
                        # Agent reports the staging instance is gone.
                        upg["stage_status"] = "none"
                        stage_active = False
                    if stage_active:
                        upg.setdefault("auto_close_old_port", True)
                        upg.setdefault("migrated_users", {})
                        upg.setdefault("stage_bytes_up", 0)
                        upg.setdefault("stage_bytes_down", 0)

                    det_iface = str(body.get("detected_interface") or "").strip()
                    srv_iface = srv["interface"] or "eth0"
                    if det_iface and _IFACE_RE.match(det_iface) and det_iface != srv_iface and srv_iface == "eth0":
                        srv_iface = det_iface

                    # Server quota: panel decides lock from its own limit;
                    # counters are monotonic within a cycle (no unlock by
                    # reporting smaller numbers). Cycle key must be a
                    # plausible recent date.
                    new_ck = srv["quota_cycle_key"] or ""
                    ck_raw = str(q.get("cycle_key") or "").strip()
                    if ck_raw:
                        try:
                            ck_date = dt.date.fromisoformat(ck_raw[:10])
                            if abs((db.now_dt().date() - ck_date).days) <= 62:
                                new_ck = ck_date.isoformat()
                        except ValueError:
                            pass
                    if srv["quota_cycle_key"] and new_ck and new_ck != srv["quota_cycle_key"]:
                        conn.execute(
                            "INSERT INTO traffic_history(entity_type, entity_id, entity_name, cycle_key, bytes_rx, bytes_tx, exceeded, archived_at) VALUES('server',?,?,?,?,?,?,?)",
                            (srv["id"], srv["name"], srv["quota_cycle_key"], srv["quota_rx"], srv["quota_tx"], srv["quota_locked"], db.now_iso()),
                        )
                    q_rx = _counter_val(q.get("rx", 0)) or 0
                    q_tx = _counter_val(q.get("tx", 0)) or 0
                    if new_ck == (srv["quota_cycle_key"] or ""):
                        q_rx = max(q_rx, int(srv["quota_rx"] or 0))
                        q_tx = max(q_tx, int(srv["quota_tx"] or 0))
                    q_limit = valid_quota_gb(srv["quota_limit_gb"]) or 0
                    q_units = int(srv["quota_units"] or 1000)
                    if q_units not in (1000, 1024):
                        q_units = 1000
                    q_mode = (srv["quota_mode"] or "both").strip().lower()
                    q_used = q_rx if q_mode == "rx" else (q_tx if q_mode == "tx" else q_rx + q_tx)
                    q_locked = 1 if (q_limit > 0 and q_used >= int(round(q_limit * (q_units ** 3)))) else 0

                    authorized = authorized_usernames_for_server(conn, srv)
                    main_users = sanitize_agent_users(body.get("users"))
                    stage_users = sanitize_agent_users(body.get("stage_users")) if stage_active else []
                    final_main = sanitize_agent_users(body.get("final_users"))
                    final_stage = sanitize_agent_users(body.get("final_stage_users")) if stage_active else []
                    if not claim_final_batch(conn, srv["id"], "main", body.get("final_id"), final_main):
                        final_main = []
                    if not claim_final_batch(conn, srv["id"], "stage", body.get("final_id"), final_stage):
                        final_stage = []
                    main_sessions_total = sum(u["sessions"] for u in main_users if u["name"].removesuffix("__prev") in authorized)
                    stage_sessions_total = sum(u["sessions"] for u in stage_users if u["name"].removesuffix("__prev") in authorized)

                    # Apply final_users first (from previous reload removal), then active users per instance.
                    # Keep __prev password-rotation grace counters isolated in dedicated columns so they never ping-pong.
                    for fu in final_main:
                        apply_user_traffic_delta(conn, srv["id"], fu["name"], fu["bytes_from_client"], fu["bytes_to_client"], 0, 0, is_final=True, instance="main", update_presence=False, authorized=authorized)

                    stage_du_total = 0
                    stage_dd_total = 0
                    for fsu in final_stage:
                        du, dd = apply_user_traffic_delta(conn, srv["id"], fsu["name"], fsu["bytes_from_client"], fsu["bytes_to_client"], 0, 0, is_final=True, instance="stage", update_presence=False, authorized=authorized)
                        stage_du_total += du
                        stage_dd_total += dd

                    seen_main_base = set()
                    seen_main_prev = set()
                    main_presence = {}
                    for um in main_users:
                        uname = um.get("name", "")
                        if uname:
                            is_prev = uname.endswith("__prev")
                            base_name = uname[:-6] if is_prev else uname
                            if base_name in authorized:
                                seen_main_base.add(base_name)
                                if is_prev:
                                    seen_main_prev.add(base_name)
                            if base_name in authorized:
                                ps, pf = main_presence.get(base_name, (0, 0))
                                main_presence[base_name] = (ps + um["sessions"], pf + um["flows"])
                        apply_user_traffic_delta(conn, srv["id"], uname, um["bytes_from_client"], um["bytes_to_client"], 0, 0, is_final=False, instance="main", update_presence=False, authorized=authorized)

                    seen_stage_base = set()
                    seen_stage_prev = set()
                    stage_presence = {}
                    for sm in stage_users:
                        uname = sm.get("name", "")
                        if uname:
                            is_prev = uname.endswith("__prev")
                            base_name = uname[:-6] if is_prev else uname
                            if base_name in authorized:
                                seen_stage_base.add(base_name)
                                if is_prev:
                                    seen_stage_prev.add(base_name)
                            if base_name in authorized:
                                ps, pf = stage_presence.get(base_name, (0, 0))
                                stage_presence[base_name] = (ps + sm["sessions"], pf + sm["flows"])
                        du, dd = apply_user_traffic_delta(conn, srv["id"], uname, sm["bytes_from_client"], sm["bytes_to_client"], 0, 0, is_final=False, instance="stage", update_presence=False, authorized=authorized)
                        stage_du_total += du
                        stage_dd_total += dd

                    # Write aggregated sessions/flows once per base username and clear ended __prev baselines
                    all_ust = conn.execute(
                        "SELECT t.user_id, t.cycle_key, u.username, u.quota_cycle_key FROM user_server_traffic t JOIN users u ON u.id=t.user_id WHERE t.server_id=?",
                        (srv["id"],),
                    ).fetchall()
                    for row_u in all_ust:
                        un = row_u["username"]
                        is_cur_ck = (row_u["cycle_key"] == row_u["quota_cycle_key"])
                        if is_cur_ck and un in main_presence:
                            ms, mf = main_presence[un]
                            conn.execute(
                                "UPDATE user_server_traffic SET sessions=?, flows=? WHERE user_id=? AND server_id=? AND cycle_key=?",
                                (ms, mf, row_u["user_id"], srv["id"], row_u["cycle_key"]),
                            )
                        elif un not in seen_main_base:
                            conn.execute(
                                "UPDATE user_server_traffic SET sessions=0, flows=0 WHERE user_id=? AND server_id=? AND cycle_key=?",
                                (row_u["user_id"], srv["id"], row_u["cycle_key"]),
                            )
                        if un not in seen_main_prev:
                            conn.execute(
                                "UPDATE user_server_traffic SET last_prev_raw_up=0, last_prev_raw_down=0 WHERE user_id=? AND server_id=? AND cycle_key=?",
                                (row_u["user_id"], srv["id"], row_u["cycle_key"]),
                            )

                        if is_cur_ck and un in stage_presence:
                            ss_cnt, sf_cnt = stage_presence[un]
                            conn.execute(
                                "UPDATE user_server_traffic SET stage_sessions=?, stage_flows=? WHERE user_id=? AND server_id=? AND cycle_key=?",
                                (ss_cnt, sf_cnt, row_u["user_id"], srv["id"], row_u["cycle_key"]),
                            )
                        elif un not in seen_stage_base:
                            if upg.get("stage_status") == "active":
                                conn.execute(
                                    "UPDATE user_server_traffic SET stage_sessions=0, stage_flows=? WHERE user_id=? AND server_id=? AND cycle_key=?",
                                    (0, row_u["user_id"], srv["id"], row_u["cycle_key"]),
                                )
                            else:
                                conn.execute(
                                    "UPDATE user_server_traffic SET stage_sessions=0, stage_flows=0, last_stage_raw_up=0, last_stage_raw_down=0 WHERE user_id=? AND server_id=? AND cycle_key=?",
                                    (row_u["user_id"], srv["id"], row_u["cycle_key"]),
                                )
                        if un not in seen_stage_prev:
                            conn.execute(
                                "UPDATE user_server_traffic SET last_stage_prev_raw_up=0, last_stage_prev_raw_down=0 WHERE user_id=? AND server_id=? AND cycle_key=?",
                                (row_u["user_id"], srv["id"], row_u["cycle_key"]),
                            )

                    # Accumulate stage instance traffic & record migrated users
                    if upg.get("stage_status") == "active":
                        upg["stage_bytes_up"] = int(upg.get("stage_bytes_up") or 0) + stage_du_total
                        upg["stage_bytes_down"] = int(upg.get("stage_bytes_down") or 0) + stage_dd_total
                        upg["stage_sessions"] = stage_sessions_total
                        upg["stage_flows"] = min(1000000, _counter_val(body.get("stage_flows")) or 0)
                        for su in (stage_users + final_stage):
                            raw_b = su["bytes_from_client"] + su["bytes_to_client"]
                            su_sess = su["sessions"]
                            if raw_b > 0 or su_sess > 0:
                                _su_name = su["name"]
                                _su_name = _su_name[:-6] if _su_name.endswith("__prev") else _su_name
                                if _su_name not in authorized:
                                    continue
                                u_row = conn.execute("SELECT * FROM users WHERE username=?", (_su_name,)).fetchone()
                                if u_row:
                                    record_user_migration(
                                        conn, srv, upg, u_row,
                                        via="stage_port",
                                        client_ver=u_row["last_client_version"] or upg.get("stage_version") or "",
                                        stage_bytes=raw_b,
                                        stage_sessions=su_sess,
                                        ip=self.client_ip(),
                                    )

                    _hb_version = str(body.get("version") or "").strip()
                    if not _VERSION_RE.match(_hb_version):
                        _hb_version = ""
                    _hb_gen = _counter_val(body.get("generation")) or 0
                    if _hb_gen > 9999 or (_hb_version and db.parse_generation(_hb_version) not in (0, _hb_gen)):
                        _hb_gen = db.parse_generation(_hb_version)
                    _hb_wire = _counter_val(body.get("wire_protocol")) or 0
                    if _hb_wire > 9999:
                        _hb_wire = 0
                    _hb_agent_ver = str(body.get("agent_version") or "").strip()
                    if not _VERSION_RE.match(_hb_agent_ver):
                        _hb_agent_ver = ""
                    _hb_svc = str(body.get("service_status") or "unknown").strip().lower()
                    if _hb_svc not in ("active", "inactive", "failed", "activating", "deactivating", "unknown", "none"):
                        _hb_svc = "unknown"
                    conn.execute(
                        """UPDATE servers SET
                             ipv4=CASE WHEN ?!='' THEN ? ELSE ipv4 END,
                             ipv6=CASE WHEN ?!='' THEN ? ELSE ipv6 END,
                             interface=?,
                             version=CASE WHEN ?!='' THEN ? ELSE version END,
                             generation=CASE WHEN ?>0 THEN ? ELSE generation END,
                             wire_protocol=CASE WHEN ?>0 THEN ? ELSE wire_protocol END,
                             service_status=?,
                             online=1,
                             last_seen=?,
                             quota_cycle_key=?,
                             quota_rx=?,
                             quota_tx=?,
                             quota_locked=?,
                             active_sessions=?,
                             active_flows=?,
                             upgrade_json=?,
                             agent_version=CASE WHEN ?!='' THEN ? ELSE agent_version END
                           WHERE id=?""",
                        (
                            valid_ipv4(body.get("ipv4")), valid_ipv4(body.get("ipv4")),
                            valid_ipv6(body.get("ipv6")), valid_ipv6(body.get("ipv6")),
                            srv_iface,
                            _hb_version, _hb_version,
                            _hb_gen, _hb_gen,
                            _hb_wire, _hb_wire,
                            _hb_svc,
                            db.now_iso(),
                            new_ck,
                            q_rx,
                            q_tx,
                            q_locked,
                            main_sessions_total + stage_sessions_total,
                            min(1000000, _counter_val(body.get("active_flows")) or 0),
                            json.dumps(upg, ensure_ascii=False),
                            _hb_agent_ver, _hb_agent_ver,
                            srv["id"],
                        ),
                    )

                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (srv["id"],)).fetchone()

                    # Auto-close old service port once all eligible active users have switched and old port has 0 sessions
                    if upg.get("stage_status") == "active" and upg.get("auto_close_old_port", True) and not upg.get("auto_close_error"):
                        eligible = get_eligible_users_for_server(conn, srv)
                        mig_map = upg.get("migrated_users") or {}
                        all_switched = len(eligible) > 0 and all(u["username"] in mig_map for u in eligible)
                        if all_switched and main_sessions_total == 0:
                            existing_close = conn.execute(
                                """SELECT id FROM server_tasks
                                   WHERE server_id=? AND task_type IN ('close_old_port','finalize_major_upgrade','abort_major_upgrade')
                                     AND status IN ('pending','running') LIMIT 1""",
                                (srv["id"],),
                            ).fetchone()
                            if not existing_close:
                                close_pl = {
                                    "reason": "all_users_migrated",
                                    "migrated_count": len(eligible),
                                    "stage_port": int(upg.get("stage_port") or 0),
                                    "hop_range": srv["hop_range"] or "",
                                    "interface": srv["interface"] or "eth0",
                                    "tun_addr": srv["tun_addr"] or "10.9.0.1/24",
                                    "obfs_prefix": srv["obfs_prefix"] or "tls",
                                    "look_mode": (srv["look_mode"] if "look_mode" in srv.keys() else "") or "",
                                    "look_name": (srv["look_name"] if "look_name" in srv.keys() else "") or "",
                                    "outbound_policy": normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in srv.keys() else "auto"),
                                }
                                conn.execute(
                                    "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                                    (srv["id"], "close_old_port", json.dumps(close_pl, ensure_ascii=False), db.now_iso()),
                                )
                                db.log_audit(
                                    conn,
                                    "system",
                                    "auto_close_old_port",
                                    srv["name"],
                                    f"全员 {len(eligible)}/{len(eligible)} 已切换且旧端口 0 会话，自动关闭旧端口 :{srv['port']} 并保留新端口 :{close_pl['stage_port']}",
                                    self.client_ip(),
                                )

                    peers_toml, peers_hash = build_peers_toml_for_server(conn, srv)
                    user_proxy_exits = build_user_proxy_exits_for_server(conn, srv)
                    hb_exit_mode, hb_exit_mesh, hb_exit_pid, hb_exit_proxy = resolve_server_exit_cfg(conn, srv)

                    # Lease expiry: a running task whose result never came
                    # back (agent crash / lost report) returns to pending
                    # for redelivery; the agent dedupes non-idempotent
                    # tasks by id, so redelivery is safe. After 5 attempts
                    # the task is failed instead of blocking forever
                    # (e.g. auto-close waiting on a stuck close task).
                    lease_cutoff = (db.now_dt() - dt.timedelta(minutes=15)).isoformat(timespec="seconds")
                    for rt in conn.execute(
                        "SELECT id, attempts FROM server_tasks WHERE server_id=? AND status='running' AND (started_at='' OR started_at<?)",
                        (srv["id"], lease_cutoff),
                    ).fetchall():
                        if int(rt["attempts"] or 0) >= 5:
                            conn.execute(
                                "UPDATE server_tasks SET status='failed', output='任务多次下发无回报，已放弃', finished_at=? WHERE id=?",
                                (db.now_iso(), rt["id"]),
                            )
                            db.log_audit(conn, "system", "task_lease_expired", srv["name"], f"task={rt['id']}", self.client_ip())
                        else:
                            conn.execute("UPDATE server_tasks SET status='pending' WHERE id=?", (rt["id"],))
                    tasks = conn.execute(
                        "SELECT id, task_type, payload_json FROM server_tasks WHERE server_id=? AND status='pending' ORDER BY id ASC LIMIT 5",
                        (srv["id"],),
                    ).fetchall()
                    task_list = []
                    for t in tasks:
                        tdict = dict(t)
                        if t["task_type"] == "mesh_join":
                            # Mint the invite only now, at delivery over the
                            # authenticated agent channel; the DB row keeps
                            # the invite-free placeholder, so a lost response
                            # redelivers with a fresh invite and no plaintext
                            # invite ever rests in the DB/audit/subscription.
                            members = mesh_active_member_names(conn)
                            if members is not None and srv["name"] in members:
                                conn.execute(
                                    "UPDATE server_tasks SET status='done', output='已是 Mesh 成员，无需入网', finished_at=?, payload_json=? WHERE id=?",
                                    (db.now_iso(), json.dumps({"name": srv["name"], "auto": True}, ensure_ascii=False), t["id"]),
                                )
                                continue
                            ok_inv, invite = mesh_generate_invite(MESH_SERVER_RIGHTS)
                            if not ok_inv:
                                # Stay pending; next heartbeat retries minting.
                                continue
                            tdict["payload_json"] = json.dumps(
                                {"name": srv["name"], "invite": invite}, ensure_ascii=False)
                        conn.execute(
                            "UPDATE server_tasks SET status='running', started_at=?, attempts=COALESCE(attempts,0)+1 WHERE id=?",
                            (db.now_iso(), t["id"]),
                        )
                        task_list.append(tdict)

                    conn.execute("COMMIT")
                    return self.send_json(200, {
                        "ok": True,
                        "peers_toml": peers_toml,
                        "peers_hash": peers_hash,
                        "user_proxy_exits": user_proxy_exits,
                        "pexit_reserved_ports": sorted({int(x["port"]) for x in user_proxy_exits}),
                        "quota_cfg": {
                            "interface": srv["interface"] or "eth0",
                            "limit_gb": valid_quota_gb(srv["quota_limit_gb"]) or 0,
                            "mode": srv["quota_mode"] or "both",
                            "reset_day": int(srv["quota_reset_day"] or 1),
                            "units": int(srv["quota_units"] or 1000),
                        },
                        "server_cfg": {
                            "port": int(srv["port"] or 15300),
                            "hop_range": srv["hop_range"] or "",
                            "extra_udp_ports": (srv["extra_udp_ports"] if "extra_udp_ports" in srv.keys() else "") or "",
                            "interface": srv["interface"] or "eth0",
                            "tun_addr": srv["tun_addr"] or "10.9.0.1/24",
                            "obfs_prefix": srv["obfs_prefix"] or "tls",
                            "look_mode": (srv["look_mode"] if "look_mode" in srv.keys() else "") or "",
                            "look_name": (srv["look_name"] if "look_name" in srv.keys() else "") or "",
                            "outbound_policy": normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in srv.keys() else "auto"),
                            "exit_mode": hb_exit_mode,
                            "exit_mesh_node": hb_exit_mesh,
                            "exit_proxy_id": hb_exit_pid,
                            "exit_proxy": hb_exit_proxy,
                        },
                        "tasks": task_list,
                    })

                if path == "/api/agent/task_result" and self.command == "POST":
                    tid = _counter_val(body.get("task_id")) or 0
                    status = str(body.get("status") or "").strip().lower()
                    output = redact_secrets(str(body.get("output") or ""))[:4000]
                    meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
                    if status not in ("done", "failed"):
                        conn.execute("ROLLBACK")
                        return self.send_json(400, {"error": "status must be done or failed"})
                    t = conn.execute("SELECT * FROM server_tasks WHERE id=? AND server_id=?", (tid, srv["id"])).fetchone()
                    if t and t["status"] in ("done", "failed"):
                        # Replay of a finished task: idempotent ack, no
                        # repeated side effects (port/version/final traffic).
                        conn.execute("COMMIT")
                        return self.send_json(200, {"ok": True, "duplicate": True})
                    if t:
                        authorized = authorized_usernames_for_server(conn, srv)
                        if t["task_type"] == "mesh_join":
                            # Invite was delivery-only; scrub the payload row
                            # regardless (defense in depth) and audit by name.
                            conn.execute(
                                "UPDATE server_tasks SET status=?, output=?, finished_at=?, payload_json=? WHERE id=?",
                                (status, output, db.now_iso(),
                                 json.dumps({"name": srv["name"], "auto": True}, ensure_ascii=False), tid),
                            )
                            db.log_audit(conn, "system", "mesh_autojoin_result", srv["name"],
                                         f"task={tid} status={status}", self.client_ip())
                        else:
                            conn.execute(
                                "UPDATE server_tasks SET status=?, output=?, finished_at=? WHERE id=?",
                                (status, output, db.now_iso(), tid),
                            )
                        # Flush final user metrics reported on stop/promotion/abort
                        for fu in sanitize_agent_users(meta.get("final_main_users")):
                            apply_user_traffic_delta(conn, srv["id"], fu["name"], fu["bytes_from_client"], fu["bytes_to_client"], 0, 0, is_final=True, instance="main", authorized=authorized)
                        upg = server_upgrade_info(srv)
                        stage_du = 0
                        stage_dd = 0
                        for fsu in sanitize_agent_users(meta.get("final_stage_users")):
                            du, dd = apply_user_traffic_delta(conn, srv["id"], fsu["name"], fsu["bytes_from_client"], fsu["bytes_to_client"], 0, 0, is_final=True, instance="stage", authorized=authorized)
                            stage_du += du
                            stage_dd += dd
                        if stage_du or stage_dd:
                            upg["stage_bytes_up"] = int(upg.get("stage_bytes_up") or 0) + stage_du
                            upg["stage_bytes_down"] = int(upg.get("stage_bytes_down") or 0) + stage_dd

                        if t["task_type"] == "upgrade_same_gen" and status == "done":
                            new_ver = str(meta.get("new_version") or "")
                            if _VERSION_RE.match(new_ver):
                                conn.execute(
                                    "UPDATE servers SET version=?, generation=? WHERE id=?",
                                    (new_ver, db.parse_generation(new_ver) or srv["generation"], srv["id"]),
                                )
                        elif t["task_type"] == "stage_major_upgrade" and status == "done":
                            pl = json.loads(t["payload_json"] or "{}")
                            _sp = _counter_val(pl.get("stage_port")) or 0
                            upg = {
                                "stage_status": "active",
                                "stage_port": _sp if 1 <= _sp <= 65535 else suggest_stage_port(srv["port"], srv["hop_range"]),
                                "stage_version": pl.get("version") if _VERSION_RE.match(str(pl.get("version") or "")) else "",
                                "stage_generation": db.parse_generation(pl.get("version") or ""),
                                "staged_at": db.now_iso(),
                                "auto_close_old_port": bool(pl.get("auto_close_old_port", True)),
                                "auto_close_error": "",
                                "stage_bytes_up": 0,
                                "stage_bytes_down": 0,
                                "stage_sessions": 0,
                                "stage_flows": 0,
                                "migrated_users": {},
                            }
                            conn.execute("UPDATE servers SET upgrade_json=? WHERE id=?", (json.dumps(upg, ensure_ascii=False), srv["id"]))
                            conn.execute(
                                "UPDATE user_server_traffic SET last_stage_raw_up=0, last_stage_raw_down=0, stage_sessions=0, stage_flows=0 WHERE server_id=?",
                                (srv["id"],),
                            )
                        elif t["task_type"] == "close_old_port" and status == "done":
                            old_port = int(srv["port"])
                            stage_port = int(upg.get("stage_port") or 0)
                            meta_port = _counter_val(meta.get("new_port")) or 0
                            new_port = stage_port or (meta_port if 1 <= meta_port <= 65535 else old_port)
                            new_ver = str(meta.get("new_version") or upg.get("stage_version") or srv["version"] or "")
                            if not _VERSION_RE.match(new_ver):
                                new_ver = upg.get("stage_version") or srv["version"] or ""
                            new_gen = int(upg.get("stage_generation") or db.parse_generation(new_ver) or srv["generation"] or 0)
                            mig_cnt = len(upg.get("migrated_users") or {})
                            conn.execute(
                                "UPDATE servers SET port=?, version=?, generation=?, upgrade_json='{}' WHERE id=?",
                                (new_port, new_ver, new_gen, srv["id"]),
                            )
                            conn.execute(
                                "UPDATE user_server_traffic SET last_raw_up=0, last_raw_down=0, last_stage_raw_up=0, last_stage_raw_down=0, stage_sessions=0, stage_flows=0 WHERE server_id=?",
                                (srv["id"],),
                            )
                            db.log_audit(
                                conn,
                                "system",
                                "close_old_port_done",
                                srv["name"],
                                f"旧端口 :{old_port} 已关闭，新端口 :{new_port} ({new_ver}) 接管服务，已切换用户数={mig_cnt}",
                                self.client_ip(),
                            )
                        elif t["task_type"] == "close_old_port" and status == "failed":
                            upg["auto_close_error"] = output[:300]
                            conn.execute("UPDATE servers SET upgrade_json=? WHERE id=?", (json.dumps(upg, ensure_ascii=False), srv["id"]))
                        elif t["task_type"] == "finalize_major_upgrade" and status == "done":
                            new_ver = str(meta.get("new_version") or upg.get("stage_version") or srv["version"] or "")
                            if not _VERSION_RE.match(new_ver):
                                new_ver = upg.get("stage_version") or srv["version"] or ""
                            new_gen = int(upg.get("stage_generation") or db.parse_generation(new_ver) or srv["generation"] or 0)
                            conn.execute(
                                "UPDATE servers SET version=?, generation=?, upgrade_json='{}' WHERE id=?",
                                (new_ver, new_gen, srv["id"]),
                            )
                            conn.execute(
                                "UPDATE user_server_traffic SET last_raw_up=0, last_raw_down=0, last_stage_raw_up=0, last_stage_raw_down=0, stage_sessions=0, stage_flows=0 WHERE server_id=?",
                                (srv["id"],),
                            )
                        elif t["task_type"] == "abort_major_upgrade" and status == "done":
                            conn.execute("UPDATE servers SET upgrade_json='{}' WHERE id=?", (srv["id"],))
                            conn.execute(
                                "UPDATE user_server_traffic SET last_stage_raw_up=0, last_stage_raw_down=0, stage_sessions=0, stage_flows=0 WHERE server_id=?",
                                (srv["id"],),
                            )
                    conn.execute("COMMIT")
                    return self.send_json(200, {"ok": True})

                conn.execute("ROLLBACK")
                return self.send_json(404, {"error": "not found"})
            except Exception as e:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except Exception:
                    pass
                return self.send_json(500, {"error": str(e)})
            finally:
                conn.close()

    def handle_websocket(self):
        if not self._origin_ok(required=True):
            return self.send_json(403, {"error": "CSRF check failed: websocket Origin"})
        upgrade = (self.headers.get("Upgrade") or "").lower()
        ws_key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
        if upgrade != "websocket" or not ws_key:
            return self.send_json(400, {"error": "invalid websocket upgrade"})
        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "\r\n"
        ).encode("ascii")
        self.close_connection = True
        sock = self.connection
        try:
            sock.sendall(resp)
            sock.settimeout(45.0)
        except Exception:
            return
        client = {"sock": sock, "lock": threading.Lock()}
        with _ws_lock:
            _ws_clients.append(client)
        try:
            rev, reason = get_state_rev()
            ws_send_client(client, json.dumps({"type": "hello", "rev": rev, "reason": reason, "ui_hash": get_ui_build_hash()}, ensure_ascii=False))
            while True:
                try:
                    opcode, data = ws_read_frame(sock)
                except socket.timeout:
                    if not ws_send_client(client, b"ping", opcode=0x9):
                        break
                    continue
                if opcode is None:
                    break
                if opcode == 0x8:
                    ws_send_client(client, b"", opcode=0x8)
                    break
                if opcode == 0x9:
                    ws_send_client(client, data or b"", opcode=0xA)
                elif opcode == 0x1 and data == b"ping":
                    ws_send_client(client, "pong", opcode=0x1)
        except Exception:
            pass
        finally:
            with _ws_lock:
                if client in _ws_clients:
                    _ws_clients.remove(client)
            try:
                sock.close()
            except Exception:
                pass

    def _handle_admin_api(self, route, qs):
        ip = self.client_ip()
        # Public login/logout
        if route == "/login" and self.command == "POST":
            reservation = reserve_login_attempt(ip)
            if reservation is None:
                return self.send_json(429, {"error": "尝试过于频繁，请 5 分钟后再试"})
            try:
                body = self.read_json_body()
            except Exception as e:
                return self.send_json(400, {"error": str(e)})
            pw = str(body.get("password") or "")
            stored = db.get_setting("admin_password_hash", "")
            if not db.verify_password(pw, stored):
                return self.send_json(401, {"error": "密码错误"})
            release_login_attempt(ip, reservation)
            clear_login_fail(ip)
            # Initial-password file has served its purpose once the admin
            # can log in; do not leave a plaintext credential on disk.
            try:
                os.unlink(os.path.join(db.DATA_DIR, ".initial_admin_password"))
            except OSError:
                pass
            tok = make_session_token("admin")
            with db._db_lock:
                c = db.get_conn()
                db.log_audit(c, "admin", "login", "", "登录成功", ip)
                c.close()
            cookie = f"tsb_session={tok}; Path={PANEL_PREFIX}; HttpOnly; SameSite=Lax; Secure; Max-Age=259200"
            return self.send_json(200, {"ok": True}, headers={"Set-Cookie": cookie})

        if route == "/logout" and self.command == "POST":
            _ck = http.cookies.SimpleCookie()
            try:
                _ck.load(self.headers.get("Cookie", ""))
                _m = _ck.get("tsb_session")
                if _m and verify_session_token(_m.value):
                    _parts = _m.value.split(".")
                    if len(_parts) == 4:
                        db.revoke_session(_parts[2], int(_parts[1]))
            except Exception:
                pass
            cookie = f"tsb_session=; Path={PANEL_PREFIX}; HttpOnly; SameSite=Lax; Secure; Max-Age=0"
            return self.send_json(200, {"ok": True}, headers={"Set-Cookie": cookie})

        actor = self.get_admin_actor()
        if not actor:
            return self.send_json(401, {"error": "未登录"})

        if route == "/ws" and self.command == "GET":
            return self.handle_websocket()

        # Pre-read request body before the global DB lock (slow-client DoS).
        if self.command in ("POST", "PUT", "DELETE"):
            try:
                self.read_json_body(max_bytes=40 * 1024 * 1024 if route == "/releases/upload" else 4 * 1024 * 1024)
            except Exception as e:
                return self.send_json(400, {"error": str(e)})

        with db._db_lock:
            conn = db.get_conn()
            try:
                if route == "/client_logs" and self.command == "GET":
                    try:
                        limit = max(1, min(200, int(qs.get("limit", ["50"])[0])))
                    except ValueError:
                        limit = 50
                    rows = [dict(r) for r in conn.execute(
                        "SELECT * FROM client_error_logs ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()]
                    return self.send_json(200, {"ok": True, "items": rows})

                if route == "/client_logs/clear" and self.command == "POST":
                    conn.execute("DELETE FROM client_error_logs")
                    conn.commit()
                    try:
                        jsonl_path = os.path.join(os.environ.get("TSUBASA_PANEL_DATA", os.path.join(BASE_DIR, "data")), "client-errors.jsonl")
                        for _jp in (jsonl_path, jsonl_path + ".1"):
                            if os.path.exists(_jp):
                                open(_jp, "w", encoding="utf-8").close()
                    except Exception:
                        pass
                    db.log_audit(conn, actor, "client_error_logs_clear", "", "cleared", ip)
                    return self.send_json(200, {"ok": True})

                if route == "/me" and self.command == "GET":
                    return self.send_json(200, {"ok": True, "actor": actor, "public_url": db.get_setting("public_url")})

                if route == "/dashboard" and self.command == "GET":
                    servers = [serialize_server(conn, s) for s in conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()]
                    users = [serialize_user(u, conn) for u in conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()]
                    gen_dist = {}
                    for u in users:
                        key = f"gen {u['last_client_gen']}" if u["last_client_gen"] else "未上报"
                        gen_dist[key] = gen_dist.get(key, 0) + 1
                    gh = get_github_cache(force=(qs.get("refresh", ["0"])[0] == "1"))
                    tasks = [sanitize_task_row(t) for t in conn.execute("SELECT t.*, s.name AS server_name FROM server_tasks t LEFT JOIN servers s ON s.id=t.server_id ORDER BY t.id DESC LIMIT 15").fetchall()]
                    return self.send_json(200, {
                        "servers_total": len(servers),
                        "servers_online": sum(1 for s in servers if s["online"]),
                        "servers_locked": sum(1 for s in servers if s["quota_locked"]),
                        "users_total": len(users),
                        "users_active": sum(1 for u in users if u["active"]),
                        "users_exceeded": sum(1 for u in users if u["quota_exceeded"]),
                        "total_server_bytes": sum(s["used_bytes"] for s in servers),
                        "total_user_bytes": sum(u["quota_used_bytes"] for u in users),
                        "total_sessions": sum(s["active_sessions"] for s in servers),
                        "client_gen_dist": gen_dist,
                        "github": gh,
                        "servers": servers,
                        "recent_tasks": tasks,
                        "emergency_switches": get_active_emergency_switches(conn),
                        "emergency_history": load_emergency_switches(conn)[:10],
                        "canary_summary": build_canary_summary(conn),
                    })

                # ---- Servers ----
                if route == "/servers" and self.command == "GET":
                    rows = conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()
                    return self.send_json(200, {"servers": [serialize_server(conn, r) for r in rows]})

                if route == "/servers" and self.command == "POST":
                    b = self.read_json_body()
                    sv, sv_err = validate_server_fields(b)
                    if sv_err:
                        return self.send_json(400, {"error": sv_err})
                    name = sv["name"]
                    ccfg, ccfg_err = normalize_client_cfg(b, server_port=sv["port"])
                    if ccfg_err:
                        return self.send_json(400, {"error": ccfg_err})
                    tok = secrets.token_urlsafe(32)
                    cur = conn.execute(
                        """INSERT INTO servers(name, agent_token, ipv4, ipv6, enable_ipv4, enable_ipv6, port, hop_range, obfs_prefix, look_mode, look_name, client_paths, client_transport, client_hello, client_pq, client_ports, extra_udp_ports, tun_addr, interface, outbound_policy,
                           enabled, sort_order, quota_limit_gb, quota_mode, quota_reset_day, quota_units, group_tag, notes, created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            name, db.encrypt_field("servers.agent_token", tok),
                            sv["ipv4"], sv["ipv6"], sv["enable_ipv4"], sv["enable_ipv6"],
                            sv["port"], sv["hop_range"], sv["obfs_prefix"],
                            sv["look_mode"], sv["look_name"],
                            ccfg["client_paths"], ccfg["client_transport"], ccfg["client_hello"], ccfg["client_pq"], ccfg["client_ports"], sv["extra_udp_ports"],
                            sv["tun_addr"], sv["interface"],
                            normalize_outbound_policy(b.get("outbound_policy")),
                            sv["enabled"], sv["sort_order"], sv["quota_limit_gb"],
                            sv["quota_mode"], sv["quota_reset_day"], sv["quota_units"],
                            sv["group_tag"], sv["notes"],
                            db.now_iso(),
                        ),
                    )
                    sid = cur.lastrowid
                    pub = db.get_setting("public_url").rstrip("/")
                    cmd = build_install_cmd(pub, tok, sv["port"], sv["hop_range"], sv["obfs_prefix"], sv["look_mode"], sv["look_name"], node_name=name)
                    db.log_audit(conn, actor, "create_server", name, f"id={sid}", ip)
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    return self.send_json(200, {"server": serialize_server(conn, srv), "install_cmd": cmd})

                m = re.match(r"^/servers/(\d+)$", route)
                if m:
                    sid = int(m.group(1))
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    if not srv:
                        return self.send_json(404, {"error": "节点不存在"})
                    if self.command == "PUT":
                        b = self.read_json_body()
                        sv, sv_err = validate_server_fields(b, dict(srv))
                        if sv_err:
                            return self.send_json(400, {"error": sv_err})
                        new_port = sv["port"]
                        new_hop = sv["hop_range"]
                        new_obfs = sv["obfs_prefix"]
                        cur_lm = (srv["look_mode"] if "look_mode" in srv.keys() else "") or ""
                        cur_ln = (srv["look_name"] if "look_name" in srv.keys() else "") or ""
                        new_lm = sv["look_mode"]
                        new_ln = sv["look_name"]
                        new_tun = sv["tun_addr"]
                        new_iface = sv["interface"]
                        cur_out = normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in srv.keys() else "auto")
                        new_out = normalize_outbound_policy(b.get("outbound_policy", cur_out))
                        cur_emode = normalize_exit_mode(srv["exit_mode"] if "exit_mode" in srv.keys() else "direct")
                        cur_emesh = sanitize_exit_mesh_node(srv["exit_mesh_node"] if "exit_mesh_node" in srv.keys() else "")
                        cur_epid = int((srv["exit_proxy_id"] if "exit_proxy_id" in srv.keys() else 0) or 0)
                        new_emode = normalize_exit_mode(b.get("exit_mode", cur_emode))
                        new_emesh = sanitize_exit_mesh_node(b.get("exit_mesh_node", cur_emesh))
                        new_epid = int(b.get("exit_proxy_id", cur_epid) or 0)
                        if new_emode != "mesh":
                            new_emesh = ""
                        else:
                            ok_ex, msg_ex = validate_mesh_exit_target(conn, new_emesh)
                            if not ok_ex:
                                return self.send_json(400, {"error": msg_ex})
                            new_emesh = msg_ex
                        if new_emode != "proxy":
                            new_epid = 0
                        ccfg, ccfg_err = normalize_client_cfg(b, server_client_cfg(srv))
                        if ccfg_err:
                            return self.send_json(400, {"error": ccfg_err})
                        conn.execute(
                            """UPDATE servers SET name=?, ipv4=?, ipv6=?, enable_ipv4=?, enable_ipv6=?, port=?, hop_range=?, obfs_prefix=?, look_mode=?, look_name=?, client_paths=?, client_transport=?, client_hello=?, client_pq=?, client_ports=?, extra_udp_ports=?, tun_addr=?, interface=?, outbound_policy=?,
                               exit_mode=?, exit_mesh_node=?, exit_proxy_id=?,
                               enabled=?, sort_order=?, quota_limit_gb=?, quota_mode=?, quota_reset_day=?, quota_units=?, group_tag=?, notes=?
                               WHERE id=?""",
                            (
                                sv["name"], sv["ipv4"], sv["ipv6"],
                                sv["enable_ipv4"], sv["enable_ipv6"],
                                new_port, new_hop, new_obfs, new_lm, new_ln,
                                ccfg["client_paths"], ccfg["client_transport"], ccfg["client_hello"], ccfg["client_pq"], ccfg["client_ports"], sv["extra_udp_ports"],
                                new_tun, new_iface, new_out,
                                new_emode, new_emesh, new_epid,
                                sv["enabled"], sv["sort_order"], sv["quota_limit_gb"],
                                sv["quota_mode"], sv["quota_reset_day"], sv["quota_units"],
                                sv["group_tag"], sv["notes"],
                                sid,
                            ),
                        )
                        srv_new = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                        if (new_port, new_hop, new_obfs, new_lm, new_ln, new_tun, new_iface, new_out, new_emode, new_emesh, new_epid) != (
                            srv["port"], srv["hop_range"], srv["obfs_prefix"], cur_lm, cur_ln, srv["tun_addr"], srv["interface"], cur_out, cur_emode, cur_emesh, cur_epid
                        ):
                            enqueue_server_config_update(conn, srv_new)
                        db.log_audit(conn, actor, "update_server", srv["name"], f"exit={new_emode}:{new_emesh or new_epid}", ip)
                        return self.send_json(200, {"server": serialize_server(conn, srv_new)})
                    if self.command == "DELETE":
                        conn.execute("DELETE FROM servers WHERE id=?", (sid,))
                        conn.execute("DELETE FROM server_tasks WHERE server_id=?", (sid,))
                        conn.execute("DELETE FROM user_server_traffic WHERE server_id=?", (sid,))
                        db.log_audit(conn, actor, "delete_server", srv["name"], "", ip)
                        return self.send_json(200, {"ok": True})

                m = re.match(r"^/servers/(\d+)/install_cmd$", route)
                if m and self.command == "GET":
                    sid = int(m.group(1))
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    if not srv:
                        return self.send_json(404, {"error": "节点不存在"})
                    pub = db.get_setting("public_url").rstrip("/")
                    _slm = (srv["look_mode"] if "look_mode" in srv.keys() else "") or ""
                    _sln = (srv["look_name"] if "look_name" in srv.keys() else "") or ""
                    cmd = build_install_cmd(pub, db.decrypt_field("servers.agent_token", srv["agent_token"]), srv["port"], srv["hop_range"] or "none", srv["obfs_prefix"], _slm, _sln, node_name=srv["name"])
                    return self.send_json(200, {"install_cmd": cmd})

                if route == "/servers/batch_upgrade" and self.command == "POST":
                    # Manual batch seamless upgrade: admin selects nodes in
                    # the UI and clicks; one upgrade_same_gen task per node.
                    # Cross-gen / already-latest / staging nodes are skipped
                    # with a reason, never silently upgraded another way.
                    b = self.read_json_body()
                    ids = b.get("server_ids") or []
                    if not isinstance(ids, list) or not ids or len(ids) > 50:
                        return self.send_json(400, {"error": "server_ids 需为 1-50 个节点 id"})
                    gh = get_github_cache()
                    latest = str((gh.get("tsubasa") or {}).get("version") or "")
                    results = []
                    for raw_id in ids:
                        try:
                            sid = int(raw_id)
                        except (TypeError, ValueError):
                            results.append({"server_id": raw_id, "ok": False, "error": "id 不正确"})
                            continue
                        srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                        if not srv:
                            results.append({"server_id": sid, "ok": False, "error": "节点不存在"})
                            continue
                        if latest and (srv["version"] or "") == latest:
                            results.append({"server_id": sid, "name": srv["name"], "ok": False, "skipped": True, "error": "已是最新版"})
                            continue
                        if (server_upgrade_info(srv).get("stage_status") or "") == "active":
                            results.append({"server_id": sid, "name": srv["name"], "ok": False, "skipped": True, "error": "双端口升级并行中，跳过"})
                            continue
                        payload, _err = plan_same_gen_upgrade(srv, b.get("version"))
                        if _err:
                            results.append({"server_id": sid, "name": srv["name"], "ok": False, "skipped": True, "error": _err})
                            continue
                        cur = conn.execute(
                            "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                            (sid, "upgrade_same_gen", json.dumps(payload, ensure_ascii=False), db.now_iso()),
                        )
                        db.log_audit(conn, actor, "task:upgrade_same_gen", srv["name"],
                                     json.dumps({**payload, "batch": True}, ensure_ascii=False), ip)
                        results.append({"server_id": sid, "name": srv["name"], "ok": True,
                                        "task_id": cur.lastrowid, "mode": payload["mode"],
                                        "version": payload["version"]})
                    return self.send_json(200, {"ok": True, "results": results})

                m = re.match(r"^/servers/(\d+)/task$", route)
                if m and self.command == "POST":
                    sid = int(m.group(1))
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    if not srv:
                        return self.send_json(404, {"error": "节点不存在"})
                    b = self.read_json_body()
                    ttype = (b.get("task_type") or "").strip()
                    payload = b.get("payload") or {}
                    allowed_types = {
                        "start", "stop", "restart", "disable", "enable",
                        "reload_peers", "fetch_logs", "quota_reset", "quota_unlock",
                        "upgrade_same_gen", "stage_major_upgrade", "close_old_port",
                        "finalize_major_upgrade", "abort_major_upgrade", "self_update_agent",
                        "mesh_join",
                    }
                    if ttype not in allowed_types:
                        return self.send_json(400, {"error": f"不支持的任务类型: {ttype}"})
                    # Block direct same-gen upgrade across generations!
                    # Default: seamless self-update to newest; pinned
                    # non-latest keeps legacy stop-and-replace.
                    if ttype == "upgrade_same_gen":
                        payload, _err = plan_same_gen_upgrade(srv, payload.get("version"))
                        if _err:
                            return self.send_json(400, {"error": _err})
                    if ttype == "stage_major_upgrade":
                        if not payload.get("version"):
                            gh = get_github_cache()
                            payload["version"] = (gh.get("tsubasa") or {}).get("version", "")
                        payload.setdefault("stage_port", suggest_stage_port(srv["port"], srv["hop_range"]))
                        payload.setdefault("auto_close_old_port", True)
                        payload.setdefault("main_port", int(srv["port"] or 15300))
                        payload.setdefault("hop_range", srv["hop_range"] or "")
                        payload.setdefault("interface", srv["interface"] or "eth0")
                        payload.setdefault("obfs_prefix", srv["obfs_prefix"] or "tls")
                        payload.setdefault("look_mode", (srv["look_mode"] if "look_mode" in srv.keys() else "") or "")
                        payload.setdefault("look_name", (srv["look_name"] if "look_name" in srv.keys() else "") or "")
                        payload.setdefault("outbound_policy", normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in srv.keys() else "auto"))
                    if ttype == "self_update_agent":
                        # Sign the exact agent.py bytes the agent must fetch.
                        # The heartbeat/task channel (agent-token authenticated)
                        # is the trust root: agent verifies HMAC with its token
                        # plus SHA256 of the download before replacing itself.
                        with open(os.path.join(AGENT_DIR, "agent.py"), "rb") as _af:
                            _agent_sha = hashlib.sha256(_af.read()).hexdigest()
                        _tok = db.decrypt_field("servers.agent_token", srv["agent_token"])
                        payload = {
                            "sha256": _agent_sha,
                            "hmac": hmac.new(_tok.encode(), f"self_update_agent:{_agent_sha}".encode(), hashlib.sha256).hexdigest(),
                            "issued_at": db.now_iso(),
                        }
                    if ttype == "mesh_join":
                        # Manual trigger uses the same placeholder as the
                        # auto-join loop; any client-supplied invite is
                        # discarded, the panel mints one at delivery.
                        if not _MESH_NAME_RE.match((srv["name"] or "").strip()):
                            return self.send_json(400, {"error": "节点名不符合 Mesh 命名规则，无法自动入网"})
                        payload = {"name": srv["name"], "auto": False}
                    if ttype == "close_old_port":
                        upg = server_upgrade_info(srv)
                        payload.setdefault("stage_port", int(upg.get("stage_port") or 0))
                        payload.setdefault("hop_range", srv["hop_range"] or "")
                        payload.setdefault("interface", srv["interface"] or "eth0")
                        payload.setdefault("tun_addr", srv["tun_addr"] or "10.9.0.1/24")
                        payload.setdefault("obfs_prefix", srv["obfs_prefix"] or "tls")
                        payload.setdefault("look_mode", (srv["look_mode"] if "look_mode" in srv.keys() else "") or "")
                        payload.setdefault("look_name", (srv["look_name"] if "look_name" in srv.keys() else "") or "")
                        payload.setdefault("outbound_policy", normalize_outbound_policy(srv["outbound_policy"] if "outbound_policy" in srv.keys() else "auto"))
                    cur = conn.execute(
                        "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                        (sid, ttype, json.dumps(payload, ensure_ascii=False), db.now_iso()),
                    )
                    _audit_payload = {k: v for k, v in payload.items() if k != "hmac"}
                    db.log_audit(conn, actor, f"task:{ttype}", srv["name"], json.dumps(_audit_payload, ensure_ascii=False), ip)
                    return self.send_json(200, {"ok": True, "task_id": cur.lastrowid})

                m = re.match(r"^/servers/(\d+)/upgrade_config$", route)
                if m and self.command == "POST":
                    sid = int(m.group(1))
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    if not srv:
                        return self.send_json(404, {"error": "节点不存在"})
                    b = self.read_json_body()
                    upg = server_upgrade_info(srv)
                    if "auto_close_old_port" in b:
                        upg["auto_close_old_port"] = bool(b["auto_close_old_port"])
                        if upg["auto_close_old_port"]:
                            upg["auto_close_error"] = ""
                    conn.execute("UPDATE servers SET upgrade_json=? WHERE id=?", (json.dumps(upg, ensure_ascii=False), sid))
                    db.log_audit(conn, actor, "update_upgrade_config", srv["name"], json.dumps(b, ensure_ascii=False), ip)
                    srv = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
                    return self.send_json(200, {"ok": True, "server": serialize_server(conn, srv)})

                m = re.match(r"^/servers/(\d+)/tasks$", route)
                if m and self.command == "GET":
                    sid = int(m.group(1))
                    rows = conn.execute("SELECT * FROM server_tasks WHERE server_id=? ORDER BY id DESC LIMIT 30", (sid,)).fetchall()
                    return self.send_json(200, {"tasks": [sanitize_task_row(r) for r in rows]})

                # ---- Emergency Node Switch ----
                if route == "/emergency_switches" and self.command == "GET":
                    return self.send_json(200, {"switches": load_emergency_switches(conn)})

                if route == "/emergency_switch" and self.command == "POST":
                    b = self.read_json_body()
                    try:
                        from_id = int(b.get("from_server_id") or 0)
                        to_id = int(b.get("to_server_id") or 0)
                    except Exception:
                        return self.send_json(400, {"error": "无效的节点 ID"})
                    if not from_id or not to_id or from_id == to_id:
                        return self.send_json(400, {"error": "源节点与目标节点必须有效且不能相同"})
                    from_srv = conn.execute("SELECT * FROM servers WHERE id=?", (from_id,)).fetchone()
                    to_srv = conn.execute("SELECT * FROM servers WHERE id=?", (to_id,)).fetchone()
                    if not from_srv or not to_srv:
                        return self.send_json(404, {"error": "源节点或目标节点不存在"})
                    if not int(to_srv["enabled"] or 0):
                        return self.send_json(400, {"error": f"目标节点 {to_srv['name']} 已下架/禁用"})
                    if int(to_srv["quota_locked"] or 0):
                        return self.send_json(400, {"error": f"目标节点 {to_srv['name']} 已超额锁定"})

                    target_family = (b.get("target_family") or "auto").strip().lower()
                    if target_family not in ("auto", "ipv4", "ipv6"):
                        target_family = "auto"
                    target_ep = pick_target_endpoint(to_srv, target_family)
                    if not target_ep:
                        return self.send_json(400, {"error": f"目标节点 {to_srv['name']} 没有可用的 {target_family} 地址"})

                    source_action = (b.get("source_action") or "keep_backup").strip().lower()
                    if source_action not in ("keep_backup", "drain_kick", "disable_source"):
                        source_action = "keep_backup"
                    boost_sort = bool(b.get("boost_sort_order", True))
                    try:
                        fast_poll = max(0, min(60, int(b.get("fast_poll_minutes", 2) if b.get("fast_poll_minutes") is not None else 2)))
                    except Exception:
                        fast_poll = 2
                    reason = (b.get("reason") or "").strip()[:200]
                    include_admin = bool(b.get("include_admin", False))

                    all_users = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
                    raw_uids = b.get("user_ids")
                    if raw_uids is None:
                        target_users = [
                            u for u in all_users
                            if int(u["enabled"] or 0)
                            and (include_admin or (u["username"] or "").strip().lower() != "admin")
                            and user_can_use_server(u, from_srv)
                        ]
                    else:
                        if not isinstance(raw_uids, list):
                            return self.send_json(400, {"error": "user_ids 必须是数组"})
                        uid_set = set()
                        for x in raw_uids:
                            try:
                                uid_set.add(int(x))
                            except Exception:
                                pass
                        target_users = [u for u in all_users if u["id"] in uid_set]

                    if not target_users and source_action != "disable_source":
                        return self.send_json(400, {"error": "请至少选择一名需要迁移的用户"})

                    all_enabled_ids = [r["id"] for r in conn.execute("SELECT id FROM servers WHERE enabled=1 ORDER BY sort_order ASC, id ASC").fetchall()]
                    snapshot = {"users": [], "servers": []}
                    for s_snap in (from_srv, to_srv):
                        snapshot["servers"].append({
                            "id": s_snap["id"],
                            "name": s_snap["name"],
                            "enabled": int(s_snap["enabled"] or 0),
                            "sort_order": int(s_snap["sort_order"] or 100),
                        })

                    affected_ids = []
                    affected_names = []
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for u in target_users:
                            uk = u.keys() if hasattr(u, "keys") else ()
                            prev_allowed_raw = u["allowed_server_ids"] or "[]"
                            prev_pref = (u["preferred_node"] if "preferred_node" in uk else "") or ""
                            prev_dis_raw = (u["disabled_endpoints"] if "disabled_endpoints" in uk else "[]") or "[]"
                            snapshot["users"].append({
                                "id": u["id"],
                                "username": u["username"],
                                "allowed_server_ids": prev_allowed_raw,
                                "preferred_node": prev_pref,
                                "disabled_endpoints": prev_dis_raw,
                            })

                            cur_allowed = get_allowed_server_ids(u)
                            if source_action == "keep_backup":
                                if cur_allowed:
                                    new_allowed = [to_id] + [x for x in cur_allowed if x != to_id]
                                else:
                                    new_allowed = []
                            else:
                                base_pool = cur_allowed if cur_allowed else all_enabled_ids
                                new_allowed = [to_id] + [x for x in base_pool if x not in (from_id, to_id)]

                            try:
                                dis_list = json.loads(prev_dis_raw)
                                if not isinstance(dis_list, list):
                                    dis_list = []
                            except Exception:
                                dis_list = []
                            new_dis = [str(x).strip().lower() for x in dis_list if str(x).strip().lower() != target_ep.lower()]

                            conn.execute(
                                "UPDATE users SET allowed_server_ids=?, preferred_node=?, disabled_endpoints=? WHERE id=?",
                                (json.dumps(new_allowed), target_ep, json.dumps(new_dis), u["id"]),
                            )
                            affected_ids.append(u["id"])
                            affected_names.append(u["username"])

                        if boost_sort and int(to_srv["sort_order"] or 100) >= int(from_srv["sort_order"] or 100):
                            new_sort = max(1, int(from_srv["sort_order"] or 100) - 1)
                            conn.execute("UPDATE servers SET sort_order=? WHERE id=?", (new_sort, to_id))

                        if source_action == "disable_source":
                            conn.execute("UPDATE servers SET enabled=0 WHERE id=?", (from_id,))

                        now_s = db.now_iso()
                        conn.execute(
                            "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                            (to_id, "reload_peers", "{}", now_s),
                        )
                        if source_action in ("drain_kick", "disable_source"):
                            conn.execute(
                                "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                                (from_id, "reload_peers", "{}", now_s),
                            )

                        # Post-switch state, so rollback can tell its own
                        # changes apart from later manual edits and avoid
                        # clobbering those.
                        applied = {"users": [], "servers": []}
                        for _uid in affected_ids:
                            _r = conn.execute(
                                "SELECT id, allowed_server_ids, preferred_node, disabled_endpoints FROM users WHERE id=?",
                                (_uid,)).fetchone()
                            if _r:
                                applied["users"].append(dict(_r))
                        for _sid in (from_id, to_id):
                            _r = conn.execute(
                                "SELECT id, enabled, sort_order FROM servers WHERE id=?",
                                (_sid,)).fetchone()
                            if _r:
                                applied["servers"].append(dict(_r))
                        sw_id = f"esw_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}"
                        rec = {
                            "id": sw_id,
                            "active": True,
                            "status": "active",
                            "from_server_id": from_id,
                            "from_server_name": from_srv["name"],
                            "to_server_id": to_id,
                            "to_server_name": to_srv["name"],
                            "target_family": target_family,
                            "target_endpoint": target_ep,
                            "source_action": source_action,
                            "boost_sort_order": boost_sort,
                            "fast_poll_minutes": fast_poll,
                            "reason": reason,
                            "affected_user_ids": affected_ids,
                            "affected_usernames": affected_names,
                            "created_at": now_s,
                            "created_by": actor,
                            "snapshot": snapshot,
                            "applied": applied,
                        }
                        switches = load_emergency_switches(conn)
                        switches.insert(0, rec)
                        save_emergency_switches(conn, switches)
                        db.log_audit(
                            conn, actor, "emergency_switch",
                            f"{from_srv['name']}->{to_srv['name']}",
                            f"id={sw_id} action={source_action} ep={target_ep} users={','.join(affected_names)} poll={fast_poll}m reason={reason}",
                            ip,
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                    return self.send_json(200, {"ok": True, "switch": rec})

                m = re.match(r"^/emergency_switch/([a-zA-Z0-9_-]+)/rollback$", route)
                if m and self.command == "POST":
                    sw_id = m.group(1)
                    switches = load_emergency_switches(conn)
                    rec = next((x for x in switches if isinstance(x, dict) and x.get("id") == sw_id and x.get("active")), None)
                    if not rec:
                        return self.send_json(404, {"error": "未找到生效中的紧急切换记录"})
                    snap = rec.get("snapshot") or {}
                    applied = rec.get("applied") or {}
                    applied_users = {int(x["id"]): x for x in (applied.get("users") or [])}
                    applied_servers = {int(x["id"]): x for x in (applied.get("servers") or [])}
                    skipped = []
                    now_s = db.now_iso()
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for us in (snap.get("users") or []):
                            uid_r = int(us["id"])
                            au = applied_users.get(uid_r)
                            if au is not None:
                                cur = conn.execute(
                                    "SELECT allowed_server_ids, preferred_node, disabled_endpoints FROM users WHERE id=?",
                                    (uid_r,)).fetchone()
                                if cur and (cur["allowed_server_ids"] != au.get("allowed_server_ids")
                                            or (cur["preferred_node"] or "") != (au.get("preferred_node") or "")
                                            or cur["disabled_endpoints"] != au.get("disabled_endpoints")):
                                    skipped.append(f"user:{uid_r}")
                                    continue  # manual edit since switch: keep it
                            conn.execute(
                                "UPDATE users SET allowed_server_ids=?, preferred_node=?, disabled_endpoints=? WHERE id=?",
                                (us.get("allowed_server_ids", "[]"), us.get("preferred_node", ""), us.get("disabled_endpoints", "[]"), uid_r),
                            )
                        for ss in (snap.get("servers") or []):
                            sid_r2 = int(ss["id"])
                            asv = applied_servers.get(sid_r2)
                            if asv is not None:
                                cur = conn.execute(
                                    "SELECT enabled, sort_order FROM servers WHERE id=?",
                                    (sid_r2,)).fetchone()
                                if cur and (int(cur["enabled"] or 0) != int(asv.get("enabled", 1))
                                            or int(cur["sort_order"] or 100) != int(asv.get("sort_order", 100))):
                                    skipped.append(f"server:{sid_r2}")
                                    continue
                            conn.execute(
                                "UPDATE servers SET enabled=?, sort_order=? WHERE id=?",
                                (int(ss.get("enabled", 1)), int(ss.get("sort_order", 100)), sid_r2),
                            )
                        for sid_r in (rec.get("from_server_id"), rec.get("to_server_id")):
                            if sid_r and conn.execute("SELECT 1 FROM servers WHERE id=?", (int(sid_r),)).fetchone():
                                conn.execute(
                                    "INSERT INTO server_tasks(server_id, task_type, payload_json, created_at) VALUES(?,?,?,?)",
                                    (int(sid_r), "reload_peers", "{}", now_s),
                                )
                        rec["active"] = False
                        rec["status"] = "rolled_back"
                        rec["ended_at"] = now_s
                        rec["ended_by"] = actor
                        rec["rollback_skipped"] = skipped
                        save_emergency_switches(conn, switches)
                        db.log_audit(conn, actor, "emergency_switch_rollback", f"{rec.get('from_server_name')}<-{rec.get('to_server_name')}", f"id={sw_id} skipped={','.join(skipped)}", ip)
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                    return self.send_json(200, {"ok": True, "switch": rec, "skipped": skipped})

                m = re.match(r"^/emergency_switch/([a-zA-Z0-9_-]+)/dismiss$", route)
                if m and self.command == "POST":
                    sw_id = m.group(1)
                    switches = load_emergency_switches(conn)
                    rec = next((x for x in switches if isinstance(x, dict) and x.get("id") == sw_id and x.get("active")), None)
                    if not rec:
                        return self.send_json(404, {"error": "未找到生效中的紧急切换记录"})
                    rec["active"] = False
                    rec["status"] = "dismissed"
                    rec["ended_at"] = db.now_iso()
                    rec["ended_by"] = actor
                    save_emergency_switches(conn, switches)
                    db.log_audit(conn, actor, "emergency_switch_dismiss", f"{rec.get('from_server_name')}->{rec.get('to_server_name')}", f"id={sw_id}", ip)
                    return self.send_json(200, {"ok": True, "switch": rec})

                # ---- Users ----
                if route == "/users" and self.command == "GET":
                    rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
                    return self.send_json(200, {"users": [serialize_user(u, conn) for u in rows]})

                if route == "/users" and self.command == "POST":
                    b = self.read_json_body()
                    username = str(b.get("username") or "").strip()
                    # Strict: sanitized collisions (a/b vs a_b) and the
                    # __prev grace-peer suffix must not be creatable.
                    if not _USERNAME_RE.match(username) or username.endswith("__prev") or username == "_disabled_placeholder":
                        return self.send_json(400, {"error": "用户名非法（字母/数字开头，仅字母/数字/._-，不能以 __prev 结尾）"})
                    uv, uv_err = validate_user_fields(b)
                    if uv_err:
                        return self.send_json(400, {"error": uv_err})
                    pw = uv.get("password") or secrets.token_urlsafe(18)
                    sub_tok = uv.get("sub_token") or secrets.token_urlsafe(24)
                    tip = uv["tun_ip"] if str(b.get("tun_ip") or "").strip() else db.next_free_tun_ip(conn)
                    rday = max(1, min(28, int(b.get("quota_reset_day") or 1)))
                    ck = db.get_cycle_start(db.now_dt().date(), rday).isoformat()
                    allowed = json.dumps([int(x) for x in (b.get("allowed_server_ids") or [])])
                    ip_mode = (b.get("ip_mode") or "both").strip().lower()
                    if ip_mode not in ("both", "ipv4", "ipv6"):
                        ip_mode = "both"
                    pref_node = (b.get("preferred_node") or "").strip().lower()
                    dis_eps = json.dumps(sorted({str(x).strip().lower() for x in (b.get("disabled_endpoints") or []) if str(x).strip() and re.match(r"^\d+:(ipv4|ipv6)$", str(x).strip().lower())}))
                    max_dev = uv["max_devices"]
                    rot_hours = uv["pw_rotate_hours"]
                    u_emode = normalize_user_exit_mode(b.get("exit_mode"))
                    u_emesh = sanitize_exit_mesh_node(b.get("exit_mesh_node")) if u_emode == "mesh" else ""
                    u_epid = int(b.get("exit_proxy_id") or 0) if u_emode == "proxy" else 0
                    if u_emode == "mesh" and not u_emesh:
                        u_emode = "inherit"
                    elif u_emode == "mesh":
                        ok_ex, msg_ex = validate_mesh_exit_target(conn, u_emesh)
                        if not ok_ex:
                            return self.send_json(400, {"error": msg_ex})
                        u_emesh = msg_ex
                    if u_emode == "proxy" and u_epid <= 0:
                        u_emode = "inherit"
                    cleaned_ne = sanitize_user_node_exits(b.get("node_exits"), conn)
                    for ne_k, ne_v in cleaned_ne.items():
                        if ne_v.get("exit_mode") == "mesh":
                            ok_ex, msg_ex = validate_mesh_exit_target(conn, ne_v.get("exit_mesh_node"))
                            if not ok_ex:
                                return self.send_json(400, {"error": msg_ex})
                            ne_v["exit_mesh_node"] = msg_ex
                    u_node_exits = json.dumps(cleaned_ne, ensure_ascii=False)
                    now_s = db.now_iso()
                    cur = conn.execute(
                        """INSERT INTO users(username, password, sub_token, tun_ip, enabled, expires_at, quota_limit_gb,
                           quota_reset_day, quota_cycle_key, channel, autostart, allowed_server_ids, preferred_node, ip_mode,
                           disabled_endpoints, max_devices, pw_rotate_hours, pw_rotated_at, allow_mesh,
                           exit_mode, exit_mesh_node, exit_proxy_id, node_exits_json, notes, created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            username, db.encrypt_field("users.password", pw), db.encrypt_field("users.sub_token", sub_tok), tip,
                            uv["enabled"], uv["expires_at"], uv["quota_limit_gb"],
                            rday, ck, uv["channel"], uv["autostart"],
                            allowed, pref_node, ip_mode, dis_eps,
                            max_dev, rot_hours, now_s,
                            uv.get("allow_mesh", 1 if username.lower() == "admin" else 0),
                            u_emode, u_emesh, u_epid, u_node_exits,
                            uv["notes"],
                            now_s,
                        ),
                    )
                    uid = cur.lastrowid
                    db.log_audit(conn, actor, "create_user", username, f"id={uid}", ip)
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    return self.send_json(200, {"user": serialize_user(u)})

                m = re.match(r"^/users/(\d+)$", route)
                if m:
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    if self.command == "PUT":
                        b = self.read_json_body()
                        _cur = dict(u)
                        if _cur.get("allow_mesh") is None:
                            _cur["allow_mesh"] = 1 if (u["username"] or "").strip().lower() == "admin" else 0
                        uv, uv_err = validate_user_fields(b, _cur)
                        if uv_err:
                            return self.send_json(400, {"error": uv_err})
                        allowed = json.dumps([int(x) for x in b["allowed_server_ids"]]) if "allowed_server_ids" in b else u["allowed_server_ids"]
                        ip_mode = (b.get("ip_mode", u["ip_mode"] or "both") or "both").strip().lower()
                        if ip_mode not in ("both", "ipv4", "ipv6"):
                            ip_mode = "both"
                        pref_node = (b.get("preferred_node", u["preferred_node"] or "") or "").strip().lower()
                        dis_eps = json.dumps(sorted({str(x).strip().lower() for x in b["disabled_endpoints"] if re.match(r"^\d+:(ipv4|ipv6)$", str(x).strip().lower())})) if "disabled_endpoints" in b else (u["disabled_endpoints"] or "[]")
                        new_limit = uv["quota_limit_gb"]
                        new_exceeded = 1 if (new_limit > 0 and u["quota_used_bytes"] >= int(round(new_limit * (1000 ** 3)))) else 0
                        max_dev = uv["max_devices"]
                        rot_hours = uv["pw_rotate_hours"]
                        uk = u.keys()
                        cur_u_emode = normalize_user_exit_mode(u["exit_mode"] if "exit_mode" in uk else "inherit")
                        cur_u_emesh = sanitize_exit_mesh_node(u["exit_mesh_node"] if "exit_mesh_node" in uk else "")
                        cur_u_epid = int((u["exit_proxy_id"] if "exit_proxy_id" in uk else 0) or 0)
                        u_emode = normalize_user_exit_mode(b.get("exit_mode", cur_u_emode))
                        u_emesh = sanitize_exit_mesh_node(b.get("exit_mesh_node", cur_u_emesh)) if u_emode == "mesh" else ""
                        u_epid = int(b.get("exit_proxy_id", cur_u_epid) or 0) if u_emode == "proxy" else 0
                        if u_emode == "mesh" and not u_emesh:
                            u_emode = "inherit"
                        elif u_emode == "mesh":
                            ok_ex, msg_ex = validate_mesh_exit_target(conn, u_emesh)
                            if not ok_ex:
                                return self.send_json(400, {"error": msg_ex})
                            u_emesh = msg_ex
                        if u_emode == "proxy" and u_epid <= 0:
                            u_emode = "inherit"
                        cur_ne = u["node_exits_json"] if "node_exits_json" in uk else "{}"
                        if "node_exits" in b:
                            cleaned_ne = sanitize_user_node_exits(b["node_exits"], conn)
                            for ne_k, ne_v in cleaned_ne.items():
                                if ne_v.get("exit_mode") == "mesh":
                                    ok_ex, msg_ex = validate_mesh_exit_target(conn, ne_v.get("exit_mesh_node"))
                                    if not ok_ex:
                                        return self.send_json(400, {"error": msg_ex})
                                    ne_v["exit_mesh_node"] = msg_ex
                            u_node_exits = json.dumps(cleaned_ne, ensure_ascii=False)
                        else:
                            u_node_exits = cur_ne or "{}"
                        _new_pw_plain = uv.get("password")
                        _pw_changed = bool(_new_pw_plain) and _new_pw_plain != db.decrypt_field("users.password", u["password"])
                        conn.execute(
                            """UPDATE users SET password=?, prev_password=CASE WHEN ? THEN '' ELSE prev_password END,
                               prev_password_until=CASE WHEN ? THEN '' ELSE prev_password_until END,
                               tun_ip=?, enabled=?, expires_at=?, quota_limit_gb=?,
                               quota_reset_day=?, quota_exceeded=?, channel=?, autostart=?, allowed_server_ids=?,
                               preferred_node=?, ip_mode=?, disabled_endpoints=?, max_devices=?, pw_rotate_hours=?, allow_mesh=?,
                               exit_mode=?, exit_mesh_node=?, exit_proxy_id=?, node_exits_json=?, notes=?
                               WHERE id=?""",
                            (
                                db.encrypt_field("users.password", _new_pw_plain) if _new_pw_plain else u["password"],
                                1 if _pw_changed else 0, 1 if _pw_changed else 0,
                                uv["tun_ip"], uv["enabled"], uv["expires_at"], new_limit,
                                max(1, min(28, int(b.get("quota_reset_day", u["quota_reset_day"])))),
                                new_exceeded, uv["channel"], uv["autostart"],
                                allowed, pref_node, ip_mode, dis_eps,
                                max_dev, rot_hours,
                                uv.get("allow_mesh", _cur["allow_mesh"]),
                                u_emode, u_emesh, u_epid, u_node_exits,
                                uv["notes"],
                                uid,
                            ),
                        )
                        db.log_audit(conn, actor, "update_user", u["username"], "", ip)
                        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                        return self.send_json(200, {"user": serialize_user(u)})
                    if self.command == "DELETE":
                        if u["username"] == "admin":
                            return self.send_json(400, {"error": "默认 admin 用户不可删除，可禁用或修改密码"})
                        conn.execute("DELETE FROM users WHERE id=?", (uid,))
                        conn.execute("DELETE FROM user_server_traffic WHERE user_id=?", (uid,))
                        db.log_audit(conn, actor, "delete_user", u["username"], "", ip)
                        return self.send_json(200, {"ok": True})

                m = re.match(r"^/users/(\d+)/secrets$", route)
                if m and self.command == "GET":
                    # On-demand single-user secrets (list endpoints omit them).
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    if not rate_limit_hit(f"secrets:{actor}:{ip}", 60, 3600):
                        return self.send_json(429, {"error": "查看凭据过于频繁"})
                    db.log_audit(conn, actor, "view_user_secrets", u["username"], "", ip)
                    return self.send_json(200, {
                        "password": db.decrypt_field("users.password", u["password"]) or "",
                        "sub_token": db.decrypt_field("users.sub_token", u["sub_token"]) or "",
                    })

                m = re.match(r"^/users/(\d+)/reset_creds$", route)
                if m and self.command == "POST":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    b = self.read_json_body()
                    reset_pw = parse_bool01(b.get("password", True), 1) == 1
                    reset_tok = parse_bool01(b.get("sub_token", True), 1) == 1
                    new_pw = secrets.token_urlsafe(18) if reset_pw else db.decrypt_field("users.password", u["password"])
                    new_tok = secrets.token_urlsafe(24) if reset_tok else db.decrypt_field("users.sub_token", u["sub_token"])
                    # Credential reset revokes everything old: grace
                    # password, bound devices and device TUN IPs all go,
                    # matching the UI promise that old creds die at once.
                    conn.execute(
                        "UPDATE users SET password=?, pw_rotated_at=?, sub_token=?, prev_password='', prev_password_until='', bound_devices='[]' WHERE id=?",
                        (db.encrypt_field("users.password", new_pw), db.now_iso(), db.encrypt_field("users.sub_token", new_tok), uid),
                    )
                    conn.execute("DELETE FROM user_device_ips WHERE user_id=?", (uid,))
                    db.log_audit(conn, actor, "reset_creds", u["username"], "", ip)
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    return self.send_json(200, {"user": serialize_user(u)})

                m = re.match(r"^/users/(\d+)/unbind_devices$", route)
                if m and self.command == "POST":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    b = self.read_json_body()
                    target_dev = (b.get("device_id") or "").strip()
                    rotate_pw = bool(b.get("rotate_password", True))
                    devices = get_bound_devices(u)
                    if target_dev:
                        new_devices = [d for d in devices if d.get("id") != target_dev]
                        detail = f"device={target_dev[:16]}"
                    else:
                        new_devices = []
                        detail = f"all ({len(devices)})"
                    conn.execute("UPDATE users SET bound_devices=? WHERE id=?", (json.dumps(new_devices, ensure_ascii=False), uid))
                    db.log_audit(conn, actor, "unbind_devices", u["username"], f"{detail} rotate={rotate_pw}", ip)
                    if rotate_pw:
                        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                        rotate_user_password(conn, u, grace_hours=0, actor=actor, reason="unbind", ip=ip)
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    return self.send_json(200, {"ok": True, "user": serialize_user(u, conn)})

                m = re.match(r"^/users/(\d+)/rotate_password$", route)
                if m and self.command == "POST":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    b = self.read_json_body()
                    grace_h = max(0, min(48, int(b.get("grace_hours", 6))))
                    rotate_user_password(conn, u, grace_hours=grace_h, actor=actor, reason="manual", ip=ip)
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    return self.send_json(200, {"ok": True, "user": serialize_user(u, conn)})

                m = re.match(r"^/users/(\d+)/reset_traffic$", route)
                if m and self.command == "POST":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    conn.execute(
                        "UPDATE user_server_traffic SET bytes_up=0, bytes_down=0, stage_bytes_up=0, stage_bytes_down=0 WHERE user_id=? AND cycle_key=?",
                        (uid, u["quota_cycle_key"]),
                    )
                    conn.execute("UPDATE users SET quota_used_bytes=0, quota_exceeded=0 WHERE id=?", (uid,))
                    db.log_audit(conn, actor, "reset_user_traffic", u["username"], "", ip)
                    return self.send_json(200, {"ok": True})

                m = re.match(r"^/users/(\d+)/links$", route)
                if m and self.command == "GET":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    _, sub_url, manifest_url = get_user_sub_urls(u)
                    req_gen = int(qs.get("gen", [str(u["last_client_gen"] or 0)])[0] or 0)
                    req_ver = (qs.get("ver", [u["last_client_version"] or ""])[0] or "").strip()
                    links = build_user_links(conn, u, client_gen=req_gen, client_ver=req_ver)
                    toml_snip = build_user_toml(u, sub_url, crlf=False)
                    return self.send_json(200, {
                        "username": u["username"],
                        "sub_url": sub_url,
                        "manifest_url": manifest_url,
                        "links": links,
                        "all_links_text": "\n".join(x["link"] for x in links),
                        "toml_snippet": toml_snip,
                        "user_active": user_is_active(u),
                    })

                if route == "/mesh":
                    if self.command == "GET":
                        return self.send_json(200, mesh_get_status(conn))

                if route == "/machines" and self.command == "GET":
                    # MachinesView (upstream iOS) adapted to panel: device list,
                    # online state (last_seen within 10 min), per-user traffic.
                    import datetime as _dt
                    now = _dt.datetime.now(_dt.timezone.utc)
                    devices = []
                    _bdev = {}
                    for _u in conn.execute("SELECT id,bound_devices FROM users").fetchall():
                        for _d in get_bound_devices(_u):
                            _bdev[(_u["id"], _d.get("id"))] = _d
                    for r in conn.execute(
                        "SELECT d.device_id,d.host,d.tun_ip,d.last_seen,u.id AS uid,u.username,"
                        "u.quota_used_bytes,u.quota_limit_gb,u.enabled FROM user_device_ips d "
                        "JOIN users u ON u.id=d.user_id ORDER BY d.last_seen DESC").fetchall():
                        ls = parse_iso_dt(r["last_seen"]) if r["last_seen"] else None
                        online = bool(ls and (now - ls).total_seconds() < 600)
                        devices.append({
                            "device_id": r["device_id"], "host": r["host"] or "",
                            "tun_ip": r["tun_ip"], "last_seen": r["last_seen"] or "",
                            "online": online, "user_id": r["uid"],
                            "username": r["username"], "user_enabled": bool(r["enabled"]),
                            "quota_used_bytes": r["quota_used_bytes"] or 0,
                            "quota_limit_gb": r["quota_limit_gb"] or 0,
                            "manager_version": (_bdev.get((r["uid"], r["device_id"])) or {}).get("manager_version") or "",
                            "client_version": (_bdev.get((r["uid"], r["device_id"])) or {}).get("client_version") or "",
                            "update_status": (_bdev.get((r["uid"], r["device_id"])) or {}).get("update_status") or "",
                            "update_status_at": (_bdev.get((r["uid"], r["device_id"])) or {}).get("update_status_at") or "",
                        })
                    mesh = mesh_get_status(conn)
                    return self.send_json(200, {
                        "devices": devices,
                        "mesh_nodes": mesh.get("nodes", []),
                        "mesh_initialized": mesh.get("initialized", False),
                        "online_count": sum(1 for d in devices if d["online"]),
                    })

                if route == "/mesh/invite" and self.command == "POST":
                    b = self.read_json_body()
                    uid = int(b.get("user_id") or 0)
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    is_adm = ((u["username"] or "").strip().lower() == "admin")
                    raw_m = u["allow_mesh"] if "allow_mesh" in u.keys() else None
                    allow_m = (1 if is_adm else 0) if raw_m is None else (1 if int(raw_m or 0) != 0 else 0)
                    if not allow_m:
                        return self.send_json(403, {"error": f"用户 {u['username']} 未开启 Mesh 组网权限，请先在用户管理中开启"})
                    rights = (b.get("rights") or ("open,leave,manage" if is_adm else "leave,open")).strip()
                    if rights == "own":
                        rights = "open,leave,manage"
                    _rights_set = {r.strip() for r in rights.split(",") if r.strip()}
                    if not _rights_set or not _rights_set.issubset({"open", "leave", "manage", "exit", "serve"}):
                        return self.send_json(400, {"error": "rights 参数格式非法"})
                    if "manage" in _rights_set and not is_adm:
                        return self.send_json(403, {"error": "仅 admin 用户可生成 manage 邀请"})
                    rights = ",".join(sorted(_rights_set))
                    if not mesh_invite_rate_ok(conn, u["username"]):
                        return self.send_json(429, {"error": "邀请码生成过于频繁，请稍后再试"})
                    ok_m, out_m = mesh_generate_invite(rights)
                    if not ok_m:
                        return self.send_json(500, {"error": out_m})
                    db.log_audit(conn, actor, "mesh_invite", u["username"], f"rights={rights}", ip)
                    return self.send_json(200, {"invite": out_m, "rights": rights, "username": u["username"], "expires_hours": 24})

                if route == "/mesh/share" and self.command == "POST":
                    b = self.read_json_body()
                    thing = (b.get("thing") or "").strip()
                    if not thing or not re.match(r"^[a-zA-Z0-9._:,*\-\[\]]+$", thing):
                        return self.send_json(400, {"error": "分享目标格式错误，示例: de-oracle:8080 或 jp-aliyun:*"})
                    ok_s, out_s = mesh_generate_share(thing)
                    if not ok_s:
                        return self.send_json(500, {"error": out_s})
                    db.log_audit(conn, actor, "mesh_share", thing, "", ip)
                    return self.send_json(200, {"share": out_s, "thing": thing, "expires_hours": 24})

                if route == "/mesh/revoke" and self.command == "POST":
                    b = self.read_json_body()
                    machine = (b.get("machine") or "").strip()
                    if not machine or not re.match(r"^[a-zA-Z0-9._\-]+$", machine):
                        return self.send_json(400, {"error": "无效的节点名称"})
                    if machine == "de-oracle":
                        return self.send_json(400, {"error": "不能踢出主控节点 de-oracle"})
                    ok_r, out_r = mesh_revoke_machine(machine)
                    if not ok_r:
                        return self.send_json(500, {"error": out_r})
                    db.log_audit(conn, actor, "mesh_revoke", machine, "", ip)
                    return self.send_json(200, {"ok": True, "output": out_r})

                if route == "/mesh/delete" and self.command == "POST":
                    b = self.read_json_body()
                    machine = (b.get("machine") or "").strip()
                    if not machine or not re.match(r"^[a-zA-Z0-9._-]{1,64}$", machine):
                        return self.send_json(400, {"error": "无效的节点名称"})
                    if machine == "de-oracle":
                        return self.send_json(400, {"error": "不能删除主控节点 de-oracle 的成员记录"})
                    status_now = mesh_get_status(conn, include_hidden=True)
                    if not status_now.get("initialized") or status_now.get("error"):
                        return self.send_json(500, {"error": status_now.get("error") or "Mesh 未初始化"})
                    revoked_count = sum(1 for n in status_now.get("nodes", []) if n.get("name") == machine and n.get("rights") == "out")
                    if revoked_count == 0:
                        return self.send_json(409, {"error": "仅可清理已失效或已踢出的节点记录；请先踢出该节点"})
                    hidden = sorted(_mesh_hidden_tombstones(conn) | {machine})
                    db._set_setting(conn, "mesh_hidden_tombstones", json.dumps(hidden, ensure_ascii=False))
                    db.log_audit(conn, actor, "mesh_delete_tombstone", machine, f"records={revoked_count}", ip)
                    return self.send_json(200, {"ok": True, "deleted": revoked_count, "tombstone_only": True})

                m = re.match(r"^/users/(\d+)/export_zip$", route)
                if m and self.command == "GET":
                    uid = int(m.group(1))
                    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not u:
                        return self.send_json(404, {"error": "用户不存在"})
                    _, sub_url, _ = get_user_sub_urls(u)
                    channel = (u["channel"] or "stable").lower()

                    selected = {}
                    srows = conn.execute("SELECT * FROM client_releases WHERE enabled=1 AND channel='stable' ORDER BY id ASC").fetchall()
                    for r in srows:
                        selected[r["rel_path"]] = dict(r)
                    if channel == "canary":
                        crows = conn.execute("SELECT * FROM client_releases WHERE enabled=1 AND channel='canary' ORDER BY id ASC").fetchall()
                        for r in crows:
                            if r["rel_path"].lower() == "yamabiko.exe" and r["generation"]:
                                if not can_push_generation_to_user(conn, u, int(r["generation"])):
                                    continue
                            selected[r["rel_path"]] = dict(r)

                    # Exclude protected config/state/log/bak files and admin README.md
                    pack_items = []
                    for rel, r in sorted(selected.items()):
                        safe_rel = safe_rel_path(rel)
                        if not safe_rel:
                            continue
                        base_low = os.path.basename(safe_rel).lower()
                        if base_low in PROTECTED_RELS or base_low in ("readme.md",) or base_low.endswith((".log", ".pid", ".bak")):
                            continue
                        if not user_allows_mesh(u) and is_mesh_release_file(safe_rel):
                            continue
                        if safe_rel.lower() == "yamabiko.exe" and r.get("generation"):
                            if not can_push_generation_to_user(conn, u, int(r["generation"])):
                                continue
                        fpath = safe_join(db.FILES_DIR, r["storage_name"])
                        if fpath and os.path.isfile(fpath):
                            pack_items.append((safe_rel, fpath))

                    if not pack_items:
                        return self.send_json(400, {"error": "客户端分发仓库暂无可打包文件，请先在「客户端推送」中上传客户端文件"})

                    safe_uname = re.sub(r"[^a-zA-Z0-9._-]", "_", u["username"]) or f"user-{uid}"
                    prefix = f"yamabiko-{safe_uname}/"
                    zip_name = f"yamabiko-{safe_uname}.zip"

                    spooled = tempfile.SpooledTemporaryFile(max_size=4 * 1024 * 1024)
                    try:
                        with zipfile.ZipFile(spooled, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                            allow_mesh = user_allows_mesh(u)
                            for rel, fpath in pack_items:
                                if not allow_mesh and rel.lower() == "manager.ps1":
                                    with open(fpath, "rb") as rf:
                                        zf.writestr(prefix + rel, render_client_file_bytes(rel, rf.read(), allow_mesh=False))
                                else:
                                    zf.write(fpath, arcname=prefix + rel)
                            toml_bytes = build_user_toml(u, sub_url, crlf=True).encode("utf-8")
                            zf.writestr(prefix + "yamabiko-v2rayn.toml", toml_bytes)
                        spooled.seek(0, os.SEEK_END)
                        size = spooled.tell()
                        spooled.seek(0)
                        db.log_audit(conn, actor, "export_client_zip", u["username"], f"files={len(pack_items)+1} size={size}", ip)
                        self.send_response(200)
                        self.send_header("Content-Type", "application/zip")
                        self._security_headers()
                        self.send_header("Content-Disposition", f'attachment; filename="{zip_name}"')
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", str(size))
                        self.end_headers()
                        with _db_lock_released():
                            shutil.copyfileobj(spooled, self.wfile)
                        return
                    finally:
                        spooled.close()

                # ---- Traffic ----
                if route == "/traffic" and self.command == "GET":
                    servers = [serialize_server(conn, s) for s in conn.execute("SELECT * FROM servers ORDER BY sort_order ASC, id ASC").fetchall()]
                    users = [serialize_user(u, conn) for u in conn.execute("SELECT * FROM users ORDER BY quota_used_bytes DESC").fetchall()]
                    u_raw_map = {r["id"]: r for r in conn.execute("SELECT * FROM users").fetchall()}
                    s_raw_map = {r["id"]: r for r in conn.execute("SELECT * FROM servers").fetchall()}
                    breakdown = [dict(r) for r in conn.execute(
                        """SELECT t.*, u.username, s.name AS server_name
                           FROM user_server_traffic t
                           JOIN users u ON u.id=t.user_id
                           JOIN servers s ON s.id=t.server_id
                           ORDER BY (t.bytes_up + t.bytes_down) DESC LIMIT 100"""
                    ).fetchall()]
                    for br in breakdown:
                        ur = u_raw_map.get(br["user_id"])
                        sr = s_raw_map.get(br["server_id"])
                        if ur and sr:
                            fam, src_kind = infer_user_server_family(ur, sr, get_bound_devices(ur))
                            br["inbound_family"] = fam
                            br["inbound_source"] = src_kind
                        else:
                            br["inbound_family"] = ""
                            br["inbound_source"] = ""
                    history = [dict(r) for r in conn.execute("SELECT * FROM traffic_history ORDER BY id DESC LIMIT 100").fetchall()]
                    return self.send_json(200, {"servers": servers, "users": users, "breakdown": breakdown, "history": history})

                # ---- Releases / Client Files ----
                if route == "/releases" and self.command == "GET":
                    rows = [dict(r) for r in conn.execute("SELECT * FROM client_releases ORDER BY channel ASC, rel_path ASC").fetchall()]
                    dels = [r["rel_path"] for r in conn.execute("SELECT rel_path FROM client_deletes ORDER BY rel_path ASC").fetchall()]
                    return self.send_json(200, {"files": rows, "deletes": dels, "canary_summary": build_canary_summary(conn)})

                if route == "/releases/upload" and self.command == "POST":
                    b = self.read_json_body(max_bytes=40 * 1024 * 1024)
                    channel = (b.get("channel") or "canary").strip().lower()
                    if channel not in ("stable", "canary"):
                        return self.send_json(400, {"error": "通道必须是 stable 或 canary"})
                    rel_path = safe_rel_path(b.get("rel_path") or "")
                    if not rel_path:
                        return self.send_json(400, {"error": "非法文件路径"})
                    raw_b64 = b.get("content_b64") or ""
                    raw = base64.b64decode(raw_b64)
                    ver = (b.get("version") or "").strip()
                    gen = int(b.get("generation") or db.parse_generation(ver))
                    info = import_client_file_bytes(conn, channel, rel_path, raw, ver, gen)
                    db.log_audit(conn, actor, "upload_client_file", f"{channel}:{rel_path}", f"size={len(raw)} ver={ver}", ip)
                    return self.send_json(200, {"ok": True, "file": info})

                if route == "/releases/pull_yamabiko" and self.command == "POST":
                    b = self.read_json_body()
                    channel = (b.get("channel") or "canary").strip().lower()
                    if channel not in ("stable", "canary"):
                        return self.send_json(400, {"error": "通道必须是 stable 或 canary"})
                    gh = fetch_github_latest("AFK-in-RL/yamabiko")
                    asset = next((a for a in gh["assets"] if "windows-amd64" in a["name"] and a["name"].endswith(".zip")), None)
                    if not asset:
                        return self.send_json(404, {"error": "未找到 windows-amd64 发布包"})
                    # Re-check after the lock-released network fetch: refuse
                    # silent downgrade of an already-newer channel build.
                    cur_row = conn.execute(
                        "SELECT version, generation FROM client_releases WHERE channel=? AND rel_path='yamabiko.exe'",
                        (channel,)).fetchone()
                    if cur_row and int(cur_row["generation"] or 0) > int(gh["generation"] or 0) \
                            and not parse_bool01(b.get("force"), 0):
                        return self.send_json(409, {"error": f"{channel} 已有更高代数 {cur_row['version']}，拒绝降级到 {gh['version']}（force=true 可强制）"})
                    import io
                    if int(asset.get("size") or 0) > 300 * 1024 * 1024:
                        return self.send_json(500, {"error": "发布包过大，已拒绝"})
                    req = urllib.request.Request(asset["url"], headers={"User-Agent": "tsubasa-panel/1.0"})
                    with _db_lock_released(), safe_urlopen(
                            req, timeout=120,
                            extra_redirect_hosts=("objects.githubusercontent.com",
                                                  "release-assets.githubusercontent.com")) as resp:
                        zdata = read_capped(resp, 300 * 1024 * 1024)
                    # Verify against the release SHA256SUMS when published;
                    # a mismatch is fatal, absence is noted in the audit log.
                    sums_asset = next((a for a in gh["assets"]
                                       if a["name"].upper().startswith("SHA256SUMS")), None)
                    sums_verified = False
                    if sums_asset:
                        sreq = urllib.request.Request(sums_asset["url"], headers={"User-Agent": "tsubasa-panel/1.0"})
                        with _db_lock_released(), safe_urlopen(
                                sreq, timeout=30,
                                extra_redirect_hosts=("objects.githubusercontent.com",
                                                      "release-assets.githubusercontent.com")) as resp:
                            sums_txt = read_capped(resp, 1024 * 1024).decode("utf-8", "replace")
                        want = ""
                        for line in sums_txt.splitlines():
                            parts = line.strip().split()
                            if len(parts) >= 2 and parts[-1].lstrip("*").endswith(asset["name"]):
                                want = parts[0].lower()
                                break
                        if want and not hmac.compare_digest(want, sha256_bytes(zdata)):
                            return self.send_json(500, {"error": "发布包 SHA256 与 SHA256SUMS 不一致，已拒绝"})
                        sums_verified = bool(want)
                    with zipfile.ZipFile(io.BytesIO(zdata)) as zf:
                        exe_info = next((i for i in zf.infolist()
                                         if i.filename.endswith("/yamabiko.exe") or i.filename == "yamabiko.exe"), None)
                        if not exe_info:
                            return self.send_json(500, {"error": "压缩包内未找到 yamabiko.exe"})
                        if exe_info.file_size > 300 * 1024 * 1024:
                            return self.send_json(500, {"error": "yamabiko.exe 解压后过大，已拒绝"})
                        exe_bytes = zf.read(exe_info.filename)
                    info = import_client_file_bytes(conn, channel, "yamabiko.exe", exe_bytes, gh["version"], gh["generation"])
                    db.log_audit(conn, actor, "pull_yamabiko", f"{channel}:yamabiko.exe", f"ver={gh['version']} size={len(exe_bytes)} sums_verified={sums_verified}", ip)
                    return self.send_json(200, {"ok": True, "file": info, "release": gh})

                if route == "/releases/promote" and self.command == "POST":
                    b = self.read_json_body()
                    rel_path = safe_rel_path(b.get("rel_path") or "")
                    if not rel_path:
                        return self.send_json(400, {"error": "非法路径"})
                    cr = conn.execute("SELECT * FROM client_releases WHERE channel='canary' AND rel_path=?", (rel_path,)).fetchone()
                    if not cr:
                        return self.send_json(404, {"error": "canary 通道未找到该文件"})
                    src = safe_join(db.FILES_DIR, cr["storage_name"]) or ""
                    raw = open(src, "rb").read()
                    info = import_client_file_bytes(conn, "stable", rel_path, raw, cr["version"], cr["generation"])
                    conn.execute("DELETE FROM client_releases WHERE id=?", (cr["id"],))
                    if cr["storage_name"] != info.get("storage_name") and os.path.exists(src) \
                            and not conn.execute("SELECT 1 FROM client_releases WHERE storage_name=?", (cr["storage_name"],)).fetchone():
                        os.unlink(src)
                    db.log_audit(conn, actor, "promote_release", rel_path, f"ver={cr['version']}", ip)
                    return self.send_json(200, {"ok": True, "file": info})

                if route == "/releases/promote_all" and self.command == "POST":
                    c_rows = conn.execute("SELECT * FROM client_releases WHERE channel='canary' ORDER BY rel_path ASC").fetchall()
                    if not c_rows:
                        return self.send_json(200, {"ok": True, "promoted": [], "count": 0})
                    s_map = {r["rel_path"]: r for r in conn.execute("SELECT * FROM client_releases WHERE channel='stable'").fetchall()}
                    promoted = []
                    for cr in c_rows:
                        src_fp = safe_join(db.FILES_DIR, cr["storage_name"]) or ""
                        sr = s_map.get(cr["rel_path"])
                        if (not sr) or (sr["sha256"] != cr["sha256"]):
                            if os.path.exists(src_fp):
                                raw = open(src_fp, "rb").read()
                                info = import_client_file_bytes(conn, "stable", cr["rel_path"], raw, cr["version"], cr["generation"])
                                conn.execute("DELETE FROM client_releases WHERE id=?", (cr["id"],))
                                if cr["storage_name"] != info.get("storage_name") and os.path.exists(src_fp) \
                                        and not conn.execute("SELECT 1 FROM client_releases WHERE storage_name=?", (cr["storage_name"],)).fetchone():
                                    os.unlink(src_fp)
                                promoted.append(cr["rel_path"])
                                continue
                        conn.execute("DELETE FROM client_releases WHERE id=?", (cr["id"],))
                        if sr and cr["storage_name"] != sr["storage_name"] and os.path.exists(src_fp) \
                                and not conn.execute("SELECT 1 FROM client_releases WHERE storage_name=?", (cr["storage_name"],)).fetchone():
                            os.unlink(src_fp)
                    db.log_audit(conn, actor, "promote_all_releases", f"{len(promoted)} files", ",".join(promoted), ip)
                    return self.send_json(200, {"ok": True, "promoted": promoted, "count": len(promoted)})

                m = re.match(r"^/releases/(\d+)$", route)
                if m and self.command == "DELETE":
                    rid = int(m.group(1))
                    r = conn.execute("SELECT * FROM client_releases WHERE id=?", (rid,)).fetchone()
                    if r:
                        fp = safe_join(db.FILES_DIR, r["storage_name"]) or ""
                        conn.execute("DELETE FROM client_releases WHERE id=?", (rid,))
                        if fp and os.path.exists(fp) \
                                and not conn.execute("SELECT 1 FROM client_releases WHERE storage_name=?", (r["storage_name"],)).fetchone():
                            os.unlink(fp)
                        db.log_audit(conn, actor, "delete_client_file", f"{r['channel']}:{r['rel_path']}", "", ip)
                    return self.send_json(200, {"ok": True})

                if route == "/releases/deletes" and self.command == "POST":
                    b = self.read_json_body()
                    rel_path = safe_rel_path(b.get("rel_path") or "")
                    if not rel_path or rel_path.lower() in PROTECTED_RELS:
                        return self.send_json(400, {"error": "非法或受保护文件路径"})
                    conn.execute("INSERT OR IGNORE INTO client_deletes(rel_path, added_at) VALUES(?,?)", (rel_path, db.now_iso()))
                    db.log_audit(conn, actor, "add_delete_rule", rel_path, "", ip)
                    return self.send_json(200, {"ok": True})

                if route == "/releases/deletes" and self.command == "DELETE":
                    rel_path = safe_rel_path(qs.get("rel_path", [""])[0])
                    if rel_path:
                        conn.execute("DELETE FROM client_deletes WHERE rel_path=?", (rel_path,))
                    return self.send_json(200, {"ok": True})

                # ---- Audit & Settings ----
                # ---- Custom Exit Proxies (SOCKS5 / HTTP) ----
                if route == "/proxies" and self.command == "GET":
                    rows = conn.execute("SELECT * FROM custom_proxies ORDER BY id ASC").fetchall()
                    out = []
                    for r in rows:
                        d = dict(r)
                        d["has_password"] = bool(d.get("password"))
                        d["password"] = ""  # on-demand via /proxies/<id>/secret
                        d["has_auth"] = bool((d.get("username") or "").strip())
                        out.append(d)
                    return self.send_json(200, {"proxies": out})

                if route == "/proxies" and self.command == "POST":
                    b = self.read_json_body()
                    name = (b.get("name") or "").strip()
                    proto = (b.get("protocol") or "socks5").strip().lower()
                    host = (b.get("host") or "").strip().strip("[]")
                    port = int(b.get("port") or 0)
                    if not name or len(name) > 64 or has_control_chars(name) or not valid_host(host) or port <= 0 or port > 65535 or proto not in ("socks5", "http"):
                        return self.send_json(400, {"error": "请填写有效的名称、协议 (socks5/http)、地址与端口"})
                    if not valid_credential(b.get("username") or "", 0, 128) or not valid_credential(b.get("password") or "", 0, 256):
                        return self.send_json(400, {"error": "代理用户名/密码非法"})
                    if len(str(b.get("username") or "").encode()) > 255 or len(str(b.get("password") or "").encode()) > 255:
                        return self.send_json(400, {"error": "代理用户名/密码超过 SOCKS5 255 字节上限"})
                    cur = conn.execute(
                        """INSERT INTO custom_proxies(name, protocol, host, port, username, password, enabled, notes, created_at)
                           VALUES(?,?,?,?,?,?,?,?,?)""",
                        (name, proto, host, port, (b.get("username") or "").strip(), db.encrypt_field("custom_proxies.password", b.get("password") or ""), parse_bool01(b.get("enabled", True), 1), (b.get("notes") or "").strip()[:500], db.now_iso()),
                    )
                    db.log_audit(conn, actor, "create_proxy", name, f"{proto}://{host}:{port}", ip)
                    row = conn.execute("SELECT * FROM custom_proxies WHERE id=?", (cur.lastrowid,)).fetchone()
                    d = dict(row); d["has_password"] = bool(d.get("password")); d["password"] = ""
                    return self.send_json(200, {"proxy": d})

                mp = re.match(r"^/proxies/(\d+)/secret$", route)
                if mp and self.command == "GET":
                    pid = int(mp.group(1))
                    row = conn.execute("SELECT * FROM custom_proxies WHERE id=?", (pid,)).fetchone()
                    if not row:
                        return self.send_json(404, {"error": "自定义代理不存在"})
                    if not rate_limit_hit(f"secrets:{actor}:{ip}", 60, 3600):
                        return self.send_json(429, {"error": "查看凭据过于频繁"})
                    db.log_audit(conn, actor, "view_proxy_secret", row["name"], "", ip)
                    return self.send_json(200, {
                        "password": db.decrypt_field("custom_proxies.password", row["password"]) or "",
                    })

                mp = re.match(r"^/proxies/(\d+)$", route)
                if mp:
                    pid = int(mp.group(1))
                    row = conn.execute("SELECT * FROM custom_proxies WHERE id=?", (pid,)).fetchone()
                    if not row:
                        return self.send_json(404, {"error": "自定义代理不存在"})
                    if self.command == "PUT":
                        b = self.read_json_body()
                        name = (b.get("name", row["name"]) or "").strip()
                        proto = (b.get("protocol", row["protocol"]) or "socks5").strip().lower()
                        host = (b.get("host", row["host"]) or "").strip().strip("[]")
                        port = int(b.get("port", row["port"]) or 0)
                        if not name or len(name) > 64 or has_control_chars(name) or not valid_host(host) or port <= 0 or port > 65535 or proto not in ("socks5", "http"):
                            return self.send_json(400, {"error": "请填写有效的名称、协议 (socks5/http)、地址与端口"})
                        if "password" in b and not valid_credential(b.get("password") or "", 0, 256):
                            return self.send_json(400, {"error": "代理密码非法"})
                        if not valid_credential(b.get("username", row["username"]) or "", 0, 128):
                            return self.send_json(400, {"error": "代理用户名非法"})
                        _px_user = (b.get("username", row["username"]) or "").strip()
                        _px_pw_new = b.get("password") if ("password" in b and str(b.get("password") or "") != "") else None
                        if len(_px_user.encode()) > 255 or (_px_pw_new and len(str(_px_pw_new).encode()) > 255):
                            return self.send_json(400, {"error": "代理用户名/密码超过 SOCKS5 255 字节上限"})
                        conn.execute(
                            """UPDATE custom_proxies SET name=?, protocol=?, host=?, port=?, username=?, password=?, enabled=?, notes=? WHERE id=?""",
                            (
                                name, proto, host, port,
                                _px_user,
                                db.encrypt_field("custom_proxies.password", _px_pw_new) if _px_pw_new is not None else (row["password"] or ""),
                                parse_bool01(b.get("enabled", row["enabled"]), 1),
                                (b.get("notes", row["notes"]) or "").strip(),
                                pid,
                            ),
                        )
                        for sref in conn.execute("SELECT * FROM servers WHERE exit_mode='proxy' AND exit_proxy_id=?", (pid,)).fetchall():
                            enqueue_server_config_update(conn, sref)
                        db.log_audit(conn, actor, "update_proxy", name, f"{proto}://{host}:{port}", ip)
                        new_row = conn.execute("SELECT * FROM custom_proxies WHERE id=?", (pid,)).fetchone()
                        d = dict(new_row); d["has_password"] = bool(d.get("password")); d["password"] = ""
                        return self.send_json(200, {"proxy": d})
                    if self.command == "DELETE":
                        refs = conn.execute("SELECT id FROM servers WHERE exit_mode='proxy' AND exit_proxy_id=?", (pid,)).fetchall()
                        conn.execute("DELETE FROM custom_proxies WHERE id=?", (pid,))
                        conn.execute("UPDATE servers SET exit_mode='direct', exit_proxy_id=0 WHERE exit_mode='proxy' AND exit_proxy_id=?", (pid,))
                        conn.execute("UPDATE users SET exit_mode='inherit', exit_proxy_id=0 WHERE exit_mode='proxy' AND exit_proxy_id=?", (pid,))
                        u_rows = conn.execute("SELECT id, node_exits_json FROM users WHERE node_exits_json IS NOT NULL AND node_exits_json != '{}'").fetchall()
                        for ur in u_rows:
                            ne = parse_user_node_exits(ur["node_exits_json"])
                            filtered_ne = {k: v for k, v in ne.items() if not (v.get("exit_mode") == "proxy" and int(v.get("exit_proxy_id") or 0) == pid)}
                            if len(filtered_ne) != len(ne):
                                conn.execute("UPDATE users SET node_exits_json=? WHERE id=?", (json.dumps(filtered_ne, ensure_ascii=False), ur["id"]))
                        for sref in refs:
                            srv_ref = conn.execute("SELECT * FROM servers WHERE id=?", (sref["id"],)).fetchone()
                            if srv_ref:
                                enqueue_server_config_update(conn, srv_ref)
                        db.log_audit(conn, actor, "delete_proxy", row["name"], f"reset_servers={len(refs)}", ip)
                        return self.send_json(200, {"ok": True})

                if route == "/audit" and self.command == "GET":
                    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 120").fetchall()]
                    return self.send_json(200, {"logs": rows})

                if route == "/settings/password" and self.command == "POST":
                    b = self.read_json_body()
                    if not rate_limit_hit(f"change-pw:{actor}:{ip}", 10, 3600):
                        return self.send_json(429, {"error": "尝试过于频繁"})
                    cur_pw = str(b.get("current_password") or "")
                    stored = db._get_setting(conn, "admin_password_hash", "")
                    if not db.verify_password(cur_pw, stored):
                        db.log_audit(conn, actor, "change_admin_password_denied", "admin", "current password mismatch", ip)
                        return self.send_json(403, {"error": "当前密码不正确"})
                    new_pw = str(b.get("new_password") or "")
                    if len(new_pw) < 12 or has_control_chars(new_pw):
                        return self.send_json(400, {"error": "新密码至少 12 位且不能含控制字符"})
                    if new_pw == cur_pw:
                        return self.send_json(400, {"error": "新密码不能与当前密码相同"})
                    db._set_setting(conn, "admin_password_hash", db.hash_password(new_pw))
                    db._set_setting(conn, "session_secret", secrets.token_hex(32))
                    try:
                        os.unlink(os.path.join(db.DATA_DIR, ".initial_admin_password"))
                    except OSError:
                        pass
                    db.log_audit(conn, actor, "change_admin_password", "admin", "", ip)
                    return self.send_json(200, {"ok": True})

                return self.send_json(404, {"error": f"未知接口: {route}"})
            except sqlite3.IntegrityError:
                return self.send_json(400, {"error": "名称、用户名或令牌已存在，请勿重复提交"})
            except Exception as e:
                return self.send_json(500, {"error": str(e)})
            finally:
                conn.close()


def run_password_rotation_tick():
    now = db.now_dt()
    with db._db_lock:
        conn = db.get_conn()
        try:
            users = conn.execute("SELECT * FROM users").fetchall()
            for u in users:
                # 1. Expire previous grace password if timeout elapsed or all bound devices have synced + 2m
                prev_pw = (u["prev_password"] or "").strip()
                if prev_pw:
                    should_expire = False
                    reason = ""
                    until_dt = parse_iso_dt(u["prev_password_until"])
                    if until_dt is None:
                        should_expire = True
                        reason = "invalid_grace_deadline"
                    elif now >= until_dt:
                        should_expire = True
                        reason = "grace_timeout"
                    else:
                        max_dev = int(u["max_devices"] or 0)
                        rot_dt = parse_iso_dt(u["pw_rotated_at"])
                        devs = get_bound_devices(u)
                        if max_dev > 0 and rot_dt and devs:
                            synced_dts = [parse_iso_dt(d.get("synced_at")) for d in devs]
                            if all(sd is not None and sd >= rot_dt for sd in synced_dts):
                                latest_sync = max(synced_dts)
                                if (now - latest_sync).total_seconds() >= 120:
                                    should_expire = True
                                    reason = "all_devices_synced"
                    if should_expire:
                        conn.execute("UPDATE users SET prev_password='', prev_password_until='' WHERE id=?", (u["id"],))
                        db.log_audit(conn, "system", "expire_prev_password", u["username"], f"reason={reason}", "")
                        continue

                # 2. Scheduled password rotation
                rot_h = int(u["pw_rotate_hours"] or 0)
                if rot_h > 0 and user_is_active(u) and not prev_pw:
                    base_dt = parse_iso_dt(u["pw_rotated_at"]) or parse_iso_dt(u["created_at"])
                    if base_dt and (now - base_dt).total_seconds() >= rot_h * 3600:
                        rotate_user_password(conn, u, grace_hours=6, actor="system", reason="scheduled", ip="")
        finally:
            conn.close()


def password_rotation_loop():
    while True:
        try:
            run_password_rotation_tick()
        except Exception as e:
            sys.stderr.write(f"[{db.now_iso()}] [rotation] error: {e}\n")
        time.sleep(60)


# ---- WebSocket Real-Time Push Hub (RFC 6455, stdlib only) ----
_ws_lock = threading.Lock()
_ws_clients = []
_state_rev_lock = threading.Lock()
_state_rev = 1
_state_reason = "init"
_ui_hash_cache = {"mtime": 0.0, "hash": ""}
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
INDEX_HTML_FILE = os.path.join(BASE_DIR, "index.html")


def get_ui_build_hash():
    try:
        mt = os.path.getmtime(INDEX_HTML_FILE)
        if mt != _ui_hash_cache["mtime"] or not _ui_hash_cache["hash"]:
            with open(INDEX_HTML_FILE, "rb") as f:
                _ui_hash_cache["hash"] = hashlib.sha256(f.read()).hexdigest()[:12]
            _ui_hash_cache["mtime"] = mt
        return _ui_hash_cache["hash"]
    except Exception:
        return ""


def bump_state_rev(reason="update"):
    global _state_rev, _state_reason
    with _state_rev_lock:
        _state_rev += 1
        _state_reason = str(reason or "update")[:64]


def get_state_rev():
    with _state_rev_lock:
        return _state_rev, _state_reason


def ws_encode_frame(payload, opcode=0x1):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    n = len(payload)
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", n))
    return bytes(hdr) + payload


def ws_send_client(client, payload, opcode=0x1):
    frame = ws_encode_frame(payload, opcode=opcode)
    try:
        with client["lock"]:
            client["sock"].sendall(frame)
        return True
    except Exception:
        return False


def ws_broadcast(obj=None, opcode=0x1, raw_bytes=None):
    payload = raw_bytes if raw_bytes is not None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
    frame = ws_encode_frame(payload, opcode=opcode)
    with _ws_lock:
        targets = list(_ws_clients)
    dead = []
    for c in targets:
        try:
            with c["lock"]:
                c["sock"].sendall(frame)
        except Exception:
            dead.append(c)
    if dead:
        with _ws_lock:
            for d in dead:
                if d in _ws_clients:
                    _ws_clients.remove(d)


def ws_recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def ws_read_frame(sock):
    hdr = ws_recv_exact(sock, 2)
    if not hdr:
        return None, None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = ws_recv_exact(sock, 2)
        if not ext:
            return None, None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = ws_recv_exact(sock, 8)
        if not ext:
            return None, None
        length = struct.unpack("!Q", ext)[0]
    if length > 1024 * 1024:
        return None, None
    mask_key = ws_recv_exact(sock, 4) if masked else None
    if masked and not mask_key:
        return None, None
    data = ws_recv_exact(sock, length) if length else b""
    if length and data is None:
        return None, None
    if masked and data:
        data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    return opcode, data


def ws_broadcaster_loop():
    last_rev, _ = get_state_rev()
    last_ui_hash = get_ui_build_hash()
    ticks = 0
    while True:
        time.sleep(1.5)
        ticks += 1
        try:
            ui_hash = get_ui_build_hash()
            if ui_hash and ui_hash != last_ui_hash:
                last_ui_hash = ui_hash
                ws_broadcast({"type": "ui_updated", "ui_hash": ui_hash})
            rev, reason = get_state_rev()
            if rev != last_rev:
                last_rev = rev
                ws_broadcast({"type": "data_changed", "rev": rev, "reason": reason, "ui_hash": ui_hash})
            if ticks % 17 == 0:
                ws_broadcast(opcode=0x9, raw_bytes=b"ping")
        except Exception as e:
            sys.stderr.write(f"[{db.now_iso()}] [ws] broadcast error: {e}\n")


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    _conn_sem = threading.BoundedSemaphore(64)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def main():
    db.init_db()
    threading.Thread(target=password_rotation_loop, daemon=True).start()
    threading.Thread(target=ws_broadcaster_loop, daemon=True).start()
    threading.Thread(target=mesh_autojoin_loop, daemon=True).start()
    server = BoundedThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), PanelHandler)
    print(f"tsubasa-panel listening on http://{LISTEN_HOST}:{LISTEN_PORT}{PANEL_PREFIX}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
