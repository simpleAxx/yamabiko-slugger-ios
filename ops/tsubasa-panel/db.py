#!/usr/bin/env python3
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("TSUBASA_PANEL_DATA", os.path.join(BASE_DIR, "data"))
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH = os.path.join(DATA_DIR, "panel.db")

_db_lock = threading.RLock()


def now_iso():
    return dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).isoformat(timespec="seconds")


def now_dt():
    return dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))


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


def parse_generation(version_str):
    if not version_str:
        return 0
    s = str(version_str).strip().lstrip("vV")
    num = ""
    for ch in s:
        if ch.isdigit():
            num += ch
        else:
            break
    if not num:
        return 0
    try:
        return int(num)
    except ValueError:
        return 0


def hash_password(password, salt_hex=None):
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        200000,
    )
    return f"pbkdf2$200000${salt_hex}${dk.hex()}"


def verify_password(password, stored):
    if not stored or not stored.startswith("pbkdf2$"):
        return False
    try:
        _, iters_s, salt_hex, expected_hex = stored.split("$", 3)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iters_s),
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False



# ---- Credential encryption at rest (AES-256-GCM, deterministic nonce) ----
# Stored format: enc:v1:<base64url(nonce12 || ciphertext+tag)>
# Nonce = HMAC-SHA256(master_key, "nonce:<context>:" + plaintext)[:12], so the
# same plaintext in the same field always encrypts to the same ciphertext.
# That preserves equality lookups (agent Bearer token, subscription token)
# without decrypting, at the cost of leaking equality within one field.
# Master key: file named by TSUBASA_PANEL_MASTER_KEY_FILE, containing base64
# (or hex, or raw 32 bytes). If the env var is unset the panel refuses to
# start rather than run with plaintext credentials. If the file is missing
# it is generated (0600) ONLY when the DB contains no enc:v1: values yet
# (first deployment); if encrypted data exists but the key is gone, startup
# fails loudly instead of silently generating a wrong key.
import base64 as _b64
import sys as _sys
import time as _time

ENC_PREFIX = "enc:v1:"
ENCRYPTED_SETTINGS = {"session_secret", "legacy_sub_token"}
# (table, column, context) -- users.prev_password shares the password context
# so rotation can copy the current ciphertext into prev_password verbatim.
ENCRYPTED_FIELDS = [
    ("servers", "agent_token", "servers.agent_token"),
    ("users", "password", "users.password"),
    ("users", "prev_password", "users.password"),
    ("users", "sub_token", "users.sub_token"),
    ("custom_proxies", "password", "custom_proxies.password"),
]
_master_key_cache = None


def _db_has_encrypted_values():
    for suffix in ("", "-wal"):
        p = DB_PATH + suffix
        try:
            with open(p, "rb") as f:
                if b"enc:v1:" in f.read():
                    return True
        except OSError:
            pass
    return False


def _load_master_key():
    global _master_key_cache
    if _master_key_cache is not None:
        return _master_key_cache
    path = os.environ.get("TSUBASA_PANEL_MASTER_KEY_FILE", "").strip()
    if not path:
        raise SystemExit(
            "TSUBASA_PANEL_MASTER_KEY_FILE is not set; refusing to start with "
            "plaintext credentials. Point it at a 0600 file holding a base64 "
            "32-byte key (it will be generated on first deployment)."
        )
    if not os.path.exists(path):
        if _db_has_encrypted_values():
            raise SystemExit(
                f"master key file {path} missing but DB already contains "
                "encrypted credentials; refusing to generate a new key."
            )
        key = secrets.token_bytes(32)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_b64.b64encode(key).decode() + "\n")
        _sys.stderr.write(f"[panel] generated new master key file {path} (0600); back it up separately from the DB\n")
        _master_key_cache = key
        return key
    mode = os.stat(path).st_mode & 0o777
    if mode & 0o007:
        raise SystemExit(
            f"master key file {path} is world-accessible (mode {oct(mode)}); "
            "refusing to start. chmod 0600 it (group read for the panel "
            "service group is tolerated with a warning).")
    if mode & 0o070:
        _sys.stderr.write(f"[panel] WARNING master key file {path} mode {oct(mode)}, should be 0600\n")
    raw = open(path, "rb").read().strip()
    key = None
    for cand in (raw,):
        try:
            dec = _b64.b64decode(cand, validate=True)
            if len(dec) == 32:
                key = dec
                break
        except Exception:
            pass
        try:
            dec = bytes.fromhex(cand.decode())
            if len(dec) == 32:
                key = dec
                break
        except Exception:
            pass
        if len(cand) == 32:
            key = cand
    if key is None:
        raise SystemExit(f"master key file {path} does not contain a 32-byte key (base64/hex/raw)")
    _master_key_cache = key
    return key


# Fields never looked up by equality get a random nonce (enc:v2:) so equal
# plaintexts do not produce equal ciphertexts. Lookup fields (agent token,
# sub token, encrypted settings) keep deterministic enc:v1: — equality
# leakage there is the documented trade-off for indexed token lookup.
RANDOM_NONCE_CONTEXTS = {"users.password", "custom_proxies.password"}
ENC_PREFIX_V2 = "enc:v2:"


def encrypt_field(context, value):
    if value is None or value == "":
        return value
    value = str(value)
    if value.startswith((ENC_PREFIX, ENC_PREFIX_V2)):
        return value
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _load_master_key()
    if context in RANDOM_NONCE_CONTEXTS:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, value.encode("utf-8"), context.encode("utf-8"))
        return ENC_PREFIX_V2 + _b64.urlsafe_b64encode(nonce + ct).decode().rstrip("=")
    nonce = hmac.new(key, f"nonce:{context}:{value}".encode("utf-8"), hashlib.sha256).digest()[:12]
    ct = AESGCM(key).encrypt(nonce, value.encode("utf-8"), context.encode("utf-8"))
    return ENC_PREFIX + _b64.urlsafe_b64encode(nonce + ct).decode().rstrip("=")


def decrypt_field(context, value):
    if value is None or value == "":
        return value
    value = str(value)
    if value.startswith(ENC_PREFIX_V2):
        prefix = ENC_PREFIX_V2
    elif value.startswith(ENC_PREFIX):
        prefix = ENC_PREFIX
    else:
        return value  # pre-migration plaintext
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _load_master_key()
    blob = _b64.urlsafe_b64decode(value[len(prefix):] + "=" * (-len(value[len(prefix):]) % 4))
    return AESGCM(key).decrypt(blob[:12], blob[12:], context.encode("utf-8")).decode("utf-8")


def migrate_encrypted_fields(conn):
    """Idempotent: encrypt any plaintext credential fields in place."""
    changed = 0
    for table, col, ctx in ENCRYPTED_FIELDS:
        try:
            rows = conn.execute(f"SELECT id, {col} FROM {table}").fetchall()
        except Exception:
            continue
        for r in rows:
            v = r[col]
            if v and not str(v).startswith((ENC_PREFIX, ENC_PREFIX_V2)):
                conn.execute(f"UPDATE {table} SET {col}=? WHERE id=?", (encrypt_field(ctx, v), r["id"]))
                changed += 1
            elif v and ctx in RANDOM_NONCE_CONTEXTS and str(v).startswith(ENC_PREFIX):
                # Upgrade deterministic v1 -> random-nonce v2 in place.
                plain = decrypt_field(ctx, v)
                conn.execute(f"UPDATE {table} SET {col}=? WHERE id=?",
                             (encrypt_field(ctx, plain), r["id"]))
                changed += 1
    for key in ENCRYPTED_SETTINGS:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if row and row["value"] and not row["value"].startswith(ENC_PREFIX):
            conn.execute("UPDATE settings SET value=? WHERE key=?",
                         (encrypt_field(f"settings.{key}", row["value"]), key))
            changed += 1
    if changed:
        _sys.stderr.write(f"[panel] encrypted {changed} plaintext credential field(s) at rest\n")
    return changed


def revoke_session(nonce, expires_at):
    with _db_lock:
        conn = get_conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO revoked_sessions(nonce_hash, expires_at) VALUES(?, ?)",
                (hashlib.sha256(str(nonce).encode()).hexdigest(), int(expires_at)),
            )
            conn.execute("DELETE FROM revoked_sessions WHERE expires_at < ?", (int(_time.time()),))
        finally:
            conn.close()


def is_session_revoked(nonce):
    try:
        conn = get_conn()
    except Exception:
        return True  # fail closed
    try:
        row = conn.execute(
            "SELECT 1 FROM revoked_sessions WHERE nonce_hash=? AND expires_at>=?",
            (hashlib.sha256(str(nonce).encode()).hexdigest(), int(_time.time())),
        ).fetchone()
        return row is not None
    except Exception:
        return True  # fail closed: DB error must not resurrect revoked sessions
    finally:
        conn.close()


def get_conn():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(FILES_DIR, exist_ok=True)
    for _d in (DATA_DIR, FILES_DIR):
        try:
            if os.stat(_d).st_mode & 0o007:
                os.chmod(_d, 0o750)
        except OSError:
            pass
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def init_db():
    """Serialize schema/seed across processes (double-instance start used
    to race session_secret/admin password/legacy token seeding)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    lock_path = os.path.join(DATA_DIR, ".init.lock")
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            pass  # non-POSIX fallback: in-process lock still applies
        _init_db_locked()
        # Tighten DB file permissions (contains encrypted credentials,
        # audit/device/traffic data).
        for suffix in ("", "-wal", "-shm"):
            try:
                if os.path.exists(DB_PATH + suffix):
                    os.chmod(DB_PATH + suffix, 0o600)
            except OSError:
                pass
    finally:
        os.close(fd)


def _init_db_locked():
    with _db_lock:
        conn = get_conn()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS servers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    agent_token TEXT NOT NULL UNIQUE,
                    ipv4 TEXT DEFAULT '',
                    ipv6 TEXT DEFAULT '',
                    port INTEGER DEFAULT 15300,
                    hop_range TEXT DEFAULT '15000-15999',
                    obfs_prefix TEXT DEFAULT 'tls',
                    look_mode TEXT DEFAULT '',
                    look_name TEXT DEFAULT '',
                    client_paths INTEGER DEFAULT 0,
                    client_transport TEXT DEFAULT '',
                    client_hello TEXT DEFAULT '',
                    client_pq INTEGER DEFAULT -1,
                    client_ports TEXT DEFAULT '',
                    outbound_policy TEXT DEFAULT 'auto',
                    tun_addr TEXT DEFAULT '10.9.0.1/24',
                    interface TEXT DEFAULT 'eth0',
                    version TEXT DEFAULT '',
                    generation INTEGER DEFAULT 0,
                    wire_protocol INTEGER DEFAULT 0,
                    enabled INTEGER DEFAULT 1,
                    sort_order INTEGER DEFAULT 100,
                    quota_limit_gb REAL DEFAULT 1000,
                    quota_mode TEXT DEFAULT 'both',
                    quota_reset_day INTEGER DEFAULT 1,
                    quota_units INTEGER DEFAULT 1000,
                    quota_cycle_key TEXT DEFAULT '',
                    quota_rx INTEGER DEFAULT 0,
                    quota_tx INTEGER DEFAULT 0,
                    quota_locked INTEGER DEFAULT 0,
                    online INTEGER DEFAULT 0,
                    last_seen TEXT DEFAULT '',
                    service_status TEXT DEFAULT 'unknown',
                    active_sessions INTEGER DEFAULT 0,
                    active_flows INTEGER DEFAULT 0,
                    upgrade_json TEXT DEFAULT '{}',
                    group_tag TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    created_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    sub_token TEXT NOT NULL UNIQUE,
                    tun_ip TEXT DEFAULT 'none',
                    enabled INTEGER DEFAULT 1,
                    expires_at TEXT DEFAULT '',
                    quota_limit_gb REAL DEFAULT 0,
                    quota_reset_day INTEGER DEFAULT 1,
                    quota_cycle_key TEXT DEFAULT '',
                    quota_used_bytes INTEGER DEFAULT 0,
                    quota_exceeded INTEGER DEFAULT 0,
                    channel TEXT DEFAULT 'stable',
                    pinned_version TEXT DEFAULT '',
                    autostart INTEGER DEFAULT 1,
                    allowed_server_ids TEXT DEFAULT '[]',
                    last_client_version TEXT DEFAULT '',
                    last_client_gen INTEGER DEFAULT 0,
                    last_client_host TEXT DEFAULT '',
                    last_manager_version TEXT DEFAULT '',
                    last_client_seen TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    created_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS user_server_traffic (
                    user_id INTEGER NOT NULL,
                    server_id INTEGER NOT NULL,
                    cycle_key TEXT NOT NULL,
                    bytes_up INTEGER DEFAULT 0,
                    bytes_down INTEGER DEFAULT 0,
                    last_raw_up INTEGER DEFAULT 0,
                    last_raw_down INTEGER DEFAULT 0,
                    sessions INTEGER DEFAULT 0,
                    flows INTEGER DEFAULT 0,
                    updated_at TEXT DEFAULT '',
                    PRIMARY KEY (user_id, server_id, cycle_key)
                );

                CREATE TABLE IF NOT EXISTS traffic_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    entity_id INTEGER NOT NULL,
                    entity_name TEXT NOT NULL,
                    cycle_key TEXT NOT NULL,
                    bytes_rx INTEGER DEFAULT 0,
                    bytes_tx INTEGER DEFAULT 0,
                    exceeded INTEGER DEFAULT 0,
                    archived_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS server_tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id INTEGER NOT NULL,
                    task_type TEXT NOT NULL,
                    payload_json TEXT DEFAULT '{}',
                    status TEXT DEFAULT 'pending',
                    output TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    started_at TEXT DEFAULT '',
                    finished_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS client_releases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    storage_name TEXT NOT NULL,
                    version TEXT DEFAULT '',
                    generation INTEGER DEFAULT 0,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    enabled INTEGER DEFAULT 1,
                    updated_at TEXT NOT NULL,
                    UNIQUE(channel, rel_path)
                );

                CREATE TABLE IF NOT EXISTS client_deletes (
                    rel_path TEXT PRIMARY KEY,
                    added_at TEXT NOT NULL
                );

                -- Legacy table retained for compatibility; feature removed, data not deleted.
                CREATE TABLE IF NOT EXISTS tailscale_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    auth_key TEXT NOT NULL,
                    control_url TEXT DEFAULT '',
                    hostname TEXT DEFAULT '',
                    tailnet_domain TEXT DEFAULT '',
                    routes TEXT DEFAULT '100.64.0.0/10',
                    exit_node TEXT DEFAULT '',
                    ephemeral INTEGER DEFAULT 1,
                    accept_routes INTEGER DEFAULT 1,
                    enabled INTEGER DEFAULT 1,
                    sort_order INTEGER DEFAULT 100,
                    created_at TEXT DEFAULT '',
                    updated_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS revoked_sessions (
                    nonce_hash TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT DEFAULT 'system',
                    action TEXT NOT NULL,
                    target TEXT DEFAULT '',
                    detail TEXT DEFAULT '',
                    ip TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS client_error_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER DEFAULT 0,
                    username TEXT DEFAULT '',
                    device_id TEXT DEFAULT '',
                    host TEXT DEFAULT '',
                    client_version TEXT DEFAULT '',
                    ip TEXT DEFAULT '',
                    report TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_device_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    host TEXT DEFAULT '',
                    tun_ip TEXT NOT NULL,
                    last_seen TEXT DEFAULT '',
                    UNIQUE(user_id, device_id),
                    UNIQUE(user_id, tun_ip)
                );

                CREATE TABLE IF NOT EXISTS custom_proxies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    protocol TEXT NOT NULL DEFAULT 'socks5',
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT DEFAULT '',
                    password TEXT DEFAULT '',
                    enabled INTEGER DEFAULT 1,
                    notes TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
            """)

            # Idempotent schema migrations for existing databases
            def _ensure_col(table, col, ddl):
                cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
                if col not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

            _ensure_col("servers", "enable_ipv4", "INTEGER DEFAULT 1")
            _ensure_col("servers", "enable_ipv6", "INTEGER DEFAULT 1")
            _ensure_col("users", "preferred_node", "TEXT DEFAULT ''")
            _ensure_col("users", "ip_mode", "TEXT DEFAULT 'both'")
            _ensure_col("users", "disabled_endpoints", "TEXT DEFAULT '[]'")
            _ensure_col("user_server_traffic", "stage_bytes_up", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "stage_bytes_down", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "last_stage_raw_up", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "last_stage_raw_down", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "stage_sessions", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "stage_flows", "INTEGER DEFAULT 0")
            try:
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_user_device_ips_tun ON user_device_ips(user_id, tun_ip)")
            except Exception:
                pass  # legacy duplicate rows: allocation txn still prevents new races
            _ensure_col("users", "max_devices", "INTEGER DEFAULT 0")
            _ensure_col("users", "bound_devices", "TEXT DEFAULT '[]'")
            _ensure_col("users", "pw_rotate_hours", "INTEGER DEFAULT 0")
            _ensure_col("users", "pw_rotated_at", "TEXT DEFAULT ''")
            _ensure_col("users", "prev_password", "TEXT DEFAULT ''")
            _ensure_col("users", "prev_password_until", "TEXT DEFAULT ''")
            _ensure_col("users", "allow_tailscale", "INTEGER DEFAULT 0")
            _ensure_col("users", "allow_mesh", "INTEGER DEFAULT 0")
            _ensure_col("servers", "look_mode", "TEXT DEFAULT ''")
            _ensure_col("servers", "look_name", "TEXT DEFAULT ''")
            # Per-server client config pushed via subscription links.
            # Sentinels mean "do not push, keep App default":
            # client_paths 0 (App default 4), client_transport '' (udp),
            # client_hello '' (auto), client_pq -1 (on), client_ports ''.
            _ensure_col("servers", "client_paths", "INTEGER DEFAULT 0")
            _ensure_col("servers", "client_transport", "TEXT DEFAULT ''")
            _ensure_col("servers", "client_hello", "TEXT DEFAULT ''")
            _ensure_col("servers", "client_pq", "INTEGER DEFAULT -1")
            _ensure_col("servers", "client_ports", "TEXT DEFAULT ''")
            # Extra UDP ports nft-redirected to the main port (dual-port
            # migration, e.g. 443 -> 16100) without restarting the tun.
            _ensure_col("servers", "extra_udp_ports", "TEXT DEFAULT ''")
            _ensure_col("servers", "outbound_policy", "TEXT DEFAULT 'auto'")
            _ensure_col("servers", "exit_mode", "TEXT DEFAULT 'direct'")
            _ensure_col("servers", "exit_mesh_node", "TEXT DEFAULT ''")
            _ensure_col("servers", "exit_proxy_id", "INTEGER DEFAULT 0")
            _ensure_col("users", "exit_mode", "TEXT DEFAULT 'inherit'")
            _ensure_col("users", "exit_mesh_node", "TEXT DEFAULT ''")
            _ensure_col("users", "exit_proxy_id", "INTEGER DEFAULT 0")
            _ensure_col("users", "node_exits_json", "TEXT DEFAULT '{}'")
            _ensure_col("user_server_traffic", "last_prev_raw_up", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "last_prev_raw_down", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "last_stage_prev_raw_up", "INTEGER DEFAULT 0")
            _ensure_col("user_server_traffic", "last_stage_prev_raw_down", "INTEGER DEFAULT 0")
            _ensure_col("server_tasks", "attempts", "INTEGER DEFAULT 0")
            # Agent script version reported on heartbeat (mesh auto-join
            # only targets agents that understand the mesh_join task).
            _ensure_col("servers", "agent_version", "TEXT DEFAULT ''")
            # Idempotency ledger for agent final-traffic batches: a resent
            # final report (lost response / replay) must not double-bill.
            conn.execute("""CREATE TABLE IF NOT EXISTS processed_reports (
                report_key TEXT PRIMARY KEY,
                server_id INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            )""")
            # Stable TUN device-IP pools: pool assignment must not drift when
            # a user is deleted (index-based pools collided with live IPs).
            conn.execute("""CREATE TABLE IF NOT EXISTS user_tun_pools (
                user_id INTEGER PRIMARY KEY,
                base_octet INTEGER NOT NULL UNIQUE
            )""")
            # Stable per-proxy-exit allocations (port offset / fwd offset /
            # subnet octet / per-user host octet) seeded from the legacy
            # modulo formulas, probed on collision.
            conn.execute("""CREATE TABLE IF NOT EXISTS pexit_proxy_slots (
                proxy_id INTEGER PRIMARY KEY,
                port_off INTEGER NOT NULL,
                fwd_off INTEGER NOT NULL,
                subnet_idx INTEGER NOT NULL
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS pexit_user_hosts (
                proxy_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                host_octet INTEGER NOT NULL,
                PRIMARY KEY (proxy_id, user_id),
                UNIQUE (proxy_id, host_octet)
            )""")
            conn.execute("UPDATE users SET allow_mesh=1 WHERE lower(username)='admin' AND allow_mesh IS NULL")
            conn.execute("UPDATE users SET allow_mesh=0 WHERE lower(username)!='admin' AND allow_mesh IS NULL")

            # Seed defaults
            if not _get_setting(conn, "session_secret"):
                _set_setting(conn, "session_secret", secrets.token_hex(32))
            if not _get_setting(conn, "public_url"):
                _set_setting(conn, "public_url", "https://serve-sub.999330.xyz")
            if not _get_setting(conn, "default_autostart"):
                _set_setting(conn, "default_autostart", "1")
            if not _get_setting(conn, "admin_password_hash"):
                init_pw = os.environ.get("TSUBASA_ADMIN_PASSWORD") or secrets.token_urlsafe(14)
                _set_setting(conn, "admin_password_hash", hash_password(init_pw))
                # Write initial password once to data/.initial_admin_password (0600) so operator can read it
                pw_file = os.path.join(DATA_DIR, ".initial_admin_password")
                fd = os.open(pw_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(init_pw + "\n")
                os.chmod(pw_file, 0o600)
                # Deleted by panel.py on first successful login / password
                # change; it must not linger as a plaintext credential.
            if not _get_setting(conn, "github_cache_json"):
                _set_setting(conn, "github_cache_json", "{}")
            migrate_encrypted_fields(conn)
            if not _get_setting(conn, "legacy_sub_token"):
                _set_setting(conn, "legacy_sub_token", secrets.token_urlsafe(32))
        finally:
            conn.close()


def _get_setting(conn, key, default=""):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if not row:
        return default
    if key in ENCRYPTED_SETTINGS:
        return decrypt_field(f"settings.{key}", row["value"])
    return row["value"]


def _set_setting(conn, key, value):
    if key in ENCRYPTED_SETTINGS:
        value = encrypt_field(f"settings.{key}", str(value))
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def get_setting(key, default=""):
    conn = get_conn()
    try:
        return _get_setting(conn, key, default)
    finally:
        conn.close()


def set_setting(key, value):
    with _db_lock:
        conn = get_conn()
        try:
            _set_setting(conn, key, value)
        finally:
            conn.close()


def log_audit(conn, actor, action, target="", detail="", ip=""):
    conn.execute(
        "INSERT INTO audit_logs(actor, action, target, detail, ip, created_at) VALUES(?,?,?,?,?,?)",
        (actor, action, str(target), str(detail)[:1000], ip, now_iso()),
    )


def next_free_tun_ip(conn):
    rows = conn.execute("SELECT tun_ip FROM users").fetchall()
    used = {"10.9.0.1"}
    for r in rows:
        ip = (r["tun_ip"] or "").strip().split("/")[0]
        if ip and ip != "none":
            used.add(ip)
    try:
        for r in conn.execute("SELECT tun_ip FROM user_device_ips").fetchall():
            if r["tun_ip"]:
                used.add(str(r["tun_ip"]).strip().split("/")[0])
    except Exception:
        pass  # table may not exist in minimal test DBs
    for host in range(2, 255):
        cand = f"10.9.0.{host}"
        if cand not in used:
            return cand
    return "none"
