#!/usr/bin/env python3
"""P0 panel hardening regression tests (2027-01-01 boundary audit items 16-24).

Boots the real panel handler on an ephemeral port with a temp data dir.
Run: python3 -m unittest discover -s ops/tsubasa-panel/tests -v
Requires: cryptography (same as CI panel job).
"""
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

_TMP = tempfile.mkdtemp(prefix="panel-p0-test-")
os.environ["TSUBASA_PANEL_DATA"] = _TMP
os.environ["TSUBASA_PANEL_MASTER_KEY_FILE"] = os.path.join(_TMP, "master.key")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import panel  # noqa: E402

ALICE_TOK = "aliceToken_0123456789abcd"
BOB_TOK = "bobToken_0123456789abcdef"
CAROL_TOK = "carolToken_0123456789abcd"
DAVE_TOK = "daveToken_0123456789abcde"
ADMIN_TOK = "adminToken_0123456789abcd"
AGENT_TOK = "agentToken_0123456789abcdef0123456789"
OTA_SLUG = "otaSlug_0123456789"
OTA_TOK = "otaUploadToken_0123456789"


def seed():
    db.init_db()
    conn = db.get_conn()
    db._set_setting(conn, "admin_password_hash", db.hash_password("admin-pass-123"))
    db._set_setting(conn, "public_url", "https://serve-sub.example.test")
    now = db.now_iso()
    conn.execute(
        """INSERT INTO servers(id,name,agent_token,ipv4,ipv6,port,hop_range,obfs_prefix,tun_addr,interface,
           enabled,quota_limit_gb,quota_mode,quota_reset_day,quota_units,quota_cycle_key,created_at)
           VALUES(1,'srv1',?,'1.2.3.4','',15300,'15000-15999','tls','10.9.0.1/24','eth0',1,1,'both',1,1000,'',?)""",
        (db.encrypt_field("servers.agent_token", AGENT_TOK), now),
    )

    def user(uid, name, tok, **kw):
        cols = dict(enabled=1, quota_exceeded=0, channel="stable", max_devices=0,
                    bound_devices="[]", allowed_server_ids="[]", allow_mesh=0,
                    prev_password="", prev_password_until="", expires_at="")
        cols.update(kw)
        conn.execute(
            """INSERT INTO users(id,username,password,sub_token,tun_ip,enabled,expires_at,quota_limit_gb,
               quota_reset_day,quota_cycle_key,channel,autostart,allowed_server_ids,max_devices,bound_devices,
               allow_mesh,prev_password,prev_password_until,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (uid, name, db.encrypt_field("users.password", f"pw-{name}-123456"),
             db.encrypt_field("users.sub_token", tok), f"10.9.0.{uid + 10}",
             cols["enabled"], cols["expires_at"], 0, 1, db.get_cycle_start(db.now_dt().date(), 1).isoformat(),
             cols["channel"], 1, cols["allowed_server_ids"], cols["max_devices"], cols["bound_devices"],
             cols["allow_mesh"], cols["prev_password"], cols["prev_password_until"], now),
        )
        if cols["quota_exceeded"]:
            conn.execute("UPDATE users SET quota_exceeded=1 WHERE id=?", (uid,))

    user(1, "alice", ALICE_TOK, max_devices=1, allow_mesh=1,
         bound_devices=json.dumps([{"id": "dev1", "host": "h1"}]))
    user(2, "bob", BOB_TOK, enabled=0)
    user(3, "carol", CAROL_TOK, channel="pinned")
    user(4, "dave", DAVE_TOK, quota_exceeded=1)
    user(5, "admin", ADMIN_TOK, allow_mesh=1)
    user(6, "mallory", "malloryToken_0123456789ab", allowed_server_ids="[999]")
    # client releases
    panel.import_client_file_bytes(conn, "stable", "yamabiko.exe", b"MZ-fake", version="999.1", generation=999)
    panel.import_client_file_bytes(conn, "stable", "manager.ps1", b"# manager\n")
    panel.import_client_file_bytes(conn, "stable", "file.txt", b"hello-file")
    # rules/module with foreign tokens in several spellings
    rules_dir = os.path.join(db.DATA_DIR, "rules")
    os.makedirs(rules_dir, exist_ok=True)
    with open(os.path.join(rules_dir, "mod.sgmodule"), "w", encoding="utf-8") as f:
        f.write(
            f"script-path=http://other.example/sub/{BOB_TOK}/x.js\n"
            f"geo=https://serve-sub.example.test/{BOB_TOK}/china-ip.txt\n"
            f"bare={BOB_TOK}\n"
            "keep=https://example.com/rules/list.txt\n"
        )
    with open(os.path.join(rules_dir, "china-ip.txt"), "w") as f:
        f.write("1.0.0.0/24\n")
    # OTA
    ota_dir = os.path.join(_TMP, "ota", OTA_SLUG)
    os.makedirs(ota_dir, exist_ok=True)
    with open(os.path.join(ota_dir, "index.html"), "w") as f:
        f.write("<html><body>install</body></html>")
    with open(os.path.join(_TMP, "ota_config.json"), "w") as f:
        json.dump({"slug": OTA_SLUG, "token": OTA_TOK}, f)
    conn.close()


class PanelP0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seed()
        cls.invite_rights = []
        panel.mesh_generate_invite = lambda rights: (cls.invite_rights.append(rights), (True, "tsubasa-join:FAKE"))[1]
        cls.server = panel.BoundedThreadingHTTPServer(("127.0.0.1", 0), panel.PanelHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        # admin login
        code, _, body = cls.req("POST", "/233/api/login", {"password": "admin-pass-123"})
        assert code == 200, body

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    @classmethod
    def req(cls, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        hdrs = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if method in ("POST", "PUT", "DELETE") and path.startswith("/233/"):
            hdrs.setdefault("Origin", f"http://127.0.0.1:{cls.port}")
        if getattr(cls, "cookie", None):
            hdrs.setdefault("Cookie", cls.cookie)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        if "set-cookie" in hdrs_out and "tsb_session=" in hdrs_out["set-cookie"]:
            cls.cookie = hdrs_out["set-cookie"].split(";")[0]
        conn.close()
        return resp.status, hdrs_out, payload

    def agent(self, path, body):
        return self.req("POST", path, body, {"Authorization": f"Bearer {AGENT_TOK}"})

    # 16 log redaction
    def test_log_redaction(self):
        line = f'"GET /sub/{ALICE_TOK}/nodes.txt HTTP/1.1" 200'
        self.assertNotIn(ALICE_TOK, panel.redact_secrets(line))
        self.assertNotIn(OTA_SLUG, panel.redact_secrets(f"GET /ota/{OTA_SLUG}/index.html"))
        self.assertNotIn(ALICE_TOK, panel.redact_secrets(f"GET /{ALICE_TOK}/nodes.txt"))
        self.assertNotIn("secretpw", panel.redact_secrets("tsubasa://secretpw@1.2.3.4:1#x"))

    # 17 active/device/pinned/generation gates
    def test_subscription_gates(self):
        for tok in (BOB_TOK, DAVE_TOK):
            code, _, _ = self.req("GET", f"/sub/{tok}/manifest.json", headers={"X-Device-Id": "dev1"})
            self.assertEqual(code, 403)
            code, _, _ = self.req("GET", f"/sub/{tok}/files/file.txt", headers={"X-Device-Id": "dev1"})
            self.assertEqual(code, 403)
            code, _, _ = self.req("GET", f"/sub/{tok}/mod.sgmodule")
            self.assertEqual(code, 403)
            code, _, _ = self.req("POST", f"/sub/{tok}/error-logs", {"report": "x"})
            self.assertEqual(code, 403)
        # alice device gate
        code, _, _ = self.req("GET", f"/sub/{ALICE_TOK}/manifest.json")
        self.assertEqual(code, 403)
        code, _, _ = self.req("GET", f"/sub/{ALICE_TOK}/manifest.json", headers={"X-Device-Id": "dev2"})
        self.assertEqual(code, 403)
        code, _, body = self.req("GET", f"/sub/{ALICE_TOK}/manifest.json", headers={"X-Device-Id": "dev1"})
        self.assertEqual(code, 200)
        self.assertNotIn(b"yamabiko.exe", body)  # generation gate in manifest
        code, _, _ = self.req("GET", f"/sub/{ALICE_TOK}/files/yamabiko.exe", headers={"X-Device-Id": "dev1"})
        self.assertEqual(code, 404)  # generation gate on direct download
        code, _, body = self.req("GET", f"/sub/{ALICE_TOK}/files/file.txt", headers={"X-Device-Id": "dev1"})
        self.assertEqual((code, body), (200, b"hello-file"))
        # pinned: empty manifest, no stable fallback
        code, _, body = self.req("GET", f"/sub/{CAROL_TOK}/manifest.json")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["files"], [])
        code, _, _ = self.req("GET", f"/sub/{CAROL_TOK}/files/file.txt")
        self.assertEqual(code, 403)

    # 24 module token rendering
    def test_module_render_no_foreign_token(self):
        code, _, body = self.req("GET", f"/sub/{ALICE_TOK}/mod.sgmodule")
        self.assertEqual(code, 200)
        self.assertNotIn(BOB_TOK.encode(), body)
        self.assertIn(ALICE_TOK.encode(), body)
        self.assertIn(b"https://example.com/rules/list.txt", body)

    # 18 error-log rate + redaction in stored report
    def test_error_logs(self):
        code, _, body = self.req("POST", f"/sub/{ALICE_TOK}/error-logs",
                                 {"report": f"boom /sub/{ALICE_TOK}/nodes.txt tsubasa://pw123@1.2.3.4:1"})
        self.assertEqual(code, 200, body)
        conn = db.get_conn()
        row = conn.execute("SELECT report FROM client_error_logs ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        self.assertNotIn(ALICE_TOK, row["report"])
        self.assertNotIn("pw123", row["report"])
        with panel._rate_lock:
            panel._rate_hits[f"error-logs:user:1"] = [time.time()] * 30
        code, _, _ = self.req("POST", f"/sub/{ALICE_TOK}/error-logs", {"report": "again"})
        self.assertEqual(code, 429)
        with panel._rate_lock:
            panel._rate_hits.pop("error-logs:user:1", None)

    # 19 invite downgrade + rate
    def test_mesh_invite(self):
        code, _, body = self.req("GET", f"/sub/{ADMIN_TOK}/mesh-invite")
        self.assertEqual(code, 200, body)
        self.assertEqual(json.loads(body)["rights"], "leave,open")
        self.assertEqual(self.invite_rights[-1], "leave,open")
        conn = db.get_conn()
        for _ in range(12):
            db.log_audit(conn, "alice", "sub_mesh_invite", "alice", "rights=leave,open", "127.0.0.1")
        conn.close()
        code, _, _ = self.req("GET", f"/sub/{ALICE_TOK}/mesh-invite")
        self.assertEqual(code, 429)
        # admin route: manage for non-admin rejected
        code, _, _ = self.req("POST", "/233/api/mesh/invite", {"user_id": 1, "rights": "open,leave,manage"})
        self.assertEqual(code, 403)

    # 20 agent pollution / quota / stage spoof / final idempotency
    def test_agent_heartbeat_guards(self):
        code, _, body = self.agent("/api/agent/heartbeat", {
            "ipv4": "9.9.9.9@evil.example/x", "version": "314.67", "generation": 314,
            "service_status": "active", "stage_status": "active", "stage_port": 1,
            "quota": {"cycle_key": db.now_dt().date().isoformat(), "rx": 10 ** 12, "tx": 0, "locked": False},
            "users": [
                {"name": "alice", "bytes_from_client": 1000, "bytes_to_client": 2000, "sessions": 1, "flows": 2},
                {"name": "mallory", "bytes_from_client": 10 ** 9, "bytes_to_client": 10 ** 9, "sessions": 5},
                {"name": "bob", "bytes_from_client": 10 ** 9, "bytes_to_client": 0},
            ],
            "stage_users": [{"name": "alice", "bytes_from_client": 5000, "bytes_to_client": 0, "sessions": 1}],
            "final_users": [{"name": "alice", "bytes_from_client": 1500, "bytes_to_client": 2500}],
            "final_id": "finalbatch0001",
        })
        self.assertEqual(code, 200, body)
        conn = db.get_conn()
        srv = conn.execute("SELECT * FROM servers WHERE id=1").fetchone()
        self.assertEqual(srv["ipv4"], "1.2.3.4")          # invalid IP rejected
        self.assertEqual(srv["quota_locked"], 1)           # panel-side lock decision
        self.assertEqual(json.loads(srv["upgrade_json"] or "{}").get("stage_status"), None)  # no stage spoof
        alice = conn.execute("SELECT quota_used_bytes FROM users WHERE username='alice'").fetchone()
        mallory = conn.execute("SELECT quota_used_bytes FROM users WHERE username='mallory'").fetchone()
        bob = conn.execute("SELECT quota_used_bytes FROM users WHERE username='bob'").fetchone()
        conn.close()
        self.assertEqual(mallory["quota_used_bytes"] or 0, 0)
        self.assertEqual(bob["quota_used_bytes"] or 0, 0)
        used_once = alice["quota_used_bytes"]
        self.assertGreater(used_once, 0)
        # replay same final batch + try to unlock quota with small counters
        code, _, _ = self.agent("/api/agent/heartbeat", {
            "quota": {"cycle_key": db.now_dt().date().isoformat(), "rx": 1, "tx": 0, "locked": False},
            "users": [{"name": "alice", "bytes_from_client": 1000, "bytes_to_client": 2000, "sessions": 1}],
            "final_users": [{"name": "alice", "bytes_from_client": 1500, "bytes_to_client": 2500}],
            "final_id": "finalbatch0001",
        })
        self.assertEqual(code, 200)
        conn = db.get_conn()
        alice2 = conn.execute("SELECT quota_used_bytes FROM users WHERE username='alice'").fetchone()
        srv2 = conn.execute("SELECT quota_rx, quota_locked FROM servers WHERE id=1").fetchone()
        conn.close()
        self.assertEqual(alice2["quota_used_bytes"], used_once)  # no double-bill
        self.assertEqual(srv2["quota_locked"], 1)                # monotonic, still locked
        self.assertGreater(srv2["quota_rx"], 10 ** 11)

    # 20 task state machine + lease
    def test_task_result_and_lease(self):
        conn = db.get_conn()
        conn.execute("UPDATE servers SET upgrade_json=? WHERE id=1",
                     (json.dumps({"stage_status": "active", "stage_port": 15400,
                                  "stage_version": "315.1", "stage_generation": 315,
                                  "migrated_users": {}}),))
        cur = conn.execute(
            "INSERT INTO server_tasks(server_id,task_type,payload_json,status,created_at,started_at,attempts) "
            "VALUES(1,'close_old_port','{}','running',?,?,1)", (db.now_iso(), db.now_iso()))
        tid = cur.lastrowid
        conn.close()
        code, _, body = self.agent("/api/agent/task_result", {
            "task_id": tid, "status": "done", "output": "ok",
            "meta": {"new_port": 22, "new_version": "evil;rm", "new_generation": 1},
        })
        self.assertEqual(code, 200, body)
        conn = db.get_conn()
        srv = conn.execute("SELECT port, version, generation FROM servers WHERE id=1").fetchone()
        conn.close()
        self.assertEqual((srv["port"], srv["version"], srv["generation"]), (15400, "315.1", 315))
        # replay: duplicate ack, no side effect even with different meta
        code, _, body = self.agent("/api/agent/task_result", {
            "task_id": tid, "status": "done", "meta": {"new_port": 9999}})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body).get("duplicate"))
        conn = db.get_conn()
        self.assertEqual(conn.execute("SELECT port FROM servers WHERE id=1").fetchone()["port"], 15400)
        # bad status
        code, _, _ = self.agent("/api/agent/task_result", {"task_id": tid, "status": "pwned"})
        self.assertEqual(code, 400)
        # lease: stale running redelivered; exhausted attempts failed
        old = (db.now_dt() - panel.dt.timedelta(hours=1)).isoformat(timespec="seconds")
        c1 = conn.execute(
            "INSERT INTO server_tasks(server_id,task_type,payload_json,status,created_at,started_at,attempts) "
            "VALUES(1,'fetch_logs','{}','running',?,?,1)", (old, old)).lastrowid
        c2 = conn.execute(
            "INSERT INTO server_tasks(server_id,task_type,payload_json,status,created_at,started_at,attempts) "
            "VALUES(1,'fetch_logs','{}','running',?,?,5)", (old, old)).lastrowid
        conn.close()
        code, _, body = self.agent("/api/agent/heartbeat", {"users": []})
        self.assertEqual(code, 200)
        task_ids = [t["id"] for t in json.loads(body)["tasks"]]
        self.assertIn(c1, task_ids)
        conn = db.get_conn()
        self.assertEqual(conn.execute("SELECT status FROM server_tasks WHERE id=?", (c2,)).fetchone()["status"], "failed")
        conn.close()

    # 21 slow body does not hold DB lock
    def test_slow_body_no_lock(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(b"POST /api/agent/heartbeat HTTP/1.1\r\nHost: x\r\n"
                         b"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"users\":")
            start = time.time()
            code, _, _ = self.agent("/api/agent/heartbeat", {"users": []})
            self.assertEqual(code, 200)
            self.assertLess(time.time() - start, 5)
        finally:
            sock.close()

    # 22 reset_creds + prev grace
    def test_reset_creds_and_prev(self):
        conn = db.get_conn()
        conn.execute("UPDATE users SET prev_password=?, prev_password_until='', bound_devices=? WHERE id=1",
                     (db.encrypt_field("users.password", "old-pw-123456"),
                      json.dumps([{"id": "dev1"}])))
        conn.execute("INSERT OR REPLACE INTO user_device_ips(user_id,device_id,host,tun_ip,last_seen) "
                     "VALUES(1,'dev1','h','10.9.0.50',?)", (db.now_iso(),))
        u = conn.execute("SELECT * FROM users WHERE id=1").fetchone()
        self.assertFalse(panel.has_active_prev_password(u))  # empty until = expired
        conn.close()
        code, _, body = self.req("POST", "/233/api/users/1/reset_creds", {})
        self.assertEqual(code, 200, body)
        conn = db.get_conn()
        u = conn.execute("SELECT prev_password, bound_devices FROM users WHERE id=1").fetchone()
        n = conn.execute("SELECT COUNT(*) c FROM user_device_ips WHERE user_id=1").fetchone()["c"]
        # restore alice token/device for other tests (reset rotated them)
        conn.execute("UPDATE users SET sub_token=?, bound_devices=? WHERE id=1",
                     (db.encrypt_field("users.sub_token", ALICE_TOK), json.dumps([{"id": "dev1", "host": "h1"}])))
        conn.close()
        self.assertEqual(u["prev_password"] or "", "")
        self.assertEqual(json.loads(u["bound_devices"]), [])
        self.assertEqual(n, 0)

    # 23 fail-open group + 24 input validation
    def test_validation(self):
        conn = db.get_conn()
        u = dict(conn.execute("SELECT * FROM users WHERE id=1").fetchone())
        conn.close()
        u["allowed_server_ids"] = "not-json"
        self.assertEqual(panel.get_allowed_server_ids(u), [-1])
        u["expires_at"] = "garbage"
        self.assertFalse(panel.user_is_active(u))
        self.assertEqual(panel.parse_bool01("false"), 0)
        cases = [
            ("/233/api/users", {"username": "a/b"}),
            ("/233/api/users", {"username": "x__prev"}),
            ("/233/api/users", {"username": "okuser", "password": "short"}),
            ("/233/api/users", {"username": "okuser", "password": "enc:v1:garbage123"}),
            ("/233/api/users", {"username": "okuser", "sub_token": "short"}),
            ("/233/api/users", {"username": "okuser", "max_devices": -1}),
            ("/233/api/users", {"username": "okuser", "quota_limit_gb": -5}),
            ("/233/api/users", {"username": "okuser", "expires_at": "not-a-date"}),
            ("/233/api/users", {"username": "okuser", "tun_ip": '10.9.0.9"\n[evil]'}),
            ("/233/api/servers", {"name": "s2", "hop_range": "1-2\nExecStart=/bin/sh"}),
            ("/233/api/servers", {"name": "s2", "ipv4": "1.2.3.4@evil"}),
            ("/233/api/servers", {"name": "s2", "quota_limit_gb": -1}),
            ("/233/api/servers", {"name": "s2", "interface": "eth0\nx"}),
            ("/233/api/servers", {"name": "s2", "look_name": "evil.com;rm"}),
            ("/233/api/servers", {"name": "s2", "tun_addr": "10.9.0.1/24\nx=1"}),
        ]
        for path, payload in cases:
            code, _, body = self.req("POST", path, payload)
            self.assertEqual(code, 400, (path, payload, body))
        # NaN quota via raw JSON
        code, _, _ = self.req("POST", "/233/api/users", raw=b'{"username":"okuser","quota_limit_gb":NaN}',
                              headers={"Content-Type": "application/json"})
        self.assertEqual(code, 400)

    # 24 peers TOML injection
    def test_peers_toml_injection(self):
        conn = db.get_conn()
        conn.execute("UPDATE servers SET quota_locked=0 WHERE id=1")
        conn.execute("UPDATE users SET password=? WHERE id=1",
                     (db.encrypt_field("users.password", 'x"\n[evil]\npassword="pwned'),))
        srv = conn.execute("SELECT * FROM servers WHERE id=1").fetchone()
        toml, _ = panel.build_peers_toml_for_server(conn, srv)
        conn.execute("UPDATE users SET password=? WHERE id=1",
                     (db.encrypt_field("users.password", "pw-alice-123456"),))
        conn.close()
        self.assertNotIn("\n[evil]", toml)
        self.assertIn('password = "x\\"\\n[evil]\\npassword=\\"pwned"', toml)

    # 24 OTA same-origin + upload validation
    def test_ota(self):
        code, hdrs, _ = self.req("GET", f"/ota/{OTA_SLUG}/index.html")
        self.assertEqual(code, 200)
        self.assertIn("sandbox", hdrs.get("content-security-policy", ""))
        code, _, _ = self.req("POST", "/ota/upload?name=manifest.plist", raw=b"not a plist",
                              headers={"Authorization": f"Bearer {OTA_TOK}"})
        self.assertEqual(code, 400)
        code, _, _ = self.req("POST", "/ota/upload?name=Yamabiko.ipa", raw=b"notzip",
                              headers={"Authorization": f"Bearer {OTA_TOK}"})
        self.assertEqual(code, 400)



class AgentP0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
        import agent
        cls.agent = agent

    def test_env_injection_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "tun.env")
            with self.assertRaises(ValueError):
                self.agent.write_env_file(path, {"YAMABIKO_HOP": "15000-15999\nLD_PRELOAD=/tmp/evil.so"})
            self.agent.write_env_file(path, {"YAMABIKO_HOP": "15000-15999"})
            self.assertIn("YAMABIKO_HOP=15000-15999", open(path).read())

    def test_build_flags_validation(self):
        a = self.agent
        # bin_supports_flag shells out to the binary; point at /bin/true (no flags)
        flags = a.build_server_flags("/bin/true", 15300, "10.9.0.1/24", "/etc/tsubasa/peers.toml",
                                     "/run/tsubasa/control.sock", look_mode="quic", look_name="www.example.com")
        self.assertIn("-listen :15300", flags)
        for kwargs in ({"look_name": "evil.com;rm"}, {"tun_iface": "tun0\nExecStart=x"},
                       {"tun_addr": "10.9.0.1/24\nx=1"}, {"port": 70000}):
            base = dict(bin_path="/bin/true", port=15300, tun_addr="10.9.0.1/24",
                        peers_path="/etc/tsubasa/peers.toml", ctl_sock="/run/tsubasa/control.sock")
            base.update(kwargs)
            with self.assertRaises(ValueError, msg=str(kwargs)):
                a.build_server_flags(**base)

    def test_porthop_validation(self):
        a = self.agent
        self.assertFalse(a.sync_porthop_nft("eth0", "15000-15999\nflush ruleset", 15300))
        with self.assertRaises(ValueError):
            a.build_porthop_nft_text('eth0" } evil {', "15000-15999", 15300)

    def test_pending_final_persistence(self):
        a = self.agent
        with tempfile.TemporaryDirectory() as td:
            old = a.AGENT_STATE
            a.AGENT_STATE = os.path.join(td, "agent_state.json")
            try:
                a._save_pending_final("abc123finalid", [{"name": "alice"}], [])
                main, stage, fid = a._load_pending_final()
                self.assertEqual((main, stage, fid), ([{"name": "alice"}], [], "abc123finalid"))
                a._save_pending_final("", [], [])
                self.assertEqual(a._load_pending_final(), ([], [], ""))
            finally:
                a.AGENT_STATE = old


if __name__ == "__main__":
    unittest.main()
