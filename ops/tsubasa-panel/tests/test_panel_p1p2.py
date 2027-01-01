#!/usr/bin/env python3
"""P1/P2 panel hardening regression tests (2027-01-01 boundary audit,
panel items 9-15, 21, 23, 27-32; P0 covered 1-8/16-20/22/24-26).

Run: python3 -m unittest discover -s ops/tsubasa-panel/tests -v
Requires: cryptography (same as CI panel job).
"""
import hashlib
import http.client
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest

_TMP = tempfile.mkdtemp(prefix="panel-p1p2-test-")
# When discovered together with test_panel_p0, db/panel are already bound
# to that module's temp dir; reuse it (seed below is idempotent) instead
# of pointing env at a second dir the handler would then read OTA from.
os.environ.setdefault("TSUBASA_PANEL_DATA", _TMP)
os.environ.setdefault("TSUBASA_PANEL_MASTER_KEY_FILE", os.path.join(_TMP, "master.key"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import panel  # noqa: E402

ALICE_TOK = "aliceToken_0123456789abcd"


def seed():
    db.init_db()
    conn = db.get_conn()
    db._set_setting(conn, "admin_password_hash", db.hash_password("admin-pass-123"))
    db._set_setting(conn, "public_url", "https://serve-sub.example.test")
    now = db.now_iso()
    conn.execute(
        """INSERT OR IGNORE INTO servers(id,name,agent_token,ipv4,ipv6,port,hop_range,obfs_prefix,tun_addr,interface,
           enabled,quota_limit_gb,quota_mode,quota_reset_day,quota_units,quota_cycle_key,created_at)
           VALUES(1,'srv1',?,'1.2.3.4','',15300,'15000-15999','tls','10.9.0.1/24','eth0',1,1000,'both',1,1000,'',?)""",
        (db.encrypt_field("servers.agent_token", "agentToken_0123456789abcdef0123456789"), now),
    )
    for uid in range(1, 10):
        conn.execute(
            """INSERT OR IGNORE INTO users(id,username,password,sub_token,tun_ip,enabled,quota_reset_day,
               quota_cycle_key,channel,autostart,allowed_server_ids,max_devices,bound_devices,
               allow_mesh,prev_password,prev_password_until,created_at)
               VALUES(?,?,?,?,?,1,1,?,'stable',1,'[]',0,'[]',0,'','',?)""",
            (uid, f"user{uid}", db.encrypt_field("users.password", f"pw-user{uid}-123456"),
             db.encrypt_field("users.sub_token", ALICE_TOK if uid == 1 else f"tok{uid}_0123456789abcdef"),
             f"10.9.0.{uid + 10}",
             db.get_cycle_start(db.now_dt().date(), 1).isoformat(), now),
        )
    conn.execute(
        """INSERT OR IGNORE INTO custom_proxies(id,name,protocol,host,port,username,password,enabled,notes,created_at)
           VALUES(1,'px1','socks5','5.6.7.8',1080,'pxuser',?,1,'',?)""",
        (db.encrypt_field("custom_proxies.password", "px-secret-pw"), now),
    )
    conn.close()


class PanelP1P2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seed()
        cls.server = panel.BoundedThreadingHTTPServer(("127.0.0.1", 0), panel.PanelHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        code, _, body = cls.req("POST", "/233/api/login", {"password": "admin-pass-123"})
        assert code == 200, body

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    @classmethod
    def req(cls, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        hdrs = dict(headers or {})
        data = None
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
            cls.set_cookie = hdrs_out["set-cookie"]
        conn.close()
        return resp.status, hdrs_out, payload

    # 10 login reservation is atomic under parallelism
    def test_login_reserve_parallel(self):
        panel._login_attempts.clear()
        results = []
        def attempt():
            results.append(panel.reserve_login_attempt("9.9.9.9"))
        threads = [threading.Thread(target=attempt) for _ in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for r in results if r is not None),
                         panel.LOGIN_MAX_PER_IP)
        panel._login_attempts.clear()

    # 12 session: actor check, cookie age, fail-closed revocation
    def test_session_hardening(self):
        self.assertIn("Max-Age=259200", self.set_cookie)
        tok = panel.make_session_token("mallory")
        self.assertIsNone(panel.verify_session_token(tok))
        orig = db.get_conn
        def boom():
            raise RuntimeError("db down")
        db.get_conn = boom
        try:
            self.assertTrue(db.is_session_revoked("whatever"))
        finally:
            db.get_conn = orig

    # 13/14 CSRF host allowlist + security headers
    def test_csrf_and_headers(self):
        code, hdrs, _ = self.req("GET", "/233/")
        self.assertEqual(code, 200)
        self.assertIn("frame-ancestors 'none'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertIn("permissions-policy", hdrs)
        # Foreign Host + matching Origin must not pass CSRF.
        code, _, _ = self.req("POST", "/233/api/logout", {},
                              {"Host": "evil.example", "Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        # Cross-origin Origin rejected.
        code, _, _ = self.req("POST", "/233/api/logout", {},
                              {"Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        # Login CSRF: cross-origin Origin on login rejected.
        code, _, _ = self.req("POST", "/233/api/login", {"password": "x"},
                              {"Origin": "http://evil.example", "Cookie": ""})
        self.assertEqual(code, 403)

    # 11 change password requires current + >=12
    def test_change_password(self):
        code, _, _ = self.req("POST", "/233/api/settings/password",
                              {"new_password": "brand-new-pass-123"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("POST", "/233/api/settings/password",
                              {"current_password": "wrong", "new_password": "brand-new-pass-123"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("POST", "/233/api/settings/password",
                              {"current_password": "admin-pass-123", "new_password": "short"})
        self.assertEqual(code, 400)

    # 15 list endpoints omit plaintext secrets; on-demand endpoints work
    def test_secrets_on_demand(self):
        code, _, body = self.req("GET", "/233/api/users")
        self.assertEqual(code, 200)
        self.assertNotIn(b"pw-user1-123456", body)
        self.assertNotIn(b"pw-alice-123456", body)
        self.assertNotIn(ALICE_TOK.encode(), body)
        code, _, body = self.req("GET", "/233/api/proxies")
        self.assertNotIn(b"px-secret-pw", body)
        code, _, body = self.req("GET", "/233/api/users/1/secrets")
        self.assertEqual(code, 200)
        conn = db.get_conn()
        want = db.decrypt_field("users.password",
                                conn.execute("SELECT password FROM users WHERE id=1").fetchone()[0])
        conn.close()
        self.assertEqual(json.loads(body)["password"], want)
        code, _, body = self.req("GET", "/233/api/proxies/1/secret")
        self.assertEqual(json.loads(body)["password"], "px-secret-pw")
        # Proxy PUT with empty password keeps the stored one.
        code, _, _ = self.req("PUT", "/233/api/proxies/1",
                              {"name": "px1", "protocol": "socks5", "host": "5.6.7.8",
                               "port": 1080, "username": "pxuser", "password": "",
                               "enabled": True, "notes": ""})
        self.assertEqual(code, 200)
        code, _, body = self.req("GET", "/233/api/proxies/1/secret")
        self.assertEqual(json.loads(body)["password"], "px-secret-pw")

    # 9 geosite negative cache + lock cleanup + upstream budget
    def test_geosite_negative_cache(self):
        calls = []
        orig = panel.safe_urlopen
        def fake(req, timeout=15, extra_redirect_hosts=()):
            calls.append(req.full_url)
            raise OSError("404")
        panel.safe_urlopen = fake
        try:
            body, err = panel.geosite_category_bytes("no-such-cat-xyz")
            self.assertIsNone(body)
            n1 = len(calls)
            self.assertEqual(n1, len(panel.GEOSITE_UPSTREAMS))
            body, err = panel.geosite_category_bytes("no-such-cat-xyz")
            self.assertIsNone(body)
            self.assertEqual(len(calls), n1)  # negative cache: no amplification
        finally:
            panel.safe_urlopen = orig
        self.assertEqual(panel._geosite_locks, {})  # no lock leak

    # 23 TUN pool stability + 8th user unique IP; pexit collisions
    def test_tun_pool_and_pexit(self):
        conn = db.get_conn()
        try:
            pools = {}
            for uid in range(1, 10):
                pools[uid] = panel.user_device_pool_info(conn, uid)[0]
            self.assertEqual(len([p for p in pools.values() if p]), 7)
            self.assertEqual(len(set(p for p in pools.values() if p)), 7)
            # Deleting user2 must not shift user3's pool.
            conn.execute("DELETE FROM users WHERE id=2")
            self.assertEqual(panel.user_device_pool_info(conn, 3)[0], pools[3])
            # Pool-less users still get unique device IPs.
            ips = set()
            for uid in (8, 9):
                u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                ip = panel.get_or_alloc_device_tun_ip(conn, u, f"dev-{uid}-abcdefgh")
                self.assertNotIn(ip, ips)
                ips.add(ip)
            # pexit: ids 50/250 apart no longer collide.
            s1 = panel._pexit_slot(conn, 1)
            s51 = panel._pexit_slot(conn, 51)
            s251 = panel._pexit_slot(conn, 251)
            self.assertNotEqual(s1[0], s51[0])
            self.assertNotEqual(s1[2], s251[2])
            h1 = panel.pexit_user_ip(7, 1, conn)
            h251 = panel.pexit_user_ip(7, 251, conn)
            self.assertNotEqual(h1, h251)
        finally:
            conn.close()

    # 29 cycle roll is claim-once
    def test_cycle_roll_atomic(self):
        conn = db.get_conn()
        try:
            conn.execute("UPDATE users SET quota_cycle_key='2000-01-01', quota_used_bytes=123 WHERE id=1")
            u = conn.execute("SELECT * FROM users WHERE id=1").fetchone()
            ck1 = panel.roll_user_cycle_if_needed(conn, u)
            # Second call with the stale row must not re-archive/reset.
            conn.execute("UPDATE users SET quota_used_bytes=456 WHERE id=1")
            ck2 = panel.roll_user_cycle_if_needed(conn, u)
            self.assertEqual(ck1, ck2)
            row = conn.execute("SELECT quota_used_bytes FROM users WHERE id=1").fetchone()
            self.assertEqual(row["quota_used_bytes"], 456)
            n = conn.execute(
                "SELECT COUNT(*) c FROM traffic_history WHERE entity_type='user' AND entity_id=1 AND cycle_key='2000-01-01'"
            ).fetchone()["c"]
            self.assertEqual(n, 1)
        finally:
            conn.close()

    # 30 content-addressed import; 30 emergency active never evicted
    def test_import_and_emergency(self):
        conn = db.get_conn()
        try:
            i1 = panel.import_client_file_bytes(conn, "stable", "a/b.txt", b"one")
            i2 = panel.import_client_file_bytes(conn, "stable", "a__b.txt", b"two")
            self.assertNotEqual(i1["storage_name"], i2["storage_name"])
            i3 = panel.import_client_file_bytes(conn, "stable", "a/b.txt", b"one-v2")
            self.assertNotEqual(i1["storage_name"], i3["storage_name"])
            self.assertFalse(os.path.exists(os.path.join(db.FILES_DIR, i1["storage_name"])))
            items = [{"id": f"old{i}", "active": False} for i in range(25)]
            items.append({"id": "live", "active": True})
            panel.save_emergency_switches(conn, items)
            kept = panel.load_emergency_switches(conn)
            self.assertIn("live", [x["id"] for x in kept])
            self.assertLessEqual(len(kept), 21)
        finally:
            conn.close()

    # 31 enc:v2 random nonce for passwords, deterministic for tokens
    def test_enc_v2(self):
        a = db.encrypt_field("users.password", "same-pw")
        b = db.encrypt_field("users.password", "same-pw")
        self.assertTrue(a.startswith("enc:v2:"))
        self.assertNotEqual(a, b)
        self.assertEqual(db.decrypt_field("users.password", a), "same-pw")
        t1 = db.encrypt_field("users.sub_token", "tok")
        t2 = db.encrypt_field("users.sub_token", "tok")
        self.assertEqual(t1, t2)  # equality lookup preserved

    # 27 safe_urlopen refuses http + cross-host redirect targets
    def test_safe_urlopen_guards(self):
        import urllib.request
        with self.assertRaises(ValueError):
            panel.safe_urlopen(urllib.request.Request("http://example.com/x"))
        h = panel._SameHostRedirectHandler({"example.com"})
        with self.assertRaises(Exception):
            h.redirect_request(urllib.request.Request("https://example.com/"),
                               None, 302, "Found", {}, "https://evil.example/x")
        with self.assertRaises(Exception):
            h.redirect_request(urllib.request.Request("https://example.com/"),
                               None, 302, "Found", {}, "http://example.com/x")


class AgentP1P2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "agent_mod", os.path.join(os.path.dirname(__file__), "..", "agent", "agent.py"))
        cls.agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.agent)

    # 32 apply_peers hash recompute; 28 api_post https; fetch_logs clamp
    def test_agent_guards(self):
        agent = self.agent
        self.assertEqual(agent.apply_peers("[x]\n", "0" * 64), ([], []))
        with self.assertRaises(ValueError):
            agent.api_post("http://panel.example", "tok", "/api/agent/heartbeat", {})
        seen = {}
        orig_run = agent.subprocess.run
        class R:
            stdout = "log"
            stderr = ""
        def fake_run(cmd, **kw):
            seen["cmd"] = cmd
            return R()
        agent.subprocess.run = fake_run
        try:
            ok, _ = agent.execute_task({"id": 1, "task_type": "fetch_logs",
                                       "payload_json": json.dumps({"lines": 999999})})
        finally:
            agent.subprocess.run = orig_run
        self.assertTrue(ok)
        self.assertIn("500", seen["cmd"])

    # 27 proxy DNS bypass only global IPs
    def test_resolve_proxy_ips(self):
        agent = self.agent
        self.assertEqual(agent._resolve_proxy_ips("192.168.1.5"), ["192.168.1.5"])
        orig = agent.socket.getaddrinfo
        agent.socket.getaddrinfo = lambda *a, **k: [
            (2, 1, 6, "", ("10.0.0.5", 0)), (2, 1, 6, "", ("8.8.8.8", 0))]
        try:
            self.assertEqual(agent._resolve_proxy_ips("proxy.example"), ["8.8.8.8"])
        finally:
            agent.socket.getaddrinfo = orig

    # 28 install script static trust-chain checks
    def test_install_script(self):
        path = os.path.join(os.path.dirname(__file__), "..", "agent", "agent_install.sh")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        for needle in ("SHA256SUMS-", "agent.py.sha256", "--proto '=https'",
                       "PANEL_URL 必须是 https", 'filter="data"', "0750"):
            self.assertIn(needle, src)


if __name__ == "__main__":
    unittest.main()
