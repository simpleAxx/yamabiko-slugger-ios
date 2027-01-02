#!/usr/bin/env python3
"""Seamless same-gen upgrade (scheme A) + manual batch selection tests."""
import http.client
import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest

_TMP = tempfile.mkdtemp(prefix="panel-seamless-test-")
os.environ.setdefault("TSUBASA_PANEL_DATA", _TMP)
os.environ.setdefault("TSUBASA_PANEL_MASTER_KEY_FILE", os.path.join(_TMP, "master.key"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import panel  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "tsubasa_agent", os.path.join(os.path.dirname(__file__), "..", "agent", "agent.py"))
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)


class AgentSeamlessTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._orig = (agent._ctl_json, agent.systemctl_state)
        agent.systemctl_state = lambda unit: "active"
        self.state = {"version": "314.67", "on_trial": False}

    def tearDown(self):
        agent._ctl_json, agent.systemctl_state = self._orig

    def install(self, newer=True, release="314.72", users_code=200):
        def fake(method, path, timeout=5):
            self.calls.append((method, path))
            if path == "/v1/about":
                return 200, dict(self.state)
            if path == "/v1/update" and method == "GET":
                return 200, {"release": release, "newer": newer}
            if path == "/v1/update" and method == "POST":
                self.state = {"version": release, "on_trial": True}
                return 200, {"release": release, "trial_ms": 60000}
            if path == "/v1/users":
                return users_code, {}
            if path == "/v1/settings/keep":
                self.state = {"version": release, "on_trial": False}
                return 200, {}
            return 404, {}
        agent._ctl_json = fake

    def test_success_keeps_after_verify(self):
        self.install()
        ok, msg, meta = agent.seamless_upgrade("314.72")
        self.assertTrue(ok, msg)
        self.assertEqual(meta["new_version"], "314.72")
        self.assertTrue(meta["seamless"])
        self.assertIn(("POST", "/v1/settings/keep"), self.calls)

    def test_not_newer_no_post(self):
        self.install(newer=False, release="314.67")
        ok, msg = agent.seamless_upgrade("314.67")
        self.assertFalse(ok)
        self.assertNotIn(("POST", "/v1/update"), self.calls)

    def test_cross_gen_blocked(self):
        self.install(release="324.01")
        ok, msg = agent.seamless_upgrade("324.01")
        self.assertFalse(ok)
        self.assertIn("跨代", msg)
        self.assertNotIn(("POST", "/v1/update"), self.calls)

    def test_verify_fail_no_keep(self):
        self.install(users_code=500)
        # Shorten trial wait: deadline min(trial-10,50); patch time via trial_ms small
        orig = agent._ctl_json
        def fake(method, path, timeout=5):
            code, data = orig(method, path, timeout=timeout)
            if path == "/v1/update" and method == "POST":
                data = {"release": "314.72", "trial_ms": 20000}
            return code, data
        agent._ctl_json = fake
        import time as _t
        real_sleep, agent.time.sleep = agent.time.sleep, lambda s: None
        ticks = iter([0, 0, 100, 100, 100])
        real_time = agent.time.time
        agent.time.time = lambda: next(ticks, 100)
        try:
            ok, msg = agent.seamless_upgrade("314.72")
        finally:
            agent.time.sleep, agent.time.time = real_sleep, real_time
        self.assertFalse(ok)
        self.assertNotIn(("POST", "/v1/settings/keep"), self.calls)


class PanelPlanTest(unittest.TestCase):
    def setUp(self):
        self._orig = panel.get_github_cache
        panel.get_github_cache = lambda force=False: {"tsubasa": {"version": "314.72", "generation": 314}}

    def tearDown(self):
        panel.get_github_cache = self._orig

    def test_latest_is_seamless(self):
        payload, err = panel.plan_same_gen_upgrade({"generation": 314}, "")
        self.assertEqual(err, "")
        self.assertEqual(payload, {"version": "314.72", "mode": "seamless"})

    def test_pinned_is_legacy(self):
        payload, err = panel.plan_same_gen_upgrade({"generation": 314}, "314.67")
        self.assertEqual(payload["mode"], "legacy")

    def test_cross_gen_rejected(self):
        payload, err = panel.plan_same_gen_upgrade({"generation": 314}, "324.01")
        self.assertIsNone(payload)
        self.assertIn("跨代", err)


class PanelBatchHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        conn = db.get_conn()
        db._set_setting(conn, "admin_password_hash", db.hash_password("admin-pass-123"))
        db._set_setting(conn, "public_url", "https://serve-sub.example.test")
        db._set_setting(conn, "github_cache_json", json.dumps(
            {"tsubasa": {"version": "314.72", "generation": 314},
             "checked_at": db.now_iso()}))
        now = db.now_iso()
        for sid, name, ver in ((901, "batch-a", "314.67"), (902, "batch-b", "314.72"),
                               (903, "batch-c", "304.10")):
            conn.execute(
                """INSERT OR REPLACE INTO servers(id,name,agent_token,ipv4,ipv6,port,hop_range,obfs_prefix,tun_addr,interface,
                   enabled,quota_limit_gb,quota_mode,quota_reset_day,quota_units,quota_cycle_key,created_at,version,generation)
                   VALUES(?,?,?,'1.2.3.4','',15300,'','tls','10.9.0.1/24','eth0',1,1000,'both',1,1000,'',?,?,?)""",
                (sid, name, db.encrypt_field("servers.agent_token", f"agentToken_{sid}_0123456789abcdef"),
                 now, ver, int(ver.split(".")[0])))
        conn.commit()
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
    def req(cls, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        hdrs = {"Origin": f"http://127.0.0.1:{cls.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if getattr(cls, "cookie", None):
            hdrs["Cookie"] = cls.cookie
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        for k, v in resp.getheaders():
            if k.lower() == "set-cookie" and "tsb_session=" in v:
                cls.cookie = v.split(";")[0]
        conn.close()
        return resp.status, {}, payload

    def test_batch_skips_latest_and_cross_gen(self):
        code, _, body = self.req("POST", "/233/api/servers/batch_upgrade",
                                 {"server_ids": [901, 902, 903], "version": "314.72"})
        self.assertEqual(code, 200, body)
        results = {r["server_id"]: r for r in json.loads(body)["results"]}
        self.assertTrue(results[901]["ok"])
        self.assertEqual(results[901]["mode"], "seamless")
        self.assertFalse(results[902]["ok"])  # already latest
        self.assertFalse(results[903]["ok"])  # cross-gen
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT server_id,payload_json FROM server_tasks WHERE task_type='upgrade_same_gen' AND server_id>=901"
        ).fetchall()
        self.assertEqual([r[0] for r in rows], [901])
        self.assertEqual(json.loads(rows[0][1])["mode"], "seamless")


class StageButtonVisibilityTest(unittest.TestCase):
    """双端口启动按钮常显（同代/已最新也可手动设置）；并行中不重复启动。"""

    def test_stage_button_always_visible(self):
        path = os.path.join(os.path.dirname(__file__), "..", "index.html")
        with open(path, encoding="utf-8") as f:
            html = f.read()
        self.assertIn(
            '${!isStaging ? `<button class="btn btn-sm btn-warn" '
            'onclick="openStageModal(', html)
        self.assertNotIn('(isMajor || !latestGen) && !isStaging', html)
        # 状态列/筛选/迁移进度保留不动
        self.assertIn('["staging","双端口并行中"]', html)
        self.assertIn("双端口状态与流量", html)


class Sha256SumsParseTest(unittest.TestCase):
    """Official SHA256SUMS uses GNU binary marker: '<hash> *<filename>'."""

    ASSET = "tsubasa-314.72-linux-amd64.tar.gz"
    HASH = "a" * 64

    def test_official_binary_marker(self):
        body = f"{self.HASH} *{self.ASSET}\n"
        self.assertEqual(agent.parse_sha256sums(body, self.ASSET), self.HASH)

    def test_plain_and_path_forms(self):
        for name in (self.ASSET, f"./{self.ASSET}", f"dist/{self.ASSET}"):
            body = f"{self.HASH}  {name}\n"
            self.assertEqual(agent.parse_sha256sums(body, self.ASSET), self.HASH, name)

    def test_lookalike_and_bad_hash_rejected(self):
        body = (
            f"{self.HASH} *{self.ASSET}.sig\n"
            f"{self.HASH} *x{self.ASSET}\n"
            f"not-a-hash *{self.ASSET}\n"
            f"{'g' * 64} *{self.ASSET}\n"
        )
        self.assertEqual(agent.parse_sha256sums(body, self.ASSET), "")

    def test_missing_entry_empty(self):
        body = f"{self.HASH} *tsubasa-314.72-linux-arm64.tar.gz\n"
        self.assertEqual(agent.parse_sha256sums(body, self.ASSET), "")


if __name__ == "__main__":
    unittest.main()
