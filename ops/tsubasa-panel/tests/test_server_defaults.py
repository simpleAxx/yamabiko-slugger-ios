#!/usr/bin/env python3
"""New-server optimal defaults: create vs edit vs explicit overrides."""
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp(prefix="panel-server-defaults-test-")
os.environ.setdefault("TSUBASA_PANEL_DATA", _TMP)
os.environ.setdefault("TSUBASA_PANEL_MASTER_KEY_FILE", os.path.join(_TMP, "master.key"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import panel  # noqa: E402


class CreateDefaultsTest(unittest.TestCase):
    def test_create_server_fields_optimal(self):
        sv, err = panel.validate_server_fields({"name": "new-node"})
        self.assertEqual(err, "")
        self.assertEqual(sv["port"], 16100)
        self.assertEqual(sv["hop_range"], "")
        self.assertEqual(sv["obfs_prefix"], "tls")
        self.assertEqual(sv["look_mode"], "quic")
        self.assertEqual(sv["look_name"], "")  # empty = auto-rotate site pool
        self.assertEqual(sv["enabled"], 1)  # subscription enabled by default
        self.assertEqual(sv["quota_limit_gb"], 1000)
        self.assertEqual(sv["quota_mode"], "both")
        self.assertEqual(sv["quota_reset_day"], 1)
        self.assertEqual(sv["tun_addr"], "10.9.0.1/24")
        self.assertEqual(sv["interface"], "eth0")
        self.assertEqual(sv["extra_udp_ports"], "443")  # dual-port default

    def test_create_client_cfg_optimal(self):
        ccfg, err = panel.normalize_client_cfg({})
        self.assertEqual(err, "")
        self.assertEqual(ccfg, {
            "client_paths": 2,
            "client_transport": "auto",
            "client_hello": "browser",
            "client_pq": 1,
            "client_ports": "443,16100",
        })

    def test_explicit_values_and_sentinels_respected_on_create(self):
        sv, err = panel.validate_server_fields({
            "name": "custom", "port": 15300, "hop_range": "15000-15999",
            "look_mode": "", "enabled": 1, "quota_reset_day": 19,
        })
        self.assertEqual(err, "")
        self.assertEqual(sv["port"], 15300)
        self.assertEqual(sv["hop_range"], "15000-15999")
        self.assertEqual(sv["look_mode"], "")
        self.assertEqual(sv["look_name"], "")
        self.assertEqual(sv["enabled"], 1)
        self.assertEqual(sv["quota_reset_day"], 19)

        ccfg, err = panel.normalize_client_cfg({
            "client_paths": 0, "client_transport": "",
            "client_hello": "", "client_pq": -1, "client_ports": "",
        })
        self.assertEqual(err, "")
        self.assertEqual(ccfg, {
            "client_paths": 0,
            "client_transport": "",
            "client_hello": "",
            "client_pq": -1,
            "client_ports": "",
        })


class EditPreservesStoredTest(unittest.TestCase):
    CUR = {
        "name": "old-node", "ipv4": "1.2.3.4", "ipv6": "",
        "enable_ipv4": 1, "enable_ipv6": 1,
        "port": 15300, "hop_range": "15000-15999", "obfs_prefix": "tls",
        "look_mode": "", "look_name": "",
        "tun_addr": "10.9.0.1/24", "interface": "eth0",
        "quota_limit_gb": 500, "quota_mode": "tx", "quota_units": 1024,
        "sort_order": 7, "quota_reset_day": 19,
        "enabled": 1, "group_tag": "", "notes": "",
    }

    def test_edit_omitted_fields_keep_stored(self):
        sv, err = panel.validate_server_fields({"name": "old-node"}, dict(self.CUR))
        self.assertEqual(err, "")
        self.assertEqual(sv["port"], 15300)
        self.assertEqual(sv["hop_range"], "15000-15999")
        self.assertEqual(sv["look_mode"], "")
        self.assertEqual(sv["enabled"], 1)
        self.assertEqual(sv["quota_reset_day"], 19)

    def test_edit_client_cfg_keeps_stored_sentinels(self):
        cur = {"client_paths": 0, "client_transport": "",
               "client_hello": "", "client_pq": -1, "client_ports": ""}
        ccfg, err = panel.normalize_client_cfg({}, cur)
        self.assertEqual(err, "")
        self.assertEqual(ccfg, cur)


class FrontendDefaultsTest(unittest.TestCase):
    def test_new_server_form_defaults(self):
        path = os.path.join(os.path.dirname(__file__), "..", "index.html")
        with open(path, encoding="utf-8") as f:
            html = f.read()
        self.assertIn('port:16100, hop_range:"", obfs_prefix:"tls", '
                      'look_mode:"quic", look_name:""', html)
        self.assertIn('client_paths:2, client_transport:"auto", '
                      'client_hello:"browser", client_pq:1, client_ports:"443,16100", '
                      'extra_udp_ports:"443"', html)
        self.assertIn('outbound_policy:"auto", enabled:1, sort_order:100', html)
        self.assertIn('quota_limit_gb:1000, quota_mode:"both", quota_reset_day:1', html)


class EmptyLookNameTest(unittest.TestCase):
    def test_subscription_omits_sni_when_empty(self):
        link = panel.format_tsubasa_link(
            "pw123456", "1.2.3.4", 16100, "n", look_mode="quic",
            look_name="", client_cfg={"client_hello": "browser"})
        self.assertIn("look=quic", link)
        self.assertIn("hello=browser", link)
        self.assertNotIn("sni=", link)

    def test_subscription_keeps_explicit_sni(self):
        link = panel.format_tsubasa_link(
            "pw123456", "1.2.3.4", 16100, "n", look_mode="quic",
            look_name="www.example.com", client_cfg={})
        self.assertIn("sni=www.example.com", link)

    def test_edit_explicit_empty_clears_look_name(self):
        cur = dict(EditPreservesStoredTest.CUR, look_mode="quic",
                   look_name="www.fastly.com")
        sv, err = panel.validate_server_fields(
            {"name": "old-node", "look_name": ""}, cur)
        self.assertEqual(err, "")
        self.assertEqual(sv["look_name"], "")
        sv, err = panel.validate_server_fields({"name": "old-node"}, cur)
        self.assertEqual(err, "")
        self.assertEqual(sv["look_name"], "www.fastly.com")  # omitted keeps

    def test_install_cmd_empty_look_name(self):
        cmd = panel.build_install_cmd("https://panel.example", "tok", 16100,
                                      "", "tls", "quic", "")
        self.assertIn("LOOK_NAME=''", cmd)
        self.assertNotIn("cloudflare", cmd)


if __name__ == "__main__":
    unittest.main()
