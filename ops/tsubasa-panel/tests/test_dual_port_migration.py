#!/usr/bin/env python3
"""Dual-port migration: extra UDP redirect ports (443 -> main) + ports=."""
import importlib.util
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp(prefix="panel-dual-port-test-")
os.environ.setdefault("TSUBASA_PANEL_DATA", _TMP)
os.environ.setdefault("TSUBASA_PANEL_MASTER_KEY_FILE", os.path.join(_TMP, "master.key"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import panel  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "tsubasa_agent", os.path.join(os.path.dirname(__file__), "..", "agent", "agent.py"))
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)


class PanelExtraPortsTest(unittest.TestCase):
    def test_default_443_explicit_empty_opts_out(self):
        sv, err = panel.validate_server_fields({"name": "n"})
        self.assertEqual(err, "")
        self.assertEqual(sv["extra_udp_ports"], "443")  # new-node dual-port default
        sv, err = panel.validate_server_fields({"name": "n", "extra_udp_ports": ""})
        self.assertEqual(err, "")
        self.assertEqual(sv["extra_udp_ports"], "")

    def test_valid_443(self):
        sv, err = panel.validate_server_fields({"name": "n", "extra_udp_ports": "443"})
        self.assertEqual(err, "")
        self.assertEqual(sv["extra_udp_ports"], "443")

    def test_rejects_main_port_dup_and_junk(self):
        for raw in ("16100", "443,443", "abc", "0", "65536", "1,2,3,4,5"):
            sv, err = panel.validate_server_fields({"name": "n", "extra_udp_ports": raw})
            self.assertIsNone(sv, raw)
            self.assertTrue(err, raw)

    def test_edit_keeps_and_clears(self):
        cur = {"name": "n", "port": 16100, "extra_udp_ports": "443"}
        sv, err = panel.validate_server_fields({"name": "n"}, dict(cur))
        self.assertEqual((err, sv["extra_udp_ports"]), ("", "443"))
        sv, err = panel.validate_server_fields(
            {"name": "n", "extra_udp_ports": ""}, dict(cur))
        self.assertEqual((err, sv["extra_udp_ports"]), ("", ""))

    def test_subscription_ports_dual(self):
        ccfg, err = panel.normalize_client_cfg({"client_ports": "443,16100"})
        self.assertEqual(err, "")
        link = panel.format_tsubasa_link(
            "pw", "203.0.113.7", 16100, "n", look_mode="quic",
            client_cfg=ccfg)
        self.assertIn(":16100?", link)
        self.assertIn("ports=443,16100", link)


class AgentNftTest(unittest.TestCase):
    def test_parse_extra(self):
        self.assertEqual(agent.parse_extra_udp_ports("443", 16100), [443])
        self.assertEqual(agent.parse_extra_udp_ports("443,16100,443,x,0", 16100), [443])
        self.assertEqual(agent.parse_extra_udp_ports("", 16100), [])
        self.assertEqual(agent.parse_extra_udp_ports("443", 16100, stage_port=443), [])

    def test_nft_text_extra_only(self):
        txt = agent.build_porthop_nft_text("eth0", "", 16100, extra_ports=[443])
        self.assertIn('iifname "eth0" udp dport 443 counter redirect to :16100', txt)
        self.assertNotIn("15000", txt)

    def test_nft_text_extra_keeps_legacy_hop(self):
        txt = agent.build_porthop_nft_text(
            "eth0", "15000-15999", 16100, extra_ports=[443])
        self.assertIn("udp dport 443 counter redirect to :16100", txt)
        self.assertIn("udp dport 15000-15999 counter redirect to :16100", txt)

    def test_nft_text_neither_raises(self):
        with self.assertRaises(ValueError):
            agent.build_porthop_nft_text("eth0", "", 16100)


if __name__ == "__main__":
    unittest.main()
