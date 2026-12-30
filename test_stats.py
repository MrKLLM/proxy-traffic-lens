from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from collector import CollectorState, DeltaTracker
from config import DEFAULT_SETTINGS, classify_connection, get_autostart_status, save_local_settings, set_autostart
from storage import TrafficDB
from web import create_web_server


class TestClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = dict(DEFAULT_SETTINGS)
        self.cfg["final_tag"] = "🐟 漏网之鱼"

    def test_singbox_direct_cn_and_empty_host(self) -> None:
        conn = {
            "id": "1",
            "rule": "rule_set=[rr2_PfDomainsCn GeoSite-CN GeoIP-CN] => route(🎯 全球直连)",
            "rulePayload": "",
            "chains": ["direct", "🎯 全球直连"],
            "metadata": {
                "host": "",
                "destinationIP": "43.142.228.103",
                "processPath": r"D:\Games\Example\Game.exe",
            },
        }
        info = classify_connection(conn, self.cfg)
        self.assertEqual(info["flow_type"], "direct")
        self.assertEqual(info["is_fallback"], 0)
        self.assertEqual(info["policy_group"], "🎯 全球直连")
        self.assertEqual(info["outbound_node"], "direct")
        self.assertEqual(info["host"], "43.142.228.103")
        self.assertEqual(info["process_name"], "Game.exe")

    def test_singbox_alias_match(self) -> None:
        aliases = [{"match": ["rr2_PfOpenai"], "label": "AI Services"}]
        conn = {
            "id": "2",
            "rule": "rule_set=[rr2_PfOpenai rr2_PfAnthropic rr2_ai_global] => route(AI)",
            "chains": ["Node-UK", "AI"],
            "metadata": {"host": "api.openai.com", "processPath": r"C:\Apps\cursor.exe"},
        }
        info = classify_connection(conn, self.cfg, aliases=aliases)
        self.assertEqual(info["flow_type"], "proxy")
        self.assertEqual(info["rule_label"], "AI Services")

    def test_singbox_fallback_and_reject(self) -> None:
        fb = classify_connection(
            {
                "id": "3",
                "rule": "",
                "chains": ["Node-HK", "🐟 漏网之鱼"],
                "metadata": {"host": "unknown.example.com", "processPath": ""},
            },
            self.cfg,
        )
        self.assertEqual(fb["flow_type"], "proxy")
        self.assertEqual(fb["is_fallback"], 1)

        rj = classify_connection(
            {
                "id": "4",
                "rule": "rule_set=[Category-Ads] => route(🛑 全球拦截)",
                "chains": ["block", "🛑 全球拦截"],
                "metadata": {"host": "ads.example.com", "processPath": ""},
            },
            self.cfg,
        )
        self.assertEqual(rj["flow_type"], "reject")
        self.assertEqual(rj["is_fallback"], 0)

    def test_mihomo_style_connection(self) -> None:
        conn = {
            "id": "5",
            "rule": "DomainSuffix",
            "rulePayload": "github.com",
            "chains": ["JP-01", "Proxy"],
            "metadata": {"host": "api.github.com", "process": "git.exe"},
        }
        info = classify_connection(conn, self.cfg)
        self.assertEqual(info["flow_type"], "proxy")
        self.assertEqual(info["rule_label"], "DomainSuffix · github.com")
        self.assertEqual(info["process_name"], "git.exe")


class TestDeltaTrackerAndDB(unittest.TestCase):
    def test_delta_tracking_restart_and_pruning(self) -> None:
        cfg = dict(DEFAULT_SETTINGS)
        cfg["final_tag"] = "FINAL"
        tracker = DeltaTracker(settings=cfg)

        t0 = datetime(2026, 12, 30, 10, 0, 0)
        # First frame baselines existing connections (0 bytes recorded)
        tracker.process_snapshot(
            {
                "uploadTotal": 1000,
                "downloadTotal": 5000,
                "connections": [
                    {
                        "id": "c1",
                        "upload": 100,
                        "download": 900,
                        "rule": "DomainSuffix",
                        "rulePayload": "cn",
                        "chains": ["direct", "DIRECT"],
                        "metadata": {"host": "a.cn", "processPath": "app.exe"},
                    }
                ],
            },
            now=t0,
            mono=10.0,
        )
        self.assertFalse(tracker.has_pending())

        # Second frame: c1 grows, c2 is new
        rates = tracker.process_snapshot(
            {
                "uploadTotal": 1500,
                "downloadTotal": 7500,
                "connections": [
                    {
                        "id": "c1",
                        "upload": 200,
                        "download": 1400,
                        "rule": "DomainSuffix",
                        "rulePayload": "cn",
                        "chains": ["direct", "DIRECT"],
                        "metadata": {"host": "a.cn", "processPath": "app.exe"},
                    },
                    {
                        "id": "c2",
                        "upload": 300,
                        "download": 1700,
                        "rule": "",
                        "rulePayload": "",
                        "chains": ["node-1", "FINAL"],
                        "metadata": {"host": "miss.example.com", "processPath": "browser.exe"},
                    },
                ],
            },
            now=datetime(2026, 12, 30, 10, 0, 1),
            mono=11.0,
        )
        self.assertEqual(rates["direct_bps"], 600.0)
        self.assertEqual(rates["proxy_bps"], 2000.0)

        with tempfile.TemporaryDirectory() as td:
            db = TrafficDB(Path(td) / "test.db")
            try:
                db.flush_batch(tracker.pop_batch())
                summary = db.get_summary("day", "2026-12-30")
                tot = summary["totals"]
                self.assertEqual(tot["direct_bytes"], 600)
                self.assertEqual(tot["proxy_bytes"], 2000)
                self.assertEqual(tot["fallback_bytes"], 2000)
                self.assertEqual(tot["total_bytes"], 2600)
                self.assertEqual(tot["core_total"], 3000)
                self.assertEqual(tot["unattributed_bytes"], 400)

                fb_hosts = db.get_top_hosts("2026-12-30", "2026-12-30", fallback_only=True)
                self.assertEqual(len(fb_hosts), 1)
                self.assertEqual(fb_hosts[0]["host"], "miss.example.com")

                dd = db.get_rule_drilldown("2026-12-30", "2026-12-30", "proxy", "FINAL", "Fallback / Match")
                self.assertEqual(dd["hosts"][0]["host"], "miss.example.com")
                self.assertEqual(dd["hosts"][0]["conn_count"], 1)

                # Simulate core restart (uploadTotal dropped)
                tracker.process_snapshot(
                    {
                        "uploadTotal": 50,
                        "downloadTotal": 200,
                        "connections": [
                            {
                                "id": "c3",
                                "upload": 50,
                                "download": 200,
                                "rule": "DomainSuffix",
                                "rulePayload": "cn",
                                "chains": ["direct", "DIRECT"],
                                "metadata": {"host": "b.cn", "processPath": "app.exe"},
                            }
                        ],
                    },
                    now=datetime(2026, 12, 30, 10, 0, 2),
                    mono=12.0,
                )
                self.assertEqual(list(tracker.seen.keys()), ["c3"])
                db.flush_batch(tracker.pop_batch())
                summary2 = db.get_summary("7d", "2026-12-30")
                self.assertEqual(summary2["totals"]["direct_bytes"], 850)
            finally:
                db.close()


class TestWebServer(unittest.TestCase):
    def test_endpoints_and_security(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = TrafficDB(Path(td) / "web.db")
            state = CollectorState()
            server = create_web_server(db=db, state=state, host="127.0.0.1", port=0)
            port = server.server_address[1]
            import threading

            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # HTML root
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    html = r.read().decode("utf-8")
                    self.assertIn("Proxy Traffic Lens", html)

                for ep in ("/api/status", "/api/summary?mode=day", "/api/settings", "/api/hosts?mode=day", "/api/export?format=csv&scope=rules"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{ep}", timeout=3) as r:
                        self.assertEqual(r.status, 200)
                        if ep == "/api/settings":
                            data = json.loads(r.read().decode("utf-8"))
                            self.assertNotIn("secret", data)
                            self.assertIn("has_secret", data)
                            self.assertIn("silent_mode", data)
                            self.assertIn("system", data)
                            self.assertIn("enabled", data["system"])

                # Autostart helper with isolated temp shortcut path
                tmp_lnk = Path(td) / "ProxyTrafficLens.lnk"
                tmp_lnk.write_bytes(b"dummy")
                self.assertTrue(get_autostart_status(shortcut_path=tmp_lnk)["enabled"])
                res_off = set_autostart(False, shortcut_path=tmp_lnk)
                self.assertTrue(res_off["ok"])
                self.assertFalse(tmp_lnk.exists())

                # Reject foreign Origin on POST
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example.com"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=3)
                self.assertEqual(ctx.exception.code, 403)
            finally:
                server.shutdown()
                server.server_close()
                db.close()


if __name__ == "__main__":
    unittest.main()
