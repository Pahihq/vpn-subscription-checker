import base64
import json
import os
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from checker import probe
from checker.collector import read_checks
from checker.routing import routing_rules


class ServiceProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checks = read_checks(Path(__file__).resolve().parents[1] / "config")
        cls.services = {s["name"]: s for s in cls.checks["services"]}
        cls.gemini = cls.services["Gemini API"]

    def test_catalogue(self):
        for name in ("Ozon", "Wildberries", "Госуслуги", "MAX", "ПАО Сбербанк", 'АО "ТБанк"'):
            self.assertEqual(self.services[name]["kind"], "head")
        self.assertEqual(sum(s["kind"] == "head" for s in self.services.values()), 14 + 4 + 21)
        self.assertEqual(self.services['Банк ВТБ (ПАО)']['kind'], 'http')
        self.assertTrue(self.services['Банк ВТБ (ПАО)']['status_only'])
        self.assertIsNone(self.checks["routing"])

    def test_gemini(self):
        for code, body, expected in (
            (200, b'{"candidates":[{"content":{"parts":[{"text":"OK"}]}}]}', "OK"),
            (200, b'{"candidates":[{"content":{"parts":[{"text":"No"}]}}]}', "INVALID RESPONSE"),
            (200, b"<html>Gemini</html>", "INVALID RESPONSE"),
            (400, b'{"error":{"message":"User location is not supported for the API use."}}', "RESTRICTED"),
            (200, "Gemini недоступен в вашей стране".encode(), "RESTRICTED"),
            (400, b'{"error":{"message":"API key not valid"}}', "FAILED"),
        ):
            self.assertEqual(probe._gemini_status(code, body), expected)

    def test_key_scope(self):
        with self.assertRaises(ValueError):
            probe.validate_checks({"services": [dict(self.gemini, url="https://example.com/")]})
        with patch.dict(os.environ, GEMINI_API_KEY=""), patch.object(probe, "_curl") as curl:
            row = probe._service(self.gemini, "proxy", 1, time.monotonic() + 1)
            self.assertEqual(row["status"], "NOT CHECKED")
            curl.assert_not_called()
        with patch.object(probe.subprocess, "run") as run:
            run.return_value.stdout = b'{"http_code": 200}'
            run.return_value.returncode = 0
            probe._curl(self.gemini["url"], "proxy", 1, gemini_key="private_test")
            self.assertNotIn("private_test", str(run.call_args.args))
            self.assertIn(b'x-goog-api-key: private_test', run.call_args.kwargs["input"])
            self.assertNotIn(b'?key=', run.call_args.kwargs["input"])

    def test_head_limits_and_order(self):
        checks = dict(self.checks, services=[self.services["MAX"], self.services["Ozon"]])
        with patch.object(probe, "_curl", return_value=({"http_code": 403}, b"", "")) as curl:
            rows = probe._run_services(checks, "proxy", time.monotonic() + 5, True)
            self.assertEqual([r["name"] for r in rows], ["MAX", "Ozon"])
            self.assertTrue(all(r["status"] == "RESTRICTED" for r in rows))
            self.assertEqual(curl.call_count, 2)
            self.assertTrue(curl.call_args.kwargs["head"])
            rows = probe._run_services(checks, "proxy", 0, True)
            self.assertTrue(all(r["status"] == "NOT CHECKED" for r in rows))
            self.assertEqual(curl.call_count, 2)

    def test_happ(self):
        profile = dict(GlobalProxy="false", DirectSites=["domain:ru"],
                       ProxySites=["domain:google.com"], BlockIp=["192.0.2.0/24"])
        data = base64.b64encode(json.dumps(profile).encode()).decode().rstrip("=")
        protected = ["https://ip.example.com/", "https://1.1.1.1/"]
        rules, direct = routing_rules("happ://routing/onadd/" + data, protected)
        self.assertTrue(direct)
        self.assertEqual([r["outboundTag"] for r in rules["rules"]],
                         ["proxy", "proxy", "block", "proxy", "direct"])
        self.assertEqual(rules["rules"][0]["domain"], ["full:ip.example.com"])
        self.assertIsNone(routing_rules("happ://routing/off", []))
        with self.assertRaises(ValueError):
            routing_rules(dict(profile, DirectSites="domain:ru"), protected)

    @unittest.skipUnless(os.getenv("XRAY_TEST_BINARY"), "requires XRAY_TEST_BINARY")
    def test_xray_accepts_happ_profile(self):
        from checker.xray import parse_subscription, xray_session
        endpoint = parse_subscription(
            b"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
        )[0]
        for default in (True, False):
            routing = routing_rules(dict(GlobalProxy=default, BlockSites=["domain:blocked.example"],
                                         ProxyIp=["192.0.2.0/24"], DirectSites=["domain:ru"]),
                                    self.checks["ip_urls"])
            with xray_session(endpoint, os.environ["XRAY_TEST_BINARY"], routing) as proxy:
                self.assertTrue(proxy.startswith("socks5h://"))
