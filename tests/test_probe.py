import contextlib
import os
import unittest
from unittest.mock import patch

from checker import probe


@contextlib.contextmanager
def session(*args):
    yield "socks5h://abc:def@127.0.0.1:1234"


class ProbeTests(unittest.TestCase):
    def test_proxy_overrides_hostile_environment(self):
        class Result:
            stdout = b'{"http_code":200,"time_total":0.01}'
            returncode = 0

        def run(cmd, **kwargs):
            self.assertEqual(cmd[1], "-q")
            self.assertEqual(cmd[cmd.index("--config") + 1], "-")
            self.assertIn(b'proxy = "socks5h://abc:def@127.0.0.1:1234"', kwargs["input"])
            self.assertNotIn("socks5h://abc:def@127.0.0.1:1234", cmd)
            self.assertEqual(cmd[cmd.index("--noproxy") + 1], "")
            self.assertNotIn("--insecure", cmd)
            with open(cmd[cmd.index("--output") + 1], "wb") as body:
                body.write(b"ok")
            return Result()

        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}), patch.object(probe.subprocess, "run", side_effect=run):
            metrics, body, error = probe._curl("https://example.com", "socks5h://abc:def@127.0.0.1:1234", 1)
        self.assertEqual((metrics["http_code"], body, error), (200, b"ok", ""))

    def check(self, responses, **kwargs):
        settings = probe.validate_checks(dict(retries=1, **kwargs))
        with patch.object(probe, "xray_session", session), patch.object(probe, "_curl", side_effect=responses):
            return probe.check_endpoint({}, settings, "xray")

    def test_success_and_high_latency(self):
        response = ({"http_code": 200, "time_total": 2.0}, b'{"ip":"1.1.1.1"}', "")
        result = self.check([response, response])
        self.assertEqual(result["status"], "HIGH LATENCY")
        self.assertEqual(result["attempts"], 2)

    def test_invalid_payload_and_restriction_not_offline(self):
        result = self.check([({"http_code": 200}, b"bad", ""), ({"http_code": 403}, b"", "")])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["health_checks"][1]["status"], "RESTRICTED")

    def test_no_response_is_offline(self):
        self.assertEqual(self.check([({}, b"", "network error")] * 2)["status"], "OFFLINE")

    def test_service_semantics_and_dns(self):
        good = ({"http_code": 200, "time_total": .1}, b'{"ip":"1.1.1.1"}', "")
        bad_json = ({"http_code": 200}, b'{"ready":false}', "")
        dns = ({"http_code": 200}, b'{"Status":0,"Answer":[{"type":1,"data":"1.1.1.1"}]}', "")
        service = dict(name="API", url="https://example.com", kind="json", json_path="ready", json_equals=True, required=True)
        result = self.check([good, good, bad_json, dns], services=[service])
        self.assertEqual(result["status"], "DEGRADED")
        self.assertEqual(result["services"][0]["status"], "INVALID RESPONSE")
        self.assertEqual(result["services"][0]["dns"], "OK")

    def test_connection_diagnostics_are_independent_of_service_health(self):
        service = dict(name="web", url="https://example.com")
        good = ({"http_code": 200}, b"1.1.1.1", "")
        cases = [
            ({"_exit_code": 60, "time_connect": .01}, "network error", "FAILED",
             "CONNECTED", "PEER REACHED", "VERIFICATION FAILED", "NOT OBSERVED", "TLS VERIFICATION FAILED"),
            ({"_exit_code": 28, "time_connect": .01}, "network error", "FAILED",
             "CONNECTED", "UNCONFIRMED", "UNCONFIRMED", "NOT OBSERVED", "TIMEOUT"),
            ({"_exit_code": 0, "http_code": 200, "time_appconnect": .1}, "", "OK",
             "CONNECTED", "CONFIRMED", "VALID", "OBSERVED", "HTTP RESPONSE"),
            *[({"_exit_code": 0, "http_code": code}, "", "RESTRICTED",
               "CONNECTED", "CONFIRMED", "VALID", "OBSERVED", "HTTP RESPONSE") for code in (403, 429)],
        ]
        for metrics, error, health, proxy, target, tls, http, outcome in cases:
            with self.subTest(metrics=metrics):
                result = self.check([good, good, (metrics, b"ok", error), ({}, b"", "network error")], services=[service])
                row = result["services"][0]
                self.assertEqual(row["status"], health)
                self.assertEqual(row["connection"], dict(proxy=proxy, target=target, tls=tls, http=http, outcome=outcome))

    def test_connection_failures_are_bounded_categories(self):
        for metrics, expected in [
            ({"_exit_code": 97}, "SOCKS FAILURE"),
            ({"_exit_code": 7}, "SOCKS FAILURE"),
            ({"_exit_code": 56, "_reset": True}, "CONNECTION RESET"),
            ({"_process_timeout": True}, "TIMEOUT"),
            ({"_exit_code": 35, "time_connect": .01}, "TLS HANDSHAKE FAILED"),
            ({"_exit_code": 56}, "NETWORK ERROR"),
        ]:
            with self.subTest(metrics=metrics):
                diagnostic = probe._connection(metrics, "network error")
                self.assertEqual(diagnostic["outcome"], expected)
                self.assertEqual(diagnostic["target"], "UNCONFIRMED")
                self.assertEqual(diagnostic["tls"], "UNCONFIRMED")

    def test_curl_keeps_only_safe_diagnostic_category(self):
        class Result:
            stdout = b'{"http_code":0,"time_connect":0.01}'
            returncode = 56

        def run(cmd, **kwargs):
            kwargs["stderr"].write(b"connection reset by peer; secret https://example.com/private")
            return Result()

        with patch.object(probe.subprocess, "run", side_effect=run):
            metrics, _, error = probe._curl("https://example.com", "socks5h://abc:def@127.0.0.1:1234", 1)
        self.assertEqual(probe._connection(metrics, error)["outcome"], "CONNECTION RESET")
        self.assertNotIn("secret", str(metrics))
        self.assertNotIn("example.com", str(metrics))

    def test_bad_configuration_rejected(self):
        for value in (dict(ip_urls=["http://a", "https://b"]), dict(retries=4), dict(services=[{"name": "x", "url": "https://u:p@h"}]), dict(services=[{"name": "X", "url": "https://a"}, {"name": "x", "url": "https://b"}])):
            with self.assertRaises(ValueError):
                probe.validate_checks(value)

    def test_literal_and_different_ip_families(self):
        result = self.check([({"http_code": 200}, b"1.1.1.1", ""), ({"http_code": 200}, b"2001:4860:4860::8888", "")])
        self.assertEqual(result["status"], "ONLINE")

    def test_service_response_prevents_offline(self):
        service = dict(name="web", url="https://example.com")
        result = self.check([({}, b"", "network error"), ({}, b"", "network error"), ({"http_code": 200}, b"ok", ""), ({}, b"", "network error")], services=[service])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["services"][0]["status"], "OK")

    def test_tls_peer_certificate_proves_traffic_without_confirming_service(self):
        reachable = ({"_exit_code": 60, "time_connect": .01}, b"", "network error")
        failed = ({"_exit_code": 28}, b"", "network error")
        result = self.check([reachable, failed])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["health_checks"][0]["connection"]["target"], "PEER REACHED")

    def test_runtime_error_is_unknown(self):
        with patch.object(probe, "xray_session", side_effect=probe.XrayRuntimeError("private")):
            self.assertEqual(probe.check_endpoint({}, probe.validate_checks({}), "xray")["status"], "UNKNOWN")

    def test_media_requires_correct_range(self):
        service = probe.validate_checks({"services": [{"name": "media", "url": "https://example.com", "kind": "media"}]})["services"][0]
        for metrics, expected in [({"http_code": 206, "content_range_end": 2}, "OK"), ({"http_code": 206}, "INVALID RESPONSE")]:
            with patch.object(probe, "_curl", side_effect=[(metrics, b"abc", ""), ({}, b"", "network error")]):
                import time
                self.assertEqual(probe._service(service, "socks5h://127.0.0.1:1234", 1, time.monotonic() + 5)["status"], expected)


if __name__ == "__main__":
    unittest.main()
