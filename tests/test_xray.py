import base64
import json
import os
import socket
import subprocess
import unittest
from unittest import mock
from urllib.parse import quote, urlsplit

from checker.xray import XrayConfigError, XrayRuntimeError, parse_subscription, xray_session
from checker.probe import check_endpoint


def encoded(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


class ParserTests(unittest.TestCase):
    def test_vless_reality_label_does_not_change_key(self):
        uri = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&sni=example.org&pbk=abc&sid=1234&type=tcp"
        a = parse_subscription((uri + "#🇳🇱 Netherlands").encode())[0]
        b = parse_subscription((uri + "#Other").encode())[0]
        self.assertEqual(a.key, b.key)
        self.assertEqual(a.country, "NL")
        self.assertEqual(a.outbound["streamSettings"]["realitySettings"]["password"], "abc")
        self.assertIsNone(a.error)

    def test_credentials_affect_key(self):
        x = "trojan://{}@example.com:443?security=tls#DE"
        a, b = [parse_subscription(x.format(p).encode())[0] for p in ("one", "two")]
        self.assertNotEqual(a.key, b.key)
        self.assertEqual(a.country, "DE")
        self.assertNotIn("one", a.key)

    def test_credentials_are_redacted_from_name(self):
        ep = parse_subscription(b"trojan://supersecret@example.com:443#server%20supersecret")[0]
        self.assertNotIn("supersecret", ep.name)
        self.assertNotIn("supersecret", repr(ep))
        ep = parse_subscription(b"trojan://supersecret@example.com:443?unknown=1#supersecret")[0]
        self.assertNotIn("supersecret", repr(ep))

    def test_base64_feed_vmess_and_sip002(self):
        vm = {"v":"2", "ps":"VM", "add":"example.org", "port":"443", "id":"11111111-1111-4111-8111-111111111111", "aid":"0", "net":"ws", "host":"cdn.example.org", "path":"/socket", "tls":"tls"}
        ss = "ss://" + encoded("aes-256-gcm:password") + "@server.example:8388#SS"
        data = "vmess://" + encoded(json.dumps(vm)) + "\n" + ss
        result = parse_subscription(encoded(data).encode())
        self.assertEqual([x.protocol for x in result], ["vmess", "shadowsocks"])
        self.assertTrue(all(x.error is None for x in result))
        self.assertEqual(result[0].outbound["streamSettings"]["wsSettings"]["path"], "/socket")
        self.assertEqual(result[1].outbound["settings"]["password"], "password")

    def test_transports_and_rejection(self):
        base = "vless://11111111-1111-4111-8111-111111111111@server.example:443?security=tls&"
        for q in ("type=grpc&serviceName=test", "type=xhttp&path=%2Fa&mode=auto", "type=httpupgrade&host=a", "type=ws&path=%2Fx"):
            self.assertIsNone(parse_subscription((base + q).encode())[0].error, q)
        for q in ("type=kcp", "type=ws&unknown=x", "type=ws&allowInsecure=1", "type=ws&security=reality"):
            self.assertIsNotNone(parse_subscription((base + q).encode())[0].error, q)

    def test_html_json_and_invalid_feed_rejected(self):
        for data in (b"", b"<html>bad</html>", b'{"outbounds": []}', b"not a subscription"):
            with self.assertRaises(ValueError): parse_subscription(data)
        ep = parse_subscription(b"unsupported://secret@example.com:443#Name")[0]
        self.assertIsNotNone(ep.error)
        self.assertNotIn("secret", repr(ep))

    def test_invalid_binary_and_config_fail_without_exposing_credentials(self):
        ep = parse_subscription(b"trojan://secret@example.com:443#example")[0]
        with self.assertRaises(XrayRuntimeError) as ctx:
            with xray_session(ep, "missing-xray-binary"): pass
        self.assertNotIn("secret", str(ctx.exception))
        bad = parse_subscription(b"unsupported://secret@example.com:443")[0]
        with self.assertRaises(XrayConfigError):
            with xray_session(bad, "missing-xray-binary"): pass

    def test_hysteria_alias_authentication_names_and_congestion(self):
        mask = quote(json.dumps({"quicParams": {"congestion": "bbr"}}))
        uri = f'hysteria2://user:secret@example.com?sni=example.org&fm={mask}#' + quote('🇸🇪 Sweden user:secret')
        ep = parse_subscription(uri.encode())[0]
        self.assertIsNone(ep.error)
        self.assertEqual((ep.protocol, ep.transport, ep.security), ('hysteria', 'hysteria', 'tls'))
        self.assertEqual(ep.name, '🇸🇪 Sweden [redacted]')
        self.assertEqual(ep.outbound['settings'], {'version': 2, 'address': 'example.com', 'port': 443})
        self.assertEqual(ep.outbound['streamSettings']['hysteriaSettings']['auth'], 'user:secret')
        self.assertEqual(ep.outbound['streamSettings']['finalmask']['quicParams']['congestion'], 'bbr')
        alias = parse_subscription(uri.replace('hysteria2://', 'hy2://').encode())[0]
        self.assertEqual(alias.key, ep.key)
        self.assertNotEqual(parse_subscription(uri.replace('user:secret', 'other:password').encode())[0].key, ep.key)

    def test_hysteria_rejects_insecure_tls_arbitrary_masks_and_wrong_versions(self):
        for query in ('insecure=1', 'allowInsecure=true', 'security=none', 'type=ws',
                      'unknown=1', 'fm=' + quote('{"tcp":[{"type":"header-custom"}]}'),
                      'fm=' + quote('{"quicParams":{"congestion":[]}}')):
            with self.subTest(query=query):
                ep = parse_subscription(('hy2://secret@example.com:443?' + query).encode())[0]
                self.assertIsNotNone(ep.error)
                self.assertNotIn('secret', repr(ep))
        self.assertIsNotNone(parse_subscription(b'hysteria://secret@example.com:443')[0].error)

    def test_grpc_uri_modes(self):
        base = 'vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=grpc&mode='
        for mode, multi in [('gun', False), ('multi', True)]:
            ep = parse_subscription((base + mode).encode())[0]
            self.assertIsNone(ep.error)
            self.assertEqual(ep.outbound['streamSettings']['grpcSettings']['multiMode'], multi)
        self.assertIsNotNone(parse_subscription((base + 'invalid').encode())[0].error)


@unittest.skipUnless(os.environ.get("XRAY_TEST_BINARY"), "XRAY_TEST_BINARY is not set")
class CoreIntegrationTests(unittest.TestCase):
    def test_child_exit_after_readiness_is_unknown(self):
        ep = parse_subscription(b"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=websocket")[0]
        real_popen = subprocess.Popen
        children = []

        def capture(args, *a, **kw):
            process = real_popen(args, *a, **kw)
            if "-test" not in args:
                children.append(process)
            return process

        def failed_probe(*args, **kwargs):
            if children[0].poll() is None:
                children[0].kill()
                children[0].wait(timeout=3)
            return {}, b"", "connection failed"

        checks = {"max_endpoint_seconds": 10, "ip_urls": ["https://example.com"],
                  "retries": 1, "timeout_seconds": 1, "services": [],
                  "doh_url": "https://example.com", "latency_threshold_ms": 1000}
        with mock.patch("checker.xray.subprocess.Popen", side_effect=capture), \
             mock.patch("checker.probe._curl", side_effect=failed_probe):
            result = check_endpoint(ep, checks, os.environ["XRAY_TEST_BINARY"])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["detail"], "Xray could not start or exited")

        with mock.patch("checker.xray.subprocess.Popen", side_effect=capture):
            with self.assertRaisesRegex(XrayRuntimeError, "exited during probing"):
                with xray_session(ep, os.environ["XRAY_TEST_BINARY"]):
                    children[-1].kill()
                    children[-1].wait(timeout=3)

            with self.assertRaisesRegex(ValueError, "original failure"):
                with xray_session(ep, os.environ["XRAY_TEST_BINARY"]):
                    children[-1].kill()
                    children[-1].wait(timeout=3)
                    raise ValueError("original failure")

    def test_password_auth_and_cleanup(self):
        binary = os.environ["XRAY_TEST_BINARY"]
        ep = parse_subscription(b"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=websocket")[0]
        with xray_session(ep, binary) as first:
            u = urlsplit(first)
            with socket.create_connection((u.hostname, u.port), timeout=2) as conn:
                conn.sendall(b"\x05\x01\x00")
                self.assertEqual(conn.recv(2), b"\x05\xff")
            with socket.create_connection((u.hostname, u.port), timeout=2) as conn:
                conn.sendall(b"\x05\x01\x02")
                self.assertEqual(conn.recv(2), b"\x05\x02")
                conn.sendall(b"\x01\x03bad\x03bad")
                self.assertNotEqual(conn.recv(2), b"\x01\x00")
            with xray_session(ep, binary) as second:
                v = urlsplit(second)
                self.assertNotEqual((u.username, u.password), (v.username, v.password))
                self.assertNotEqual(u.port, v.port)
        with socket.socket() as sock:
            sock.settimeout(0.2)
            self.assertNotEqual(sock.connect_ex((u.hostname, u.port)), 0)


if __name__ == "__main__": unittest.main()
