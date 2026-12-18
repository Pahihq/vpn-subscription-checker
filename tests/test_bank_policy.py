import hashlib
import ssl
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from checker import probe
from checker.routing import routing_rules


class BankPolicyTests(unittest.TestCase):
    def test_scoped_ca_and_browser_agent_for_split_site_probes(self):
        route = routing_rules({'GlobalProxy': True, 'DirectSites': ['domain:example']}, [])
        services = probe.validate_checks({'services': [
            {'name': 'bank', 'url': 'https://bank.example/', 'kind': 'head'},
            {'name': 'other', 'url': 'https://other.example/', 'kind': 'head'}]})['services']
        for service in services:
            with patch.object(probe, '_curl', return_value=({'http_code': 200}, b'', '')) as curl:
                result = probe._service(service, 'socks5h://abc:def@127.0.0.1:1234', 1,
                                        time.monotonic() + 2, routing=route, bank_hosts=['bank.example'])
                self.assertEqual(result['status'], 'OK')
                self.assertEqual(curl.call_args.kwargs['user_agent'], probe.BROWSER_USER_AGENT)
                self.assertEqual('ca_bundle' in curl.call_args.kwargs, service['name'] == 'bank')
                if service['name'] == 'bank':
                    self.assertEqual(curl.call_args.kwargs['ca_bundle'], probe.BANK_CA_BUNDLE)

    def test_get_status_cap_is_success_only_with_verified_http_response(self):
        class Result:
            returncode = 63
            stdout = b'{"http_code":200,"ssl_verify_result":0}'
        def run(cmd, **kwargs):
            self.assertNotIn('--head', cmd)
            self.assertNotIn('--insecure', cmd)
            self.assertEqual(cmd[cmd.index('--cacert') + 1], '/test/bank-ca.pem')
            Path(cmd[cmd.index('--output') + 1]).write_bytes(b'x' * 1025)
            return Result()
        with patch.object(probe.subprocess, 'run', side_effect=run):
            metrics, body, error = probe._curl('https://bank.example/', 'socks5h://abc:def@127.0.0.1:1234',
                                              1, max_body_bytes=1024, ca_bundle='/test/bank-ca.pem', status_only=True)
            self.assertEqual((metrics['http_code'], body, error), (200, b'', ''))
            Result.returncode = 60
            Result.stdout = b'{"http_code":0,"ssl_verify_result":20}'
            _, _, error = probe._curl('https://bank.example/', 'socks5h://abc:def@127.0.0.1:1234',
                                      1, max_body_bytes=1024, ca_bundle='/test/bank-ca.pem', status_only=True)
            self.assertTrue(error)

    def test_head_does_not_reject_large_content_length(self):
        class Result:
            returncode = 0
            stdout = b'{"http_code":200,"ssl_verify_result":0}'
        def run(cmd, **kwargs):
            self.assertIn('--head', cmd)
            self.assertNotIn('--max-filesize', cmd)
            Path(cmd[cmd.index('--output') + 1]).write_bytes(b'HTTP/2 200\r\ncontent-length: 2000000\r\n\r\n')
            return Result()
        with patch.object(probe.subprocess, 'run', side_effect=run):
            metrics, _, error = probe._curl('https://bank.example/', 'socks5h://abc:def@127.0.0.1:1234', 1, head=True)
        self.assertEqual(metrics['http_code'], 200)
        self.assertFalse(error)

    def test_status_only_cannot_weaken_content_or_api_checks(self):
        for kind, value in [('content', True), ('json', True), ('gemini', True), ('http', 'true')]:
            with self.assertRaises(ValueError):
                probe.validate_checks({'services': [{'name': 'test', 'url': 'https://example.com',
                                                     'kind': kind, 'status_only': value}]})

    def test_official_ca_fingerprints_are_pinned(self):
        expected = {
            'root': 'd26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31',
            'sub': 'bbbde2103e790b999ec62bd03cf625a5a2e7c316e10afe6a490eedead8b3fd9b',
        }
        directory = Path(__file__).resolve().parents[1] / 'deploy' / 'certs'
        for name, fingerprint in expected.items():
            der = ssl.PEM_cert_to_DER_cert((directory / f'russian-trusted-{name}.crt').read_text())
            self.assertEqual(hashlib.sha256(der).hexdigest(), fingerprint)
