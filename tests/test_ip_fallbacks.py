import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checker import probe
from checker.xray import ProxyURL
from tests.test_probe import session


class FallbackTests(unittest.TestCase):
    def test_trace_parser_is_strict_about_ip(self):
        self.assertEqual(probe._ip(b'fl=abc\nip=1.1.1.1\nloc=DE\n'), '1.1.1.1')
        for value in (b'ip=bad\nloc=DE', b'ip=1.1.1.1\nip=8.8.8.8\n', b'<html>1.1.1.1</html>'):
            self.assertIsNone(probe._ip(value))

    def test_fallback_does_not_count_as_two_independent_providers(self):
        checks = probe.validate_checks({'retries': 3, 'ip_fallback_urls': [['https://www.cloudflare.com/cdn-cgi/trace'], []]})
        failure = ({'http_code': 0, '_exit_code': 35}, b'', 'network error')
        good = ({'http_code': 200}, b'ip=1.1.1.1\nloc=DE\n', '')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=[failure, good, failure]):
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(result['status'], 'DEGRADED')
        self.assertEqual(result['attempts'], 3)
        self.assertEqual([r['provider'] for r in result['health_checks']], [1, 1, 2])
        self.assertEqual([r['attempt'] for r in result['health_checks']], [1, 2, 1])
        self.assertEqual(result['exit_ip'], '1.1.1.1')

    def test_fallbacks_are_independent_and_protected_from_direct_routing(self):
        checks = probe.validate_checks({'routing': {'GlobalProxy': True, 'DirectSites': ['domain:com']},
                                       'ip_fallback_urls': [['https://www.cloudflare.com/cdn-cgi/trace'], []]})
        rules, _ = checks['routing']
        self.assertIn('full:www.cloudflare.com', rules['rules'][0]['domain'])
        self.assertEqual(rules['rules'][0]['outboundTag'], 'proxy')
        for fallbacks in ([['https://ipaddress.ai/other'], []], [[], ['https://api.ipify.org/other']], [[], [], []]):
            with self.assertRaises(ValueError):
                probe.validate_checks({'ip_fallback_urls': fallbacks})

    def test_alternative_provider_preserves_geolocation_and_uses_reserve(self):
        checks = probe.validate_checks({'retries': 1, 'ip_fallback_urls': [[], ['https://postman-echo.com/ip']]})
        good = ({'http_code': 200}, b'1.1.1.1', '')
        metadata = ({'http_code': 200}, b'{"ip":"1.1.1.1","country_iso":"DE","latitude":50,"longitude":10,"asn":"AS123","secret":"private"}', '')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=[good, metadata]):
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(result['status'], 'ONLINE')
        self.assertEqual(result['geo_country'], 'DE')
        self.assertEqual(result['latitude'], 50)
        self.assertNotIn('secret', result)
        failure = ({'_exit_code': 35}, b'', 'network error')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=[good, failure, good]):
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(result['status'], 'ONLINE')
        self.assertEqual([row['provider'] for row in result['health_checks']], [1, 2, 2])
        self.assertEqual(result['health_checks'][-1]['source'], 'postman-echo.com')

    def test_access_log_is_authoritative_and_does_not_leak_destinations(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'access.log'
            proxy = ProxyURL('socks5h://abc:def@127.0.0.1:1234', str(path))
            self.assertEqual(proxy.route_for('https://yandex.ru/robots.txt'), 'UNKNOWN')
            path.write_text('from tcp:127.0.0.1:1 accepted tcp:yandex.ru:443 [probe -> direct]\n'
                            'from tcp:127.0.0.1:2 accepted tcp:example.com:443 [probe -> proxy]\n')
            self.assertEqual(proxy.route_for('https://yandex.ru/robots.txt'), 'DIRECT')
            self.assertEqual(proxy.route_for('https://example.com/'), 'PROXY')
            self.assertEqual(proxy.route_for('https://other.example/'), 'UNKNOWN')

    def test_direct_service_cannot_make_dead_tunnel_look_alive(self):
        checks = probe.validate_checks({'retries': 1, 'routing': {'GlobalProxy': True, 'DirectSites': ['domain:ru']},
                                       'services': [{'name': 'Direct', 'url': 'https://yandex.ru', 'kind': 'head'}]})
        failure = ({'_exit_code': 35}, b'', 'network error')
        good = ({'http_code': 200}, b'', '')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=[failure, failure, good]), patch.object(probe, '_request_route', return_value='DIRECT'):
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(result['status'], 'OFFLINE')
        self.assertEqual(result['services'][0]['status'], 'OK')
        self.assertFalse(result['services'][0]['traffic_observed'])

    def test_proxy_service_is_evidence_even_with_split_routing(self):
        checks = probe.validate_checks({'retries': 1, 'routing': {'GlobalProxy': True, 'DirectSites': ['domain:ru']},
                                       'services': [{'name': 'Proxy', 'url': 'https://example.com', 'kind': 'head'}]})
        failure = ({'_exit_code': 35}, b'', 'network error')
        good = ({'http_code': 200}, b'', '')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=[failure, failure, good]), patch.object(probe, '_request_route', return_value='PROXY'):
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertTrue(result['services'][0]['traffic_observed'])
