import os
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from checker.collector import _cache_locations, read_settings, run_cycle, validate_subscriptions
from checker.probe import _location, transfer_limit


class CycleResources(unittest.TestCase):
    def test_duplicates_and_target(self):
        subs = validate_subscriptions([dict(id=name, url='https://example.com/' + name)
                                       for name in ('one', 'two')])
        uri = b'vless://11111111-1111-4111-8111-111111111111@vpn.example:443#'
        with tempfile.TemporaryDirectory() as directory, patch(
                'checker.collector.fetch_subscription', side_effect=lambda sub: uri + sub.name.encode()
        ) as fetch, patch('checker.collector.check_endpoint', return_value={'status': 'ONLINE'}) as check:
            params = subs, {}, Path(directory), 2, 'xray', Event()
            _, results = run_cycle(*params)
            check.assert_called_once()
            self.assertEqual([row['name'] for row in results], ['one', 'two'])
            self.assertEqual(results[0]['key'], results[1]['key'])
            fetch.reset_mock()
            check.reset_mock()
            _, results = run_cycle(*params, target='two/' + results[1]['key'])
            fetch.assert_called_once_with(subs[1])
            check.assert_called_once()
            self.assertEqual([row['subscription'] for row in results], ['two'])

    def test_override_and_bank_names(self):
        config = Path(__file__).resolve().parents[1] / 'config'
        subs, checks = read_settings(config, {'subscriptions': [], 'routing': {'GlobalProxy': False}})
        self.assertEqual(subs, [])
        self.assertTrue(checks['routing'][1])
        self.assertEqual(len(checks['bank_names']), 15)
        self.assertEqual(len(checks['services']), 50)

    def test_missing_subscription_file_starts_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / 'services.json').write_text('{"services": []}')
            subs, _ = read_settings(config)
            self.assertEqual(subs, [])

    def test_cache_scoped_to_ip_and_expires(self):
        location = _location(b'{"latitude":0,"longitude":15,"country_iso":"DE","asn":1234,"asn_org":"ISP"}')
        self.assertEqual(location['asn'], 'AS1234')
        self.assertEqual(location['latitude'], 0)
        self.assertEqual(_location(b'{"latitude":999,"longitude":15,"country_iso":"unknown"}'), {})
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            ip = '192.0.2.1'
            _cache_locations(cache, [dict(location, exit_ip=ip)])
            rows = [dict(exit_ip=ip), dict(exit_ip='192.0.2.2')]
            _cache_locations(cache, rows)
            self.assertEqual(rows[0]['asn_org'], 'ISP')
            self.assertIsNone(rows[1]['geo_country'])
            with patch('checker.collector.time.time', return_value=10**10):
                row = dict(exit_ip=ip)
                _cache_locations(cache, [row])
                self.assertIsNone(row['asn'])

    def test_transfer_rate(self):
        with patch.dict(os.environ, CHECK_RATE_KIB='1024'):
            self.assertEqual(transfer_limit(), ['--limit-rate', '1024K'])
        with patch.dict(os.environ, CHECK_RATE_KIB='0'):
            self.assertEqual(transfer_limit(), [])
        with patch.dict(os.environ, CHECK_RATE_KIB='-5'):
            with self.assertRaises(ValueError):
                transfer_limit()
