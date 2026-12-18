import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from checker.probe_cache import ServiceProbeCache
from checker import probe
from tests.test_probe import session


class ServiceCacheTests(unittest.TestCase):
    def test_concurrent_same_ip_runs_sites_once_and_copies_results(self):
        cache = ServiceProbeCache()
        calls = []
        def run():
            calls.append(1)
            time.sleep(.02)
            return [{'status': 'OK'}]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: cache.get('192.0.2.1', run), range(4)))
        self.assertEqual(len(calls), 1)
        self.assertEqual(sum(shared for _, shared in results), 3)
        results[0][0][0]['status'] = 'FAILED'
        self.assertEqual(results[1][0][0]['status'], 'OK')
        cache.get('192.0.2.2', run)
        self.assertEqual(len(calls), 2)

    def test_each_connection_still_verifies_ip_but_reuses_sites(self):
        cache = ServiceProbeCache()
        checks = probe.validate_checks({'retries': 1})
        checks['_site_cache'] = cache
        good = ({'http_code': 200}, b'192.0.2.1', '')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', return_value=good) as curl, patch.object(probe, '_run_services', return_value=[{'name': 'site', 'status': 'OK', 'required': False}]) as sites:
            first = probe.check_endpoint({}, checks, 'xray')
            second = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(curl.call_count, 4)  # two independent IP proofs per connection
        self.assertEqual(sites.call_count, 1)
        self.assertFalse(first['services_shared'])
        self.assertTrue(second['services_shared'])
        self.assertEqual(first['status'], second['status'])

    def test_failed_connection_cannot_use_another_ips_service_result(self):
        checks = probe.validate_checks({'retries': 1})
        checks['_site_cache'] = ServiceProbeCache()
        failure = ({}, b'', 'network error')
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', return_value=failure), patch.object(probe, '_run_services', return_value=[]) as sites:
            result = probe.check_endpoint({}, checks, 'xray')
        self.assertEqual(sites.call_count, 1)
        self.assertNotIn('services_shared', result)
        self.assertEqual(result['status'], 'OFFLINE')

    def test_multi_ip_balancer_does_not_claim_one_ip_cache_result(self):
        from types import SimpleNamespace
        endpoint = SimpleNamespace(balancer=True, error=None)
        checks = probe.validate_checks({'retries': 1})
        checks['_site_cache'] = ServiceProbeCache()
        replies = [({'http_code': 200}, b'192.0.2.1', ''), ({'http_code': 200}, b'192.0.2.2', '')] * 2
        with patch.object(probe, 'xray_session', session), patch.object(probe, '_curl', side_effect=replies), patch.object(probe, '_run_services', return_value=[]) as sites:
            first = probe.check_endpoint(endpoint, checks, 'xray')
            second = probe.check_endpoint(endpoint, checks, 'xray')
        self.assertEqual(first['status'], 'ONLINE')
        self.assertEqual(first['exit_ips'], ['192.0.2.1', '192.0.2.2'])
        self.assertEqual(sites.call_count, 2)
        self.assertNotIn('services_shared', second)
