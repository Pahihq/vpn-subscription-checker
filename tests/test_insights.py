import unittest

from checker.insights import insights


class InsightsTests(unittest.TestCase):
    def row(self, key, country='DE', asn='64500', ip=None, status='OK', name='Video', **extra):
        return {
            'key': key,
            'geo_country': country,
            'asn': asn,
            'exit_ip': ip or f'192.0.2.{key[-1]}',
            'services': [{'name': name, 'status': status}],
            **extra,
        }

    def test_deduplicates_result_key_across_subscriptions(self):
        duplicate = self.row('node1', status='FAILED')
        result = insights([duplicate, {**duplicate, 'status': 'OK'}])
        self.assertEqual(result['by_country']['DE']['Video']['failed'], 1)
        self.assertEqual(result['by_country']['DE']['Video']['checked'], 1)

    def test_compares_countries(self):
        result = insights([self.row('node1', country='DE'), self.row('node2', country='FR', status='FAILED')])
        self.assertEqual(result['by_country']['DE']['Video']['ok'], 1)
        self.assertEqual(result['by_country']['FR']['Video']['failed'], 1)
        self.assertEqual(set(result['by_country']), {'DE', 'FR'})

    def test_missing_geodata_has_no_country_fallback(self):
        result = insights([self.row('node1', country=None, country_fallback='US')])
        self.assertEqual(result['by_country'], {})
        self.assertEqual(result['services'], [])

    def test_excludes_locally_routed_connections_from_attribution(self):
        rows = [self.row(f'node{i}', status='FAILED', routed_locally=True) for i in range(1, 4)]
        result = insights(rows)
        self.assertEqual(result['excluded_routed'], 3)
        self.assertEqual(result['by_country'], {})
        self.assertEqual(result['provider_outages'], [])

    def test_mass_failure_requires_three_distinct_endpoints_and_eighty_percent(self):
        few = insights([self.row('node1', status='FAILED'), self.row('node2', status='FAILED')])
        self.assertEqual(few['provider_outages'], [])
        below = insights([self.row('node1', status='FAILED'), self.row('node2', status='FAILED'), self.row('node3', status='FAILED'), self.row('node4', status='OK')])
        self.assertEqual(below['provider_outages'], [])
        hit = insights([self.row('node1', status='FAILED'), self.row('node2', status='FAILED'), self.row('node3', status='FAILED')])
        self.assertEqual(len(hit['provider_outages']), 1)

    def test_provider_coverage_requires_three_nodes_for_same_service_and_asn(self):
        self.assertFalse(insights([self.row('node1'), self.row('node2')])['provider_coverage'])
        covered = insights([self.row('node1'), self.row('node2'), self.row('node3')])
        self.assertTrue(covered['provider_coverage'])

    def test_services_are_unique_and_country_scoped(self):
        result = insights([self.row('node1'), self.row('node2', name='Video'), self.row('node3', country=None, name='Hidden')])
        self.assertEqual(result['services'], ['Video'])

    def test_requires_asn_and_exit_ip_for_provider_attribution(self):
        result = insights([self.row('node1', asn=None, status='FAILED'), self.row('node2', ip=None, status='FAILED'), self.row('node3', status='FAILED')])
        self.assertEqual(result['provider_outages'], [])

    def test_restricted_is_distinct_and_not_failure(self):
        result = insights([self.row('node1', status='RESTRICTED')])
        self.assertEqual(result['by_country']['DE']['Video']['restricted'], 1)
        self.assertEqual(result['by_country']['DE']['Video']['failed'], 0)

    def test_skips_not_checked(self):
        result = insights([self.row('node1', status='NOT CHECKED')])
        self.assertEqual(result['services'], [])

    def test_does_not_expose_secret_fields(self):
        result = insights([self.row('node1', token='secret', url='https://secret.invalid', name='Video')])
        self.assertNotIn('secret', repr(result))
        self.assertNotIn('192.0.2.', repr(result))


if __name__ == '__main__':
    unittest.main()
