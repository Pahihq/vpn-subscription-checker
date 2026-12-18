import copy
import json
import unittest
from checker.xray import automatic_profile, parse_subscription
from checker.xray_json import configure_balancer, public_balancer


def outbound(tag='proxy', address='node.example'):
    return {'tag': tag, 'protocol': 'vless',
            'settings': {'vnext': [{'address': address, 'port': 443, 'users': [
                {'id': '11111111-1111-4111-8111-111111111111', 'encryption': 'none'}]}]},
            'streamSettings': {'network': 'tcp', 'tcpSettings': {}, 'security': 'tls',
                               'tlsSettings': {'serverName': 'node.example'}}}


def profile(name='Original group', strategy='leastPing'):
    return {'remarks': name, 'inbounds': [{'listen': '0.0.0.0', 'port': 9999}],
            'outbounds': [outbound(), outbound('proxy-2', 'other.example'), {'tag': 'direct', 'protocol': 'freedom'}],
            'routing': {'balancers': [{'tag': 'balance', 'selector': ['proxy'], 'fallbackTag': 'proxy',
                                       'strategy': {'type': strategy}}]},
            'observatory': {'probeUrl': 'https://cp.cloudflare.com/generate_204', 'probeInterval': '10s'}}


class BalancerTests(unittest.TestCase):
    def test_auto_titles_excluded_without_hiding_other_balancers(self):
        for name in ['🇪🇺Автоматический выбор VIP', '  ⚡ Автовыбор', 'Auto Select VIP', 'Automatic Selection']:
            self.assertTrue(automatic_profile(name), name)
        for name in ['🇦🇹 Австрия', 'Автобан', '🇷🇺 LTE-1 обход универсальный', 'Если проблемы с подключениями']:
            self.assertFalse(automatic_profile(name), name)
        result = parse_subscription(json.dumps([profile('🇪🇺Автоматический выбор'), profile('🇷🇺 LTE-1 обход универсальный')]).encode())
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, '🇷🇺 LTE-1 обход универсальный')
        self.assertEqual(len(result[0].members), 2)

    def test_members_strategy_and_private_metadata(self):
        source = profile()
        for strategy in ('random', 'roundRobin', 'leastPing', 'leastLoad'):
            source['routing']['balancers'][0]['strategy']['type'] = strategy
            endpoint, = parse_subscription(json.dumps(source).encode())
            self.assertIsNone(endpoint.error)
            self.assertEqual(public_balancer(endpoint)['strategy'], strategy)
            self.assertEqual([m['name'] for m in public_balancer(endpoint)['members']], ['proxy', 'proxy-2'])
            for private in ('11111111', 'vnext', 'probe_url', 'inbounds'):
                self.assertNotIn(private, json.dumps(public_balancer(endpoint)))
                self.assertNotIn(private, repr(endpoint))

    def test_local_listener_and_routing_are_rebuilt(self):
        endpoint, = parse_subscription(json.dumps(profile()).encode())
        original = {'domainStrategy': 'AsIs', 'rules': [{'type': 'field', 'domain': ['full:ip.example'], 'outboundTag': 'proxy'},
                                                     {'type': 'field', 'domain': ['domain:ru'], 'outboundTag': 'direct'}]}
        local = copy.deepcopy(original)
        config = {'inbounds': [{'listen': '127.0.0.1', 'tag': 'probe', 'port': 1234}]}
        configure_balancer(config, endpoint, (local, False))
        self.assertEqual(config['inbounds'][0]['port'], 1234)
        self.assertEqual(config['routing']['rules'][0]['balancerTag'], 'subscription-balancer')
        self.assertEqual(config['routing']['rules'][1]['outboundTag'], 'direct')
        self.assertEqual(local, original)
        self.assertNotIn('9999', json.dumps(config))
        self.assertNotIn('api', config)

    def test_invalid_or_dangerous_member_is_not_executed(self):
        for change in ('insecure', 'file', 'sockopt', 'fallback', 'empty', 'strategy'):
            source = profile()
            if change == 'insecure':source['outbounds'][0]['streamSettings']['tlsSettings']['allowInsecure'] = True
            elif change == 'file':source['outbounds'][0]['streamSettings']['tlsSettings']['certificates'] = [{'certificateFile': '/etc/passwd'}]
            elif change == 'sockopt':source['outbounds'][0]['streamSettings']['sockopt'] = {'dialerProxy': 'direct'}
            elif change == 'fallback':source['routing']['balancers'][0]['fallbackTag'] = 'direct'
            elif change == 'empty':source['routing']['balancers'][0]['selector'] = ['missing']
            else:source['routing']['balancers'][0]['strategy']['type'] = 'unknown'
            endpoint, = parse_subscription(json.dumps(source).encode())
            self.assertEqual(endpoint.protocol, 'balancer')
            self.assertIsNotNone(endpoint.error, change)
            self.assertIsNone(endpoint.outbound)

    def test_single_json_outbound_reuses_uri_validation(self):
        source = {'remarks': 'Original name', 'outbounds': [outbound()]}
        endpoint, = parse_subscription(json.dumps(source).encode())
        self.assertIsNone(endpoint.error)
        self.assertEqual(endpoint.name, 'Original name')
        expected, = parse_subscription(b'vless://11111111-1111-4111-8111-111111111111@node.example:443?security=tls&sni=node.example#Other')
        self.assertEqual(endpoint.key, expected.key)

    def test_api_drops_private_balancer_fields(self):
        from checker.metrics import web_snapshot
        from tests.test_web import example_state
        state = example_state()
        row = state['cycle']['results'][0]
        row['balancer'] = {'strategy': 'leastPing', 'members': [
            {'name': 'Original member', 'server': 'node.example', 'port': 443,
             'protocol': 'vless', 'transport': 'raw', 'outbound': {'password': 'secret-key'}}],
            'probe_url': 'https://private.example/token', 'settings': {'password': 'secret-key'}}
        public = web_snapshot(state, 900)['cycle']['results'][0]['balancer']
        text = json.dumps(public)
        self.assertNotIn('secret-key', text)
        self.assertNotIn('private.example', text)
        self.assertNotIn('outbound', text)
        self.assertEqual(public['member_count'], 1)
        self.assertEqual(public['members'][0]['port'], 443)
