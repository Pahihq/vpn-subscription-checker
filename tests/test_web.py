import gzip
import json
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from checker.metrics import http_metrics, web_snapshot
from checker.control import Control
from checker.notifications import NotificationSettings


def example_state():
    now = datetime.now(timezone.utc)
    return {
        'started_at': time.time(),
        'scan': {'running': False, 'next_at': now + timedelta(minutes=15), 'secret': 'private'},
        'cycle': {
            'started_at': now - timedelta(seconds=42), 'finished_at': now,
            'next_at': now + timedelta(minutes=15), 'subscriptions': {'primary': True},
            'results': [{
                'key': 'abc123', 'name': '<script>alert(1)</script>', 'server': 'vpn.example',
                'protocol': 'vless', 'transport': 'raw', 'security': 'reality', 'country': 'DE',
                'subscription': 'primary', 'status': 'ONLINE', 'latency_ms': 142,
                'exit_ip': '192.0.2.1', 'attempts': 2, 'detail': '', 'fresh': True,
                'url': 'https://private.example/token', 'outbound': {'password': 'private'},
                'health_checks': [{'provider': 'https://private.example/ip', 'status': 'OK'}],
                'services': [{'name': 'Google', 'status': 'OK', 'kind': 'http', 'required': True,
                              'http_status': 200, 'dns': 'OK', 'latency_ms': 120,
                              'url': 'https://private.example/check',
                              'timings': {'socks_ms': 2, 'total_ms': 120, 'secret': 'private'},
                              'connection': {'target': 'CONFIRMED', 'secret': 'private'}}],
            }],
        },
    }


class SnapshotTests(unittest.TestCase):
    def test_only_diagnostics_are_exposed(self):
        state = example_state()
        snapshot = web_snapshot(state, 900)
        content = json.dumps(snapshot)
        self.assertNotIn('private', content)
        self.assertNotIn('outbound', content)
        self.assertNotIn('provider', content)
        self.assertEqual(snapshot['cycle']['results'][0]['services'][0]['connection']['target'], 'CONFIRMED')
        self.assertEqual(snapshot['cycle']['finished_at'], state['cycle']['finished_at'].isoformat())
        self.assertEqual(state['cycle']['results'][0]['outbound'], {'password': 'private'})

    def test_no_completed_cycle_yet(self):
        self.assertEqual(web_snapshot({}, 900), {'interval_seconds': 900, 'scan': {}, 'cycle': None})


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.state = example_state()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.settings_path = Path(directory.name) / 'notifications.json'
        self.config_dir = Path(directory.name) / 'config'
        self.config_dir.mkdir()
        (self.config_dir / 'subscriptions.json').write_text(json.dumps([
            {'id': 'primary', 'url': 'https://private.example/secret-token', 'country': 'DE'}
        ]))
        (self.config_dir / 'services.json').write_text(json.dumps({'services': []}))
        self.control_dir = Path(directory.name) / 'state'
        self.control_dir.mkdir()
        self.control = Control(self.config_dir, self.control_dir, 900)
        self.state['control'] = self.control
        self.state['notifications'] = NotificationSettings(self.settings_path, {
            'enabled': True, 'reports': False, 'incidents_after': 1,
        }, configured=True)
        self.server = http_metrics('127.0.0.1', 0, self.state, 900)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path, host=None, method='GET', body=None, headers=None):
        connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)
        try:
            headers = dict(headers or {})
            if host:
                headers['Host'] = host
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_page_assets_api_and_security_headers(self):
        for path, content_type in [('/', 'text/html'), ('/app.css', 'text/css'),
                                   ('/app.js', 'text/javascript'), ('/favicon.svg', 'image/svg+xml'),
                                   ('/api/status', 'application/json')]:
            with self.subTest(path=path):
                status, headers, body = self.request(path)
                self.assertEqual(status, 200)
                self.assertIn(content_type, headers['Content-Type'])
                self.assertEqual(int(headers['Content-Length']), len(body))
                self.assertEqual(headers['Cache-Control'], 'no-store')
                self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
                self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        status, _, body = self.request('/api/status?reload=1')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['cycle']['results'][0]['name'], '<script>alert(1)</script>')
        self.assertNotIn(b'private', body)

    def test_large_snapshot_compression(self):
        self.state['cycle']['results'] *= 50
        _, _, plain = self.request('/api/status')
        _, headers, body = self.request('/api/status', headers={'Accept-Encoding': 'gzip, br'})
        self.assertEqual(headers['Content-Encoding'], 'gzip')
        self.assertEqual(gzip.decompress(body), plain)
        self.assertLess(len(body), len(plain))
        self.assertNotIn('Content-Encoding', self.request('/api/status', headers={'Accept-Encoding': 'gzip;q=0'})[1])

    def test_live_snapshot_and_existing_metrics_health_routes(self):
        self.state['cycle']['results'][0]['status'] = 'OFFLINE'
        self.assertEqual(json.loads(self.request('/api/status')[2])['cycle']['results'][0]['status'], 'OFFLINE')
        self.assertIn(b'vpn_checker_connections{status="OFFLINE"} 1', self.request('/metrics')[2])
        self.assertEqual(self.request('/healthz')[0], 200)
        self.state['cycle']['finished_at'] -= timedelta(hours=2)
        self.assertEqual(self.request('/healthz')[0], 503)

    def test_rebinding_file_traversal_and_mutations_rejected(self):
        self.assertEqual(self.request('/api/status', 'attacker.example')[0], 403)
        self.assertEqual(self.request('/', 'localhost')[0], 200)
        for path in ('/../xray.py', '/%2e%2e/.env', '/api/unknown', '/index.html'):
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request('/api/status', method='POST')[0], 404)

    def test_notification_settings_are_persistent_and_private(self):
        status, _, content = self.request('/api/notifications')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(content), {
            'enabled': True, 'reports': False, 'incidents_after': 1, 'configured': True,
        })
        value = {'enabled': False, 'reports': True, 'incidents_after': 3}
        headers = {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'}
        status, _, content = self.request('/api/notifications', method='POST',
                                          body=json.dumps(value), headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(content), {**value, 'configured': True})
        restored = NotificationSettings(self.settings_path, {}, configured=False)
        self.assertEqual(restored.snapshot(), {**value, 'configured': False})
        self.assertEqual(self.settings_path.stat().st_mode & 0o777, 0o600)

    def test_notification_writes_reject_cross_site_and_invalid_values(self):
        value = {'enabled': False, 'reports': True, 'incidents_after': 3}
        headers = {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'}
        for extra in ({'Origin': 'http://attacker.example'}, {'Sec-Fetch-Site': 'cross-site'},
                      {'X-VPN-Monitor': ''}, {'Host': 'attacker.example'}):
            with self.subTest(extra=extra):
                self.assertEqual(self.request('/api/notifications', method='POST',
                    body=json.dumps(value), headers={**headers, **extra})[0], 403)
        for invalid in ({**value, 'enabled': 'true'}, {**value, 'incidents_after': True},
                        {**value, 'incidents_after': 21}, {**value, 'token': 'secret'}, [], None):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.request('/api/notifications', method='POST',
                    body=json.dumps(invalid), headers=headers)[0], 400)
        self.assertFalse(self.settings_path.exists())
        self.assertTrue(self.state['notifications'].snapshot()['enabled'])

    def test_failed_write_preserves_previous_settings(self):
        previous = self.state['notifications'].snapshot()
        with patch('checker.notifications.write_cache', side_effect=OSError('private path')):
            status, _, content = self.request('/api/notifications', method='POST',
                body=json.dumps({'enabled': False, 'reports': True, 'incidents_after': 2}),
                headers={'Content-Type': 'application/json', 'X-VPN-Monitor': '1'})
        self.assertEqual(status, 503)
        self.assertNotIn(b'private path', content)
        self.assertEqual(self.state['notifications'].snapshot(), previous)

    def test_control_endpoints_security_and_private_subscription_urls(self):
        headers = {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'}
        status, _, body = self.request('/api/control')
        self.assertEqual(status, 200)
        self.assertNotIn(b'secret-token', body)
        self.assertEqual(self.request('/api/check', method='POST', body='{"target":null}', headers=headers)[0], 200)
        self.assertEqual(self.request('/api/check', method='POST', body='{}', headers={**headers, 'Origin': 'http://attacker'})[0], 403)
        self.assertEqual(self.request('/api/control', 'attacker.example')[0], 403)

    def test_control_failure_duplicate_delete_reset_and_interval_restart(self):
        headers = {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'}
        post = lambda value: self.request('/api/control', method='POST', body=json.dumps(value), headers=headers)
        post({'action': 'interval', 'seconds': 600})
        with patch('checker.control.write_cache', side_effect=OSError('secret path')):
            self.assertEqual(post({'action': 'interval', 'seconds': 700})[0], 503)
        self.assertEqual(self.control.interval, 600)
        restored = Control(self.config_dir, self.control.path.parent, 900)
        self.assertEqual(restored.interval, 600)
        self.control.request(None, self.state['cycle'])
        self.assertEqual(self.request('/api/check', method='POST', body='{"target":null}', headers=headers)[0], 409)
        self.control.finish()
        self.assertEqual(post({'action': 'delete', 'id': 'primary'})[0], 200)
        self.assertEqual(post({'action': 'reset', 'field': 'subscriptions'})[0], 400)
        self.assertEqual(len(self.control.snapshot()['subscriptions']), 0)

    def test_add_first_subscription_without_legacy_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'config'
            config.mkdir()
            state = Path(directory) / 'state'
            state.mkdir()
            (config / 'services.json').write_text('{"services": []}')
            control = Control(config, state, 900)
            snapshot = control.update({'action': 'add', 'id': 'first',
                                       'url': 'https://example.com/token'})
            self.assertEqual([item['id'] for item in snapshot['subscriptions']], ['first'])

    def test_control_rejects_invalid_routing(self):
        headers = {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'}
        status, _, body = self.request('/api/control', method='POST',
            body=json.dumps({'action': 'routing', 'profile': {'ProxySites': ['bad/path']}}), headers=headers)
        self.assertEqual(status, 400)
        self.assertNotIn(b'bad/path', body)


if __name__ == '__main__':
    unittest.main()
