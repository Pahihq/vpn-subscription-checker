import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checker.collector import subscription_title
from checker.control import Control

FEED = b'vless://11111111-1111-4111-8111-111111111111@node.example:443?security=tls&type=tcp#Original%20name'


class SubscriptionImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        config, state = root / 'config', root / 'state'
        config.mkdir()
        state.mkdir()
        (config / 'services.json').write_text('{"services": []}')
        self.control = Control(config, state, 900)

    def test_title_headers_unicode_base64_final_response_and_fallback(self):
        url = 'https://provider.example/private-token'
        self.assertEqual(subscription_title(b'HTTP/2 200\r\nprofile-title: base64:V09XIFZQTg==\r\n\r\n', url), 'WOW VPN')
        self.assertEqual(subscription_title('HTTP/2 200\nprofile-title: Название 🔐\n\n'.encode(), url), 'Название 🔐')
        self.assertEqual(subscription_title(b'HTTP/2 302\nprofile-title: Old\n\nHTTP/2 200\nprofile-title: New\n\n', url), 'New')
        self.assertEqual(subscription_title(b'HTTP/2 200\ncontent-disposition: attachment; filename="Provider"\n\n', url), 'Provider')
        for header in (b'', b'profile-title: base64:???', b'profile-title: https://provider.example/private-token'):
            self.assertEqual(subscription_title(header, url), 'provider.example')

    def test_url_only_import_is_private_persistent_and_preserves_node_names(self):
        url = 'https://provider.example/private-token'
        with patch('checker.control.fetch_subscription', return_value=(FEED, 'Original provider')) as fetch:
            result = self.control.update({'action': 'add', 'url': url})
            fetch.assert_called_once()
        sub = result['subscriptions'][0]
        self.assertEqual(sub['title'], 'Original provider')
        self.assertNotIn('private-token', json.dumps(result))
        self.assertEqual(self.control.subscription_titles()[sub['id']], 'Original provider')
        self.assertEqual(Control(self.control.directory, self.control.path.parent, 900).settings()[0][0].title,
                         'Original provider')
        with patch('checker.control.fetch_subscription', return_value=(FEED, 'Original provider')):
            with self.assertRaises(ValueError):
                self.control.update({'action': 'add', 'url': url})
        self.control.update({'action': 'edit', 'id': sub['id'], 'url': ''})
        self.assertEqual(self.control.settings()[0][0].url, url)
        self.control.update({'action': 'delete', 'id': sub['id']})
        self.assertEqual(self.control.snapshot()['subscriptions'], [])

    def test_invalid_fetch_does_not_save_and_edit_keeps_stable_id(self):
        with patch('checker.control.fetch_subscription', return_value=(b'<html>provider error</html>', 'Error')):
            with self.assertRaises(ValueError):
                self.control.update({'action': 'add', 'url': 'https://provider.example/token'})
        self.assertFalse(self.control.path.exists())
        with patch('checker.control.fetch_subscription', return_value=(FEED, 'One')):
            sub = self.control.update({'action': 'add', 'url': 'https://provider.example/one'})['subscriptions'][0]
        with patch('checker.control.fetch_subscription', return_value=(FEED, 'Two')):
            updated = self.control.update({'action': 'edit', 'id': sub['id'], 'url': 'https://provider.example/two'})['subscriptions'][0]
        self.assertEqual(updated['id'], sub['id'])
        self.assertEqual(updated['title'], 'Two')
        with patch('checker.control.fetch_subscription') as fetch:
            with self.assertRaises(ValueError):
                self.control.update({'action': 'add', 'url': 'http://provider.example/token'})
            fetch.assert_not_called()
