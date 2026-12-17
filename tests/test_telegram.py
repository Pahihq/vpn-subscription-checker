import unittest
from datetime import datetime, timedelta, timezone

from checker.telegram import command_reply, scheduled_report


class TelegramRenderingTests(unittest.TestCase):
    def setUp(self):
        self.started_at = datetime(2026, 12, 4, tzinfo=timezone.utc)
        self.finished_at = self.started_at + timedelta(seconds=42)
        self.slot = self.started_at + timedelta(minutes=15)
        self.row = {'key': '123456789abcde', 'name': 'Target', 'country': 'DE',
                    'exit_ip': '192.0.2.1', 'status': 'ONLINE', 'subscription': 'first',
                    'latency_ms': 100, 'services': []}
        self.cycle = {'started_at': self.started_at, 'finished_at': self.finished_at,
                      'next_at': self.slot, 'subscriptions': {'first': True}, 'results': [self.row]}

    def test_running_cycle_reports_last_completed_snapshot(self):
        text = scheduled_report(self.cycle, timezone.utc, self.slot, started_at=self.finished_at)
        self.assertIn('Сводка на 04.12.2026 00:15:00 UTC', text)
        self.assertIn('Идёт проверка', text)
        self.assertIn('Последний завершённый цикл: 04.12.2026 00:00:42 UTC', text)
        self.assertIn('100,0%', text)
        self.assertNotIn('Следующая проверка', text)

    def test_first_running_cycle_reports_no_completed_data(self):
        text = scheduled_report(None, timezone.utc, self.slot, started_at=self.started_at)
        self.assertIn('Идёт проверка', text)
        self.assertIn('Данных пока нет', text)
        self.assertNotIn('Полная доступность', text)

    def test_services_displays_connection_diagnostics_and_pages(self):
        previous = {'name': 'Historical', 'kind': 'http', 'status': 'OK', 'latency_ms': 42}
        current = {'name': 'Current', 'kind': 'http', 'status': 'FAILED', 'latency_ms': 42,
                   'connection': {'proxy': 'CONNECTED', 'target': 'PEER REACHED',
                                  'tls': 'VERIFICATION FAILED', 'outcome': 'TLS VERIFICATION FAILED'}}
        self.row['services'] = [previous] * 8 + [current]
        first = command_reply('/services', 'first/123456789abc', self.cycle, [], timezone.utc)
        second = command_reply('/services', 'first/123456789abc 2', self.cycle, [], timezone.utc)
        self.assertIn('страница 1/2', first)
        self.assertIn('Historical', first)
        self.assertNotIn('Current', first)
        self.assertIn('страница 2/2', second)
        self.assertIn('Локальный SOCKS CONNECTED · цель PEER REACHED · TLS VERIFICATION FAILED', second)


class InteractiveTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(name='Node', subscription='sub', key='abc123abc123000', status='ONLINE',
                        latency_ms=20, services=[dict(kind='gemini', status='OK', name='Gemini'),
                                                 dict(name='Bank', status='OK', is_bank=True, kind='head')])
        self.latest = {'results': [self.row, dict(self.row, name='Offline', key='def123def123000',
                                                status='OFFLINE', services=[])]}

    def test_commands(self):
        def reply(verb, arg=''):
            return command_reply(verb, arg, self.latest, [], timezone.utc)
        self.assertIn('Node', reply('/best'))
        self.assertNotIn('Offline', reply('/gemini'))
        self.assertIn('Bank · OK', reply('/banks', 'sub/abc123abc123'))
        self.assertIn('Offline', reply('/compare', 'sub/abc123abc123 sub/def123def123'))
        self.assertIn('/nodes', reply('/compare', 'x'))
        self.assertIn('нет отклонений', reply('/history'))

    def test_speed_uses_cached_endpoint_and_bounds_download(self):
        from unittest.mock import patch
        from contextlib import nullcontext
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from checker.telegram import speed_test
        from checker.collector import Subscription, parse_feed
        sub = Subscription('sub', 'https://example.test/secret', '', 'agent', False)
        feed = b'vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls'
        self.row['key'] = parse_feed(feed, sub)[0].key
        with TemporaryDirectory() as tmp, patch('checker.xray.xray_session', return_value=nullcontext('proxy')), \
                patch('checker.probe._curl', return_value=({'time_total': 1, 'http_code': 200}, b'x'*1048576, '')) as curl:
            path = Path(tmp)
            (path / 'sub.feed').write_bytes(sub.fingerprint + feed)
            result = speed_test('', self.latest, ([sub], {}), path, 'xray')
            self.assertIn('8.39', result)
            self.assertEqual(curl.call_args.args[1], 'proxy')
            self.assertEqual(curl.call_args.kwargs['max_body_bytes'], 1048576)
            (path / 'sub.feed').write_bytes(b'wrong')
            self.assertIn('/check', speed_test('', self.latest, ([sub], {}), path, 'xray'))
            curl.assert_called_once()

    def test_keyboard(self):
        from checker.telegram import Telegram
        from unittest.mock import patch
        bot = Telegram('1:abc', 1, set(), '')
        with patch.object(bot, '_call') as call:
            bot.send('test')
            self.assertIn('/best', call.call_args.kwargs['reply_markup']['keyboard'][0])
