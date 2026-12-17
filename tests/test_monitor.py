import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event
from unittest.mock import patch

from checker.__main__ import _next_slot, monitor
from checker.collector import Subscription, read_settings, refresh, run_cycle
from checker.metrics import exposition
from checker.telegram import Telegram, command_reply, limit_message, report

FEED = b'vless://11111111-1111-4111-8111-111111111111@vpn.example:443#DE%20Test'
SUB = Subscription('first', 'https://config.example/sub-test', '', 'v2rayN', False)


class CollectorTests(unittest.TestCase):
    def test_cache_survives_failed_fetch_and_excludes_other_urls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch('checker.collector.fetch_subscription', return_value=FEED):
                fresh, [endpoint] = refresh(SUB, path)
            self.assertTrue(fresh)
            with patch('checker.collector.fetch_subscription', return_value=b'<html>provider error</html>'):
                fresh, [cached] = refresh(SUB, path)
                self.assertFalse(fresh)
                self.assertEqual(cached.key, endpoint.key)
                other = Subscription(SUB.name, 'https://config.example/sub-other', '', 'v2rayN', False)
                self.assertEqual(refresh(other, path), (False, []))

    def test_empty_feed_is_authoritative_only_by_configuration(self):
        other = Subscription(SUB.name, SUB.url, '', SUB.user_agent, True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch('checker.collector.fetch_subscription', return_value=b''):
                self.assertEqual(refresh(SUB, path), (False, []))
                self.assertEqual(refresh(other, path), (True, []))

    def test_unknown_probe_error_cannot_erase_other_results(self):
        other = Subscription('second', 'https://other.example/test', 'FI', 'v2rayN', False)
        with tempfile.TemporaryDirectory() as directory:
            with patch('checker.collector.fetch_subscription', return_value=FEED), patch(
                'checker.collector.check_endpoint', side_effect=RuntimeError('sensitive string'),
            ):
                refreshed, results = run_cycle([SUB, other], {}, Path(directory), 2, 'xray', Event())
        self.assertEqual(refreshed, {'first': True, 'second': True})
        self.assertEqual([row['status'] for row in results], ['UNKNOWN', 'UNKNOWN'])
        self.assertNotIn('sensitive string', json.dumps(results))

    def test_duplicate_subscription_ids_cannot_share_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / 'services.json').write_text('{}')
            entry = {'id': SUB.name, 'url': SUB.url}
            (config / 'subscriptions.json').write_text(json.dumps([entry, entry]))
            with self.assertRaisesRegex(ValueError, '№2'):
                read_settings(config)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        self.cycle = {'started_at': now, 'finished_at': now + timedelta(seconds=42),
                      'next_at': now + timedelta(minutes=15), 'subscriptions': {'first': True},
                      'results': [{'key': '123456789abcde', 'name': 'Target', 'country': 'DE',
                                   'exit_ip': '192.0.2.1', 'status': 'ONLINE', 'subscription': 'first',
                                   'latency_ms': 100, 'services': []}]}

    def _run_schedule(self, enabled, cursor=None):
        base = datetime(2026, 12, 4, tzinfo=timezone.utc)
        class Stop:
            tick = 0
            def is_set(self):
                return self.tick >= 4
            def wait(self, _):
                self.tick += 1
        stop = Stop()
        class Store:
            def __init__(self):
                self.cursor = cursor
                self.reports = []
                self.sent = set()
            def latest(self):
                return None
            def report_cursor(self, initial):
                if self.cursor is None:
                    self.cursor = initial
                return self.cursor
            def enqueue_report(self, slot, body):
                if slot > self.cursor:
                    self.cursor = slot
                    self.reports.append((slot, body))
            def get_offset(self):
                return 0
            def pending_alerts(self, limit):
                return [(slot, body) for slot, body in self.reports if slot not in self.sent][:limit]
            def mark_sent(self, slot):
                self.sent.add(slot)
        delivered = []
        class Bot:
            def updates(self, offset):
                return []
            def send(self, body):
                delivered.append(body)
        class Job:
            def done(self):
                return False
        class Executor:
            submissions = 0
            def __init__(self, **kwargs):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def submit(self, *args):
                type(self).submissions += 1
                return Job()
        store = Store()
        calls = []
        def make_report(latest, zone, slot_at, started_at=None, next_at=None):
            calls.append((latest, slot_at, started_at))
            return f'Summary at {int(slot_at.timestamp())}'
        with patch.dict('os.environ', {'CHECK_INTERVAL_SECONDS': '30', 'TELEGRAM_REPORTS': str(enabled).lower()}), \
             patch('checker.__main__._utcnow', side_effect=lambda: base + timedelta(seconds=stop.tick * 30)), \
             patch('checker.__main__.time.monotonic', side_effect=lambda: stop.tick * 30), \
             patch('checker.__main__.ThreadPoolExecutor', Executor), \
             patch('checker.__main__.read_settings', return_value=([], {})), \
             patch('checker.__main__.scheduled_report', side_effect=make_report):
            monitor(store, None, ([], {}), None, None, Bot(), {}, stop, False)
        self.assertEqual(Executor.submissions, 1)
        self.assertEqual(delivered, [body for _, body in store.reports])
        return base, store, calls

    def test_reports_continue_while_first_scan_is_running(self):
        base, store, calls = self._run_schedule(True)
        self.assertEqual([slot for slot, _ in store.reports],
                         [int(base.timestamp()) + 30 * i for i in (1, 2, 3)])
        self.assertTrue(all(latest is None and started == base for latest, _, started in calls))

    def test_disabled_reports_do_not_initialize_cursor(self):
        _, store, calls = self._run_schedule(False)
        self.assertIsNone(store.cursor)
        self.assertEqual((store.reports, calls), ([], []))

    def test_restart_skips_missed_intervals_and_deduplicates(self):
        base = datetime(2026, 12, 4, tzinfo=timezone.utc)
        _, store, _ = self._run_schedule(True, int(base.timestamp()) - 90)
        self.assertEqual([slot for slot, _ in store.reports],
                         [int(base.timestamp()) + 30 * i for i in (0, 1, 2, 3)])

    def test_clock_skips_elapsed_slots_without_drift(self):
        anchor = self.cycle['started_at']
        period = timedelta(minutes=15)
        self.assertEqual(_next_slot(anchor, anchor + timedelta(minutes=29), period), anchor + 2 * period)
        self.assertEqual(_next_slot(anchor, anchor + 2 * period, period), anchor + 3 * period)

    def test_failed_background_cycle_reschedules_and_finishes_control(self):
        base = datetime(2026, 12, 4, tzinfo=timezone.utc)
        class Stop:
            tick = 0
            def is_set(self): return self.tick >= 2
            def wait(self, _): self.tick += 1
        class Job:
            def done(self): return True
            def result(self): raise RuntimeError('secret payload')
        class Executor:
            def __init__(self, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def submit(self, *args): return Job()
        class Store:
            def latest(self): return None
            def history(self): return []
        class Control:
            interval = 30
            data = {}
            def take(self, due): return ''
            def settings(self): return ([], {})
            def finish(self, error=None): self.error = error
        control = Control()
        state = {'control': control}
        with patch.dict('os.environ', {'CHECK_INTERVAL_SECONDS':'30'}), \
             patch('checker.__main__._utcnow', side_effect=lambda: base + timedelta(seconds=31)), \
             patch('checker.__main__.ThreadPoolExecutor', Executor), \
             patch('checker.__main__.read_settings', return_value=([], {})):
            monitor(Store(), None, ([], {}), None, None, None, state, Stop(), False)
        self.assertEqual(state['scan']['next_at'], base + timedelta(seconds=61))
        self.assertEqual(control.error, {'error':'Цикл проверки завершился ошибкой.'})

    def test_failed_once_cycle_raises_safe_runtime_error(self):
        class Stop:
            def is_set(self): return False
            def wait(self, _): pass
        class Job:
            def done(self): return True
            def result(self): raise RuntimeError('secret payload')
        class Executor:
            def __init__(self, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def submit(self, *args): return Job()
        class Store:
            def latest(self): return None
        with patch.dict('os.environ', {'CHECK_INTERVAL_SECONDS':'30'}), \
             patch('checker.__main__.ThreadPoolExecutor', Executor), \
             patch('checker.__main__.read_settings', return_value=([], {})):
            with self.assertRaisesRegex(RuntimeError, '^Цикл проверки завершился ошибкой\\.$') as caught:
                monitor(Store(), None, ([], {}), None, None, None, {}, Stop(), True)
        self.assertNotIn('secret payload', str(caught.exception))

    def test_report_and_metrics_come_from_results(self):
        summary = report(self.cycle, timezone.utc)
        self.assertIn('100,0%', summary)
        self.assertIn('DE · VPN подтвердился у 1/1', summary)
        metrics = exposition(self.cycle, 900)
        self.assertIn('vpn_checker_connections{status="ONLINE"} 1', metrics)
        self.assertIn('vpn_checker_subscription_fresh{subscription="first"} 1', metrics)
        self.assertNotIn('192.0.2.1', metrics)
        self.assertNotIn('Target', metrics)

    def test_telegram_commands_are_chat_and_sender_scoped(self):
        bot = Telegram('123:token', -123, {50}, 'my_checker')
        data = {'message': {'chat': {'id': -123, 'type': 'group'}, 'from': {'id': 51},
                            'text': '/check@my_checker'}}
        self.assertIsNone(bot.command(data))
        data['message']['from']['id'] = 50
        self.assertEqual(bot.command(data), ('/check', ''))
        data['message']['text'] = '/check@another_bot'
        self.assertIsNone(bot.command(data))
        data['message']['chat']['id'] = -456
        self.assertIsNone(bot.command(data))

    def test_status_command_and_limits(self):
        text = command_reply('/services', 'first/123456789abc', self.cycle, [], timezone.utc)
        self.assertIn('192.0.2.1', text)
        self.assertLessEqual(len(limit_message('🇩🇪' * 2000).encode('utf-16-le')), 8000)
