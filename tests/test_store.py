import unittest
from datetime import datetime, timedelta, timezone
from checker.store import Store, _message, _transition


class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_threshold_same_category_and_neutral_unknown(self):
        state, event = _transition({}, 'OFFLINE', self.now, 2)
        self.assertIsNone(event)
        state, event = _transition(state, 'UNKNOWN', self.now, 2)
        self.assertIsNone(event)
        state, event = _transition(state, 'DEGRADED', self.now, 2)
        self.assertIsNone(event)
        state, event = _transition(state, 'DEGRADED', self.now, 2)
        self.assertEqual((state['status'], event), ('DEGRADED', 'open'))
        state, event = _transition(state, 'UNKNOWN', self.now, 2)
        self.assertEqual((state['status'], event), ('DEGRADED', None))

    def test_switch_and_recovery(self):
        state, _ = _transition({}, 'ONLINE', self.now, 2)
        state, _ = _transition(state, 'OFFLINE', self.now + timedelta(seconds=1), 2)
        state, event = _transition(state, 'OFFLINE', self.now + timedelta(seconds=2), 2)
        self.assertEqual(event, 'open')
        state, event = _transition(state, 'HIGH LATENCY', self.now + timedelta(seconds=3), 2)
        self.assertEqual((state['status'], event), ('OFFLINE', None))
        state, event = _transition(state, 'HIGH LATENCY', self.now + timedelta(seconds=4), 2)
        self.assertEqual((state['status'], event), ('HIGH LATENCY', 'switch'))
        previous = state
        state, event = _transition(state, 'ONLINE', self.now + timedelta(seconds=10), 2)
        self.assertEqual((state['status'], event), (None, 'recovery'))
        self.assertEqual(state['last_success_at'], self.now + timedelta(seconds=10))
        message = _message('main', 'node', 'endpoint', event, 'ONLINE', self.now + timedelta(seconds=10), previous)
        self.assertIn('Duration: 8s', message)
        self.assertIn(self.now.isoformat(), message)

    def test_repeated_failure_and_recovery_only_once(self):
        state, event = _transition({}, 'OFFLINE', self.now, 1)
        self.assertEqual(event, 'open')
        state, event = _transition(state, 'OFFLINE', self.now, 1)
        self.assertIsNone(event)
        state, event = _transition(state, 'ONLINE', self.now, 1)
        self.assertEqual(event, 'recovery')
        state, event = _transition(state, 'ONLINE', self.now, 1)
        self.assertIsNone(event)

    def test_alert_does_not_include_connection_url(self):
        message = _message('https://secret.example/token', 'vless://secret@host',
                           'endpoint', 'open', 'OFFLINE', self.now, {})
        self.assertNotIn('secret', message)
        self.assertIn('[redacted]', message)

    def test_unknown_resets_pending_streak_without_recovery(self):
        state, _ = _transition({}, 'OFFLINE', self.now, 1)
        state, _ = _transition(state, 'DEGRADED', self.now, 2)
        state, event = _transition(state, 'UNKNOWN', self.now, 2)
        self.assertEqual((state['status'], state['consecutive'], event), ('OFFLINE', 0, None))
        state, event = _transition(state, 'DEGRADED', self.now, 2)
        self.assertEqual((state['status'], event), ('OFFLINE', None))

    def test_alert_includes_bounded_sanitized_diagnostics(self):
        result = {'server': 'example.org', 'country': 'NL', 'protocol': 'vless',
                  'security': 'reality', 'transport': 'tcp', 'latency_ms': 123.5,
                  'attempts': 2, 'health_checks': [{'status': 'FAILED'}, {'status': 'OK'}],
                  'services': [{'name': 'site', 'status': 'FAILED', 'http_status': 403,
                                'latency_ms': 35}] * 11, 'detail': 'vless://secret@host'}
        message = _message('main', 'node', 'endpoint', 'open', 'OFFLINE', self.now, {}, result)
        for expected in ('example.org', 'NL', 'reality', '123.5 ms', 'failures: 1',
                         'RESTRICTED', 'Additional services: 1', 'Detected:'):
            self.assertIn(expected, message)
        self.assertNotIn('secret', message)

    def test_refresh_headings(self):
        opened = {'opened_at': self.now, 'last_success_at': self.now}
        self.assertIn('Subscription refresh failed', _message('main', '', 'refresh', 'open', 'OFFLINE', self.now, {}))
        self.assertIn('Subscription refresh restored', _message('main', '', 'refresh', 'recovery', 'ONLINE', self.now, opened))


class ReportCursorTests(unittest.TestCase):
    def test_cursor_and_outbox_commit_or_roll_back_together(self):
        class Cursor:
            def __init__(self, value):
                self.value = value
            def fetchone(self):
                return (self.value,) if self.value is not None else None
        class Transaction:
            def __init__(self, conn):
                self.conn = conn
            def __enter__(self):
                self.before = (self.conn.slot, list(self.conn.messages))
            def __exit__(self, kind, value, tb):
                if kind:
                    self.conn.slot, self.conn.messages = self.before
        class Connection:
            closed = False
            slot = None
            fail = False
            def __init__(self):
                self.messages = []
            def transaction(self):
                return Transaction(self)
            def execute(self, query, args=()):
                if 'INSERT INTO vpn_checker_meta' in query:
                    new = args[0]
                    if self.slot is None or ('DO UPDATE' in query and self.slot < new):
                        self.slot = new
                        return Cursor(new)
                    return Cursor(None)
                if 'SELECT value FROM vpn_checker_meta' in query:
                    return Cursor(self.slot)
                if 'INSERT INTO vpn_checker_outbox' in query:
                    if self.fail:
                        raise RuntimeError('outbox unavailable')
                    self.messages.append(args[0])
                    return Cursor(None)
                raise AssertionError(query)
        store = Store('unused')
        conn = store._conn = Connection()
        self.assertEqual(store.report_cursor(100), 100)
        self.assertEqual(store.report_cursor(200), 100)
        conn.fail = True
        with self.assertRaises(RuntimeError):
            store.enqueue_report(200, 'report')
        self.assertEqual((conn.slot, conn.messages), (100, []))
        conn.fail = False
        self.assertTrue(store.enqueue_report(200, 'report'))
        self.assertFalse(store.enqueue_report(200, 'duplicate'))
        self.assertFalse(store.enqueue_report(150, 'older'))
        self.assertEqual((conn.slot, conn.messages), (200, ['report']))


if __name__ == '__main__':
    unittest.main()
