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
