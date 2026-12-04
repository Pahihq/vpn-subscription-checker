"""PostgreSQL state for the single-writer monitor.

All methods must be called on the scheduler thread inside ``leader()``. The
session advisory lock and all writes share one connection, so a lost database
session cannot leave an old leader able to write. ``open_incidents`` returns
subscription, key, kind, status, opened_at, last_success_at and name.
"""
from contextlib import contextmanager
from datetime import timedelta, timezone
import json
import ipaddress
import math
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_BAD = frozenset({'OFFLINE', 'DEGRADED', 'HIGH LATENCY', 'CONFIG ERROR'})
_LOCK = 0x56504E5343484B  # Application-specific signed bigint advisory lock.


def _label(value):
    """Use only short conservative labels in alerts; never include config data."""
    value = str(value or '')
    if not re.fullmatch(r'[\w .()\[\]·\-\U0001f1e6-\U0001f1ff]{1,100}', value):
        return '[redacted]'
    return value


def _transition(state, status, now, threshold):
    """Return updated state and event (open/switch/recovery/None)."""
    state = dict(state or {})
    current = state.get('status')
    if status == 'UNKNOWN' or status not in _BAD | {'ONLINE'}:
        state.update(candidate=None, consecutive=0)
        return state, None
    if status == 'ONLINE':
        event = 'recovery' if current else None
        state.update(status=None, opened_at=None, candidate=None, consecutive=0,
                     last_success_at=now)
        return state, event
    if current == status:
        state.update(candidate=None, consecutive=0)
        return state, None
    count = state.get('consecutive', 0) + 1 if state.get('candidate') == status else 1
    state.update(candidate=status, consecutive=count)
    if count < threshold:
        return state, None
    event = 'switch' if current else 'open'
    state.update(status=status, opened_at=state.get('opened_at') or now, candidate=None, consecutive=0)
    return state, event


def _time(value, tz):
    if value is None:
        return 'unknown'
    return value.replace(tzinfo=value.tzinfo or timezone.utc).astimezone(tz).isoformat(timespec='seconds')


def _duration(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0 <= value <= 86400000:
        return f'{value:g} ms'
    return 'unknown'


def _message(subscription, name, kind, event, status, now, previous, result=None, tz=timezone.utc):
    last = previous.get('last_success_at')
    if kind == 'refresh':
        heading = 'Subscription refresh restored' if event == 'recovery' else 'Subscription refresh failed'
    else:
        icon = {'OFFLINE': '🔴', 'CONFIG ERROR': '🔴', 'DEGRADED': '🟡', 'HIGH LATENCY': '🟡'}
        heading = '🟢 Endpoint recovered' if event == 'recovery' else f'{icon[status]} Endpoint {status}'
    lines = [f'{heading} · {_label(subscription)}']
    if kind == 'endpoint':
        result = result or {}
        server = result.get('server')
        try:
            server = str(ipaddress.ip_address(server))
        except ValueError:
            server = _label(server)
        lines += [f'Name: {_label(name)} · server: {server} · country: {_label(result.get("country"))}',
                  'Protocol: {} · security: {} · transport: {}'.format(
                      _label(result.get('protocol')), _label(result.get('security')), _label(result.get('transport'))),
                  f'Latency: {_duration(result.get("latency_ms"))}']
        checks = result.get('health_checks')
        checks = checks if isinstance(checks, list) else []
        attempts = result.get('attempts')
        attempts = attempts if isinstance(attempts, int) and not isinstance(attempts, bool) and 0 <= attempts <= 10000 else 0
        failures = sum(1 for item in checks if isinstance(item, dict) and item.get('status') not in ('OK', 'RESTRICTED'))
        lines.append(f'Attempts: {attempts} · failures: {failures if checks else "unknown"}')
        services = result.get('services')
        if isinstance(services, list):
            available = sum(isinstance(service, dict) and service.get('status') == 'OK' for service in services)
            lines.append(f'Service checks passed: {available}/{len(services)}')
            for service in services[:10]:
                if not isinstance(service, dict):
                    continue
                service_status = 'RESTRICTED' if service.get('http_status') in (403, 429) else service.get('status', 'UNKNOWN')
                if service_status not in ('OK', 'RESTRICTED', 'FAILED', 'INVALID RESPONSE', 'NOT CHECKED', 'UNKNOWN'):
                    service_status = 'UNKNOWN'
                lines.append(f'Service {_label(service.get("name"))}: {service_status}, {_duration(service.get("latency_ms"))}')
            if len(services) > 10:
                lines.append(f'Additional services: {len(services) - 10}')
    lines.append(f'Last successful check: {_time(last, tz)}')
    if event == 'recovery':
        opened = previous.get('opened_at')
        duration = max(0, int((now - opened).total_seconds())) if opened else 0
        lines.extend([f'Detected: {_time(opened, tz)}', f'Recovered: {_time(now, tz)}', f'Duration: {duration}s'])
    else:
        lines.append(f'Detected: {_time(now, tz)}')
    return '\n'.join(lines)


class Store:
    def __init__(self, dsn, timezone_name='Europe/Moscow'):
        self.dsn = dsn
        self._conn = None
        try:
            self._tz = ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError:
            self._tz = timezone.utc

    @contextmanager
    def leader(self):
        if self._conn is not None:
            raise RuntimeError('Store already has a leader session')
        import psycopg
        conn = psycopg.connect(self.dsn, autocommit=True)
        try:
            if not conn.execute('SELECT pg_try_advisory_lock(%s)', (_LOCK,)).fetchone()[0]:
                raise RuntimeError('Another monitor holds the advisory lock')
            self._conn = conn
            yield self
        finally:
            self._conn = None
            conn.close()

    def _connection(self):
        if self._conn is None or self._conn.closed:
            raise RuntimeError('An active leader session is required')
        return self._conn

    def initialize(self):
        conn = self._connection()
        with conn.transaction():
            conn.execute('''CREATE TABLE IF NOT EXISTS vpn_checker_cycles (
                id BIGSERIAL PRIMARY KEY, started_at TIMESTAMPTZ NOT NULL,
                finished_at TIMESTAMPTZ NOT NULL, next_at TIMESTAMPTZ NOT NULL,
                subscriptions JSONB NOT NULL, results JSONB NOT NULL)''')
            conn.execute('''CREATE TABLE IF NOT EXISTS vpn_checker_states (
                subscription TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL,
                name TEXT NOT NULL, status TEXT, opened_at TIMESTAMPTZ,
                last_success_at TIMESTAMPTZ, candidate TEXT, consecutive INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (subscription, key, kind))''')
            conn.execute('''CREATE TABLE IF NOT EXISTS vpn_checker_outbox (
                id BIGSERIAL PRIMARY KEY, body TEXT NOT NULL,
                next_attempt TIMESTAMPTZ NOT NULL DEFAULT now(), sent_at TIMESTAMPTZ)''')
            conn.execute('''CREATE TABLE IF NOT EXISTS vpn_checker_meta (
                key TEXT PRIMARY KEY, value BIGINT NOT NULL)''')
            conn.execute('''CREATE INDEX IF NOT EXISTS vpn_checker_cycles_finished_idx
                ON vpn_checker_cycles (finished_at)''')
            conn.execute('''CREATE INDEX IF NOT EXISTS vpn_checker_outbox_pending_idx
                ON vpn_checker_outbox (next_attempt) WHERE sent_at IS NULL''')

    @staticmethod
    def _enqueue(conn, message):
        conn.execute('INSERT INTO vpn_checker_outbox (body) VALUES (%s)', (message,))

    def _apply(self, conn, subscription, key, kind, name, status, now, threshold, notify, result=None):
        row = conn.execute('''SELECT status, opened_at, last_success_at, candidate, consecutive
            FROM vpn_checker_states WHERE subscription=%s AND key=%s AND kind=%s''',
                           (subscription, key, kind)).fetchone()
        old = dict(zip(('status', 'opened_at', 'last_success_at', 'candidate', 'consecutive'), row)) if row else {}
        new, event = _transition(old, status, now, threshold)
        conn.execute('''INSERT INTO vpn_checker_states
            (subscription, key, kind, name, status, opened_at, last_success_at, candidate, consecutive)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (subscription,key,kind) DO UPDATE SET name=excluded.name,
            status=excluded.status, opened_at=excluded.opened_at,
            last_success_at=excluded.last_success_at, candidate=excluded.candidate,
            consecutive=excluded.consecutive''',
            (subscription, key, kind, name, new.get('status'), new.get('opened_at'),
             new.get('last_success_at'), new.get('candidate'), new.get('consecutive', 0)))
        if event and notify:
            self._enqueue(conn, _message(subscription, name, kind, event, status, now, old, result, self._tz))

    def record_cycle(self, started_at, finished_at, next_at, subscriptions, results,
                     report, incidents_after=1, notify=True, retention_days=30, fresh=False):
        if incidents_after < 1:
            raise ValueError('incidents_after must be positive')
        if retention_days is not None and retention_days < 0:
            raise ValueError('retention_days must be nonnegative or None')
        conn = self._connection()
        with conn.transaction():
            conn.execute('''INSERT INTO vpn_checker_cycles
                (started_at,finished_at,next_at,subscriptions,results)
                VALUES (%s,%s,%s,%s::jsonb,%s::jsonb)''',
                (started_at, finished_at, next_at, json.dumps(subscriptions), json.dumps(results)))
            for sub, success in subscriptions.items():
                self._apply(conn, sub, '', 'refresh', '', 'ONLINE' if success else 'OFFLINE',
                            finished_at, 1, notify)
            seen = {}
            for result in results:
                sub, key = result['subscription'], result['key']
                seen.setdefault(sub, []).append(key)
                self._apply(conn, sub, key, 'endpoint', result.get('name') or key,
                            result['status'].upper(), finished_at, incidents_after, notify, result)
            # The subscription mapping represents the complete current config.
            conn.execute('DELETE FROM vpn_checker_states WHERE NOT (subscription = ANY(%s::text[]))',
                         (list(subscriptions),))
            if fresh:
                for sub, success in subscriptions.items():
                    if success:
                        conn.execute('''DELETE FROM vpn_checker_states WHERE subscription=%s
                            AND kind='endpoint' AND NOT (key = ANY(%s::text[]))''',
                            (sub, seen.get(sub, [])))
            if report and notify:
                self._enqueue(conn, report)
            if retention_days:
                conn.execute('DELETE FROM vpn_checker_cycles WHERE finished_at < %s',
                             (finished_at - timedelta(days=retention_days),))
                conn.execute('DELETE FROM vpn_checker_outbox WHERE sent_at IS NOT NULL AND sent_at < %s',
                             (finished_at - timedelta(days=retention_days),))

    def latest(self):
        row = self._connection().execute('''SELECT started_at,finished_at,next_at,subscriptions,results
            FROM vpn_checker_cycles ORDER BY id DESC LIMIT 1''').fetchone()
        return dict(zip(('started_at', 'finished_at', 'next_at', 'subscriptions', 'results'), row)) if row else None

    def open_incidents(self):
        rows = self._connection().execute('''SELECT subscription,key,kind,status,opened_at,last_success_at,name
            FROM vpn_checker_states WHERE status IS NOT NULL ORDER BY subscription,kind,key''').fetchall()
        keys = ('subscription', 'key', 'kind', 'status', 'opened_at', 'last_success_at', 'name')
        return [dict(zip(keys, row)) for row in rows]

    def pending_alerts(self, limit=20):
        return self._connection().execute('''SELECT id,body FROM vpn_checker_outbox
            WHERE sent_at IS NULL AND next_attempt <= now() ORDER BY id LIMIT %s''', (limit,)).fetchall()

    def mark_sent(self, alert_id):
        self._connection().execute('UPDATE vpn_checker_outbox SET sent_at=now() WHERE id=%s AND sent_at IS NULL', (alert_id,))

    def mark_failed(self, alert_id, delay_seconds):
        if delay_seconds < 0:
            raise ValueError('delay_seconds must be nonnegative')
        self._connection().execute('''UPDATE vpn_checker_outbox SET next_attempt=now() + (%s * interval '1 second')
            WHERE id=%s AND sent_at IS NULL''', (delay_seconds, alert_id))

    def report_cursor(self, initial_slot):
        """Initialize once, without enqueuing past slots; preserve it on restart."""
        conn = self._connection()
        with conn.transaction():
            conn.execute("""INSERT INTO vpn_checker_meta (key,value) VALUES ('report_slot',%s)
                ON CONFLICT (key) DO NOTHING""", (initial_slot,))
            return conn.execute("SELECT value FROM vpn_checker_meta WHERE key='report_slot'").fetchone()[0]

    def enqueue_report(self, slot, message):
        """Advance the cursor and enqueue together, at most once for each slot."""
        conn = self._connection()
        with conn.transaction():
            row = conn.execute("""INSERT INTO vpn_checker_meta (key,value) VALUES ('report_slot',%s)
                ON CONFLICT (key) DO UPDATE SET value=excluded.value
                WHERE vpn_checker_meta.value < excluded.value RETURNING value""", (slot,)).fetchone()
            if row:
                self._enqueue(conn, message)
            return bool(row)

    def get_offset(self):
        row = self._connection().execute("SELECT value FROM vpn_checker_meta WHERE key='telegram_offset'").fetchone()
        return row[0] if row else 0

    def advance_offset(self, next_offset, reply):
        conn = self._connection()
        with conn.transaction():
            row = conn.execute('''INSERT INTO vpn_checker_meta (key,value) VALUES ('telegram_offset',%s)
                ON CONFLICT (key) DO UPDATE SET value=excluded.value
                WHERE vpn_checker_meta.value < excluded.value RETURNING value''', (next_offset,)).fetchone()
            if row and reply:
                self._enqueue(conn, reply)
