"""Optional local integration against a dedicated PostgreSQL database and Xray."""
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from checker.store import Store


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/feed':
            status, body = self.server.feed
            self.reply(status, body)
        elif self.path.startswith('/dns-query?'):
            self.reply(200, b'{"Status":0,"Answer":[{"type":1,"data":"127.0.0.1"}]}')
        elif self.path == '/ip':
            self.reply(200, b'{"ip":"192.0.2.42"}')
        elif self.path == '/status':
            self.reply(200, b'{"ready":true}')
        elif self.path == '/range' and self.headers.get('Range') == 'bytes=0-1023':
            self.reply(206, b'abc', content_range='bytes 0-2/3')
        else:
            self.reply(404, b'')

    def reply(self, status, body, content_range=None):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        if content_range:
            self.send_header('Content-Range', content_range)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class UntrustedFixtureHandler(FixtureHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # The client closes the socket when it rejects our certificate.
            pass


def fixture_tls(directory):
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    issued = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(issued - timedelta(days=1))
            .not_valid_after(issued + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
            ]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = directory / 'fixture.pem'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem_key = directory / 'fixture.key'
    pem_key.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem, pem_key)
    return pem, context


def stop_xray(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


@unittest.skipUnless(os.getenv('VPN_CHECKER_TEST_DSN') and os.getenv('XRAY_TEST_BINARY'),
                     'requires loopback vpn_checker_test database and XRAY_TEST_BINARY')
class LocalStackTests(unittest.TestCase):
    def test_https_path_incidents_cache_and_history(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        conn = conninfo_to_dict(os.environ['VPN_CHECKER_TEST_DSN'])
        if conn.get('host') != '127.0.0.1' or conn.get('dbname') != 'vpn_checker_test':
            self.fail('An isolated loopback database named vpn_checker_test is required.')
        schema = 'checker_test_' + uuid.uuid4().hex
        with psycopg.connect(make_conninfo(**conn), autocommit=True) as db:
            db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
            self.addCleanup(self.drop_schema, conn, schema)
        options = '-csearch_path=' + schema
        dsn = make_conninfo(**dict(conn, options=options))

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            pem, tls = fixture_tls(directory)
            untrusted_dir = directory / 'untrusted'
            untrusted_dir.mkdir()
            _, untrusted_tls = fixture_tls(untrusted_dir)
            with (ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler) as https,
                  ThreadingHTTPServer(('127.0.0.1', 0), UntrustedFixtureHandler) as untrusted):
                https.socket = tls.wrap_socket(https.socket, server_side=True)
                untrusted.socket = untrusted_tls.wrap_socket(untrusted.socket, server_side=True)
                Thread(target=https.serve_forever, daemon=True).start()
                Thread(target=untrusted.serve_forever, daemon=True).start()
                try:
                    self.exercise(directory, pem, https, untrusted.server_port, conn, options, Store(dsn))
                finally:
                    https.shutdown()
                    untrusted.shutdown()

    @staticmethod
    def drop_schema(conn, schema):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        with psycopg.connect(make_conninfo(**conn), autocommit=True) as db:
            db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))

    def exercise_http_scheduler(self, directory, env, conn, client_id):
        """Drive the production scheduler over loopback in an independent DB schema."""
        from http.client import HTTPConnection
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo

        schema = 'checker_http_' + uuid.uuid4().hex
        with psycopg.connect(make_conninfo(**conn), autocommit=True) as db:
            db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
        self.addCleanup(self.drop_schema, conn, schema)
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        run_env = dict(env, PGOPTIONS='-csearch_path=' + schema, CHECK_STATE_DIR=str(directory / 'http-cache'),
                       TELEGRAM_BOT_TOKEN='', TELEGRAM_CHAT_ID='', METRICS_ADDRESS='127.0.0.1',
                       METRICS_PORT=str(port), CHECK_INTERVAL_SECONDS='10800')

        def request(path='/api/status', body=None):
            http = HTTPConnection('127.0.0.1', port, timeout=3)
            try:
                if body is None:
                    http.request('GET', path)
                else:
                    http.request('POST', path, json.dumps(body),
                                 {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'})
                response = http.getresponse()
                content = response.read()
                self.assertEqual(response.status, 200, content)
                self.assertNotIn(client_id.encode(), content)
                self.assertNotIn(b'/feed', content)
                return json.loads(content)
            finally:
                http.close()

        def wait_until(predicate):
            deadline = time.monotonic() + 30
            status = None
            while time.monotonic() < deadline:
                self.assertIsNone(process.poll(), 'Checker exited before completing HTTP exercise')
                try:
                    status = request()
                except ConnectionRefusedError:
                    pass
                else:
                    if status['cycle'] and not status['control']['busy'] and predicate(status):
                        return status
                time.sleep(0.1)
            self.fail(f'Timed out waiting for scheduler, last scan: {(status or {}).get("scan")}')

        for attempt in range(2):
            process = subprocess.Popen([sys.executable, '-m', 'checker'], env=run_env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                status = wait_until(lambda data: True)
                if attempt:
                    self.assertEqual(status['interval_seconds'], 3600)
                    self.assertEqual(status['cycle']['results'], completed['cycle']['results'])
                    for field in ('started_at', 'finished_at', 'next_at'):
                        self.assertEqual(datetime.fromisoformat(status['cycle'][field]),
                                         datetime.fromisoformat(completed['cycle'][field]))
                    self.assertEqual(len(status['history']), 2)
                    continue
                self.assertEqual(status['interval_seconds'], 10800)
                self.assertEqual(len(status['history']), 1)
                row, = status['cycle']['results']
                target = 'qa/' + row['key']
                self.assertTrue(request('/api/check', {'target': target})['queued'])
                sample = wait_until(lambda data: data['control']['last'] is not None)
                last = sample['control']['last']
                self.assertEqual(last['target'], target)
                self.assertEqual(last['row']['key'], row['key'])
                self.assertEqual(last['row']['status'], 'ONLINE')
                self.assertEqual(sample['cycle'], status['cycle'])
                self.assertEqual(sample['history'], status['history'])
                self.assertTrue(request('/api/check', {'target': None})['queued'])
                completed = wait_until(lambda data: len(data['history']) == 2)
                self.assertNotEqual(completed['cycle']['finished_at'], status['cycle']['finished_at'])
                self.assertIsNone(completed['control']['last'])
                self.assertEqual(request('/api/control', {'action': 'interval', 'seconds': 3600})['interval'], 3600)
                wait_until(lambda data: data['interval_seconds'] == 3600)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            self.assertEqual(process.returncode, 0)

    def exercise(self, directory, pem, https, untrusted_port, conn, options, store):
        from psycopg.errors import NotNullViolation

        binary = os.environ['XRAY_TEST_BINARY']
        settings = directory / 'config'
        settings.mkdir()
        https_port = https.server_address[1]
        base = f'https://127.0.0.1:{https_port}'
        domain = f'https://localhost:{https_port}'
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            vpn_port = reserve.getsockname()[1]
        client_id = str(uuid.uuid4())
        config = directory / 'fixture-xray.json'
        config.write_text(json.dumps({
            'inbounds': [{'listen': '127.0.0.1', 'port': vpn_port, 'protocol': 'vless',
                          'settings': {'clients': [{'id': client_id}], 'decryption': 'none'}}],
            'dns': {'hosts': {'localhost': '127.0.0.1'}},
            'outbounds': [{'protocol': 'freedom', 'settings': {
                'targetStrategy': 'ForceIPv4',
                'finalRules': [
                    {'action': 'allow', 'network': 'tcp', 'port': f'{https_port},{untrusted_port}', 'ip': ['127.0.0.1/32']},
                    {'action': 'block'},
                ],
            }}],
        }))
        feed = f'vless://{client_id}@127.0.0.1:{vpn_port}#DE%20Local'.encode()
        https.feed = (200, feed)
        (settings / 'subscriptions.json').write_text(json.dumps([
            {'id': 'qa', 'url': base + '/feed', 'allow_empty': True},
        ]))
        (settings / 'services.json').write_text(json.dumps({
            'ip_urls': [base + '/ip', domain + '/ip'],
            'doh_url': base + '/dns-query',
            'timeout_seconds': 1,
            'retries': 1,
            'services': [
                {'name': 'JSON', 'url': domain + '/status', 'kind': 'json',
                 'json_path': 'ready', 'json_equals': True, 'required': True},
                {'name': 'Media', 'url': base + '/range', 'kind': 'media', 'required': True},
                {'name': 'Untrusted TLS', 'url': f'https://127.0.0.1:{untrusted_port}/status'},
            ],
        }))
        env = dict(os.environ, XRAY_BINARY=binary, CHECK_CONFIG_DIR=str(settings),
                   CHECK_STATE_DIR=str(directory / 'cache'), CURL_CA_BUNDLE=str(pem), NO_PROXY='*',
                   no_proxy='*', POSTGRES_HOST=conn['host'], POSTGRES_PORT=conn.get('port', '5432'),
                   POSTGRES_USER=conn['user'], POSTGRES_DB=conn['dbname'], POSTGRES_PASSWORD=conn['password'],
                   PGOPTIONS=options, TELEGRAM_BOT_TOKEN='123:fixture', TELEGRAM_CHAT_ID='123',
                   TELEGRAM_REPORTS='false', INCIDENT_AFTER_CYCLES='1')

        def start():
            p = subprocess.Popen([binary, 'run', '-config', str(config)], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            self.addCleanup(stop_xray, p)
            for attempt in range(50):
                try:
                    socket.create_connection(('127.0.0.1', vpn_port), timeout=0.1).close()
                    return p
                except OSError:
                    time.sleep(0.05)
            self.fail('Xray fixture did not start.')

        def cycle():
            process = subprocess.run([sys.executable, '-m', 'checker', '--once'],
                                     capture_output=True, timeout=30, env=env)
            self.assertEqual(process.returncode, 0, process.stderr.decode(errors='replace'))
            with store.leader():
                return store.latest(), store.open_incidents()

        xray = start()
        self.exercise_http_scheduler(directory, env, conn, client_id)
        healthy, incidents = cycle()
        self.assertEqual(healthy['subscriptions'], {'qa': True}, healthy)
        row, = healthy['results']
        self.assertEqual((row['status'], row['exit_ip']), ('ONLINE', '192.0.2.42'), row)
        self.assertEqual([(service['status'], service['dns']) for service in row['services']],
                         [('OK', 'OK'), ('OK', 'IP LITERAL'), ('FAILED', 'IP LITERAL')])
        healthy_service, _, untrusted_service = row['services']
        self.assertEqual(healthy_service['connection'], {
            'proxy': 'CONNECTED', 'target': 'CONFIRMED', 'tls': 'VALID',
            'http': 'OBSERVED', 'outcome': 'HTTP RESPONSE',
        })
        self.assertEqual(untrusted_service['connection'], {
            'proxy': 'CONNECTED', 'target': 'PEER REACHED', 'tls': 'VERIFICATION FAILED',
            'http': 'NOT OBSERVED', 'outcome': 'TLS VERIFICATION FAILED',
        })
        self.assertEqual(incidents, [])

        stop_xray(xray)
        with patch.dict(os.environ, {'CURL_CA_BUNDLE': str(pem), 'NO_PROXY': '*'}):
            direct = subprocess.run([shutil.which('curl'), '-q', '--noproxy', '*', '--silent', '--fail', base + '/ip'],
                                    capture_output=True, timeout=5, check=True)
        self.assertEqual(json.loads(direct.stdout)['ip'], '192.0.2.42')
        offline, incidents = cycle()
        self.assertEqual(offline['results'][0]['status'], 'OFFLINE')
        self.assertEqual(offline['results'][0]['services'][0]['connection']['target'], 'UNCONFIRMED')
        self.assertEqual([x['status'] for x in incidents], ['OFFLINE'])
        cycle()  # A repeated outage must not enqueue another notification.

        xray = start()
        https.feed = (503, b'')
        cached, incidents = cycle()
        self.assertEqual(cached['subscriptions'], {'qa': False})
        self.assertEqual(cached['results'][0]['status'], 'ONLINE')
        self.assertFalse(cached['results'][0]['fresh'])
        self.assertEqual([x['kind'] for x in incidents], ['refresh'])

        https.feed = (200, b'')
        empty, incidents = cycle()
        self.assertEqual(empty['subscriptions'], {'qa': True})
        self.assertEqual(empty['results'], [])
        self.assertEqual(incidents, [])
        with store.leader():
            with self.assertRaises(RuntimeError), Store(store.dsn).leader():
                pass
            alerts = store.pending_alerts()
            self.assertEqual(len(alerts), 5, alerts)
            for (alert_id, message), expected in zip(alerts, (
                'Endpoint OFFLINE', 'Subscription refresh failed', 'Endpoint recovered',
                "Subscription refresh restored", "Изменения подключений: 1",
            )):
                self.assertIn(expected, message)
                self.assertNotIn(client_id, message)
                store.mark_sent(alert_id)
            store.advance_offset(15, 'Telegram QA reply')
            store.advance_offset(15, 'ignored duplicate')
            self.assertEqual(store.get_offset(), 15)
            alert_id, message = store.pending_alerts()[0]
            self.assertEqual(message, 'Telegram QA reply')
            store.mark_failed(alert_id, 0)
            self.assertEqual(len(store.pending_alerts()), 1)
            store.mark_sent(alert_id)
            self.assertEqual(store.pending_alerts(), [])
            count = store._connection().execute('SELECT count(*) FROM vpn_checker_cycles').fetchone()[0]
            self.assertEqual(count, 5)
            self.assertEqual(store.report_cursor(0), 0)
            self.assertTrue(store.enqueue_report(900, 'First scheduled summary'))
        with Store(store.dsn).leader() as restored:
            self.assertEqual(restored.report_cursor(1800), 900)
            self.assertFalse(restored.enqueue_report(900, 'Duplicate scheduled summary'))
            with self.assertRaises(NotNullViolation):
                restored.enqueue_report(1800, None)
            self.assertEqual(restored.report_cursor(1800), 900)
            self.assertTrue(restored.enqueue_report(1800, 'Second scheduled summary'))
            self.assertEqual([body for _, body in restored.pending_alerts()],
                             ['First scheduled summary', 'Second scheduled summary'])
        stop_xray(xray)
        with Store(store.dsn, timezone_name='UTC').leader() as restored:
            restored.initialize()
            history = restored.history()
            self.assertEqual(len(history), 5)
            self.assertEqual(history[-1]['total'], 0)
            self.assertEqual(history[2]['failures'], 1)
            tomorrow = datetime.now(timezone.utc) + timedelta(days=1)
            restored.daily_report(tomorrow, True)
            restored.daily_report(tomorrow, True)
            self.assertEqual(sum('Итоги за' in msg for _, msg in restored.pending_alerts()), 1)
            # Archive old samples, keeping recent rows and their exact counts.
            now = tomorrow + timedelta(days=5)
            db = restored._connection()
            db.execute('''INSERT INTO vpn_checker_samples
                SELECT i, %s::timestamptz, 2,1,100,2 FROM generate_series(1000,1239) i''', (now,))
            restored._sample(db, 1240, now, [])
            history = restored.history()
            self.assertEqual(sum(p['total'] for p in history), 484)
            self.assertTrue(history[0]['daily'])
            self.assertEqual(history[-2]['latency'], 50)
            self.assertEqual(sum(not p['daily'] for p in history), 240)
            before = len(restored.pending_alerts())
            rows = [dict(subscription='qa', key=str(i), name=f'Endpoint {i}', status='OFFLINE')
                    for i in range(3)]
            restored.record_cycle(now, now, now, {'qa': True}, rows, None, fresh=True)
            messages = [message for _, message in restored.pending_alerts()[before:]]
            self.assertEqual(len(messages), 2)
            self.assertIn('Изменения состояния за цикл: 3', messages[0])
            self.assertIn('Изменения подключений: 3', messages[1])
