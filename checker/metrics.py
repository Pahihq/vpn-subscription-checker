import gzip
import json
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .telegram import STATUSES

WEB = Path(__file__).with_name('web')


def web_snapshot(state, interval):
    """Expose diagnostic fields only, never configuration or subscription URLs."""
    cycle = state.get('cycle')
    result_fields = ('key', 'name', 'server', 'protocol', 'transport', 'security', 'country',
                     'subscription', 'status', 'latency_ms', 'exit_ip', 'attempts', 'detail', 'fresh')
    check_fields = ('name', 'kind', 'status', 'required', 'latency_ms', 'http_status', 'dns')
    timing_fields = ('socks_ms', 'tls_ms', 'http_ms', 'total_ms')
    connection_fields = ('proxy', 'target', 'tls', 'http', 'outcome')

    def check(value):
        return {**{key: value.get(key) for key in check_fields},
                'timings': {key: value.get('timings', {}).get(key) for key in timing_fields},
                'connection': {key: value.get('connection', {}).get(key) for key in connection_fields}}

    return {
        'interval_seconds': interval,
        'scan': {key: value.isoformat() if hasattr(value, 'isoformat') else value
                 for key, value in state.get('scan', {}).items() if key in ('running', 'started_at', 'next_at')},
        'cycle': None if cycle is None else {
            **{key: cycle[key].isoformat() for key in ('started_at', 'finished_at', 'next_at')},
            'subscriptions': cycle['subscriptions'],
            'results': [{**{key: row.get(key) for key in result_fields},
                         'services': [check(value) for value in row.get('services', [])],
                         'health_checks': [check(value) for value in row.get('health_checks', [])]}
                        for row in cycle['results']],
        },
    }


def _sample(name, value, **labels):
    def escape(text):
        return str(text).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')

    attributes = ','.join(f'{key}="{escape(label)}"' for key, label in labels.items())
    return name + ('{' + attributes + '}' if attributes else '') + f' {value}'


def exposition(cycle, interval):
    counts = Counter(row['status'] for row in cycle['results']) if cycle else Counter()
    lines = [
        _sample('vpn_checker_interval_seconds', interval),
        _sample('vpn_checker_last_cycle_timestamp_seconds', cycle['finished_at'].timestamp() if cycle else 0),
    ]
    lines.extend(_sample('vpn_checker_connections', counts[status], status=status) for status in STATUSES)
    if cycle:
        lines.append(_sample('vpn_checker_cycle_duration_seconds',
                             (cycle['finished_at'] - cycle['started_at']).total_seconds()))
        for subscription, fresh in cycle['subscriptions'].items():
            lines.append(_sample('vpn_checker_subscription_fresh', int(fresh), subscription=subscription))
        for row in cycle['results']:
            labels = {'subscription': row['subscription'], 'endpoint': row['key'][:12],
                      'country': row['country'] or 'unknown'}
            lines.append(_sample('vpn_checker_endpoint_status', 1, **labels, status=row['status']))
            if row['latency_ms'] is not None:
                lines.append(_sample('vpn_checker_endpoint_latency_seconds', row['latency_ms'] / 1000, **labels))
            for service in row['services']:
                lines.append(_sample('vpn_checker_service_status', 1, **labels, service=service['name'],
                                     kind=service['kind'], status=service['status']))
    return '\n'.join(lines) + '\n'


def http_metrics(address, port, state, interval):
    class Handler(BaseHTTPRequestHandler):
        def local_host(self):
            try:
                host = urlsplit('http://' + self.headers.get('Host', '')).hostname
            except ValueError:
                return False
            return host in ('localhost', '127.0.0.1', '::1')

        def respond(self, status, content_type, body):
            self.send_response(status)
            if len(body) >= 4096 and 'gzip' in self.headers.get('Accept-Encoding', '').lower().replace(' ', '').split(','):
                body = gzip.compress(body, compresslevel=1)
                self.send_header('Content-Encoding', 'gzip')
            self.send_header('Vary', 'Accept-Encoding')
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != '/api/notifications':
                self.send_error(404)
                return
            origin = self.headers.get('Origin')
            if (not self.local_host() or self.headers.get('X-VPN-Monitor') != '1'
                    or (origin is not None and origin != 'http://' + self.headers.get('Host', ''))
                    or self.headers.get('Sec-Fetch-Site') == 'cross-site'):
                self.send_error(403)
                return
            if self.headers.get_content_type() != 'application/json':
                self.send_error(415)
                return
            notifications = state.get('notifications')
            if notifications is None:
                self.send_error(503)
                return
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 1024 or self.headers.get('Transfer-Encoding'):
                    raise ValueError('Недопустимый размер запроса')
                self.connection.settimeout(5)
                value = json.loads(self.rfile.read(size))
                result = notifications.update(value)
            except (ValueError, RecursionError):
                self.respond(400, 'application/json; charset=utf-8', b'{"error":"Invalid notification settings"}')
                return
            except OSError:
                self.respond(503, 'application/json; charset=utf-8', b'{"error":"Unable to save notification settings"}')
                return
            self.respond(200, 'application/json; charset=utf-8', json.dumps(result).encode())

        def do_GET(self):
            cycle = state.get('cycle')
            path = urlsplit(self.path).path
            if path in ('/', '/app.css', '/app.js', '/favicon.svg', '/api/status', '/api/notifications'):
                # The UI is local-only; reject DNS rebinding through an unrelated Host.
                if not self.local_host():
                    self.send_error(403)
                    return
                if path == '/api/notifications':
                    notifications = state.get('notifications')
                    if notifications is None:
                        self.send_error(503)
                        return
                    content_type = 'application/json; charset=utf-8'
                    body = json.dumps(notifications.snapshot()).encode()
                elif path == '/api/status':
                    content_type = 'application/json; charset=utf-8'
                    body = json.dumps(web_snapshot(state, interval), ensure_ascii=False, separators=(',', ':')).encode()
                else:
                    filename, content_type = {
                        '/': ('index.html', 'text/html; charset=utf-8'),
                        '/app.css': ('app.css', 'text/css; charset=utf-8'),
                        '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
                        '/favicon.svg': ('favicon.svg', 'image/svg+xml'),
                    }[path]
                    body = (WEB / filename).read_bytes()
                status = 200
            elif path == '/healthz':
                age = time.time() - (cycle['finished_at'].timestamp() if cycle else state['started_at'])
                healthy = age <= 2 * interval
                status, content_type = (200 if healthy else 503), 'text/plain; charset=utf-8'
                body = b'ok\n' if healthy else b'cycle overdue\n'
            elif path == '/metrics':
                status, content_type = 200, 'text/plain; version=0.0.4; charset=utf-8'
                body = exposition(cycle, interval).encode()
            else:
                self.send_error(404)
                return
            self.respond(status, content_type, body)

        def log_message(self, format, *args):
            return

    return ThreadingHTTPServer((address, port), Handler)
