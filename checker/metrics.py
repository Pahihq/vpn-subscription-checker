import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .telegram import STATUSES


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
        def do_GET(self):
            cycle = state.get('cycle')
            if self.path == '/healthz':
                age = time.time() - (cycle['finished_at'].timestamp() if cycle else state['started_at'])
                healthy = age <= 2 * interval
                status, content_type = (200 if healthy else 503), 'text/plain; charset=utf-8'
                body = b'ok\n' if healthy else b'cycle overdue\n'
            elif self.path == '/metrics':
                status, content_type = 200, 'text/plain; version=0.0.4; charset=utf-8'
                body = exposition(cycle, interval).encode()
            else:
                self.send_error(404)
                return
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    return ThreadingHTTPServer((address, port), Handler)
