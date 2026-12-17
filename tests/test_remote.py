"""Optional loopback integration test for the remote Caddy reverse proxy.

Run with CADDY_TEST_BINARY=/path/to/caddy python -m unittest tests.test_remote
"""
import base64
import os
import ssl
import socket
import subprocess
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class Backend(BaseHTTPRequestHandler):
    def valid(self):
        if self.headers.get('Authorization') or self.headers.get('Host') != 'localhost':
            return False
        if self.command == 'POST' and self.headers.get('Origin') != 'http://localhost':
            return False
        return True

    def do_GET(self):
        status = 200 if self.valid() else 400
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b'backend')

    def do_POST(self):
        self.send_response(200 if self.valid() else 400)
        self.end_headers()
        self.wfile.write(self.rfile.read(int(self.headers.get('Content-Length', 0))))

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@unittest.skipUnless(os.environ.get('CADDY_TEST_BINARY'), 'set CADDY_TEST_BINARY to run Caddy integration test')
class RemoteCaddyTest(unittest.TestCase):
    def test_auth_origin_proxy_and_private_paths(self):
        caddy = os.environ['CADDY_TEST_BINARY']
        with tempfile.TemporaryDirectory(prefix='vpn-caddy-test-') as tmp:
            backend = ThreadingHTTPServer(('127.0.0.1', 0), Backend)
            Thread(target=backend.serve_forever, daemon=True).start()
            port = free_port()
            cert = Path(tmp, 'cert.pem')
            key = Path(tmp, 'key.pem')
            subprocess.check_call([
                'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', str(key), '-out', str(cert), '-days', '1',
                '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            password = 'local-test-password'
            hashed = subprocess.check_output([caddy, 'hash-password', '--plaintext', password], text=True).strip()
            production = Path(__file__).resolve().parents[1] / 'deploy' / 'Caddyfile'
            caddyfile = production.read_text()
            caddyfile = caddyfile.replace('{$REMOTE_DOMAIN} {',
                f'https://127.0.0.1:{port} {{\n\tbind 127.0.0.1\n\ttls {cert} {key}', 1)
            caddyfile = caddyfile.replace('checker:9808', f'127.0.0.1:{backend.server_port}')
            caddyfile = '{\n admin off\n auto_https disable_redirects\n}\n' + caddyfile
            path = Path(tmp, 'Caddyfile')
            path.write_text(caddyfile)
            env = dict(os.environ, XDG_DATA_HOME=f'{tmp}/data', XDG_CONFIG_HOME=f'{tmp}/config',
                       REMOTE_DOMAIN=f'127.0.0.1:{port}', CADDY_BCRYPT_HASH=hashed)
            subprocess.check_call([caddy, 'adapt', '--config', str(path), '--adapter', 'caddyfile'], env=env,
                                  stdout=subprocess.DEVNULL)
            log = Path(tmp, 'caddy.log').open('w+')
            proc = subprocess.Popen([caddy, 'run', '--config', str(path), '--adapter', 'caddyfile'],
                                    env=env, stdout=log, stderr=subprocess.STDOUT)
            base = f'https://127.0.0.1:{port}'
            context = ssl.create_default_context(cafile=str(cert))
            auth = 'Basic ' + base64.b64encode(f'vpn-monitor:{password}'.encode()).decode()
            def request(path, headers=None, data=None):
                req = Request(base + path, data=data, headers=headers or {}, method='POST' if data is not None else 'GET')
                try:
                    with urlopen(req, timeout=15, context=context) as response:
                        return response.status, response.read()
                except HTTPError as exc:
                    return exc.code, exc.read()
            try:
                for _ in range(50):
                    if proc.poll() is not None:
                        log.flush()
                        self.fail(f'Caddy exited before accepting requests:\n{Path(tmp, "caddy.log").read_text()}')
                    try:
                        request('/')
                        break
                    except (URLError, TimeoutError):
                        time.sleep(.1)
                self.assertEqual(request('/')[0], 401)
                self.assertEqual(request('/', {'Authorization': auth})[0], 200)
                bad = {'Authorization': auth, 'X-VPN-Monitor': '1', 'Origin': 'https://attacker.invalid', 'Sec-Fetch-Site': 'same-origin'}
                self.assertEqual(request('/api/control', bad, b'{}')[0], 403)
                good = {'Authorization': auth, 'X-VPN-Monitor': '1', 'Origin': base, 'Sec-Fetch-Site': 'same-origin'}
                self.assertEqual(request('/api/control', good, b'{}'), (200, b'{}'))
                self.assertEqual(request('/metrics', {'Authorization': auth})[0], 404)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                log.close()
                backend.shutdown()
                backend.server_close()
