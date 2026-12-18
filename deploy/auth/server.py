"""Loopback session service used by Nginx auth_request. No dashboard secrets."""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

COOKIE = '__Host-nodewatch'
TTL = 12 * 3600


class AuthServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, config):
        super().__init__(address, Handler)
        self.config = config
        self.sessions = {}
        self.attempts = defaultdict(deque)
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, status, body='', **headers):
        data = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for key, value in headers.items():
            self.send_header(key.replace('_', '-'), value)
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        try:
            cookie = SimpleCookie(self.headers.get('Cookie', ''))
            return cookie[COOKIE].value if COOKIE in cookie else ''
        except Exception:
            return ''

    def authenticated(self):
        with self.server.lock:
            now = time.time()
            self.server.sessions = {k: v for k, v in self.server.sessions.items() if v > now}
            return self.server.sessions.get(self.token(), 0) > now

    def page(self, status=200, error=''):
        body = Path(__file__).with_name('login.html').read_text()
        self.respond(status, body.replace('{{ERROR}}', '<p class="error" role="alert">' + error + '</p>' if error else ''))

    def do_GET(self):
        if self.path == '/verify':
            self.respond(204 if self.authenticated() else 401)
        elif self.path == '/login':
            if self.authenticated():
                self.respond(303, Location='/')
            else:
                self.page()
        elif self.path == '/logout':
            self.respond(200, '<!doctype html><html lang="ru"><meta name="viewport" content="width=device-width"><title>Выход — Nodewatch</title><body style="background:#101512;color:#e1e9e2;font:18px system-ui;padding:32px"><h1>Выйти из панели?</h1><form method="post" action="/logout"><button style="font:inherit;padding:12px 24px">Выйти</button></form><p><a style="color:#8dd4a4" href="/">Вернуться</a></p></body></html>')
        else:
            self.respond(404)

    def do_POST(self):
        if self.path not in ('/login', '/logout'):
            self.respond(404)
            return
        if self.headers.get('Origin') != self.server.config['origin']:
            self.respond(403)
            return
        if self.path == '/logout':
            with self.server.lock:
                self.server.sessions.pop(self.token(), None)
            self.respond(303, Location='/login', Set_Cookie=f'{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict')
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 8192:
                raise ValueError
            fields = parse_qs(self.rfile.read(length).decode(), max_num_fields=4)
        except (ValueError, UnicodeError):
            self.respond(400)
            return
        ip = self.headers.get('X-Real-IP', self.client_address[0])
        with self.server.lock:
            now = time.time()
            self.server.attempts = defaultdict(deque, {k: deque(t for t in v if t > now - 900) for k, v in self.server.attempts.items() if v and v[-1] > now - 900})
            attempts = self.server.attempts[ip]
            if len(attempts) >= 10:
                self.page(429, 'Слишком много попыток. Попробуйте через 15 минут.')
                return
            attempts.append(now)
        config = self.server.config
        password = fields.get('password', [''])[0]
        derived = hashlib.scrypt(password.encode(), salt=bytes.fromhex(config['salt']), n=16384, r=8, p=1).hex()
        valid = hmac.compare_digest(derived, config['hash'])
        valid &= hmac.compare_digest(fields.get('username', [''])[0].encode(), config['username'].encode())
        if not valid:
            self.page(401, 'Неверный логин или пароль. Проверьте данные и повторите вход.')
            return
        token = secrets.token_urlsafe(32)
        with self.server.lock:
            self.server.sessions[token] = time.time() + TTL
        self.respond(303, Location='/', Set_Cookie=f'{COOKIE}={token}; Path=/; Max-Age={TTL}; Secure; HttpOnly; SameSite=Strict')


if __name__ == '__main__':
    config = json.loads(Path(os.environ['NODEWATCH_AUTH_CONFIG']).read_text())
    AuthServer(('127.0.0.1', 8081), config).serve_forever()
