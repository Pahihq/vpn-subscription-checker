import hashlib
import http.client
import threading
import unittest
from urllib.parse import urlencode
from deploy.auth.server import AuthServer, COOKIE


class RemoteAuthTests(unittest.TestCase):
    def setUp(self):
        salt = b'0123456789abcdef'
        self.server = AuthServer(('127.0.0.1', 0), {
            'origin': 'https://nodewatch.test', 'username': 'tester', 'salt': salt.hex(),
            'hash': hashlib.scrypt(b'test-password', salt=salt, n=16384, r=8, p=1).hex()})
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = ''

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path, body='', origin='https://nodewatch.test'):
        connection = http.client.HTTPConnection(*self.server.server_address)
        connection.request(method, path, body, {'Origin': origin, 'Cookie': self.cookie})
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    def login(self, password='test-password'):
        return self.request('POST', '/login', urlencode({'username': 'tester', 'password': password}))

    def test_login_cookie_logout_and_revocation(self):
        self.assertEqual(self.request('GET', '/verify')[0], 401)
        status, headers, _ = self.login()
        self.assertEqual(status, 303)
        for attribute in ('Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
            self.assertIn(attribute, headers['Set-Cookie'])
        self.cookie = headers['Set-Cookie'].split(';')[0]
        self.assertEqual(self.request('GET', '/verify')[0], 204)
        self.assertEqual(self.request('POST', '/logout', origin='https://evil.test')[0], 403)
        self.assertEqual(self.request('GET', '/verify')[0], 204)
        self.assertEqual(self.request('POST', '/logout')[0], 303)
        self.assertEqual(self.request('GET', '/verify')[0], 401)

    def test_bad_password_csrf_and_throttling(self):
        self.assertEqual(self.request('POST', '/login', 'username=tester', origin='https://evil.test')[0], 403)
        for _ in range(10):
            self.assertEqual(self.login('wrong')[0], 401)
        self.assertEqual(self.login()[0], 429)

    def test_expired_and_forged_sessions(self):
        self.server.sessions['expired'] = 1
        self.cookie = COOKIE + '=expired'
        self.assertEqual(self.request('GET', '/verify')[0], 401)
        self.cookie = COOKIE + '=forged'
        self.assertEqual(self.request('GET', '/verify')[0], 401)
