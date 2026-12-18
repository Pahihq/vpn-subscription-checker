"""Create a private password hash. Run as root; password is read interactively."""
import getpass
import hashlib
import json
import os
import secrets
import tempfile
from pathlib import Path


def main():
    origin = input('Public origin (https://monitor.example.org): ').strip().rstrip('/')
    from urllib.parse import urlsplit
    parsed = urlsplit(origin)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username:
        raise SystemExit('Expected an HTTPS origin without a path.')
    username = input('Username [vpn-monitor]: ').strip() or 'vpn-monitor'
    password = getpass.getpass('Password (at least 16 characters): ')
    if len(password) < 16 or password != getpass.getpass('Repeat password: '):
        raise SystemExit('Password is too short or passwords differ.')
    salt = secrets.token_bytes(16)
    config = {'origin': origin, 'username': username, 'salt': salt.hex(),
              'hash': hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1).hex()}
    target = Path('/etc/nodewatch-auth.json')
    import grp
    gid = grp.getgrnam('www-data').gr_gid
    fd, temporary = tempfile.mkstemp(prefix='.nodewatch-auth-', dir=target.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 0, gid)
            json.dump(config, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print('Saved password hash to /etc/nodewatch-auth.json. Restart nodewatch-auth.')


if __name__ == '__main__':
    main()
