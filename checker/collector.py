import base64
import binascii
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .xray_json import public_balancer
from .probe_cache import ServiceProbeCache
from .probe import check_endpoint, location_fields, validate_checks, transfer_limit
from .xray import Endpoint, parse_subscription

LOG = logging.getLogger(__name__)
FEED_LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class Subscription:
    name: str
    url: str
    country: str
    user_agent: str
    allow_empty: bool
    title: str = ''

    @property
    def fingerprint(self) -> bytes:
        return hashlib.sha256(self.url.encode()).digest()


def read_settings(directory: Path, overrides=None) -> tuple[list[Subscription], dict]:
    overrides = overrides or {}
    if 'subscriptions' in overrides:
        raw = overrides['subscriptions']
        subscriptions = [] if raw == [] else validate_subscriptions(raw)
    else:
        path = directory / 'subscriptions.json'
        if not path.exists():
            subscriptions = []
        else:
            try:
                raw = json.loads(path.read_text(encoding='utf-8-sig'))
            except (OSError, ValueError):
                raise ValueError('Не удалось прочитать subscriptions.json') from None
            subscriptions = validate_subscriptions(raw)
    return subscriptions, read_checks(directory, overrides)


def validate_subscriptions(raw) -> list[Subscription]:
    if not isinstance(raw, list) or not raw or len(raw) > 64:
        raise ValueError('subscriptions.json должен содержать от 1 до 64 подписок')
    subscriptions = []
    seen = set()
    for index, value in enumerate(raw, 1):
        try:
            if not isinstance(value, dict):
                raise ValueError
            name, url = value['id'], value['url']
            country = value.get('country', '')
            agent = value.get('user_agent', 'Happ')
            allow_empty = value.get('allow_empty', False)
            title = value.get('title', '')
            if not isinstance(title, str) or len(title) > 256 or any(ord(c) < 32 for c in title):
                raise ValueError
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}', name):
                raise ValueError
            if name in seen:
                raise ValueError
            if not isinstance(url, str) or not 1 <= len(url) <= 8192 or not url.isascii():
                raise ValueError
            if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
                raise ValueError
            parts = urlsplit(url)
            if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.fragment:
                raise ValueError
            _ = parts.port
            if not isinstance(country, str) or (country and not re.fullmatch('[A-Z]{2}', country)):
                raise ValueError
            if not isinstance(agent, str) or not re.fullmatch(r'[ -~]{1,160}', agent):
                raise ValueError
            if not isinstance(allow_empty, bool):
                raise ValueError
        except (KeyError, ValueError):
            raise ValueError(f'Некорректная запись подписки №{index}') from None
        seen.add(name)
        subscriptions.append(Subscription(name, url, country, agent, allow_empty, title))
    return subscriptions


def read_checks(directory: Path, overrides=None) -> dict:
    transfer_limit()  # Validate the bandwidth setting before starting any probes.
    try:
        raw = json.loads((directory / 'services.json').read_text(encoding='utf-8-sig'))
        if not isinstance(raw, dict) or not isinstance(raw.get('include_banks', False), bool):
            raise ValueError
        if overrides and 'routing' in overrides:
            raw['routing'] = overrides['routing']
        banks = {}
        if raw.get('include_banks'):
            banks = json.loads((directory / 'banks.json').read_text(encoding='utf-8-sig'))
            if not isinstance(banks, dict) or not 1 <= len(banks) <= 512:
                raise ValueError
            services = raw.setdefault('services', [])
            if not isinstance(services, list):
                raise ValueError
            for name, host in banks.items():
                if not re.fullmatch(r'(?:[a-z0-9-]+[.])+[a-z0-9-]+', host):
                    raise ValueError
                item = dict(name=name, kind='head', url=f'https://{host}/')
                if host == 'www.vtb.ru':
                    item.update(kind='http', status_only=True, max_body_bytes=1024)
                services.append(item)
        checks = validate_checks(raw)
        checks['bank_names'] = [name.strip() for name in banks]
        checks['bank_hosts'] = list(banks.values())
        return checks
    except (OSError, ValueError, TypeError):
        raise ValueError('Проверьте services.json и banks.json') from None


def fetch_subscription(subscription: Subscription, *, metadata=False):
    # Keep the tokenized URL out of the process command line.
    url = subscription.url.replace('\\', '\\\\').replace('"', '\\"')
    try:
        with tempfile.TemporaryDirectory() as directory:
            headers = Path(directory) / 'headers'
            response = subprocess.run(
                [shutil.which('curl') or 'curl', '-q', '--config', '-', '--globoff', '--noproxy', '*', '--silent', '--fail',
                 '--location', '--max-redirs', '4', '--proto', '=https', '--proto-redir', '=https',
                 '--connect-timeout', '5', '--max-time', '20', '--max-filesize', str(FEED_LIMIT),
                 '--user-agent', subscription.user_agent,
                 *(['--dump-header', str(headers)] if metadata else []), *transfer_limit()],
                input=f'url = "{url}"\n'.encode('ascii'),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=22, check=True,
            )
            header_bytes = headers.read_bytes() if metadata else b''
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Не удалось загрузить подписку по HTTPS') from None
    if len(response.stdout) > FEED_LIMIT:
        raise ValueError('Превышен допустимый размер подписки')
    if metadata:
        return response.stdout, subscription_title(header_bytes, subscription.url)
    return response.stdout


def subscription_title(headers: bytes, url: str) -> str:
    # Use only the final response after redirects, never a redirect's profile name.
    block = headers.replace(b'\r\n', b'\n').strip().split(b'\n\n')[-1]
    fields = {}
    for line in block.splitlines():
        key, sep, value = line.partition(b':')
        if sep:
            fields[key.lower()] = value.strip()
    title = ''
    value = fields.get(b'profile-title', b'')
    try:
        if value.lower().startswith(b'base64:'):
            value = base64.b64decode(value[7:] + b'=' * (-len(value[7:]) % 4), validate=True)
        title = value.decode('utf-8').strip()
    except (ValueError, UnicodeError, binascii.Error):
        pass
    if not title:
        from email.message import Message
        message = Message()
        message['Content-Disposition'] = fields.get(b'content-disposition', b'').decode('latin-1')
        title = message.get_filename() or ''
    # Metadata is untrusted. Never echo a tokenized URL as a display name.
    if (not title or len(title) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in title)
            or '://' in title or url in title):
        return urlsplit(url).hostname or ''
    return title


def parse_feed(body: bytes, subscription: Subscription) -> list[Endpoint]:
    if subscription.allow_empty and not body.strip():
        return []
    endpoints = list({endpoint.key: endpoint for endpoint in parse_subscription(body)}.values())
    # An otherwise valid feed may consist solely of intentionally excluded auto profiles.
    return endpoints


def write_cache(path: Path, content: bytes) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp_path = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            temp_path.replace(path)
        finally:
            handle.close()
            temp_path.unlink(missing_ok=True)


def refresh(subscription: Subscription, cache: Path) -> tuple[bool, list[Endpoint]]:
    path = cache / f'{subscription.name}.feed'
    try:
        body = fetch_subscription(subscription)
        endpoints = parse_feed(body, subscription)
    except ValueError:
        try:
            with path.open('rb') as handle:
                fingerprint = handle.read(32)
                body = handle.read(FEED_LIMIT + 1)
            if fingerprint != subscription.fingerprint or len(body) > FEED_LIMIT:
                raise ValueError
            endpoints = parse_feed(body, subscription)
        except (OSError, ValueError):
            LOG.warning('Подписка %s недоступна, кеша нет', subscription.name)
            return False, []
        LOG.warning('Подписка %s недоступна, используется кеш', subscription.name)
        return False, endpoints
    try:
        write_cache(path, subscription.fingerprint + body)
    except OSError:
        LOG.warning('Не удалось записать кеш подписки %s', subscription.name)
    return True, endpoints


def run_cycle(
    subscriptions: list[Subscription], checks: dict, cache: Path, workers: int, xray_binary: str,
    stop, target=None,
) -> tuple[dict[str, bool], list[dict]]:
    checks = {**checks, '_site_cache': ServiceProbeCache()}

    def fetch(sub):
        return refresh(sub, cache) if not stop.is_set() else (False, [])

    def probe(endpoint):
        return check_endpoint(endpoint, checks, xray_binary) if not stop.is_set() else None

    refreshed = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        requests = [(sub, pool.submit(fetch, sub)) for sub in subscriptions
                    if target is None or sub.name == target.partition('/')[0]]
        jobs = {}
        probes = []
        pending = []
        for sub, request in requests:
            fresh, endpoints = request.result()
            refreshed[sub.name] = fresh
            for endpoint in endpoints:
                if target is None or target == f'{sub.name}/{endpoint.key}':
                    pending.append((sub, endpoint))
        representatives = {}
        for sub, endpoint in pending:
            identity = endpoint.key
            if identity not in jobs:
                jobs[identity] = pool.submit(probe, endpoint)
                representatives[identity] = sub, endpoint
            probes.append((sub, endpoint, jobs[identity], representatives[identity]))

        results = []
        for sub, endpoint, job, representative in probes:
            reused = representative != (sub, endpoint)
            try:
                result = job.result()
                if result is None:
                    continue
            except Exception as error:
                LOG.error('Внутренняя ошибка проверки узла %s (%s)', endpoint.key[:12], type(error).__name__)
                result = {
                    'status': 'UNKNOWN', 'latency_ms': None, 'exit_ip': None, 'attempts': 0,
                    'detail': 'Внутренняя ошибка проверки', 'services': [],
                }
            results.append({
                **result, 'subscription': sub.name, 'key': endpoint.key, 'name': endpoint.name,
                **({'balancer': public_balancer(endpoint)} if endpoint.balancer else {}),
                **({'shared_probe': {'subscription': representative[0].name, 'key': representative[1].key,
                                    'name': representative[1].name}} if reused else {}),
                'server': endpoint.server, 'server_port': (endpoint.outbound or {}).get('settings', {}).get('port'), 'protocol': endpoint.protocol, 'transport': endpoint.transport,
                'security': endpoint.security, 'country': endpoint.country or sub.country,
                'routed_locally': bool(checks.get('routing') and (
                    checks['routing'][1] or any(rule.get('outboundTag') in ('direct', 'block')
                                                for rule in checks['routing'][0].get('rules', []))
                )),
                'fresh': refreshed[sub.name],
            })
    _cache_locations(cache, results)
    return refreshed, results


def _cache_locations(cache, results):
    # A missing second IP response can reuse prior metadata for this exact exit IP.
    path = cache / 'locations.json'
    now = int(time.time())
    try:
        stored = json.loads(path.read_text(encoding='utf-8'))
        entries = {ip: {'at': entry['at'], **location_fields(entry)} for ip, entry in stored.items()
                   if isinstance(entry, dict) and type(entry.get('at')) is int
                   and 0 <= now - entry['at'] < 7 * 86400}
    except (OSError, ValueError, AttributeError, RecursionError):
        entries = {}
    fields = ('latitude', 'longitude', 'geo_country', 'asn', 'asn_org')
    # A partial response must not erase known coordinates or extend their TTL.
    updates = {}
    for row in results:
        ip = row.get('exit_ip')
        if ip and (location := location_fields(row)):
            updates.setdefault(ip, {}).update(location)
    for ip, values in updates.items():
        old = entries.get(ip, {})
        if old.get('asn') and values.get('asn') not in (None, old['asn']):
            old.pop('asn_org', None)
        if old.get('geo_country') and values.get('geo_country') not in (None, old['geo_country']):
            old.pop('latitude', None)
            old.pop('longitude', None)
        if old.keys() - values.keys() <= {'at'}:
            old['at'] = now
        entries[ip] = {**old, **values}
    for row in results:
        entry = entries.get(row.get('exit_ip'), {})
        for key in fields:
            row[key] = entry.get(key)
    if updates or (not entries and path.exists()):
        recent = sorted(entries, key=lambda ip: entries[ip]['at'], reverse=True)[:4096]
        try:
            write_cache(path, json.dumps({ip: entries[ip] for ip in recent}).encode())
        except OSError:
            LOG.warning('Не удалось сохранить кеш геолокации')
