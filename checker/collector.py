import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .probe import check_endpoint, validate_checks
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

    @property
    def fingerprint(self) -> bytes:
        return hashlib.sha256(self.url.encode()).digest()


def read_settings(directory: Path) -> tuple[list[Subscription], dict]:
    try:
        raw = json.loads((directory / 'subscriptions.json').read_text(encoding='utf-8-sig'))
    except (OSError, ValueError):
        raise ValueError('Не удалось прочитать subscriptions.json') from None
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
            agent = value.get('user_agent', 'v2rayN')
            allow_empty = value.get('allow_empty', False)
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
        subscriptions.append(Subscription(name, url, country, agent, allow_empty))
    return subscriptions, read_checks(directory)


def read_checks(directory: Path) -> dict:
    try:
        raw = json.loads((directory / 'services.json').read_text(encoding='utf-8-sig'))
        if not isinstance(raw, dict) or not isinstance(raw.get('include_banks', False), bool):
            raise ValueError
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
                services.append(dict(name=name, kind='head', url=f'https://{host}/'))
        return validate_checks(raw)
    except (OSError, ValueError, TypeError):
        raise ValueError('Проверьте services.json и banks.json') from None


def fetch_subscription(subscription: Subscription) -> bytes:
    # Keep the tokenized URL out of the process command line.
    url = subscription.url.replace('\\', '\\\\').replace('"', '\\"')
    try:
        response = subprocess.run(
            [shutil.which('curl') or 'curl', '-q', '--config', '-', '--globoff', '--noproxy', '*', '--silent', '--fail',
             '--location', '--max-redirs', '4', '--proto', '=https', '--proto-redir', '=https',
             '--connect-timeout', '5', '--max-time', '20', '--max-filesize', str(FEED_LIMIT),
             '--user-agent', subscription.user_agent],
            input=f'url = "{url}"\n'.encode('ascii'),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=22, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Не удалось загрузить подписку по HTTPS') from None
    if len(response.stdout) > FEED_LIMIT:
        raise ValueError('Превышен допустимый размер подписки')
    return response.stdout


def parse_feed(body: bytes, subscription: Subscription) -> list[Endpoint]:
    if subscription.allow_empty and not body.strip():
        return []
    endpoints = list({endpoint.key: endpoint for endpoint in parse_subscription(body)}.values())
    if not endpoints:
        raise ValueError('Пустая подписка')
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
    stop,
) -> tuple[dict[str, bool], list[dict]]:
    def fetch(sub):
        return refresh(sub, cache) if not stop.is_set() else (False, [])

    def probe(endpoint):
        return check_endpoint(endpoint, checks, xray_binary) if not stop.is_set() else None

    refreshed = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        requests = [(sub, pool.submit(fetch, sub)) for sub in subscriptions]
        probes = []
        for sub, request in requests:
            fresh, endpoints = request.result()
            refreshed[sub.name] = fresh
            for endpoint in endpoints:
                job = pool.submit(probe, endpoint)
                probes.append((sub, endpoint, job))

        results = []
        for sub, endpoint, job in probes:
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
                'server': endpoint.server, 'protocol': endpoint.protocol, 'transport': endpoint.transport,
                'security': endpoint.security, 'country': endpoint.country or sub.country,
                'fresh': refreshed[sub.name],
            })
    return refreshed, results
