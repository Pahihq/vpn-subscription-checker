import http.client
import json
import re
from collections import Counter, defaultdict
from statistics import median

STATUSES = ('ONLINE', 'DEGRADED', 'HIGH LATENCY', 'OFFLINE', 'CONFIG ERROR', 'UNKNOWN')
HELP = (
    'VPN Subscription Checker\n'
    '/status — последний сводный отчёт\n'
    '/incidents — открытые инциденты\n'
    '/subscriptions — обновление источников\n'
    '/nodes [страница] — подключения и их ID\n'
    '/services ID [страница] — проверки сервисов для подключения\n'
    '/best — узлы ONLINE с низкой задержкой\n'
    '/speed [ID] — загрузка 1 МиБ через VPN\n'
    '/gemini — где работает генерация\n'
    '/banks [ID] — сайты банков\n'
    '/compare ID1 ID2 — сравнение узлов\n'
    '/history — история отклонений\n'
    '/check — внеплановая проверка'
)


class TelegramError(Exception):
    def __init__(self, http_status=None, retry_after=0):
        self.http_status = http_status
        self.retry_after = retry_after
        super().__init__('Telegram Bot API недоступен')


class Telegram:
    def __init__(self, token: str, chat_id: int, admins: set[int], bot_name: str):
        if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', token):
            raise ValueError('Некорректный TELEGRAM_BOT_TOKEN')
        self._token = token
        self.chat_id = chat_id
        self.admins = admins
        self.bot_name = bot_name.lower().lstrip('@')

    def _call(self, method, **payload):
        # A dedicated HTTPS socket has no connection to Xray or proxy environment settings.
        conn = http.client.HTTPSConnection('api.telegram.org', timeout=5)
        try:
            conn.request('POST', f'/bot{self._token}/{method}',
                         body=json.dumps(payload, ensure_ascii=False).encode(),
                         headers={'Content-Type': 'application/json'})
            response = conn.getresponse()
            status = response.status
            data = json.loads(response.read(1024 * 1024))
        except (OSError, ValueError, http.client.HTTPException):
            raise TelegramError() from None
        finally:
            conn.close()
        if not isinstance(data, dict):
            raise TelegramError(status)
        if status != 200 or not data.get('ok') or 'result' not in data:
            try:
                delay = int(data.get('parameters', {}).get('retry_after', 0))
            except (AttributeError, TypeError, ValueError):
                delay = 0
            raise TelegramError(status, max(0, delay))
        return data['result']

    def send(self, message):
        self._call('sendMessage', chat_id=self.chat_id, text=limit_message(message),
                   reply_markup={'resize_keyboard': True, 'keyboard': [
                       ['/status', '/nodes', '/best'], ['/gemini', '/banks', '/history'],
                       ['/check', '/speed', '/compare'], ['/incidents', '/subscriptions', '/help']]},
                   link_preview_options={'is_disabled': True})

    def updates(self, offset):
        return self._call('getUpdates', offset=offset, timeout=0, limit=20, allowed_updates=['message'])

    def command(self, update):
        message = update.get('message', {})
        sender = message.get('from', {})
        chat = message.get('chat', {})
        if chat.get('id') != self.chat_id or sender.get('is_bot') or not sender.get('id'):
            return None
        if chat.get('type') != 'private' or self.admins:
            if sender['id'] not in self.admins:
                return None
        text = message.get('text', '')
        tokens = text.strip().split(maxsplit=1)
        if not tokens or not tokens[0].startswith('/'):
            return None
        command, _, target = tokens[0].lower().partition('@')
        if target and target != self.bot_name:
            return None
        return command, tokens[1] if len(tokens) > 1 else ''


def limit_message(message: str) -> str:
    encoded = message.encode('utf-16-le')
    if len(encoded) <= 8000:
        return message
    return encoded[:7970].decode('utf-16-le', errors='ignore') + '\n…'


def stamp(value, timezone) -> str:
    return value.astimezone(timezone).strftime('%d.%m.%Y %H:%M:%S %Z')


def _report_body(cycle) -> list[str]:
    rows = cycle['results']
    totals = Counter(row['status'] for row in rows)
    proportion = f'{100 * totals["ONLINE"] / len(rows):.1f}'.replace('.', ',') + '%' if rows else 'нет данных'
    lines = [
        f'Подключений проверено: {len(rows)} · Полная доступность: {proportion}',
        ' · '.join(f'{status}: {totals[status]}' for status in STATUSES),
    ]
    groups = defaultdict(list)
    for row in rows:
        groups[row['country'] or 'Без страны'].append(row)
    for country, group in sorted(groups.items()):
        working = sum(row['status'] in {'ONLINE', 'DEGRADED', 'HIGH LATENCY'} for row in group)
        latencies = [row['latency_ms'] for row in group if row['latency_ms'] is not None]
        delay = f' · медиана {median(latencies):.0f} мс' if latencies else ''
        lines.append(f'{country} · VPN подтвердился у {working}/{len(group)}{delay}')
    stale = [name for name, healthy in cycle['subscriptions'].items() if not healthy]
    if stale:
        lines.append('Подписки без свежего ответа: ' + ', '.join(stale))
    duration = int((cycle['finished_at'] - cycle['started_at']).total_seconds())
    lines.append(f'Длительность завершённого цикла: {duration} с.')
    return lines


def report(cycle, timezone) -> str:
    return '\n'.join([
        '📊 VPN Infrastructure Report',
        stamp(cycle['finished_at'], timezone),
        *_report_body(cycle),
        f'Следующая проверка: {stamp(cycle["next_at"], timezone)}',
    ])


def scheduled_report(latest, timezone, slot_at, started_at=None, next_at=None) -> str:
    lines = ['📊 VPN Infrastructure Report', f'Сводка на {stamp(slot_at, timezone)}']
    if started_at is not None:
        lines.append(f'Идёт проверка, начатая {stamp(started_at, timezone)}.')
    elif next_at is not None and next_at > slot_at:
        lines.append(f'Следующая проверка: {stamp(next_at, timezone)}')
    if latest is None:
        lines.append('Данных пока нет. Ожидается завершение первой проверки.')
    else:
        lines.append(f'Последний завершённый цикл: {stamp(latest["finished_at"], timezone)}')
        lines.extend(_report_body(latest))
    return '\n'.join(lines)


def command_reply(command, argument, latest, incidents, timezone, history=()):
    if command in {'/start', '/help'}:
        return HELP
    if command == '/incidents':
        if not incidents:
            return 'Открытых инцидентов нет.'
        lines = ['Открытые инциденты']
        for incident in incidents:
            title = incident['name'] if incident['kind'] == 'endpoint' else 'Обновление подписки'
            lines.append(f'{incident["subscription"]} / {title} · {incident["status"]} · '
                         f'{stamp(incident["opened_at"], timezone)}')
        return '\n'.join(lines)
    analysis = _analytics(command, argument, (latest or {}).get('results', []), history, timezone)
    if analysis is not None:
        return analysis
    if command not in {'/status', '/report', '/subscriptions', '/nodes', '/services'}:
        return HELP
    if latest is None:
        return 'Ожидается завершение первой проверки.'
    if command in {'/status', '/report'}:
        return report(latest, timezone)
    if command == '/subscriptions':
        if not latest['subscriptions']:
            return 'Подписок нет. Добавьте источник в веб-панели.'
        counts = Counter(row['subscription'] for row in latest['results'])
        return '\n'.join(f'{name} · {"свежая" if fresh else "ошибка обновления"} · узлов: {counts[name]}'
                         for name, fresh in latest['subscriptions'].items())
    rows = latest['results']
    if command == '/nodes':
        if argument and not re.fullmatch(r'[1-9][0-9]{0,5}', argument):
            return 'Формат команды: /nodes [номер страницы]'
        page = int(argument or '1')
        per_page = 12
        pages = max(1, (len(rows) + per_page - 1) // per_page)
        if page > pages:
            return f'Доступные страницы: 1–{pages}'
        lines = [f'Подключения · страница {page}/{pages}']
        for row in rows[(page - 1) * per_page:page * per_page]:
            lines.append(f'{row["subscription"]}/{row["key"][:12]} · {row["name"]} · {row["status"]}')
        return '\n'.join(lines)
    selection = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_-]{0,47})/([0-9a-f]{12})(?:\s+([1-9][0-9]{0,5}))?', argument)
    if not selection:
        return 'Формат команды: /services ID [страница]. ID можно узнать командой /nodes.'
    sub, key, page_input = selection.groups()
    matching = [row for row in rows if row['subscription'] == sub and row['key'].startswith(key)]
    if len(matching) != 1:
        return 'ID подключения не найден или неоднозначен.'
    row = matching[0]
    lines = [f'{row["name"]} · {row["status"]} · выходной IP: {row["exit_ip"] or "нет данных"}']
    services = row['services']
    if not services:
        return lines[0] + '\nУ проверок сервисов пока нет результатов.'
    page, per_page = int(page_input or '1'), 8
    pages = (len(services) + per_page - 1) // per_page
    if page > pages:
        return f'Доступные страницы: 1–{pages}'
    if pages > 1:
        lines.append(f'Проверки сервисов · страница {page}/{pages}')
    for service in services[(page - 1) * per_page:page * per_page]:
        delay = f'{service["latency_ms"]:.0f} мс' if service['latency_ms'] is not None else 'нет данных'
        http_status = service.get('http_status') or '—'
        lines.append(f'{service["name"]} [{service["kind"]}] · {service["status"]} · '
                     f'DNS {service.get("dns", "—")} · HTTP {http_status} · {delay}')
        connection = service.get('connection')
        if connection:
            lines.append(f'  Локальный SOCKS {connection["proxy"]} · цель {connection["target"]} · '
                         f'TLS {connection["tls"]} · {connection["outcome"]}')
    return '\n'.join(lines)


def _identifier(row):
    return f'{row["subscription"]}/{row["key"][:12]}'


def _match(rows, token):
    matches = [row for row in rows if _identifier(row) == token]
    return matches[0] if len(matches) == 1 else None


def _quality(row):
    services = row.get('services', [])
    good = sum(s['status'] == 'OK' for s in services)
    delay = row.get('latency_ms')
    return (f'{row["name"]} · {_identifier(row)}\n{row["status"]} · '
            f'{delay if delay is not None else "—"} мс · сервисы {good}/{len(services)}')


def _analytics(command, argument, rows, history, zone):
    if command == '/history':
        events = [item for item in history if item['failures']]
        if not events:
            return 'В доступной истории нет отклонений.'
        from datetime import datetime
        lines = ['Последние отклонения · проверки вне ONLINE']
        for item in reversed(events[-15:]):
            at = datetime.fromisoformat(item['at']).astimezone(zone)
            when = at.strftime('%d.%m.%Y' if item['daily'] else '%d.%m %H:%M')
            lines.append(f'{when} · {item["failures"]}/{item["total"]}')
        return '\n'.join(lines)
    if command == '/compare':
        tokens = argument.split(maxsplit=2)
        if len(tokens) != 2 or tokens[0] == tokens[1]:
            return 'Укажите два разных ID из /nodes: /compare ID1 ID2'
        selected = [_match(rows, token) for token in tokens]
        if not all(selected):
            return 'Укажите два ID из /nodes: /compare ID1 ID2'
        return '\n\n'.join(map(_quality, selected))
    if command == '/best':
        available = [r for r in rows if r['status'] == 'ONLINE' and r.get('latency_ms') is not None]
        if not available:
            return 'Нет узлов ONLINE с измеренной задержкой.'
        return 'Минимальная задержка среди ONLINE\n' + '\n'.join(
            _quality(r) for r in sorted(available, key=lambda r: r['latency_ms'])[:10])
    if command == '/gemini':
        good = [r for r in rows if any(s['kind'] == 'gemini' and s['status'] == 'OK'
                                        for s in r.get('services', []))]
        return ('Gemini API · успешная генерация: ' + str(len(good)) + '\n' +
                '\n'.join(f'{r["name"]} · {_identifier(r)}' for r in good))
    if command == '/banks':
        if argument:
            match = _match(rows, argument.strip())
            if not match:
                return 'Укажите ID из /nodes: /banks ID'
            rows = [match]
        lines = []
        for row in rows:
            banks = [s for s in row.get('services', []) if s.get('is_bank')]
            if not banks:
                continue
            count = sum(s['status'] == 'OK' for s in banks)
            lines.append(f'{row["name"]} · {_identifier(row)} · {count}/{len(banks)}')
            if argument:
                lines.extend(f'{s["name"]} · {s["status"]}' for s in banks)
        return 'Сайты банков · HEAD\n' + ('\n'.join(lines) or 'Нет проверок банков.')
    return None


def speed_test(argument, latest, settings, cache, xray):
    """Measure one small HTTPS download through a specific cached tunnel only."""
    from .collector import FEED_LIMIT, parse_feed
    from .probe import _curl
    from .xray import xray_session, XrayConfigError, XrayRuntimeError
    rows = (latest or {}).get('results', [])
    if not argument:
        candidates = [r for r in rows if r['status'] == 'ONLINE' and r.get('latency_ms') is not None]
        if not candidates:
            return 'Нет узлов ONLINE. Для ручного выбора укажите /speed ID из /nodes.'
        row = min(candidates, key=lambda r: r['latency_ms'])
    else:
        row = _match(rows, argument.strip())
        if not row:
            return 'Укажите один ID из /nodes: /speed ID'
    size = 1024 * 1024
    try:
        sub = next(s for s in settings[0] if s.name == row['subscription'])
        with (cache / f'{sub.name}.feed').open('rb') as f:
            if f.read(32) != sub.fingerprint:
                raise ValueError
            body = f.read(FEED_LIMIT + 1)
        if len(body) > FEED_LIMIT:
            raise ValueError
        endpoint = next(e for e in parse_feed(body, sub) if e.key == row['key'])
        with xray_session(endpoint, xray) as proxy:
            result, data, error = _curl(f'https://speed.cloudflare.com/__down?bytes={size}',
                                        proxy, 15, max_body_bytes=size, bypass_rate_limit=True)
        elapsed = result.get('time_total', 0)
        if error or len(data) != size or result.get('http_code') != 200 or not elapsed:
            return 'Не удалось скачать тестовый файл через выбранный узел.'
        return (f'{row["name"]} · {_identifier(row)}\nЗагрузка 1 МиБ через VPN · '
                f'{size * 8 / elapsed / 1e6:.2f} Мбит/с с учётом подключения')
    except (ValueError, StopIteration, OSError, XrayConfigError, XrayRuntimeError):
        return 'Тест скорости недоступен. Обновите подписки командой /check.'


def daily_chart(day, points):
    """Compact Unicode plots fit Telegram even without photo uploads."""
    def bars(values, scale):
        return ''.join('·' if v is None else '▁▂▃▄▅▆▇█'[min(7, round(7*v/scale))] for v in values)
    total = sum(p['total'] for p in points)
    online = sum(p['online'] for p in points)
    ratios = [p['online']/p['total'] if p['total'] else None for p in points]
    delays = [p['latency'] for p in points]
    peak = max((d for d in delays if d is not None), default=0)
    return (f'Итоги за {day:%d.%m.%Y} · ONLINE {online}/{total}\n'
            f'Доступность, 0–100%\n{bars(ratios, 1)}\n'
            f'Задержка, 0–{peak:.0f} мс\n{bars(delays, peak or 1)}\n'
            'Каждый столбец — час, слева с 00:00. Точка — нет данных.')
