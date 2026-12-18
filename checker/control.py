"""Private configuration overrides and a single-slot scheduler mailbox."""
import hashlib
import ipaddress
import json
import re
from threading import RLock

from .collector import read_settings, write_cache, validate_subscriptions, fetch_subscription, parse_feed
from .routing import decode_profile, routing_rules


class Busy(Exception):
    pass


def editable_profile(value):
    profile = decode_profile(value)
    if profile is None:
        return None
    routing_rules(profile, [])
    clean = {'GlobalProxy': str(profile['GlobalProxy']).lower() == 'true',
             'DomainStrategy': profile.get('DomainStrategy', 'AsIs')}
    for action in ('Block', 'Proxy', 'Direct'):
        for suffix in ('Sites', 'Ip'):
            field = action + suffix
            clean[field] = profile.get(field, [])
    return clean


def validate_rules(profile):
    if not profile:
        return
    for field, values in profile.items():
        if field.endswith('Sites'):
            for rule in values:
                if not re.fullmatch(r'(?:(?:domain|full|keyword|geosite):)?[!@\w.-]{1,253}', rule):
                    raise ValueError
        if field.endswith('Ip'):
            for rule in values:
                if not re.fullmatch(r'geoip:!?[\w-]+', rule):
                    ipaddress.ip_network(rule, strict=False)


class Control:
    def __init__(self, directory, cache, interval):
        self.directory = directory
        self.path = cache / 'control.json'
        self.default_interval = interval
        self.lock = RLock()
        self.pending = None
        self.active = False
        self.last = None
        try:
            self.data = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            self.data = {}
        if not isinstance(self.data, dict) or type(self.interval) is not int or not 30 <= self.interval <= 86400:
            raise ValueError('Проверьте control.json')

    @property
    def interval(self):
        return self.data.get('interval', self.default_interval)

    def settings(self):
        with self.lock:
            return read_settings(self.directory, self.data)

    def subscription_titles(self):
        with self.lock:
            raw = self.data.get('subscriptions')
            if raw is None:
                try:
                    raw = json.loads((self.directory / 'subscriptions.json').read_text('utf-8-sig'))
                except (OSError, ValueError):
                    return {}
            if raw == []:
                return {}
            try:
                return {sub.name: sub.title or sub.name for sub in validate_subscriptions(raw)}
            except (TypeError, ValueError):
                return {}

    def snapshot(self):
        with self.lock:
            subs, _ = self.settings()
            if 'routing' in self.data:
                route = self.data['routing']
            else:
                route = json.loads((self.directory / 'services.json').read_text('utf-8-sig')).get('routing')
            return {'interval': self.interval, 'overrides': list(self.data),
                    'routing': editable_profile(route),
                    'subscriptions': [{'id': sub.name, 'title': sub.title or sub.name, 'country': sub.country,
                                       'allow_empty': sub.allow_empty} for sub in subs]}

    def update(self, value):
        if not isinstance(value, dict):
            raise ValueError
        value = value.copy()
        automatic = value.get('action') == 'add' and 'id' not in value
        title = None
        if automatic or (value.get('action') == 'edit' and value.get('url')):
            url = value.get('url')
            if not isinstance(url, str):
                raise ValueError
            if automatic:
                value['id'] = 'sub-' + hashlib.sha256(url.encode()).hexdigest()[:16]
            candidate = validate_subscriptions([{'id': value.get('id'), 'url': url}])[0]
            body, title = fetch_subscription(candidate, metadata=True)
            parse_feed(body, candidate)
        with self.lock:
            data = self.data.copy()
            op = value.get('action')
            if op == 'interval':
                seconds = value.get('seconds')
                if type(seconds) is not int or not 30 <= seconds <= 86400:
                    raise ValueError
                data['interval'] = seconds
            elif op == 'routing' and 'profile' in value:
                data['routing'] = editable_profile(value['profile'])
                validate_rules(data['routing'])
            elif op == 'reset' and value.get('field') in ('interval', 'routing'):
                data.pop(value['field'], None)
            elif op in ('add', 'edit', 'delete'):
                subs, _ = self.settings()
                items = {s.name: dict(id=s.name, url=s.url, country=s.country, user_agent=s.user_agent,
                                      allow_empty=s.allow_empty, title=s.title) for s in subs}
                name = value.get('id')
                if not isinstance(name, str) or (op == 'add') == (name in items):
                    raise ValueError
                if op == 'delete':
                    del items[name]
                else:
                    if any(s['url'] == value.get('url') and key != name for key, s in items.items()):
                        raise ValueError
                    item = items.setdefault(name, {'id': name})
                    if title is not None:
                        item['title'] = title
                    if value.get('url'):
                        item['url'] = value['url']
                    for key in ('country', 'allow_empty', 'user_agent'):
                        if key in value:
                            item[key] = value[key]
                data['subscriptions'] = list(items.values())
            else:
                raise ValueError
            read_settings(self.directory, data)
            write_cache(self.path, json.dumps(data).encode())
            self.data = data
            return self.snapshot()

    def request(self, target, cycle):
        if target is not None and (not isinstance(target, str) or not any(
                target == r['subscription'] + '/' + r['key'] for r in (cycle or {}).get('results', []))):
            raise ValueError
        with self.lock:
            if self.pending is not None or self.active:
                raise Busy
            self.pending = target or ''
            self.last = None
            return {'queued': True}

    def take(self, due):
        with self.lock:
            if self.active or (self.pending is None and not due):
                return None
            target = self.pending or ''
            self.pending = None
            self.active = True
            return target

    def finish(self, result=None):
        with self.lock:
            self.active = False
            self.last = result

    def status(self):
        with self.lock:
            return {'busy': self.active or self.pending is not None, 'last': self.last}
