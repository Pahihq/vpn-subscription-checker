"""Bounded Xray JSON import. Only validated outbound settings are executable.

Source inbounds, DNS, API, logs, file paths and routing are never loaded. Local
SOCKS and the operator's routing are rebuilt by the checker.
"""
import base64
import copy
import hashlib
import json
import re
from dataclasses import replace
from urllib.parse import quote, urlencode, urlsplit

from .xray import Endpoint, _country, _endpoint, _label, automatic_profile

STRATEGIES = {'random', 'roundRobin', 'leastPing', 'leastLoad'}


def _object(value, allowed):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValueError('Unsupported Xray settings')
    return value


def _string(value, maximum=4096):
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Invalid Xray string')
    return value


def _one(value):
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ValueError('Expected one outbound destination')
    return value[0]


def _safe_name(value, source):
    name = _label(_string(value, 1024))
    def redact(data):
        nonlocal name
        if isinstance(data, dict):
            for key, item in data.items():
                if key.lower() in ('id', 'password', 'auth', 'privatekey') and isinstance(item, str) and item:
                    name = name.replace(item, '[redacted]')
                else:
                    redact(item)
        elif isinstance(data, list):
            for item in data:
                redact(item)
    redact(source)
    return name


def outbound_endpoint(outbound, name):
    """Normalize common flat/legacy Xray outbounds through the URI validator."""
    _object(outbound, ('tag', 'protocol', 'settings', 'streamSettings', 'mux', 'remarks'))
    if outbound.get('mux') not in (None, {}, {'enabled': False}):
        raise ValueError('Unsupported multiplexing')
    protocol = outbound.get('protocol')
    if protocol not in ('vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria'):
        raise ValueError('Unsupported JSON outbound')
    settings = outbound.get('settings', {})
    if protocol in ('vless', 'vmess'):
        if 'vnext' in settings:
            _object(settings, ('vnext',))
            destination = _object(_one(settings['vnext']), ('address', 'port', 'users'))
            user = _one(destination.get('users'))
            settings = {**{k: destination[k] for k in ('address', 'port')}, **user}
        allowed = ('address', 'port', 'id', 'encryption', 'flow') if protocol == 'vless' else ('address', 'port', 'id', 'security', 'alterId')
    elif protocol in ('trojan', 'shadowsocks'):
        if 'servers' in settings:
            _object(settings, ('servers',))
            settings = _one(settings['servers'])
        allowed = ('address', 'port', 'password', 'method', 'level') if protocol == 'shadowsocks' else ('address', 'port', 'password', 'level')
    else:
        allowed = ('address', 'port', 'version')
    _object(settings, allowed)
    host = _string(settings.get('address'), 253)
    port = settings.get('port')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid outbound port')
    if ':' in host:
        host = '[' + host + ']'
    stream = _object(outbound.get('streamSettings', {}), ('network', 'security', 'tcpSettings', 'rawSettings', 'wsSettings', 'grpcSettings', 'xhttpSettings', 'httpupgradeSettings', 'tlsSettings', 'realitySettings', 'hysteriaSettings', 'finalmask'))
    network = stream.get('network', 'tcp')
    security = stream.get('security', 'none')
    query = {'type': network, 'security': security}
    tls = _object(stream.get('tlsSettings', {}), ('serverName', 'fingerprint', 'alpn', 'allowInsecure', 'enableSessionResumption'))
    if tls.get('allowInsecure', False) is not False or type(tls.get('enableSessionResumption', False)) is not bool:
        raise ValueError('Insecure TLS is unsupported')
    reality = _object(stream.get('realitySettings', {}), ('serverName', 'fingerprint', 'publicKey', 'password', 'shortId', 'spiderX', 'mldsa65Verify'))
    if security == 'tls':
        for field, key in [('serverName', 'sni'), ('fingerprint', 'fp')]:
            if tls.get(field):
                query[key] = _string(tls[field])
        if tls.get('alpn'):
            if not isinstance(tls['alpn'], list) or len(tls['alpn']) > 8:
                raise ValueError('Invalid ALPN')
            query['alpn'] = ','.join(_string(value, 128) for value in tls['alpn'])
    elif security == 'reality':
        for field, key in [('serverName', 'sni'), ('fingerprint', 'fp'), ('shortId', 'sid'), ('spiderX', 'spx'), ('mldsa65Verify', 'pqv')]:
            if reality.get(field):
                query[key] = _string(reality[field])
        query['pbk'] = _string(reality.get('publicKey', reality.get('password', '')))
        if reality.get('publicKey') and reality.get('password') and reality['publicKey'] != reality['password']:
            raise ValueError('Conflicting REALITY key')
    for key in ('tcpSettings', 'rawSettings'):
        if stream.get(key) not in (None, {}, {'header': {'type': 'none'}}):
            raise ValueError('Unsupported TCP settings')
    authority = ''
    if network in ('ws', 'websocket', 'xhttp', 'splithttp', 'httpupgrade'):
        field = 'wsSettings' if network in ('ws', 'websocket') else 'xhttpSettings' if network in ('xhttp', 'splithttp') else 'httpupgradeSettings'
        values = _object(stream.get(field, {}), ('path', 'host', 'mode', 'headers'))
        for key in ('path', 'host'):
            if values.get(key):
                query[key] = _string(values[key])
        if values.get('headers'):
            headers = _object(values['headers'], ('Host',))
            query['host'] = _string(headers.get('Host', ''))
        if values.get('mode'):
            query['mode'] = _string(values['mode'])
    elif network == 'grpc':
        values = _object(stream.get('grpcSettings', {}), ('serviceName', 'authority', 'multiMode'))
        if type(values.get('multiMode', False)) is not bool:
            raise ValueError('Invalid gRPC mode')
        query['serviceName'] = _string(values.get('serviceName', ''))
        query['mode'] = 'multi' if values.get('multiMode') else 'gun'
        authority = _string(values.get('authority', ''))
    name = _safe_name(name, outbound)
    if protocol == 'hysteria':
        values = _object(stream.get('hysteriaSettings', {}), ('version', 'auth'))
        if settings.get('version') != 2 or values.get('version') != 2 or network != 'hysteria':
            raise ValueError('Unsupported Hysteria version')
        query.pop('type')
        if stream.get('finalmask'):
            query['fm'] = json.dumps(stream['finalmask'])
        auth, scheme = _string(values.get('auth')), 'hysteria2'
    elif protocol == 'shadowsocks':
        if stream not in ({}, {'network': 'tcp'}, {'network': 'raw', 'security': 'none'}):
            raise ValueError('Unsupported Shadowsocks stream')
        auth = base64.urlsafe_b64encode((_string(settings.get('method')) + ':' + _string(settings.get('password'))).encode()).decode().rstrip('=')
        query, scheme = {}, 'ss'
    elif protocol == 'vmess':
        vm = {'v': '2', 'ps': name, 'add': settings['address'], 'port': port, 'id': settings.get('id'), 'aid': settings.get('alterId', 0), 'scy': settings.get('security', 'auto'), 'net': network, 'tls': security}
        for key in ('sni', 'fp', 'alpn', 'path', 'host'):
            if key in query:
                vm[key] = query[key]
        if network == 'grpc':
            vm['path'] = query['serviceName']
        uri = 'vmess://' + base64.urlsafe_b64encode(json.dumps(vm).encode()).decode()
        endpoint = _endpoint(uri)
        if endpoint.error:
            raise ValueError('Invalid VMess JSON')
        return endpoint
    else:
        auth = _string(settings.get('id') if protocol == 'vless' else settings.get('password'))
        scheme = protocol
        if protocol == 'vless':
            query['encryption'] = _string(settings.get('encryption', 'none'))
            if settings.get('flow'):
                query['flow'] = _string(settings['flow'])
    uri = f'{scheme}://{quote(auth, safe="")}@{host}:{port}?{urlencode(query)}#{quote(name)}'
    endpoint = _endpoint(uri)
    if endpoint.error:
        raise ValueError('Invalid JSON outbound')
    if authority:
        endpoint.outbound['streamSettings']['grpcSettings']['authority'] = authority
    if tls.get('enableSessionResumption'):
        endpoint.outbound['streamSettings']['tlsSettings']['enableSessionResumption'] = True
    digest = hashlib.sha256(json.dumps(endpoint.outbound, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return replace(endpoint, key=digest)


def _duration(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[1-9][0-9]{0,2})(?:ms|s|m)', value):
        raise ValueError('Invalid probe duration')
    return value


def _balancer(source, definition, name):
    _object(definition, ('tag', 'selector', 'fallbackTag', 'strategy'))
    selectors = definition.get('selector')
    if not isinstance(selectors, list) or not 1 <= len(selectors) <= 64 or any(not _string(v, 128) for v in selectors):
        raise ValueError('Invalid balancer selectors')
    selected = [o for o in source['outbounds'] if any(_string(o.get('tag', ''), 128).startswith(prefix) for prefix in selectors)]
    if not 1 <= len(selected) <= 64:
        raise ValueError('Invalid balancer members')
    members = tuple(outbound_endpoint(o, o.get('remarks') or o.get('tag') or name) for o in selected)
    tags = [o['tag'] for o in selected]
    if len(set(tags)) != len(tags):
        raise ValueError('Duplicate outbound tags')
    fallback = definition.get('fallbackTag')
    if fallback is not None and fallback not in tags:
        raise ValueError('Balancer fallback must be a selected proxy')
    strategy = _object(definition.get('strategy', {'type': 'random'}), ('type', 'settings'))
    kind = strategy.get('type', 'random')
    if kind not in STRATEGIES:
        raise ValueError('Unsupported balancer strategy')
    params = _object(strategy.get('settings', {}), ('expected', 'maxRTT', 'tolerance', 'baselines'))
    if params and kind != 'leastLoad':
        raise ValueError('Unsupported strategy settings')
    params = params.copy()
    if 'expected' in params and (type(params['expected']) is not int or not 1 <= params['expected'] <= len(members)):
        raise ValueError('Invalid leastLoad expected')
    if 'maxRTT' in params:
        _duration(params['maxRTT'])
    if 'tolerance' in params and (type(params['tolerance']) not in (float, int) or not 0 <= params['tolerance'] <= 1):
        raise ValueError('Invalid tolerance')
    if 'baselines' in params:
        if not isinstance(params['baselines'], list) or len(params['baselines']) > 8:
            raise ValueError('Invalid baselines')
        for value in params['baselines']:
            _duration(value)
    observation = source.get('observatory') or {}
    if not isinstance(observation, dict):
        raise ValueError('Invalid observatory')
    probe = observation.get('probeUrl', 'https://www.google.com/generate_204')
    parts = urlsplit(_string(probe))
    if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.fragment or not probe.isascii() or any(c.isspace() for c in probe):
        raise ValueError('Invalid observation URL')
    interval = _duration(observation.get('probeInterval', '10s'))
    concurrency = observation.get('enableConcurrency', True)
    if type(concurrency) is not bool:
        raise ValueError('Invalid observation concurrency')
    settings = {'strategy': {'type': kind, **({'settings': params} if params else {})},
                'fallback': tags.index(fallback) if fallback is not None else None,
                'probe_url': probe, 'probe_interval': interval, 'concurrency': concurrency}
    digest = hashlib.sha256(json.dumps([settings, [m.outbound for m in members]], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return Endpoint(digest, _safe_name(name, source), '', 'balancer', 'mixed', 'mixed', _country(name),
                    {'protocol': 'balancer'}, None, settings, members)


def parse_json_subscription(text):
    try:
        data = json.loads(text)
        profiles = data if isinstance(data, list) else [data]
        if not 1 <= len(profiles) <= 512:
            raise ValueError
        result = []
        for source in profiles:
            if not isinstance(source, dict) or not isinstance(source.get('outbounds'), list) or not 1 <= len(source['outbounds']) <= 128:
                raise ValueError
            name = source.get('remarks') or source.get('remark') or source.get('name')
            if not isinstance(name, str) or not name.strip():
                raise ValueError('Xray profile must have a source name')
            if automatic_profile(name):
                continue
            balances = (source.get('routing') or {}).get('balancers', [])
            if not isinstance(balances, list) or len(balances) > 8:
                raise ValueError
            if balances:
                for definition in balances:
                    try:
                        result.append(_balancer(source, definition, name))
                    except (ValueError, KeyError, TypeError, RecursionError):
                        key = hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()
                        result.append(Endpoint(key, _safe_name(name, source), '', 'balancer', '', '', _country(name), None,
                                               'Unsupported or invalid balancer configuration'))
            else:
                proxies = [o for o in source['outbounds'] if isinstance(o, dict) and o.get('protocol') not in ('freedom', 'blackhole', 'dns')]
                try:
                    if len(proxies) != 1:
                        raise ValueError
                    result.append(outbound_endpoint(proxies[0], name))
                except (ValueError, KeyError, TypeError, RecursionError):
                    key = hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()
                    result.append(Endpoint(key, _safe_name(name, source), '', 'json', '', '', _country(name), None,
                                           'Unsupported or invalid configuration'))
        return result
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise ValueError('Invalid Xray JSON subscription') from None


def public_balancer(endpoint):
    if not endpoint.balancer:
        return None
    return {'strategy': endpoint.balancer['strategy']['type'], 'member_count': len(endpoint.members),
            'members': [{'name': m.name, 'server': m.server, 'protocol': m.protocol, 'transport': m.transport, 'port': m.outbound['settings']['port']}
                        for m in endpoint.members]}


def configure_balancer(config, endpoint, routing):
    if not endpoint.members or not endpoint.balancer:
        raise ValueError('Missing balancer members')
    info = endpoint.balancer
    outbounds = [dict(copy.deepcopy(m.outbound), tag=f'member-{i}') for i, m in enumerate(endpoint.members)]
    # First proxy is also a safe fallback for missing initial observations.
    if info['fallback'] is not None:
        i = info['fallback']
        outbounds.insert(0, outbounds.pop(i))
    outbounds += [{'protocol': 'freedom', 'tag': 'direct'}, {'protocol': 'blackhole', 'tag': 'block'}]
    rules = copy.deepcopy(routing[0]['rules']) if routing else []
    for rule in rules:
        if rule.get('outboundTag') == 'proxy':
            rule.pop('outboundTag')
            rule['balancerTag'] = 'subscription-balancer'
    default_direct = routing and routing[1]
    rules.append({'type': 'field', 'inboundTag': ['probe'], 'network': 'tcp,udp',
                  **({'outboundTag': 'direct'} if default_direct else {'balancerTag': 'subscription-balancer'})})
    balance = {'tag': 'subscription-balancer', 'selector': ['member-'], 'strategy': copy.deepcopy(info['strategy'])}
    if info['fallback'] is not None:
        balance['fallbackTag'] = f"member-{info['fallback']}"
    config['outbounds'] = outbounds
    config['routing'] = {'domainStrategy': routing[0]['domainStrategy'] if routing else 'AsIs', 'rules': rules, 'balancers': [balance]}
    config['observatory'] = {'subjectSelector': ['member-'], 'probeUrl': info['probe_url'],
                             'probeInterval': info['probe_interval'], 'enableConcurrency': info['concurrency']}
