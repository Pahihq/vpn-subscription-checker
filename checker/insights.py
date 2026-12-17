"""Cross-country service comparisons and exit-ASN outage summaries."""
from collections import defaultdict


def insights(rows):
    """Return JSON-safe summaries from a cycle's result rows."""
    endpoint_rows = {}
    for row in rows or []:
        if isinstance(row, dict) and row.get('key'):
            endpoint_rows.setdefault(str(row['key']), row)
    empty = lambda: {'ok': 0, 'failed': 0, 'restricted': 0, 'checked': 0}
    countries = defaultdict(lambda: defaultdict(empty))
    asns = defaultdict(lambda: defaultdict(lambda: {**empty(), 'endpoints': set()}))
    providers = {}
    excluded_routed = 0
    for key, row in endpoint_rows.items():
        if row.get('routed_locally'):
            excluded_routed += 1
            continue
        country = row.get('geo_country')
        ip, asn = row.get('exit_ip'), row.get('asn')
        seen = set()
        for item in row.get('services') or []:
            if not isinstance(item, dict) or not item.get('name'):
                continue
            name = str(item['name'])
            if name in seen:
                continue
            seen.add(name)
            status = str(item.get('status', '')).upper()
            bucket = {'OK': 'ok', 'RESTRICTED': 'restricted', 'FAILED': 'failed', 'OFFLINE': 'failed', 'ERROR': 'failed', 'INVALID RESPONSE': 'failed'}.get(status)
            if bucket is None:
                continue
            if country:
                rec = countries[str(country)][name]
                rec[bucket] += 1
                rec['checked'] += 1
            if asn and ip:
                asn = str(asn).upper().removeprefix('AS')
                rec = asns[asn][name]
                rec[bucket] += 1
                rec['checked'] += 1
                rec['endpoints'].add(key)
                providers[asn] = row.get('asn_org') or ''
    outages = []
    for asn, services in sorted(asns.items()):
        for name, rec in sorted(services.items()):
            if rec['failed'] >= 3 and rec['failed'] / rec['checked'] >= 0.8:
                outages.append({'asn': asn, 'provider': providers.get(asn, ''), 'service': name, 'failed': rec['failed'], 'checked': rec['checked'], 'endpoint_count': len(rec['endpoints'])})
    coverage = any(len(rec['endpoints']) >= 3 for services in asns.values() for rec in services.values())
    by_country = {c: dict(sv) for c, sv in countries.items()}
    return {'by_country': by_country, 'services': sorted({name for country in by_country.values() for name in country}), 'provider_outages': outages, 'provider_coverage': coverage, 'excluded_routed': excluded_routed, 'threshold': {'min_failed_endpoints': 3, 'min_failure_ratio': 0.8}}
