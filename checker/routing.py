"""Compile a locally trusted Happ routing profile for Xray."""
import base64
import ipaddress
import json
import re
from urllib.parse import urlsplit


def decode_profile(profile):
    if profile is None or profile == "happ://routing/off":
        return None
    if isinstance(profile, str):
        match = re.fullmatch(r"happ://routing/(?:onadd|add)/([\w+/=-]+)", profile)
        if not match:
            raise ValueError("Invalid Happ link")
        data = match[1]
        profile = json.loads(base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True))
    if not isinstance(profile, dict) or "GlobalProxy" not in profile:
        raise ValueError("Expected a Happ profile with GlobalProxy")
    return profile


def routing_rules(profile, protected_urls):
    profile = decode_profile(profile)
    if profile is None:
        return None
    default = str(profile["GlobalProxy"]).lower()
    strategy = profile.get("DomainStrategy", "AsIs")
    if default not in ("true", "false") or strategy not in ("AsIs", "IPIfNonMatch", "IPOnDemand"):
        raise ValueError("Invalid Happ routing settings")
    rules = []

    def add(tag, field, values):
        if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
            raise ValueError("Invalid Happ rule")
        if values:
            rules.append({"type": "field", "outboundTag": tag, field: values})

    domains, ips = [], []
    for url in protected_urls:
        host = urlsplit(url).hostname
        try:
            ips.append(str(ipaddress.ip_address(host)))
        except ValueError:
            domains.append("full:" + host)
    add("proxy", "domain", domains)
    add("proxy", "ip", ips)
    for action in ("Block", "Proxy", "Direct"):
        for suffix, field in (("Sites", "domain"), ("Ip", "ip")):
            add(action.lower(), field, profile.get(action + suffix, []))
    return {"domainStrategy": strategy, "rules": rules}, default == "false"
