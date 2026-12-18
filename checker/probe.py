"""Bounded HTTP checks through the endpoint’s local Xray instance."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit, quote

from .routing import routing_rules
from .xray import xray_session, XrayConfigError, XrayRuntimeError

DEFAULT_IP_URLS = ["https://api.ipify.org?format=json", "https://ipaddress.ai/json"]
DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
MAX_BODY = 262144
BANK_CA_BUNDLE = "/usr/local/share/vpn-checker/bank-ca.pem"
BROWSER_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def _url(value):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 8192:
        raise ValueError("URL must be a string")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.fragment or any(ord(c) < 33 or ord(c) == 127 for c in value)):
        raise ValueError("Only HTTPS URLs without credentials or fragments are allowed")
    _ = parsed.port
    return value


def validate_checks(raw):
    if not isinstance(raw, dict):
        raise ValueError("checks must be an object")
    urls = raw.get("ip_urls", DEFAULT_IP_URLS)
    if not isinstance(urls, list) or len(urls) != 2:
        raise ValueError("ip_urls must contain exactly two independent HTTPS URLs")
    urls = [_url(u) for u in urls]
    if urlsplit(urls[0]).hostname == urlsplit(urls[1]).hostname:
        raise ValueError("ip_urls must use different hosts")
    fallbacks = raw.get("ip_fallback_urls", [[], []])
    if (not isinstance(fallbacks, list) or len(fallbacks) != 2 or
            any(not isinstance(group, list) or len(group) > 2 for group in fallbacks)):
        raise ValueError("ip_fallback_urls must contain two lists of up to two URLs")
    fallbacks = [[_url(value) for value in group] for group in fallbacks]
    hosts = [{urlsplit(value).hostname for value in [primary, *group]}
             for primary, group in zip(urls, fallbacks)]
    if hosts[0] & hosts[1]:
        raise ValueError("IP provider groups must use independent hosts")
    doh_url = _url(raw.get("doh_url", DEFAULT_DOH_URL))
    if urlsplit(doh_url).query:
        raise ValueError("doh_url must not have a query string")
    retries = raw.get("retries", 3)
    timeout = raw.get("timeout_seconds", 5)
    threshold = raw.get("latency_threshold_ms", 1500)
    budget = raw.get("max_endpoint_seconds", 75)
    if isinstance(retries, bool) or not isinstance(retries, int) or not 1 <= retries <= 3:
        raise ValueError("retries must be 1..3")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 30:
        raise ValueError("timeout_seconds must be 0.1..30")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 1 <= threshold <= 60000:
        raise ValueError("latency_threshold_ms must be 1..60000")
    if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not 1 <= budget <= 300:
        raise ValueError("max_endpoint_seconds must be 1..300")
    services = raw.get("services", [])
    if not isinstance(services, list) or len(services) > 544:
        raise ValueError("services must be a list of at most 544 entries")
    normalized = []
    names = set()
    for service in services:
        if not isinstance(service, dict) or not isinstance(service.get("name"), str) or not service["name"].strip() or len(service["name"]) > 80:
            raise ValueError("service name is required")
        name = service["name"].strip()
        if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in name) or name.casefold() in names:
            raise ValueError("service names must be unique and contain no control characters")
        names.add(name.casefold())
        kind = service.get("kind", "http")
        if kind not in ("http", "json", "content", "media", "gemini", "head"):
            raise ValueError("unsupported service kind")
        item = dict(service, name=name, kind=kind, url=_url(service.get("url")))
        if kind == "gemini":
            if not re.fullmatch(
                r"https://generativelanguage[.]googleapis[.]com/v1beta/models/gemini-[a-zA-Z0-9.-]+:generateContent",
                item["url"],
            ):
                raise ValueError("invalid Gemini API URL")
        limit = item.get("max_body_bytes", 1024 if kind == "media" else MAX_BODY)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_BODY or (kind == "media" and limit > 1024):
            raise ValueError("invalid max_body_bytes")
        item["max_body_bytes"] = limit
        if not isinstance(item.get('status_only', False), bool) or (item.get('status_only') and kind != 'http'):
            raise ValueError('status_only requires an HTTP status check')
        if not isinstance(item.get("required", False), bool):
            raise ValueError("required must be boolean")
        status = item.get("expected_status", 206 if kind == "media" else 200)
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ValueError("invalid expected_status")
        item["expected_status"] = status
        if kind == "content" and (not isinstance(item.get("contains"), str) or not item["contains"]):
            raise ValueError("content checks require contains")
        if kind == "json" and (not isinstance(item.get("json_path"), str) or "json_equals" not in item):
            raise ValueError("JSON checks require json_path and json_equals")
        normalized.append(item)
    return dict(routing=routing_rules(raw.get("routing"), [*urls, *(u for group in fallbacks for u in group), doh_url]), ip_urls=urls, ip_fallback_urls=fallbacks, doh_url=doh_url, retries=retries, timeout_seconds=timeout,
                latency_threshold_ms=threshold, max_endpoint_seconds=budget, services=normalized)


def transfer_limit():
    """Rate per curl transfer, in KiB/s. Zero explicitly disables throttling."""
    value = os.getenv("CHECK_RATE_KIB", "512")
    if not re.fullmatch(r"[0-9]{1,6}", value):
        raise ValueError("CHECK_RATE_KIB must be 0..999999")
    return ["--limit-rate", f"{int(value)}K"] if int(value) else []


def _location(body):
    try:
        return location_fields(json.loads(body))
    except (ValueError, RecursionError):
        return {}


def location_fields(data):
    """Allow only public location fields from the IP provider or disk cache."""
    if not isinstance(data, dict):
        return {}
    result = {}
    lat, lon = data.get("latitude"), data.get("longitude")
    if type(lat) in (float, int) and type(lon) in (float, int) and -90 <= lat <= 90 and -180 <= lon <= 180:
        result.update(latitude=lat, longitude=lon)
    country = data.get("country_iso", data.get("geo_country"))
    if isinstance(country, str) and re.fullmatch("[A-Z]{2}", country):
        result["geo_country"] = country
    asn = str(data.get("asn", "")).upper()
    if re.fullmatch(r"(AS)?[0-9]{1,10}", asn):
        result["asn"] = "AS" + asn.removeprefix("AS")
    org = data.get("asn_org")
    if isinstance(org, str) and org.isprintable() and "://" not in org:
        result["asn_org"] = org[:128]
    return result


def _curl(url, proxy, timeout, media=False, dns=False, max_body_bytes=MAX_BODY, gemini_key=None, head=False, bypass_rate_limit=False, user_agent=None, ca_bundle=None, status_only=False):
    # -q must be first: ignore curlrc. Explicit empty noproxy defeats both
    # NO_PROXY and no_proxy, including wildcard values inherited from the host.
    with tempfile.TemporaryDirectory() as directory:
        body_path = os.path.join(directory, "body")
        headers_path = os.path.join(directory, "headers")
        stderr_path = os.path.join(directory, "stderr")
        cmd = [shutil.which("curl") or "curl", "-q", "--config", "-", "--globoff", "--silent", "--show-error",
               "--noproxy", "", "--proto", "=https", "--max-time", str(timeout),
               "--connect-timeout", str(timeout),
               "--dump-header", headers_path,
               "--output", body_path, "--write-out", "%{json}"]
        if not head:
            cmd += ['--max-filesize', str(max_body_bytes)]
        if user_agent:
            cmd += ['--user-agent', user_agent]
        if ca_bundle:
            cmd += ['--cacert', ca_bundle]
        if status_only:
            cmd += ['--range', '0-1023']
        if not bypass_rate_limit:
            cmd += transfer_limit()
        if head:
            cmd += ["--head"]
        if media:
            cmd += ["--range", "0-1023"]
        if dns:
            cmd += ["--header", "accept: application/dns-json"]
        escaped = url.replace("\\", "\\\\").replace('"', '\\"')
        config = f'proxy = "{proxy}"\nurl = "{escaped}"\n'.encode("ascii")
        if gemini_key:
            config += f'header = "x-goog-api-key: {gemini_key}"\n'.encode("ascii")
            cmd += ["--json", json.dumps({
                "contents": [{"parts": [{"text": "Reply with exactly OK"}]}],
                "generationConfig": {"maxOutputTokens": 64, "temperature": 0},
            })]
        try:
            with open(stderr_path, "w+b") as stderr:
                proc = subprocess.run(cmd, input=config, stdout=subprocess.PIPE, stderr=stderr,
                                      timeout=timeout + 2, check=False)
                stderr.seek(0)
                diagnostic = stderr.read(4096).decode("utf-8", "replace").lower()
            metrics = json.loads(proc.stdout.decode("utf-8", "replace"))
            # Keep only fixed diagnostic categories, never curl's potentially sensitive text.
            metrics["_exit_code"] = proc.returncode
            metrics["_reset"] = proc.returncode in (55, 56) and "connection reset" in diagnostic
            if media:
                try:
                    with open(headers_path, "rb") as f:
                        headers = f.read(16384).decode("iso-8859-1")
                    match = re.search(r"(?im)^content-range:\s*bytes\s+0-(\d+)/(?:\d+|\*)\s*$", headers)
                    metrics["content_range_end"] = int(match.group(1)) if match else None
                except OSError:
                    metrics["content_range_end"] = None
            try:
                with open(body_path, "rb") as f:
                    body = f.read(max_body_bytes + 1)
            except FileNotFoundError:
                body = b""
            if (status_only and proc.returncode in (0, 63)
                    and 100 <= metrics.get('http_code', 0) <= 599
                    and metrics.get('ssl_verify_result') == 0):
                # GET status probes intentionally stop at the size cap. This proves
                # HTTP availability, never the contents or a complete page load.
                return metrics, b'', ''
            if len(body) > max_body_bytes:
                return metrics, b"", "response too large"
            error = "" if proc.returncode == 0 else "response too large" if proc.returncode == 63 else "network error"
            return metrics, body, error
        except subprocess.TimeoutExpired:
            return {"_process_timeout": True}, b"", "network error"
        except (OSError, ValueError):
            return {}, b"", "network error"


def _ip(body):
    try:
        try:
            data = json.loads(body)
        except ValueError:
            data = body.decode("utf-8").strip()
        candidate = data.get("ip") if isinstance(data, dict) else data
        if isinstance(candidate, str) and '\n' in candidate:
            # Cloudflare Trace: exactly one validated ip= line, never an HTML scrape.
            entries = [line[3:].strip() for line in candidate.splitlines() if line.startswith('ip=')]
            candidate = entries[0] if len(entries) == 1 else None
        return str(ipaddress.ip_address(candidate)) if isinstance(candidate, str) else None
    except (ValueError, TypeError, RecursionError):
        return None


def _timings(metrics):
    def ms(key):
        value = metrics.get(key)
        return round(value * 1000, 1) if isinstance(value, (int, float)) and value > 0 else None
    return {"socks_ms": ms("time_connect"), "tls_ms": ms("time_appconnect"),
            "http_ms": ms("time_starttransfer") if metrics.get("http_code") else None,
            "total_ms": ms("time_total")}

def _connection(metrics, error=""):
    """Evidence from this HTTPS request, not the independent DoH lookup.

    Curl's time_connect is the TCP connection to the loopback SOCKS proxy.
    A SOCKS success alone is not proof that Xray connected to the destination.
    TLS verification error 60 proves a peer certificate was received, but does
    not prove that the peer is the intended service.
    """
    code = metrics.get("_exit_code", metrics.get("exitcode"))
    http = bool(metrics.get("http_code"))
    tls_valid = http or bool(metrics.get("time_appconnect", 0))
    verification_failed = code == 60 and not tls_valid
    proxy_connected = bool(metrics.get("time_connect", 0)) or tls_valid or verification_failed
    if http:
        outcome = "HTTP RESPONSE"
    elif verification_failed:
        outcome = "TLS VERIFICATION FAILED"
    elif code == 97 or (code == 7 and not proxy_connected):
        outcome = "SOCKS FAILURE"
    elif code == 28 or metrics.get("_process_timeout"):
        outcome = "TIMEOUT"
    elif metrics.get("_reset"):
        outcome = "CONNECTION RESET"
    elif code == 35:
        outcome = "TLS HANDSHAKE FAILED"
    elif error or (isinstance(code, int) and code != 0):
        outcome = "NETWORK ERROR"
    else:
        outcome = "UNKNOWN"
    return {
        "proxy": "CONNECTED" if proxy_connected else "FAILED" if outcome == "SOCKS FAILURE" else "UNKNOWN",
        "target": "CONFIRMED" if tls_valid else "PEER REACHED" if verification_failed else "UNCONFIRMED",
        "tls": "VALID" if tls_valid else "VERIFICATION FAILED" if verification_failed else "UNCONFIRMED",
        "http": "OBSERVED" if http else "NOT OBSERVED",
        "outcome": outcome,
    }


def _dns(host, proxy, timeout, doh_url, deadline):
    evidence = False
    for record in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ("NO ANSWER", True) if evidence else ("NOT CHECKED", False)
        url = f"{doh_url}?name={quote(host, safe='')}&type={record}"
        metrics, body, error = _curl(url, proxy, min(timeout, remaining), dns=True)
        code = metrics.get("http_code", 0)
        if code in (403, 429):
            return "RESTRICTED", True
        if error or code != 200:
            return "FAILED", evidence or bool(code)
        evidence = True
        try:
            data = json.loads(body)
            status = data["Status"]
            if status == 3:
                return "NO ANSWER", True
            if status != 0:
                return "FAILED", True
            record_type = 1 if record == "A" else 28
            for answer in data.get("Answer", []):
                if answer.get("type") == record_type:
                    ipaddress.ip_address(answer["data"])
                    return "OK", True
        except (ValueError, AttributeError, KeyError, TypeError, RecursionError):
            return "INVALID RESPONSE", True
    return "NO ANSWER", evidence


def _gemini_status(code, body):
    text = body.decode("utf-8", "replace")
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        message = payload["error"].get("message")
        if isinstance(message, str):
            text = message
    text = " ".join(text.casefold().split())
    if re.search(r"(location|country|region).{0,55}(not supported|unsupported|unavailable)|"
                 r"(not available|unavailable|isn.t available).{0,50}(country|region|location)|"
                 r"недоступ.{0,45}(стране|регионе)|(страна|регион).{0,30}не поддерж", text):
        return "RESTRICTED"
    if code != 200 or (isinstance(payload, dict) and payload.get("error")):
        return "FAILED"
    try:
        candidate = payload["candidates"][0]
        parts = candidate["content"]["parts"]
        reply = "".join(part["text"] for part in parts if not part.get("thought"))
        if candidate.get("finishReason", "STOP") == "STOP" and reply.strip() == "OK":
            return "OK"
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        pass
    return "INVALID RESPONSE"


def _skipped(service):
    return dict(name=service["name"], status="NOT CHECKED", latency_ms=None,
                required=service.get("required", False), kind=service["kind"],
                dns="NOT CHECKED", connection=_connection({}))


def _request_route(proxy, url, routing=None):
    if hasattr(proxy, 'route_for'):
        return proxy.route_for(url)
    return 'UNKNOWN' if routing else 'PROXY'


def _service(service, proxy, timeout, deadline, doh_url=DEFAULT_DOH_URL, routing=None, bank_hosts=()):
    options = {"head": True} if service["kind"] == "head" else {}
    if service['kind'] != 'gemini' and routing and (routing[1] or any(rule.get('outboundTag') == 'direct' for rule in routing[0].get('rules', []))):
        options['user_agent'] = BROWSER_USER_AGENT
    if urlsplit(service['url']).hostname in bank_hosts:
        options['ca_bundle'] = BANK_CA_BUNDLE
    if service.get('status_only'):
        options['status_only'] = True
    if service["kind"] == "gemini":
        key = os.getenv("GEMINI_API_KEY", "").strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", key):
            return _skipped(service)
        options["gemini_key"] = key
        timeout = max(timeout, 15)
    metrics, body, error = _curl(service["url"], proxy, min(timeout, max(0.01, deadline - time.monotonic())),
                                 service["kind"] == "media", max_body_bytes=service["max_body_bytes"], **options)
    code = metrics.get("http_code", 0)
    status = "FAILED"
    if code in (403, 429):
        status = "RESTRICTED"
    elif not error and (service["kind"] == "head" or service.get("status_only")):
        status = "OK" if 200 <= code < 300 or code in (301, 302, 303, 307, 308) else "FAILED"
    elif not error and service["kind"] == "gemini":
        status = _gemini_status(code, body)
    elif not error and code == service["expected_status"]:
        status = "OK"
        if service["kind"] == "media" and (not body or len(body) > 1024 or metrics.get("content_range_end") != len(body) - 1):
            status = "INVALID RESPONSE"
        elif service["kind"] == "content" and service["contains"].encode() not in body:
            status = "INVALID RESPONSE"
        elif service["kind"] == "json":
            try:
                value = json.loads(body)
                for part in service["json_path"].split("."):
                    value = value[part]
                if value != service["json_equals"]:
                    status = "INVALID RESPONSE"
            except (ValueError, KeyError, TypeError, IndexError, RecursionError):
                status = "INVALID RESPONSE"
    timing = _timings(metrics)
    connection = _connection(metrics, error)
    route = _request_route(proxy, service["url"], routing)
    hostname = urlsplit(service["url"]).hostname
    if service["kind"] == "head" or service.get("status_only"):
        dns, doh_evidence = "NOT CHECKED", False
    else:
        try:
            ipaddress.ip_address(hostname)
            dns, doh_evidence = "IP LITERAL", False
        except ValueError:
            dns, doh_evidence = _dns(hostname, proxy, timeout, doh_url, deadline)
    return {"name": service["name"], "status": status, "latency_ms": timing["total_ms"],
            "required": service.get("required", False), "kind": service["kind"],
            "http_status": code, "dns": dns, "timings": timing, "connection": connection, "route": route,
            "traffic_observed": (connection["target"] != "UNCONFIRMED" and route == "PROXY") or doh_evidence}


def _run_services(checks, proxy, deadline, ip_verified):
    def run(service):
        if time.monotonic() >= deadline:
            return _skipped(service)
        return _service(service, proxy, checks["timeout_seconds"], deadline, checks["doh_url"], checks.get("routing"), checks.get("bank_hosts", ()))

    services = checks["services"]
    # Preserve ordering and prioritize full probes over bulk HEAD requests.
    rows = [run(item) if item["kind"] != "head" and not item.get("status_only") else None for item in services]
    pending = [i for i, row in enumerate(rows) if row is None]
    if pending:
        reachable = bool(checks.get("routing")) or ip_verified or not any(rows) or any(row and row.get("traffic_observed") for row in rows)
        with ThreadPoolExecutor(max_workers=8) as pool:
            probes = (services[i] for i in pending)
            for i, row in zip(pending, pool.map(run if reachable else _skipped, probes)):
                rows[i] = row
    return rows


def check_endpoint(endpoint, checks, xray_binary):
    result = {"status": "UNKNOWN", "latency_ms": None, "exit_ip": None,
              "attempts": 0, "detail": "", "services": [], "health_checks": []}
    deadline = time.monotonic() + checks["max_endpoint_seconds"]
    try:
        endpoint_error = getattr(endpoint, "error", None) if not isinstance(endpoint, dict) else endpoint.get("error")
        if endpoint_error:
            result.update(status="CONFIG ERROR", detail="Unsupported or invalid configuration" if endpoint_error != "Unsupported or invalid configuration" else endpoint_error)
            return result
        with xray_session(endpoint, xray_binary, checks.get("routing")) as proxy:
            if not isinstance(proxy, str) or not re.fullmatch(r"socks5h://[0-9a-f]+:[0-9a-f]+@127\.0\.0\.1:[0-9]{1,5}", proxy):
                raise XrayRuntimeError("invalid proxy")
            observations = []
            locations = {}
            attempted_providers = set()
            for provider, primary in enumerate(checks["ip_urls"], 1):
                verified = False
                attempt = 0
                fallback_groups = checks.get('ip_fallback_urls', [[], []])
                for url in [primary, *fallback_groups[provider - 1]]:
                    for _ in range(checks["retries"]):
                        if time.monotonic() >= deadline:
                            break
                        attempted_providers.add(provider)
                        attempt += 1
                        result["attempts"] += 1
                        metrics, body, error = _curl(url, proxy, min(checks["timeout_seconds"], max(0.01, deadline - time.monotonic())))
                        code = metrics.get("http_code", 0)
                        ip = _ip(body) if not error and code == 200 else None
                        timings = _timings(metrics)
                        if ip:
                            locations[ip] = _location(body)
                        observations.append((ip, code, timings))
                        result["health_checks"].append({
                            "provider": provider, "attempt": attempt, "source": urlsplit(url).hostname,
                            "route": _request_route(proxy, url, checks.get('routing')),
                            "http_status": code,
                            "status": "OK" if ip else "RESTRICTED" if code in (403, 429) else "INVALID RESPONSE" if code else "FAILED",
                            "timings": timings, "connection": _connection(metrics, error)})
                        if ip:
                            verified = True
                            break
                        if code in (403, 429) or metrics.get('_exit_code') in (35, 60):
                            break  # TLS rejection/invalid cert won't improve by immediate retry.
                    if verified:
                        break
            ips = [item for item in observations if item[0]]
            if ips:
                if getattr(endpoint, "balancer", None):
                    result["exit_ips"] = list(dict.fromkeys(item[0] for item in ips))
                result["exit_ip"] = ips[0][0]
                result.update(locations.get(result["exit_ip"], {}))
                result["latency_ms"] = ips[0][2]["total_ms"]
            observed_ips = set(item[0] for item in ips)
            site_cache = checks.get('_site_cache')
            if site_cache is not None and len(observed_ips) == 1 and not getattr(endpoint, 'balancer', None):
                ip = next(iter(observed_ips))
                try:
                    result['services'], result['services_shared'] = site_cache.get(
                        ip, lambda: _run_services(checks, proxy, deadline, True),
                        timeout=max(.01, deadline - time.monotonic()))
                except TimeoutError:
                    result['services'] = [_skipped(item) for item in checks['services']]
                result['services_ip'] = ip
            else:
                result["services"] = _run_services(checks, proxy, deadline, bool(ips))
            banks = set(checks.get("bank_names", []))
            for service in result["services"]:
                if service["name"] in banks:
                    service["is_bank"] = True
            traffic_observed = any(
                check["connection"]["target"] != "UNCONFIRMED" for check in result["health_checks"]
            ) or any(
                service.get("traffic_observed") for service in result["services"]
            )
            if len(ips) >= 2:
                result["status"] = "ONLINE"
            elif ips:
                result["status"] = "DEGRADED"
            elif len(attempted_providers) == len(checks["ip_urls"]) and not traffic_observed:
                result["status"] = "OFFLINE"
            if result["status"] == "ONLINE" and not getattr(endpoint, "balancer", None) and len({row[0] for row in ips}) > 1 and len({ipaddress.ip_address(row[0]).version for row in ips}) == 1:
                result["status"] = "DEGRADED"
            if result["status"] == "ONLINE" and any(s["required"] and s["status"] != "OK" for s in result["services"]):
                result["status"] = "DEGRADED"
            if result["status"] == "ONLINE" and result["latency_ms"] is not None and result["latency_ms"] > checks["latency_threshold_ms"]:
                result["status"] = "HIGH LATENCY"
            result["detail"] = {
                "ONLINE": "Both IP checks succeeded",
                "DEGRADED": "Partial verification or required service failure",
                "HIGH LATENCY": "IP checks succeeded and latency exceeds the threshold",
                "OFFLINE": "No TLS or HTTP response through tunnel",
                "UNKNOWN": "IP verification incomplete with observed traffic" if traffic_observed else "IP verification did not finish",
            }[result["status"]]
    except XrayConfigError:
        result.update(status="CONFIG ERROR", detail="Invalid endpoint configuration")
    except XrayRuntimeError:
        result.update(status="UNKNOWN", detail="Xray could not start or exited")
    return result
