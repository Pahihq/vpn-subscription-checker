"""Subscription URI parsing and isolated Xray processes.

Only explicitly understood URI fields are accepted. No arbitrary Xray JSON is
loaded from subscriptions. Error messages must never contain subscription data.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit


@dataclass(frozen=True)
class Endpoint:
    key: str
    name: str
    server: str
    protocol: str
    transport: str
    security: str
    country: str
    outbound: dict | None = field(repr=False)
    error: str | None
    balancer: dict | None = field(default=None, repr=False)
    members: tuple = field(default=(), repr=False)


class XrayConfigError(Exception):
    pass


class XrayRuntimeError(Exception):
    pass


def _b64(data: str) -> bytes:
    s = data.strip()
    if not re.fullmatch(r"[A-Za-z0-9_+/=-]+", s):
        raise ValueError("Invalid base64")
    return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)


def _label(s: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", s)
    s = re.sub(r"\S+://\S+", "[link]", s)
    return " ".join(s.split())[:100] or "Unnamed server"


def _country(label: str) -> str:
    match = re.search(r"([\U0001f1e6-\U0001f1ff]{2})", label)
    if match:
        return "".join(chr(ord(c) - 0x1f1e6 + 65) for c in match.group(1))
    match = re.search(r"(?:^|[\s\[\(])([A-Z]{2})(?=$|[\s\]\)])", label)
    return match.group(1) if match else ""


def _query(query: str) -> dict:
    result = {}
    for k, v in parse_qsl(query, keep_blank_values=True, strict_parsing=True):
        if k in result:
            raise ValueError("Duplicate URI parameter")
        result[k] = v
    return result


def _stream(q: dict, default_security: str) -> tuple[dict, str, str]:
    network = q.pop("type", "tcp") or "tcp"
    network = {"tcp": "raw", "ws": "websocket", "splithttp": "xhttp"}.get(network, network)
    if network not in {"raw", "websocket", "grpc", "xhttp", "httpupgrade"}:
        raise ValueError("Unsupported transport")
    security = q.pop("security", default_security) or "none"
    if security not in {"none", "tls", "reality"}:
        raise ValueError("Unsupported security")
    if security == "reality" and network in {"websocket", "httpupgrade"}:
        raise ValueError("Unsupported REALITY transport")
    s = {"network": network, "security": security}
    path, host = q.pop("path", ""), q.pop("host", "")
    if network == "websocket":
        s["wsSettings"] = {**({"path": path} if path else {}), **({"host": host} if host else {})}
    elif network == "httpupgrade":
        s["httpupgradeSettings"] = {**({"path": path} if path else {}), **({"host": host} if host else {})}
    elif network == "xhttp":
        mode = q.pop("mode", "auto") or "auto"
        if mode not in {"auto", "packet-up", "stream-up", "stream-one"}:
            raise ValueError("Unsupported XHTTP mode")
        s["xhttpSettings"] = {"mode": mode, **({"path": path} if path else {}), **({"host": host} if host else {})}
    elif network == "grpc":
        if path or host:
            raise ValueError("Unsupported gRPC parameter")
        mode = q.pop("mode", "gun") or "gun"
        if mode not in {"gun", "multi"}:
            raise ValueError("Unsupported gRPC mode")
        s["grpcSettings"] = {"serviceName": q.pop("serviceName", ""), "multiMode": mode == "multi"}
    elif path or host:
        raise ValueError("Unsupported raw transport parameter")
    sni = q.pop("sni", "")
    fp = q.pop("fp", "")
    alpn = q.pop("alpn", "")
    insecure = q.pop("allowInsecure", "0")
    if insecure not in {"0", "false", ""}:
        raise ValueError("Insecure TLS is unsupported")
    if security == "tls":
        tls = {}
        if sni: tls["serverName"] = sni
        if fp: tls["fingerprint"] = fp
        if alpn: tls["alpn"] = alpn.split(",")
        s["tlsSettings"] = tls
    elif security == "reality":
        pbk = q.pop("pbk", "")
        if not pbk or not sni:
            raise ValueError("REALITY requires public key and server name")
        reality = {"serverName": sni, "fingerprint": fp or "chrome", "password": pbk}
        for uri, config in (("sid", "shortId"), ("spx", "spiderX"), ("pqv", "mldsa65Verify")):
            val = q.pop(uri, "")
            if val: reality[config] = val
        if alpn: raise ValueError("Unsupported REALITY ALPN")
        s["realitySettings"] = reality
    elif sni or fp or alpn:
        raise ValueError("TLS parameters without TLS")
    return s, network, security


def _endpoint(uri: str) -> Endpoint:
    protocol = uri.split(":", 1)[0].lower()
    name, server, transport, security = "Unnamed server", "", "", ""
    try:
        if protocol not in {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2"}:
            raise ValueError("Unsupported protocol")
        if protocol == "vmess":
            obj = json.loads(_b64(uri.split("://", 1)[1]).decode("utf-8"))
            if not isinstance(obj, dict): raise ValueError("Invalid VMess")
            allowed = {"v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp"}
            if set(obj) - allowed or str(obj.get("type", "none")) not in {"", "none"}:
                raise ValueError("Unsupported VMess option")
            name, server = _label(str(obj.get("ps", ""))), str(obj["add"])
            port = int(obj["port"]); ident = str(uuid.UUID(str(obj["id"])))
            aid = int(obj.get("aid", 0) or 0)
            if aid != 0: raise ValueError("Legacy VMess alterId unsupported")
            cipher = str(obj.get("scy", "auto") or "auto")
            if cipher not in {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}:
                raise ValueError("Unsupported VMess cipher")
            q = {"type": str(obj.get("net", "tcp") or "tcp"), "security": str(obj.get("tls", "") or "none")}
            for f in ("host", "path", "sni", "alpn", "fp"):
                if obj.get(f): q[f] = str(obj[f])
            if q["type"] == "grpc" and "path" in q: q["serviceName"] = q.pop("path")
            stream, transport, security = _stream(q, "none")
            settings = {"address": server, "port": port, "id": ident, "security": cipher}
        else:
            u = urlsplit(uri)
            name = _label(unquote(u.fragment))
            q = _query(u.query)
            if protocol == "ss" and "@" not in u.netloc:
                decoded = _b64(u.netloc).decode("utf-8")
                u = urlsplit("ss://" + decoded + ("?" + u.query if u.query else "") + ("#" + u.fragment if u.fragment else ""))
            server, port = u.hostname or "", u.port
            auth = unquote(u.username or "")
            if protocol == "ss":
                if u.password is not None: auth += ":" + unquote(u.password)
                elif ":" not in auth: auth = _b64(auth).decode("utf-8")
                method, password = auth.split(":", 1)
                if method not in {"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} or not password:
                    raise ValueError("Unsupported Shadowsocks cipher")
                if q: raise ValueError("Unsupported Shadowsocks option")
                settings = {"address": server, "port": port, "method": method, "password": password}
                stream, transport, security = {"network": "raw", "security": "none"}, "raw", "none"
                protocol = "shadowsocks"
            elif protocol in {"hysteria2", "hy2"}:
                if u.password is not None:
                    auth += ":" + unquote(u.password)
                if not auth:
                    raise ValueError("Missing Hysteria authentication")
                if "insecure" in q:
                    if "allowInsecure" in q:
                        raise ValueError("Duplicate TLS verification setting")
                    q["allowInsecure"] = q.pop("insecure")
                mask = q.pop("fm", "")
                stream, transport, security = _stream(q, "tls")
                if transport != "raw" or security != "tls" or q:
                    raise ValueError("Unsupported Hysteria option")
                stream["network"] = transport = "hysteria"
                stream["tlsSettings"].setdefault("alpn", ["h3"])
                stream["hysteriaSettings"] = {"version": 2, "auth": auth}
                if mask:
                    if len(mask) > 4096:
                        raise ValueError("Hysteria finalmask is too large")
                    finalmask = json.loads(mask)
                    # shortcut: only QUIC congestion is accepted; extend the whitelist for other masks.
                    if (not isinstance(finalmask, dict) or set(finalmask) != {"quicParams"}
                            or not isinstance(finalmask["quicParams"], dict)
                            or set(finalmask["quicParams"]) != {"congestion"}
                            or finalmask["quicParams"]["congestion"] not in ("bbr", "reno", "brutal")):
                        raise ValueError("Unsupported Hysteria finalmask")
                    stream["finalmask"] = finalmask
                port = 443 if port is None else port
                settings = {"version": 2, "address": server, "port": port}
                protocol = "hysteria"
            else:
                if not auth or u.password is not None: raise ValueError("Invalid credentials")
                if protocol == "vless":
                    ident = str(uuid.UUID(auth))
                    encryption = q.pop("encryption", "none")
                    if encryption != "none": raise ValueError("Unsupported VLESS encryption")
                    flow = q.pop("flow", "")
                    if flow not in {"", "xtls-rprx-vision"}: raise ValueError("Unsupported VLESS flow")
                    settings = {"address": server, "port": port, "id": ident, "encryption": "none"}
                    if flow: settings["flow"] = flow
                else:
                    settings = {"address": server, "port": port, "password": auth}
                stream, transport, security = _stream(q, "tls" if protocol == "trojan" else "none")
                if q: raise ValueError("Unsupported URI option")
        if not server or not isinstance(port, int) or not 1 <= port <= 65535 or any(c in server for c in "\r\n /@"):
            raise ValueError("Invalid server address or port")
        for field in ("id", "password"):
            secret = settings.get(field, "")
            if secret:
                name = name.replace(secret, "[redacted]")
        if protocol == "hysteria":
            name = name.replace(auth, "[redacted]")
        outbound = {"protocol": protocol, "settings": settings, "streamSettings": stream}
        key = hashlib.sha256(json.dumps(outbound, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return Endpoint(key, name, server, protocol, transport, security, _country(name), outbound, None)
    except (ValueError, KeyError, TypeError, UnicodeError, IndexError, RecursionError):
        key = hashlib.sha256(uri.split("#", 1)[0].encode("utf-8")).hexdigest()
        return Endpoint(key, "Invalid server", "", protocol, transport, security, "", None, "Unsupported or invalid configuration")


def automatic_profile(name: str) -> bool:
    # Flags, emoji, punctuation and numbering may precede the original title.
    title = re.sub(r'^[\W_\d]+', '', name, flags=re.UNICODE).casefold()
    return bool(re.match(r'(?:автоматическ(?:ий|ого|ое|ая)\s+(?:выбор|подбор)|авто[\s_-]*выбор|auto[\s_-]*(?:select(?:ion)?|pick|best)|automatic[\s_-]*(?:select(?:ion)?|choice))\b', title))


def parse_subscription(body: bytes) -> list[Endpoint]:
    try:
        text = body.decode("utf-8-sig").strip()
        if text.startswith(("{", "[")):
            from .xray_json import parse_json_subscription
            return parse_json_subscription(text)
        if not text or text.lstrip().startswith("<"):
            raise ValueError("Invalid subscription")
        if "://" not in text:
            text = _b64("".join(text.split())).decode("utf-8-sig").strip()
            if text.startswith(("{", "[")):
                from .xray_json import parse_json_subscription
                return parse_json_subscription(text)
        lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if not lines or any(not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", line) for line in lines):
            raise ValueError("Invalid subscription")
        return [ep for line in lines if not automatic_profile((ep := _endpoint(line)).name)]
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid subscription") from None


_start_lock = threading.Lock()


def _read_exact(sock: socket.socket, size: int) -> bytes:
    result = b""
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            break
        result += part
    return result


class ProxyURL(str):
    """SOCKS address with private, per-process Xray routing evidence."""
    def __new__(cls, value, access_path):
        instance = super().__new__(cls, value)
        instance.access_path = access_path
        return instance

    def route_for(self, url):
        parts = urlsplit(url)
        host = parts.hostname
        destination = f"tcp:{host}:{parts.port or 443}"
        try:
            with open(self.access_path, 'rb') as stream:
                stream.seek(0, os.SEEK_END)
                stream.seek(max(0, stream.tell() - 65536))
                lines = stream.read().decode('utf-8', 'replace').splitlines()
        except OSError:
            return 'UNKNOWN'
        for line in reversed(lines):
            if f'accepted {destination} ' in line:
                match = re.search(r'\[probe (?:->|>>) (proxy|direct|block|member-[0-9]+)\]', line)
                if match:
                    return 'PROXY' if match[1].startswith('member-') else match[1].upper()
        return 'UNKNOWN'


@contextmanager
def xray_session(endpoint: Endpoint, binary: str, routing=None):
    if endpoint.error or not endpoint.outbound or endpoint.protocol not in {"vless", "vmess", "trojan", "shadowsocks", "hysteria", "balancer"} or endpoint.outbound.get("protocol") != endpoint.protocol:
        raise XrayConfigError("Invalid endpoint configuration")
    process = None
    # A private temporary directory keeps credential-bearing config outside the workspace.
    with tempfile.TemporaryDirectory(prefix="vpn-check-") as directory:
        path = os.path.join(directory, "config.json")
        try:
            with _start_lock:
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    port = reservation.getsockname()[1]
                username, password = secrets.token_hex(16), secrets.token_hex(32)
                outbounds = [dict(endpoint.outbound, tag="proxy")]
                if routing:
                    rules, default_direct = routing
                    proxy = dict(endpoint.outbound, tag="proxy")
                    direct = {"protocol": "freedom", "tag": "direct"}
                    outbounds = [direct, proxy] if default_direct else [proxy, direct]
                    outbounds.append({"protocol": "blackhole", "tag": "block"})
                config = {"log": {"loglevel": "warning", "access": os.path.join(directory, "access.log"), "error": os.devnull}, "inbounds": [{"tag": "probe", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": username, "pass": password}], "udp": False}}], "outbounds": outbounds}
                if routing:
                    config["routing"] = rules
                if endpoint.balancer:
                    from .xray_json import configure_balancer
                    configure_balancer(config, endpoint, routing)
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(config, f, ensure_ascii=False)
                try:
                    check = subprocess.run([binary, "run", "-test", "-config", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    raise XrayRuntimeError("Unable to run Xray configuration test") from None
                if check.returncode:
                    raise XrayConfigError("Xray rejected the configuration")
                try:
                    process = subprocess.Popen([binary, "run", "-config", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
                except OSError:
                    raise XrayRuntimeError("Unable to start Xray") from None
                deadline = time.monotonic() + 8
                while True:
                    if process.poll() is not None: raise XrayRuntimeError("Xray exited during startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.15) as conn:
                            conn.settimeout(0.15)
                            conn.sendall(b"\x05\x01\x02")
                            if _read_exact(conn, 2) == b"\x05\x02":
                                user_bytes, pass_bytes = username.encode("ascii"), password.encode("ascii")
                                conn.sendall(bytes([1, len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
                                if _read_exact(conn, 2) == b"\x01\x00":
                                    # Let Xray report a competing listener's bind failure.
                                    time.sleep(0.2)
                                    if process.poll() is not None:
                                        raise XrayRuntimeError("Xray exited during startup")
                                    break
                    except OSError:
                        pass
                    if time.monotonic() >= deadline: raise XrayRuntimeError("Xray startup timed out")
                    time.sleep(0.05)
            yield ProxyURL(f"socks5h://{username}:{password}@127.0.0.1:{port}", os.path.join(directory, "access.log"))
            if process.poll() is not None:
                raise XrayRuntimeError("Xray exited during probing")
        finally:
            if process is not None:
                active_exception = sys.exc_info()[0] is not None
                try:
                    if process.poll() is None:
                        try:
                            process.terminate()
                        except OSError:
                            if process.poll() is None:
                                raise
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        try:
                            process.kill()
                        except OSError:
                            if process.poll() is None:
                                raise
                        process.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    if not active_exception:
                        raise
