from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit


_QUARANTINED_HOSTS: set[str] = set()


def _endpoint_key(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlsplit(text if "://" in text else f"//{text}")
    host = (parsed.hostname or "").lower()
    if not host:
        return text.lower()
    return f"{host}:{parsed.port}" if parsed.port else host


def quarantine_endpoint(value: str) -> str:
    key = _endpoint_key(value)
    if key:
        _QUARANTINED_HOSTS.add(key)
    return key


def clear_quarantine_list() -> None:
    _QUARANTINED_HOSTS.clear()


def release_quarantined_endpoint(value: str) -> bool:
    key = _endpoint_key(value)
    if key and key in _QUARANTINED_HOSTS:
        _QUARANTINED_HOSTS.discard(key)
        return True
    return False


def quarantined_hosts() -> tuple[str, ...]:
    return tuple(sorted(_QUARANTINED_HOSTS))


def is_quarantined(value: str) -> bool:
    return _endpoint_key(value) in _QUARANTINED_HOSTS


def _allow_private() -> bool:
    return os.environ.get("AIPENTEST_ALLOW_PRIVATE_ENDPOINTS", "") == "1"


def _check_ip(address: str, *, allow_loopback: bool = True) -> None:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # Always blocked: cloud metadata / link-local, unspecified, multicast, reserved.
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise ValueError(f"出站端点不允许指向链路本地/保留地址：{ip}")
    if ip.is_loopback:
        if not allow_loopback:
            raise ValueError(f"出站端点不允许指向环回地址：{ip}")
        return  # local models (e.g. Ollama) and local MCP servers stay usable
    if ip.is_private and not _allow_private():
        raise ValueError(
            f"出站端点不允许指向内网地址 {ip}；如确需使用，请设置 AIPENTEST_ALLOW_PRIVATE_ENDPOINTS=1"
        )


def assert_safe_endpoint(url: str, *, allow_loopback: bool = True) -> None:
    """SSRF guard for platform-initiated requests (MCP servers, model APIs).

    Unresolvable hostnames pass here (the request itself will fail); every resolved
    address must be allowed. Call again right before connecting.
    """
    parsed = urlsplit(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError("端点必须是 http/https URL")
    if is_quarantined(url):
        raise ValueError(f"出站端点已被隔离（疑似蜜罐）：{host}")
    try:
        _check_ip(host, allow_loopback=allow_loopback)
        return
    except ValueError as exc:
        if "出站端点" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return
    for info in infos:
        _check_ip(str(info[4][0]), allow_loopback=allow_loopback)
