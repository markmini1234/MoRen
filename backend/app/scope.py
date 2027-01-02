from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit


URL_PATTERN = re.compile(r"https?://[^\s<>\"'，。；;]+", re.IGNORECASE)


@dataclass(frozen=True)
class Scope:
    raw: str
    kind: str
    scheme: str | None
    host: str
    port: int | None
    path: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None


def validate_safe_path(path: str) -> str:
    if not path.startswith("/"):
        raise ValueError("路径必须以 / 开头")
    if "\\" in path or any(ord(char) < 32 for char in path):
        raise ValueError("路径不能包含反斜杠或控制字符")
    decoded = path
    for _ in range(3):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    if "\\" in decoded or "//" in decoded:
        raise ValueError("路径不能通过编码包含反斜杠或连续斜杠")
    segments = [segment for segment in decoded.split("/") if segment]
    if any(segment in {".", ".."} for segment in segments):
        raise ValueError("路径不能包含目录回溯")
    return path


def parse_scope(value: str) -> Scope:
    raw = value.strip()
    if not raw:
        raise ValueError("授权范围不能为空")
    if raw.lower().startswith(("http://", "https://")):
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError(f"无法解析授权地址：{raw}")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("授权 URL 不能包含账号、密码、查询串或片段")
        path = validate_safe_path(parsed.path or "/").rstrip("/") or "/"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        normalized = normalize_target_url(raw)
        return Scope(
            raw=normalized,
            kind="origin",
            scheme=parsed.scheme,
            host=host,
            port=port,
            path=path,
            network=None,
        )
    if "://" in raw:
        raise ValueError(f"仅支持 http/https 授权入口：{raw}")
    if "/" in raw:
        network = ipaddress.ip_network(raw, strict=False)
        return Scope(
            raw=str(network),
            kind="cidr",
            scheme=None,
            host="",
            port=None,
            path="/",
            network=network,
        )
    if raw.startswith("*."):
        host = raw[2:].lower().strip(".")
        if "." not in host:
            raise ValueError(f"通配域名格式无效：{raw}")
        return Scope(
            raw=f"*.{host}",
            kind="wildcard",
            scheme=None,
            host=host,
            port=None,
            path="/",
            network=None,
        )
    cleaned = raw.lower().rstrip(".")
    if not cleaned or any(char.isspace() for char in cleaned):
        raise ValueError(f"授权范围格式无效：{raw}")
    try:
        ipaddress.ip_address(cleaned)
        return Scope(
            raw=cleaned,
            kind="ip",
            scheme=None,
            host=cleaned,
            port=None,
            path="/",
            network=None,
        )
    except ValueError:
        if "." not in cleaned:
            raise ValueError(f"授权范围格式无效：{raw}") from None
        return Scope(
            raw=cleaned,
            kind="domain",
            scheme=None,
            host=cleaned,
            port=None,
            path="/",
            network=None,
        )


def validate_scopes(values: list[str]) -> list[str]:
    scopes = [parse_scope(value).raw for value in values if value.strip()]
    if not scopes:
        raise ValueError("至少需要一个授权目标")
    return list(dict.fromkeys(scopes))


def extract_targets(prompt: str) -> list[str]:
    found = [match.group(0).rstrip(".,!?;:)]}）】》") for match in URL_PATTERN.finditer(prompt)]
    return list(dict.fromkeys(found))


def normalize_target_url(target: str) -> str:
    parsed = urlsplit(target)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("目标 URL 缺少主机名")
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("目标 URL 仅支持 http 或 https")
    authority = f"[{host}]" if ":" in host else host
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        authority = f"{authority}:{port}"
    path = (parsed.path or "/").rstrip("/")
    return f"{scheme}://{authority}{path}"


def target_origin(
    target: str,
    *,
    port: int | None = None,
    scheme: str | None = None,
) -> str:
    """构造目标 origin；可显式切换到同主机的另一个端口或协议。"""
    parsed = urlsplit(target if "://" in str(target) else f"http://{target}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("目标 URL 缺少主机名")
    chosen_scheme = (scheme or parsed.scheme or "http").lower()
    if chosen_scheme not in {"http", "https"}:
        raise ValueError("目标协议仅支持 http 或 https")
    chosen_port = parsed.port if port is None else int(port)
    if chosen_port is not None and not 1 <= chosen_port <= 65535:
        raise ValueError("端口必须在 1-65535 之间")
    authority = f"[{host}]" if ":" in host else host
    default_port = 443 if chosen_scheme == "https" else 80
    if chosen_port is not None and chosen_port != default_port:
        authority = f"{authority}:{chosen_port}"
    return f"{chosen_scheme}://{authority}"


def target_base_url(
    target: str,
    *,
    port: int | None = None,
    scheme: str | None = None,
) -> str:
    """构造目标基地址；保留任务入口 URL 的路径前缀。"""
    parsed = urlsplit(target if "://" in str(target) else f"http://{target}")
    base_path = (parsed.path or "").rstrip("/")
    return f"{target_origin(target, port=port, scheme=scheme)}{base_path}"


def target_is_authorized(target: str, scopes: list[str]) -> bool:
    parsed = urlsplit(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        target_ip = None

    for value in scopes:
        scope = parse_scope(value)
        if scope.kind == "origin":
            if scope.scheme == parsed.scheme and scope.host == host and scope.port == target_port:
                target_path = parsed.path.rstrip("/") or "/"
                if scope.path == "/" or target_path == scope.path or target_path.startswith(f"{scope.path}/"):
                    return True
        elif scope.kind == "wildcard":
            if host.endswith(f".{scope.host}"):
                return True
        elif scope.kind in {"domain", "ip"}:
            if host == scope.host:
                return True
        elif scope.kind == "cidr" and target_ip and scope.network and target_ip in scope.network:
            return True
    return False


def host_scope_authorized(target: str, scopes: list[str]) -> bool:
    """目标主机本身是否被主机级 Scope（IP/域名/通配/CIDR）覆盖。"""
    parsed = urlsplit(target if "://" in str(target) else f"http://{target}")
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        target_ip = None
    for value in scopes:
        scope = parse_scope(value)
        if scope.kind in {"ip", "domain"} and host == scope.host:
            return True
        if scope.kind == "wildcard" and host.endswith(f".{scope.host}"):
            return True
        if scope.kind == "cidr" and target_ip and target_ip in scope.network:
            return True
    return False


def host_is_loopback_lab(value: str) -> bool:
    """判定目标是否为本地可丢弃靶场（仅 loopback）。

    仅用于对本地一次性靶场放开“破坏性只读/文件协议”的激进档；绝不用于
    远端或内网真实目标。无法解析的输入一律按非靶场处理。
    """
    text = str(value or "").strip()
    if not text:
        return False
    try:
        parsed = urlsplit(text if "://" in text else f"//{text}")
        host = (parsed.hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    if host in {"localhost", "0.0.0.0"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_targets(targets: list[str], scopes: list[str]) -> list[str]:
    if not targets:
        raise ValueError("指令中未找到 http(s) 目标，请写出完整 URL")
    unsafe = [
        target
        for target in targets
        if urlsplit(target).username
        or urlsplit(target).password
        or urlsplit(target).query
        or urlsplit(target).fragment
    ]
    if unsafe:
        raise ValueError("目标 URL 不能包含账号、密码、查询串或片段，请提供稳定的应用入口")
    normalized: list[str] = []
    for target in targets:
        validate_safe_path(urlsplit(target).path or "/")
        normalized.append(normalize_target_url(target))
    normalized = list(dict.fromkeys(normalized))
    rejected = [target for target in normalized if not target_is_authorized(target, scopes)]
    if rejected:
        raise ValueError(f"目标不在当前单位授权范围内：{', '.join(rejected)}")
    return normalized
