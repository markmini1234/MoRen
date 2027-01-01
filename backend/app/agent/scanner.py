from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import httpx

from ..scope import target_is_authorized, validate_safe_path
from ..finding_dedupe import canonical_finding_fingerprint
from ..traffic_store import record_traffic_exchange
from .request_spec import PlannedProbe


USER_AGENT = "AIPentest-Native/0.1 (authorized low-impact assessment)"
MAX_RESPONSE_BYTES = 256 * 1024
PROBE_TIMEOUT_SECONDS = 8.0
PROBE_CONCURRENCY = 4

DEFAULT_PROBE_PATHS = [
    "/.env",
    "/.git/config",
    "/debug",
    "/backup.zip",
    "/openapi.json",
]

TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
GENERATOR_PATTERN = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
LINK_PATTERN = re.compile(r"(?:href|src|action)=[\"']([^\"'#]+)[\"']", re.IGNORECASE)
TAG_PATTERN = re.compile(r"<[^>]+>")
ENV_LINE_PATTERN = re.compile(r"(?m)^([A-Z][A-Z0-9_]{2,})\s*=\s*(.+)$")
VERSION_PATTERN = re.compile(r"\d+(?:\.\d+){1,3}")


@dataclass
class FetchedPage:
    path: str
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    content_type: str
    body: bytes
    truncated: bool = False
    duration_ms: int = 0
    method: str = "GET"
    display_key: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_query_keys: list[str] = field(default_factory=list)
    request_body_sha256: str = ""
    request_content_type: str = ""
    request_key: str = ""
    request_identity_headers: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @property
    def is_html(self) -> bool:
        return "text/html" in self.content_type or self.text.lstrip().lower().startswith("<!doctype html")


@dataclass
class ReconResult:
    base: FetchedPage
    robots: FetchedPage
    title: str
    technologies: list[str]
    discovered_paths: list[str]
    summary: dict[str, Any]
    fingerprint: list[dict[str, str]] = field(default_factory=list)


@dataclass
class FindingCandidate:
    title: str
    severity: str
    status: str
    category: str
    cwe: str
    endpoint: str
    evidence: dict[str, Any]
    impact: str
    remediation: str
    fingerprint: str


def probe_url(target: str, path: str) -> str:
    base = target.rstrip("/")
    if path == "/":
        return f"{base}/"
    return f"{base}/{path.lstrip('/')}"


def normalize_relative_path(path: str) -> str:
    stripped = path.strip()
    if stripped.startswith("//"):
        raise ValueError("路径不能包含协议相对地址或连续斜杠")
    cleaned = "/" + stripped.lstrip("/")
    if cleaned != "/":
        cleaned = cleaned.rstrip("/") + ("/" if stripped.endswith("/") else "")
    return validate_safe_path(cleaned)


def _safe_headers(headers: httpx.Headers) -> dict[str, str]:
    keep = {
        "server",
        "content-type",
        "content-length",
        "x-powered-by",
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "strict-transport-security",
        "location",
    }
    return {key: value for key, value in headers.items() if key.lower() in keep}


def _safe_request_headers(headers: dict[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in {"authorization", "cookie", "proxy-authorization"}:
            safe[lowered] = "<redacted>"
        else:
            safe[lowered] = value
    return safe


def _identity_header_names(headers: dict[str, str]) -> list[str]:
    return sorted(
        name.lower()
        for name in headers
        if name.lower()
        in {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token"}
    )


def request_url(target: str, request: PlannedProbe) -> str:
    url = target.rstrip("/") if request.path == "/" else probe_url(target, request.path)
    if request.query:
        url = f"{url}?{urlencode(sorted(request.query.items()))}"
    return url


async def fetch_request(
    client: httpx.AsyncClient,
    *,
    target: str,
    scopes: list[str],
    request: PlannedProbe,
) -> FetchedPage:
    if not isinstance(request, PlannedProbe):
        request = PlannedProbe.model_validate(request)
    url = request_url(target, request)
    if not target_is_authorized(url, scopes):
        raise ValueError(f"探针请求越过授权边界：{url}")
    request_headers = {
        "accept": "*/*",
        "user-agent": USER_AGENT,
        **request.headers,
    }
    if request.content_type:
        request_headers["content-type"] = request.content_type
    body = request.encoded_body()
    started = time.monotonic()
    # 直接走 transport 层发送，绕过 httpx 的重定向构建：目标返回形如
    # `Location: about:blank` 的 3xx 时，httpx 会在内部解析重定向 URL 时报
    # InvalidURL 并中断整个任务。我们不跟随重定向，只需要原始响应。
    outgoing = client.build_request(
        request.method,
        url,
        headers=request_headers,
        content=body,
    )
    response = await client._transport.handle_async_request(outgoing)
    try:
        response_body = bytearray()
        truncated = False
        async for chunk in response.aiter_bytes():
            remaining = MAX_RESPONSE_BYTES - len(response_body)
            if len(chunk) >= remaining:
                response_body.extend(chunk[:remaining])
                truncated = True
                break
            response_body.extend(chunk)
        headers = _safe_headers(response.headers)
        return FetchedPage(
            path=request.path,
            url=url,
            status=response.status_code,
            headers=headers,
            set_cookies=response.headers.get_list("set-cookie"),
            content_type=headers.get("content-type", "").split(";", 1)[0].strip().lower(),
            body=bytes(response_body),
            truncated=truncated,
            duration_ms=int((time.monotonic() - started) * 1000),
            method=request.method,
            display_key=request.display_key,
            request_headers=_safe_request_headers(request_headers),
            request_query_keys=sorted(request.query),
            request_body_sha256=hashlib.sha256(body).hexdigest() if body is not None else "",
            request_content_type=request.content_type or "",
            request_identity_headers=_identity_header_names(request_headers),
            request_key=request.canonical_key,
        )
    finally:
        await response.aclose()


async def fetch_path(
    client: httpx.AsyncClient,
    *,
    target: str,
    scopes: list[str],
    path: str,
    headers: dict[str, str] | None = None,
) -> FetchedPage:
    validate_safe_path(path)
    return await fetch_request(
        client,
        target=target,
        scopes=scopes,
        request=PlannedProbe(
            path=path,
            purpose="同源 GET 探针",
            headers=headers or {},
        ),
    )


def record_page_traffic(
    task: dict[str, Any], *, tool_id: str, page: FetchedPage
) -> dict[str, Any]:
    """把一次侦察/探针响应写入 traffic_exchanges，返回可被 finding 引用的 exchange。"""
    return record_traffic_exchange(
        task_id=str(task["id"]),
        organization_id=str(task["organization_id"]),
        tool_id=tool_id,
        method=page.method,
        url=page.url,
        response_status=page.status,
        response_headers=page.headers,
        response_body=page.body,
        response_truncated=page.truncated,
        duration_ms=page.duration_ms,
        content_type=page.content_type,
        request_headers=page.request_headers
        or {"accept": "*/*", "user-agent": USER_AGENT},
    )


def _extract_page_text(page: FetchedPage) -> str:
    without_blocks = re.sub(
        r"<(script|style)[^>]*>.*?</\1>",
        " ",
        page.text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    stripped = TAG_PATTERN.sub(" ", without_blocks)
    return re.sub(r"\s+", " ", unescape(stripped)).strip()[:1200]


def _fingerprint(
    base: FetchedPage, scopes: list[str]
) -> tuple[list[str], list[dict[str, str]], list[str]]:
    technologies: list[str] = []
    evidence: list[dict[str, str]] = []
    server = base.headers.get("server", "")
    if server:
        technologies.append(f"Server: {server[:100]}")
        evidence.append({"type": "header", "name": "server", "value": server[:160]})
    powered_by = base.headers.get("x-powered-by", "")
    if powered_by:
        technologies.append(powered_by[:100])
        evidence.append({"type": "header", "name": "x-powered-by", "value": powered_by[:160]})
    generator_match = GENERATOR_PATTERN.search(base.text)
    if generator_match:
        generator = unescape(generator_match.group(1))[:100]
        technologies.append(f"Generator: {generator}")
        evidence.append({"type": "html", "name": "generator", "value": generator})
    signatures = {
        "React": ("__REACT_DEVTOOLS_GLOBAL_HOOK__", "react.development.js", "data-reactroot"),
        "Vue.js": ("__vue__", "vue.runtime", "data-v-"),
        "Next.js": ("/_next/static/", "__NEXT_DATA__"),
        "Nuxt": ("/_nuxt/", "__NUXT__"),
        "Laravel": ("laravel_session", "XSRF-TOKEN"),
        "Django": ("csrfmiddlewaretoken", "django"),
        "WordPress": ("/wp-content/", "wp-json"),
    }
    haystack = base.text[:120000] + "\n" + "\n".join(base.headers.values())
    for name, markers in signatures.items():
        if any(marker in haystack for marker in markers):
            technologies.append(name)
            evidence.append({"type": "signature", "name": "framework", "value": name})

    discovered: list[str] = []
    base_parts = urlsplit(base.url)
    base_host = base_parts.hostname
    base_prefix = base_parts.path.rstrip("/")
    for match in LINK_PATTERN.finditer(base.text[:120000]):
        candidate = match.group(1).strip()
        if not candidate or candidate.startswith(("data:", "javascript:", "mailto:", "tel:")):
            continue
        absolute = probe_url(base.url, candidate) if candidate.startswith("/") else candidate
        parsed = urlsplit(absolute)
        if parsed.hostname != base_host or parsed.scheme not in {"http", "https"}:
            continue
        if not target_is_authorized(absolute, scopes):
            continue
        try:
            path = normalize_relative_path(parsed.path or "/")
        except ValueError:
            continue
        if base_prefix:
            if not path.startswith(f"{base_prefix}/"):
                continue
            path = normalize_relative_path(path[len(base_prefix) :])
        if path != "/" and path not in discovered and len(path) <= 160:
            discovered.append(path)
        if len(discovered) >= 24:
            break
    return list(dict.fromkeys(technologies)), evidence, discovered


def _extract_parameterized_endpoints(
    base: FetchedPage, scopes: list[str]
) -> list[dict[str, Any]]:
    base_host = urlsplit(base.url).hostname
    collected: dict[str, dict[str, str]] = {}
    for match in LINK_PATTERN.finditer(base.text[:120000]):
        candidate = unescape(match.group(1).strip())
        if not candidate or candidate.startswith(
            ("data:", "javascript:", "mailto:", "tel:")
        ):
            continue
        absolute = urljoin(base.url, candidate)
        parsed = urlsplit(absolute)
        if parsed.hostname != base_host or parsed.scheme not in {"http", "https"}:
            continue
        if not target_is_authorized(absolute, scopes):
            continue
        query = parse_qs(parsed.query, keep_blank_values=True)
        if not query:
            continue
        try:
            path = normalize_relative_path(parsed.path or "/")
        except ValueError:
            continue
        bucket = collected.setdefault(path, {})
        for key, values in query.items():
            if not key or len(key) > 120:
                continue
            example = (values[0] if values else "")[:80]
            if key not in bucket or (not bucket[key] and example):
                bucket[key] = example
    endpoints: list[dict[str, Any]] = []
    for path, params in collected.items():
        endpoints.append(
            {
                "path": path,
                "params": [
                    {"key": key, "example": example}
                    for key, example in list(params.items())[:20]
                ],
            }
        )
        if len(endpoints) >= 24:
            break
    return endpoints


async def _fetch_with_retry(
    client: httpx.AsyncClient,
    *,
    target: str,
    scopes: list[str],
    path: str,
    attempts: int,
    headers: dict[str, str] | None = None,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> FetchedPage:
    """对单个侦察请求做有界重试；本地单线程靶场在高并发后会短暂拒绝连接。"""

    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            page = await fetch_path(
                client,
                target=target,
                scopes=scopes,
                path=path,
                headers=headers,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_error = exc
            if attempt >= attempts:
                break
            await asyncio.sleep(1.0 * attempt)
            continue
        if on_page is not None:
            on_page(page)
        return page
    assert last_error is not None
    if isinstance(last_error, httpx.TimeoutException):
        raise RuntimeError(  # noqa: TRY004 - 统一转成带目标与重试次数的运行期错误
            f"目标连接超时：{target}（未使用环境代理；{type(last_error).__name__}；"
            f"已重试 {attempts - 1} 次）"
        ) from last_error
    raise RuntimeError(
        f"目标请求失败：{target}（未使用环境代理；{type(last_error).__name__}；"
        f"已重试 {attempts - 1} 次）"
    ) from last_error


def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 x86 32-bit for favicon mmh3 matching."""
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593
    rounded = length & ~3
    for offset in range(0, rounded, 4):
        k1 = int.from_bytes(data[offset : offset + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = data[rounded:]
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 if h1 < 0x80000000 else h1 - 0x100000000


async def run_recon(
    target: str,
    scopes: list[str],
    *,
    headers: dict[str, str] | None = None,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> ReconResult:
    timeout = httpx.Timeout(PROBE_TIMEOUT_SECONDS, connect=5.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.5",
            **(headers or {}),
        },
    ) as client:
        base = await _fetch_with_retry(
            client,
            target=target,
            scopes=scopes,
            path="/",
            attempts=3,
            headers=headers,
            on_page=on_page,
        )
        try:
            robots = await _fetch_with_retry(
                client,
                target=target,
                scopes=scopes,
                path="/robots.txt",
                attempts=2,
                headers=headers,
                on_page=on_page,
            )
        except RuntimeError:
            # robots.txt 只是补充情报，失败不应中断整个任务；保留空结果并在摘要标注。
            robots = FetchedPage(
                path="/robots.txt",
                url=probe_url(target, "/robots.txt"),
                status=0,
                headers={},
                set_cookies=[],
                content_type="",
                body=b"",
                display_key="GET /robots.txt",
                request_key="",
            )
        try:
            favicon = await _fetch_with_retry(
                client,
                target=target,
                scopes=scopes,
                path="/favicon.ico",
                attempts=1,
                headers=headers,
                on_page=on_page,
            )
        except RuntimeError:
            favicon = None
    title_match = TITLE_PATTERN.search(base.text)
    title = re.sub(r"\s+", " ", unescape(title_match.group(1))).strip()[:160] if title_match else ""
    technologies, fingerprint, discovered_paths = _fingerprint(base, scopes)
    parameterized_endpoints = _extract_parameterized_endpoints(base, scopes)
    summary = {
        "requested_target": target,
        "resolved_path": base.path,
        "status": base.status,
        "title": title,
        "page_excerpt": _extract_page_text(base),
        "content_type": base.content_type,
        "server": base.headers.get("server", ""),
        "technologies": technologies,
        "discovered_same_origin_paths": discovered_paths,
        "parameterized_endpoints": parameterized_endpoints,
        "robots_status": robots.status,
        "robots_excerpt": robots.text[:1000] if robots.status == 200 else "",
        "favicon": (
            {
                "status": favicon.status,
                "size": len(favicon.body),
                "md5": hashlib.md5(favicon.body).hexdigest(),
                "mmh3": _murmur3_32(favicon.body),
            }
            if favicon is not None and favicon.status == 200 and favicon.body
            else {}
        ),
    }
    return ReconResult(
        base=base,
        robots=robots,
        title=title,
        technologies=technologies,
        discovered_paths=discovered_paths,
        summary=summary,
        fingerprint=fingerprint,
    )


async def run_probes(
    target: str,
    scopes: list[str],
    paths: list[str],
    *,
    headers: dict[str, str] | None = None,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> list[FetchedPage]:
    normalized = list(dict.fromkeys(normalize_relative_path(path) for path in paths))
    timeout = httpx.Timeout(PROBE_TIMEOUT_SECONDS, connect=5.0)
    semaphore = asyncio.Semaphore(PROBE_CONCURRENCY)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
    ) as client:
        async def fetch(path: str) -> FetchedPage:
            async with semaphore:
                return await fetch_path(
                    client,
                    target=target,
                    scopes=scopes,
                    path=path,
                    headers=headers,
                )

        pages = await asyncio.gather(*(fetch(path) for path in normalized))
    if on_page is not None:
        for page in pages:
            on_page(page)
    return pages


async def run_requests(
    target: str,
    scopes: list[str],
    requests: list[PlannedProbe | dict[str, Any]],
) -> list[FetchedPage]:
    normalized: list[PlannedProbe] = []
    seen: set[str] = set()
    for raw_request in requests:
        request = (
            raw_request
            if isinstance(raw_request, PlannedProbe)
            else PlannedProbe.model_validate(raw_request)
        )
        if request.canonical_key in seen:
            continue
        seen.add(request.canonical_key)
        normalized.append(request)
    timeout = httpx.Timeout(PROBE_TIMEOUT_SECONDS, connect=5.0)
    semaphore = asyncio.Semaphore(PROBE_CONCURRENCY)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        async def fetch(request: PlannedProbe) -> FetchedPage:
            async with semaphore:
                return await fetch_request(
                    client,
                    target=target,
                    scopes=scopes,
                    request=request,
                )

        return await asyncio.gather(*(fetch(request) for request in normalized))


def _base_evidence(page: FetchedPage) -> dict[str, Any]:
    evidence = {
        "method": "GET",
        "url": page.url,
        "status": page.status,
        "content_type": page.content_type,
        "content_length": len(page.body),
        "body_sha256": page.sha256,
        "response_truncated": page.truncated,
        "headers": page.headers,
    }
    evidence["method"] = page.method
    if page.display_key:
        evidence["request"] = page.display_key
    if page.request_key:
        evidence["request_key"] = page.request_key
    if page.request_query_keys:
        evidence["query_keys"] = page.request_query_keys
    if page.request_body_sha256:
        evidence["request_body_sha256"] = page.request_body_sha256
        evidence["request_content_type"] = page.request_content_type
    return evidence


def _env_candidate(page: FetchedPage) -> dict[str, Any] | None:
    if page.status != 200 or page.is_html or page.content_type not in {"text/plain", "application/octet-stream", ""}:
        return None
    matches = ENV_LINE_PATTERN.findall(page.text)
    if len(matches) < 3:
        return None
    keys = [key for key, _ in matches[:20]]
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "dotenv-key-value-lines",
            "matched_keys": keys,
            "redacted_sample": [f"{key}=<redacted>" for key in keys[:8]],
            "verification": "同源 GET 响应直接包含 3 组以上环境变量键值行，值已脱敏。",
        }
    )
    return {
        "title": "敏感环境配置文件可被直接读取",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "category": "sensitive-exposure",
        "cwe": "CWE-538",
        "evidence": evidence,
        "impact": "攻击者无需认证即可读取应用运行配置；若文件含数据库口令或签名密钥，可能导致横向移动与身份伪造。",
        "remediation": "从 Web 根目录移除 .env，在反向代理层拒绝点文件访问，并立即轮换所有可能暴露的凭证。",
    }


def _git_config_candidate(page: FetchedPage) -> dict[str, Any] | None:
    if page.status != 200 or "[core]" not in page.text or "repositoryformatversion" not in page.text:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "git-config-structure",
            "redacted_sample": ["[core]", "repositoryformatversion = <redacted>"],
            "verification": "响应同时包含 Git 仓库配置段和版本字段。",
        }
    )
    return {
        "title": "Git 仓库配置暴露",
        "severity": "MEDIUM",
        "status": "CONFIRMED",
        "category": "source-exposure",
        "cwe": "CWE-538",
        "evidence": evidence,
        "impact": "仓库元数据可辅助攻击者定位源码托管地址、分支与历史，扩大后续攻击面。",
        "remediation": "禁止 Web 服务访问 .git 目录，并从发布产物中移除仓库元数据。",
    }


def _debug_candidate(page: FetchedPage) -> dict[str, Any] | None:
    if page.status != 200 or page.is_html:
        return None
    try:
        parsed = json.loads(page.text[:MAX_RESPONSE_BYTES])
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    markers = {"debug", "environment", "config", "routes", "version", "runtime"}
    if len(markers.intersection(parsed)) < 2:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "debug-json-keys",
            "response_keys": sorted(parsed.keys())[:30],
            "redacted_sample": {key: f"<{type(value).__name__}>" for key, value in parsed.items()},
            "verification": "同源 GET 返回包含两个以上调试/运行时字段的 JSON 对象，值已替换为类型。",
        }
    )
    return {
        "title": "调试接口暴露运行时信息",
        "severity": "MEDIUM",
        "status": "CONFIRMED",
        "category": "debug-exposure",
        "cwe": "CWE-200",
        "evidence": evidence,
        "impact": "暴露的运行时与配置结构可帮助攻击者理解内部实现并筛选进一步攻击路径。",
        "remediation": "生产环境关闭调试模式与诊断路由，或在网关层仅允许受控运维网络访问。",
    }


BACKUP_FILE_EXTENSIONS = (
    ".bak",
    ".old",
    ".orig",
    ".swp",
    ".sql",
    ".tar.gz",
    ".tgz",
    "~",
)


def _backup_file_candidate(page: FetchedPage) -> dict[str, Any] | None:
    path_lower = (page.path or "").lower().rstrip("/")
    if page.status != 200 or page.is_html or not page.body:
        return None
    if not any(path_lower.endswith(ext) for ext in BACKUP_FILE_EXTENSIONS):
        return None
    if len(page.body) < 16:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "exposed-backup-file",
            "content_length": len(page.body),
            "preview": page.text[:240],
            "verification": f"同源 GET 访问备份路径 {page.path} 返回 HTTP 200 非 HTML 文件内容（{len(page.body)} 字节）。",
        }
    )
    return {
        "title": "备份或历史残留文件可被直接读取",
        "severity": "MEDIUM",
        "status": "CONFIRMED",
        "category": "backup-exposure",
        "cwe": "CWE-530",
        "evidence": evidence,
        "impact": "备份文件（如 .bak/.old/.sql）可能泄露依赖清单、源码片段、内部配置或历史凭证。",
        "remediation": "从 Web 发布目录清除所有 .bak/.old/.orig/.sql 等备份文件，并在网关层禁止访问备份扩展名。",
    }


def _archive_candidate(page: FetchedPage) -> dict[str, Any] | None:
    is_zip = page.body.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if page.status != 200 or not is_zip:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "zip-magic-or-content-type",
            "magic": page.body[:4].hex(),
            "verification": "响应体以 ZIP 文件头开始或声明为 ZIP 类型。",
        }
    )
    return {
        "title": "备份归档文件可被下载",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "category": "backup-exposure",
        "cwe": "CWE-530",
        "evidence": evidence,
        "impact": "备份包通常包含源码、配置或业务数据，公开下载可造成大范围敏感信息泄露。",
        "remediation": "将备份移出 Web 根目录并限制对象存储访问，启用访问日志和下载告警。",
    }


CREDENTIAL_FIELD_NAMES = {
    "password",
    "passwd",
    "pwd",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "private_key",
    "credential",
    "credentials",
}
AMBIGUOUS_SECRET_FIELDS = {"secret", "token"}
DEBUG_CONTEXT_MARKERS = {
    "debug",
    "config",
    "environment",
    "env",
    "settings",
    "runtime",
    "dump",
}
DEBUG_MARKERS = {
    "debug",
    "environment",
    "config",
    "routes",
    "runtime",
    "stack",
    "traceback",
    "sql",
    "query",
}


def _collect_credential_fields(
    value: Any,
    found: list[tuple[str, str]],
    *,
    depth: int = 0,
) -> None:
    if depth > 6:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            if (
                name in CREDENTIAL_FIELD_NAMES
                and isinstance(item, str)
                and item.strip()
            ):
                found.append((str(key), item))
            else:
                _collect_credential_fields(item, found, depth=depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            _collect_credential_fields(item, found, depth=depth + 1)


def _collect_ambiguous_secrets(
    value: Any,
    found: list[tuple[str, str]],
    *,
    depth: int = 0,
) -> None:
    if depth > 6:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            if (
                name in AMBIGUOUS_SECRET_FIELDS
                and isinstance(item, str)
                and item.strip()
            ):
                found.append((str(key), item))
            else:
                _collect_ambiguous_secrets(item, found, depth=depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            _collect_ambiguous_secrets(item, found, depth=depth + 1)


def _credential_exposure_candidate(page: FetchedPage) -> dict[str, Any] | None:
    """任意路径返回的 JSON 若含明文口令/密钥字段，即视为敏感信息泄露。"""

    if page.status != 200 or page.is_html or len(page.body) > MAX_RESPONSE_BYTES:
        return None
    try:
        parsed = json.loads(page.text)
    except json.JSONDecodeError:
        return None
    found: list[tuple[str, str]] = []
    _collect_credential_fields(parsed, found)
    if not found and page.path != "/":
        path_segments = {
            segment.lower()
            for segment in page.path.split("/")
            if segment
        }
        if path_segments & DEBUG_CONTEXT_MARKERS:
            _collect_ambiguous_secrets(parsed, found)
    if not found:
        return None
    distinct_values = {value for _, value in found}
    strong_fields = {
        name.lower()
        for name, _ in found
        if name.lower() in CREDENTIAL_FIELD_NAMES
    }
    if len(distinct_values) < 2 and not strong_fields:
        return None
    keys = sorted({name for name, _ in found})[:10]
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "plaintext-credential-fields",
            "matched_fields": keys,
            "credential_count": len(found),
            "redacted_sample": [
                f"{name}=<redacted:{len(value)}B>" for name, value in found[:8]
            ],
            "verification": (
                "同源请求返回的 JSON 中直接包含明文口令或密钥字段，"
                "字段值已脱敏，仅保留字段名与长度。"
            ),
        }
    )
    return {
        "title": "接口响应直接返回明文凭据",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "category": "sensitive-exposure",
        "cwe": "CWE-522",
        "evidence": evidence,
        "impact": (
            "攻击者无需破解即可直接获得可用口令或密钥，可据此登录系统或"
            "横向访问其他账号，属于可直接利用的高危信息泄露。"
        ),
        "remediation": (
            "接口响应中移除口令、密钥与令牌字段；口令只保存不可逆哈希，"
            "调试类接口在生产环境关闭或强制鉴权。"
        ),
    }


def _generic_debug_candidate(page: FetchedPage) -> dict[str, Any] | None:
    """任意路径返回含调试/运行时标记的 JSON 对象，视为调试信息暴露。"""

    if page.status != 200 or page.is_html or len(page.body) > MAX_RESPONSE_BYTES:
        return None
    try:
        parsed = json.loads(page.text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    hits = sorted(DEBUG_MARKERS.intersection({str(key).lower() for key in parsed}))
    if len(hits) < 2:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "debug-json-keys",
            "response_keys": sorted(parsed.keys())[:30],
            "matched_markers": hits,
            "redacted_sample": {
                key: f"<{type(value).__name__}>" for key, value in parsed.items()
            },
            "verification": "同源 GET 返回包含两个以上调试/运行时字段的 JSON 对象，值已替换为类型。",
        }
    )
    return {
        "title": "调试接口暴露运行时信息",
        "severity": "MEDIUM",
        "status": "NEEDS_REVIEW",
        "category": "debug-exposure",
        "cwe": "CWE-200",
        "evidence": evidence,
        "impact": "暴露的运行时与配置结构可帮助攻击者理解内部实现并筛选进一步攻击路径。",
        "remediation": "生产环境关闭调试模式与诊断路由，或在网关层仅允许受控运维网络访问。",
    }


def _openapi_candidate(page: FetchedPage) -> dict[str, Any] | None:
    if page.status != 200 or page.is_html:
        return None
    try:
        parsed = json.loads(page.text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or not ({"openapi", "swagger"}.intersection(parsed)):
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "openapi-document",
            "version": parsed.get("openapi") or parsed.get("swagger"),
            "path_count": len(parsed.get("paths", {})) if isinstance(parsed.get("paths"), dict) else 0,
            "verification": "响应是带 openapi/swagger 字段的接口描述文档；是否应公开需结合业务人工确认。",
        }
    )
    return {
        "title": "接口文档可公开访问",
        "severity": "LOW",
        "status": "NEEDS_REVIEW",
        "category": "information-disclosure",
        "cwe": "CWE-200",
        "evidence": evidence,
        "impact": "公开的接口契约降低攻击者枚举端点的成本；若接口本身有访问控制，单独暴露通常为配置风险。",
        "remediation": "若文档不面向公众，在网关层增加认证或仅对内部网络开放。",
    }


def _cookie_candidate(page: FetchedPage, target_https: bool) -> dict[str, Any] | None:
    cookie_names: list[str] = []
    missing: list[str] = []
    for raw_cookie in page.set_cookies:
        first_part = raw_cookie.split(";", 1)[0]
        name = first_part.split("=", 1)[0].strip()
        if not name:
            continue
        attributes: set[str] = set()
        for attribute in raw_cookie.split(";")[1:]:
            name_part = attribute.strip().split("=", 1)[0].lower()
            if name_part:
                attributes.add(name_part)
        cookie_flags: list[str] = []
        if "httponly" not in attributes:
            cookie_flags.append("HttpOnly")
        if target_https and "secure" not in attributes:
            cookie_flags.append("Secure")
        if "samesite" not in attributes:
            cookie_flags.append("SameSite")
        if cookie_flags:
            cookie_names.append(name)
            missing.extend(flag for flag in cookie_flags if flag not in missing)
    if not cookie_names:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "set-cookie-missing-flags",
            "cookie_names": sorted(set(cookie_names)),
            "missing_flags": missing,
            "verification": "仅解析 Cookie 属性，未保存 Cookie 值。",
        }
    )
    return {
        "title": "会话 Cookie 缺少保护属性",
        "severity": "MEDIUM",
        "status": "NEEDS_REVIEW",
        "category": "security-misconfiguration",
        "cwe": "CWE-614",
        "evidence": evidence,
        "impact": "缺少 HttpOnly、Secure 或 SameSite 会增加脚本读取、明文传输或跨站请求携带 Cookie 的风险。",
        "remediation": "为会话 Cookie 统一设置 HttpOnly、Secure 与合适的 SameSite 策略，并确认业务回调不受影响。",
    }


def _header_candidate(page: FetchedPage) -> dict[str, Any] | None:
    recommended = {
        "content-security-policy": "缺少 Content-Security-Policy",
        "x-content-type-options": "缺少 X-Content-Type-Options",
        "referrer-policy": "缺少 Referrer-Policy",
        "permissions-policy": "缺少 Permissions-Policy",
    }
    missing = [message for header, message in recommended.items() if header not in page.headers]
    if not missing:
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "security-header-absence",
            "missing_security_headers": [
                header for header in recommended if header not in page.headers
            ],
            "verification": "仅表示响应头缺失，是否构成实际风险取决于页面能力与部署边界，需人工复核。",
        }
    )
    return {
        "title": "基础浏览器安全响应头不完整",
        "severity": "LOW",
        "status": "NEEDS_REVIEW",
        "category": "security-misconfiguration",
        "cwe": "CWE-693",
        "evidence": evidence,
        "impact": "缺失安全响应头会削弱浏览器侧的纵深防御，但单独存在通常不足以直接利用。",
        "remediation": "结合页面资源情况逐步启用 CSP、nosniff、Referrer-Policy 与 Permissions-Policy，先以报告模式验证兼容性。",
    }


def _server_banner_candidate(page: FetchedPage) -> dict[str, Any] | None:
    server = page.headers.get("server", "")
    powered_by = page.headers.get("x-powered-by", "")
    if not (VERSION_PATTERN.search(server) or powered_by):
        return None
    evidence = _base_evidence(page)
    evidence.update(
        {
            "signature": "version-banner",
            "server": server,
            "x_powered_by": powered_by,
            "verification": "响应头包含服务名版本或技术栈标识，仅作为信息暴露候选。",
        }
    )
    return {
        "title": "服务指纹与版本信息暴露",
        "severity": "LOW",
        "status": "NEEDS_REVIEW",
        "category": "information-disclosure",
        "cwe": "CWE-200",
        "evidence": evidence,
        "impact": "精确版本信息可帮助攻击者匹配已知漏洞，但需要结合真实版本与补丁状态进一步核实。",
        "remediation": "关闭或泛化 Server、X-Powered-By 等非必要产品标识。",
    }


def analyze_pages(
    *,
    target: str,
    base: FetchedPage,
    probes: list[FetchedPage],
) -> tuple[list[FindingCandidate], list[dict[str, Any]]]:
    findings: list[FindingCandidate] = []
    probe_reports: list[dict[str, Any]] = []
    detectors_by_path = {
        "/.env": _env_candidate,
        "/.git/config": _git_config_candidate,
        "/debug": _debug_candidate,
        "/backup.zip": _archive_candidate,
        "/openapi.json": _openapi_candidate,
    }
    # 这些检测器不依赖固定路径，按响应内容判定，覆盖任意接口返回的
    # 明文凭据、调试信息与接口文档。
    content_detectors = (
        _backup_file_candidate,
        _credential_exposure_candidate,
        _openapi_candidate,
        _generic_debug_candidate,
    )
    for page in probes:
        probe_reports.append(
            {
                "path": page.path,
                "request": page.display_key or page.path,
                "method": page.method,
                "status": page.status,
                "content_type": page.content_type,
                "content_length": len(page.body),
                "request_body_sha256": page.request_body_sha256,
            }
        )
        detector = (
            detectors_by_path.get(page.path.rstrip("/") or "/")
            if page.method == "GET"
            else None
        )
        candidates_for_page: list[dict[str, Any]] = []
        if detector:
            fixed = detector(page)
            if fixed:
                candidates_for_page.append(fixed)
        if page.method == "GET":
            for content_detector in content_detectors:
                hit = content_detector(page)
                if hit:
                    candidates_for_page.append(hit)
        seen_titles: set[str] = set()
        for candidate in candidates_for_page:
            if candidate["title"] in seen_titles:
                continue
            seen_titles.add(candidate["title"])
            candidate["endpoint"] = page.path
            candidate["fingerprint"] = canonical_finding_fingerprint(
                target, str(candidate["title"]), page.path
            )
            findings.append(FindingCandidate(**candidate))

    for candidate_key, page in (("headers", base), ("cookies", base), ("server", base)):
        if candidate_key == "headers":
            candidate = _header_candidate(page)
        elif candidate_key == "cookies":
            candidate = _cookie_candidate(page, target.startswith("https://"))
        else:
            candidate = _server_banner_candidate(page)
        if candidate:
            candidate["endpoint"] = page.path
            candidate["fingerprint"] = canonical_finding_fingerprint(
                target, str(candidate["title"]), page.path
            )
            findings.append(FindingCandidate(**candidate))
    return findings, probe_reports
