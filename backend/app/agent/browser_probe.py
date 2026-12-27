"""受控 Playwright 浏览器侦察与现代 Web/SPA 检测模块。

设计边界：
- 仅执行授权范围内的只读导航（GET/HEAD）；所有跨站或写请求在路由拦截层直接中止。
- 可选依赖：未安装 playwright 时如实返回 unavailable，不伪装成功。
- 产出：渲染后 SPA 路由、运行时 XHR/Fetch API 端点、控制台错误、防点击劫持头检查与无害 DOM 反射线索。
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import secrets
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..netguard import assert_safe_endpoint
from ..scope import target_is_authorized, validate_safe_path
from .scanner import FindingCandidate


ALLOWED_BROWSER_METHODS = {"GET", "HEAD"}
SKIPPED_RESOURCE_TYPES = {"image", "media", "font", "stylesheet"}
MAX_CAPTURED_ENDPOINTS = 80
MAX_CAPTURED_ROUTES = 60
MAX_CONSOLE_ERRORS = 30
CANARY_PARAM = "__aip_dom_probe"


def browser_probe_available() -> bool:
    return importlib.util.find_spec("playwright") is not None


def browser_probe_status() -> dict[str, Any]:
    if browser_probe_available():
        return {
            "status": "detected",
            "available": True,
            "detail": "已检测到 Playwright 运行时；仅在授权同源范围内执行只读 SPA 侦察与 DOM 观察",
        }
    return {
        "status": "missing",
        "available": False,
        "detail": (
            "未安装 Playwright 运行时；如需启用现代 SPA/DOM 侦察，"
            "可执行 uv pip install playwright && playwright install chromium"
        ),
    }


def is_browser_request_allowed(
    url: str,
    method: str,
    scopes: list[str],
) -> bool:
    if str(method or "GET").upper() not in ALLOWED_BROWSER_METHODS:
        return False
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    try:
        validate_safe_path(parsed.path or "/")
    except ValueError:
        return False
    if not target_is_authorized(url, scopes):
        return False
    try:
        assert_safe_endpoint(url)
    except ValueError:
        return False
    return True


def _normalize_same_origin_path(base_url: str, raw_url: str) -> str:
    base = urlsplit(base_url)
    resolved = urlsplit(urljoin(base_url, raw_url))
    if (
        resolved.scheme != base.scheme
        or (resolved.hostname or "").lower() != (base.hostname or "").lower()
        or (resolved.port or (443 if resolved.scheme == "https" else 80))
        != (base.port or (443 if base.scheme == "https" else 80))
    ):
        return ""
    path = resolved.path or "/"
    try:
        validate_safe_path(path)
    except ValueError:
        return ""
    return path


def analyze_browser_snapshot(
    target: str,
    snapshot: dict[str, Any],
) -> list[FindingCandidate]:
    """根据浏览器渲染快照生成待人工复核的现代 Web/SPA 线索（不直接确认）。"""
    findings: list[FindingCandidate] = []
    headers = {
        str(k).lower(): str(v)
        for k, v in (snapshot.get("document_headers") or {}).items()
    }
    csp = headers.get("content-security-policy", "")
    xfo = headers.get("x-frame-options", "")
    status = int(snapshot.get("document_status") or 0)
    content_type = headers.get("content-type", "").lower()

    if (
        200 <= status < 300
        and "html" in content_type
        and not xfo
        and "frame-ancestors" not in csp.lower()
    ):
        fingerprint = hashlib.sha256(
            f"browser-clickjacking|{target}|/".encode("utf-8")
        ).hexdigest()[:24]
        findings.append(
            FindingCandidate(
                title="浏览器渲染页面缺少防点击劫持保护（X-Frame-Options / frame-ancestors）",
                severity="LOW",
                status="NEEDS_REVIEW",
                category="security-misconfiguration",
                cwe="CWE-1021",
                endpoint="/",
                evidence={
                    "evidence_kind": "browser",
                    "method": "GET",
                    "url": target,
                    "status": status,
                    "headers": {k: v for k, v in headers.items() if k in {"content-type", "content-security-policy", "x-frame-options"}},
                    "routes": list(snapshot.get("routes") or [])[:20],
                    "endpoints": list(snapshot.get("endpoints") or [])[:20],
                    "console_errors": list(snapshot.get("console_errors") or [])[:10],
                    "verification": "Playwright 主文档响应既未设置 X-Frame-Options 也未在 CSP 中声明 frame-ancestors。",
                },
                impact="敏感业务页面可能被第三方站点通过 iframe 嵌入并诱导用户点击执行非预期操作。",
                remediation="在网关或应用响应头中设置 Content-Security-Policy: frame-ancestors 'self'（或 'none'）并辅以 X-Frame-Options: DENY。",
                fingerprint=fingerprint,
            )
        )

    canary = str(snapshot.get("dom_canary") or "")
    canary_html = str(snapshot.get("canary_dom_html") or "")
    if canary and canary in canary_html:
        unescaped_marker = f"<{canary}>"
        if unescaped_marker in canary_html or re.search(
            rf"""(?:on\w+\s*=\s*['"][^'"]*{re.escape(canary)}|href\s*=\s*['"]javascript:[^'"]*{re.escape(canary)})""",
            canary_html,
            re.IGNORECASE,
        ):
            fingerprint = hashlib.sha256(
                f"browser-dom-reflection|{target}|{CANARY_PARAM}".encode("utf-8")
            ).hexdigest()[:24]
            findings.append(
                FindingCandidate(
                    title="浏览器 DOM 存在未转义客户端输入反射线索（疑似 DOM XSS）",
                    severity="MEDIUM",
                    status="NEEDS_REVIEW",
                    category="dom-xss",
                    cwe="CWE-79",
                    endpoint=f"/?{CANARY_PARAM}=...",
                    evidence={
                        "evidence_kind": "browser",
                        "method": "GET",
                        "url": f"{target.rstrip('/')}/?{CANARY_PARAM}=<redacted>",
                        "status": status or 200,
                        "headers": headers,
                        "dom_canary_reflected": True,
                        "routes": list(snapshot.get("routes") or [])[:20],
                        "console_errors": list(snapshot.get("console_errors") or [])[:10],
                        "verification": "Playwright 渲染后的 DOM HTML 中检测到无害探针标记以未转义标签/事件上下文形态出现，需人工复核具体 sink。",
                    },
                    impact="若前端脚本直接将 URL 参数/Hash 写入 innerHTML 或危险属性，攻击者可在受害者浏览器上下文执行脚本。",
                    remediation="避免将不可信 URL/Hash 传入 innerHTML、document.write 等危险 sink，改用 textContent 或严格 DOMPurify 清洗。",
                    fingerprint=fingerprint,
                )
            )
    return findings


async def run_browser_recon(
    target: str,
    scopes: list[str],
    *,
    headers: dict[str, str] | None = None,
    max_pages: int = 3,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """在授权边界内用 Playwright 执行只读 SPA/XHR 侦察。"""
    if not is_browser_request_allowed(target, "GET", scopes):
        raise ValueError("浏览器侦察目标不在授权范围或未通过出站安全校验")

    if not browser_probe_available():
        status_info = browser_probe_status()
        return {
            "status": "unavailable",
            "reason": status_info["detail"],
            "pages_visited": 0,
            "endpoints": [],
            "routes": [],
            "console_errors": [],
            "blocked_requests": 0,
            "findings": [],
        }

    from playwright.async_api import async_playwright  # type: ignore[import-not-found]

    endpoints: list[str] = []
    seen_endpoints: set[str] = set()
    routes: list[str] = []
    seen_routes: set[str] = set()
    console_errors: list[str] = []
    blocked_requests = 0
    document_status = 0
    document_headers: dict[str, str] = {}
    pages_visited = 0
    canary = f"aipdom{secrets.token_hex(4)}"
    canary_dom_html = ""
    timeout_ms = int(max(3.0, min(timeout_seconds, 30.0)) * 1000)

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            context = await browser.new_context(
                extra_http_headers=dict(headers or {}),
                java_script_enabled=True,
                ignore_https_errors=False,
            )
            try:
                page = await context.new_page()

                async def _route_handler(route: Any) -> None:
                    nonlocal blocked_requests
                    req = route.request
                    req_url = str(req.url)
                    req_method = str(req.method).upper()
                    if req.resource_type in SKIPPED_RESOURCE_TYPES:
                        await route.abort()
                        return
                    if not is_browser_request_allowed(req_url, req_method, scopes):
                        blocked_requests += 1
                        await route.abort()
                        return
                    if req.resource_type in {"xhr", "fetch"}:
                        norm_path = _normalize_same_origin_path(target, req_url)
                        if (
                            norm_path
                            and norm_path not in seen_endpoints
                            and len(endpoints) < MAX_CAPTURED_ENDPOINTS
                        ):
                            seen_endpoints.add(norm_path)
                            endpoints.append(norm_path)
                    await route.continue_()

                await page.route("**/*", _route_handler)
                page.on(
                    "console",
                    lambda msg: (
                        console_errors.append(str(msg.text)[:240])
                        if msg.type == "error" and len(console_errors) < MAX_CONSOLE_ERRORS
                        else None
                    ),
                )

                response = await page.goto(
                    target, wait_until="networkidle", timeout=timeout_ms
                )
                pages_visited += 1
                if response is not None:
                    document_status = int(response.status)
                    document_headers = dict(await response.all_headers())

                hrefs = await page.eval_on_selector_all(
                    "a[href]",
                    "els => els.slice(0, 120).map(e => e.getAttribute('href') || '')",
                )
                for href in hrefs or []:
                    norm_route = _normalize_same_origin_path(target, str(href))
                    if (
                        norm_route
                        and norm_route != "/"
                        and norm_route not in seen_routes
                        and len(routes) < MAX_CAPTURED_ROUTES
                    ):
                        seen_routes.add(norm_route)
                        routes.append(norm_route)

                # 访问最多 max_pages - 1 个同源 SPA 子路由以触发懒加载 XHR
                for route_path in routes[: max(0, max_pages - 1)]:
                    next_url = f"{target.rstrip('/')}/{route_path.lstrip('/')}"
                    if not is_browser_request_allowed(next_url, "GET", scopes):
                        continue
                    try:
                        await page.goto(
                            next_url, wait_until="networkidle", timeout=timeout_ms
                        )
                        pages_visited += 1
                    except Exception:
                        continue

                # 无害 DOM 反射探测（纯只读 GET，不含可执行脚本）
                canary_url = f"{target.rstrip('/')}/?{CANARY_PARAM}=<{canary}>"
                if is_browser_request_allowed(canary_url, "GET", scopes):
                    try:
                        await page.goto(
                            canary_url, wait_until="domcontentloaded", timeout=timeout_ms
                        )
                        canary_dom_html = (await page.content())[:200_000]
                    except Exception:
                        canary_dom_html = ""
            finally:
                await context.close()
        finally:
            await browser.close()

    snapshot = {
        "document_status": document_status,
        "document_headers": document_headers,
        "dom_canary": canary,
        "canary_dom_html": canary_dom_html,
        "routes": routes,
        "endpoints": endpoints,
        "console_errors": console_errors,
    }
    findings = analyze_browser_snapshot(target, snapshot)
    return {
        "status": "completed",
        "pages_visited": pages_visited,
        "endpoints": endpoints,
        "routes": routes,
        "console_errors": console_errors,
        "blocked_requests": blocked_requests,
        "findings": [item.__dict__ for item in findings],
    }
