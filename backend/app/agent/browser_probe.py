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


async def run_browser_verify(
    target: str,
    scopes: list[str],
    *,
    path: str = "/",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    actions: list[dict[str, Any]] | None = None,
    expect_dialog: bool = False,
    expect_console: str = "",
    expect_dom_selector: str = "",
    expect_dom_text: str = "",
    timeout_ms: int = 12000,
) -> dict[str, Any]:
    """受控 Playwright 浏览器主动验证器：验证 DOM/Reflected/Stored XSS、CSP 拦截与 SPA 路由。

    安全边界：
    - 强制校验起始 URL 与全部子请求都在授权 scopes 内，任何外站请求直接在浏览器路由层中止；
    - 每次验证独立 browser context，用完即销毁；
    - 仅以真实浏览器运行时信号（dialog / DOM / console / CSP violation）作为客观证据。
    """
    if not browser_probe_available():
        return {
            "status": "unavailable",
            "verified": False,
            "reason": browser_probe_status()["detail"],
        }

    base = target.rstrip("/")
    rel = str(path or "/").strip() or "/"
    if not rel.startswith("/"):
        rel = f"/{rel}"
    full_url = f"{base}{rel}"
    if not target_is_authorized(full_url, scopes):
        raise ValueError("浏览器验证路径超出授权范围")
    assert_safe_endpoint(full_url)

    from playwright.async_api import async_playwright

    dialog_messages: list[str] = []
    console_messages: list[str] = []
    console_errors: list[str] = []
    blocked_requests = 0
    captured_xhr: list[str] = []
    document_status = 0
    document_headers: dict[str, str] = {}
    final_url = full_url
    csp_violations: list[dict[str, str]] = []
    execution_observed = False
    dom_selector_matched = False
    dom_text_matched = False

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
        )
        try:
            context = await browser.new_context(
                ignore_https_errors=True,
                extra_http_headers=dict(headers or {}),
            )
            try:
                if cookies:
                    parsed = urlsplit(base)
                    cookie_items = [
                        {
                            "name": str(k),
                            "value": str(v),
                            "url": f"{parsed.scheme}://{parsed.netloc}/",
                        }
                        for k, v in cookies.items()
                        if str(k).strip()
                    ]
                    if cookie_items:
                        await context.add_cookies(cookie_items)

                await context.add_init_script(
                    """
                    window.__aipentest_exec = false;
                    window.__aipentest_csp_violations = [];
                    document.addEventListener('securitypolicyviolation', (e) => {
                      window.__aipentest_csp_violations.push({
                        directive: String(e.violatedDirective || ''),
                        blockedURI: String(e.blockedURI || ''),
                        effectiveDirective: String(e.effectiveDirective || '')
                      });
                    });
                    """
                )

                async def _route_guard(route: Any) -> None:
                    nonlocal blocked_requests
                    req = route.request
                    req_url = str(req.url)
                    if req_url.startswith(("data:", "blob:", "about:", "javascript:")):
                        await route.continue_()
                        return
                    if not target_is_authorized(req_url, scopes):
                        blocked_requests += 1
                        await route.abort("blockedbyclient")
                        return
                    try:
                        assert_safe_endpoint(req_url)
                    except ValueError:
                        blocked_requests += 1
                        await route.abort("blockedbyclient")
                        return
                    if req.resource_type in {"xhr", "fetch"} and len(captured_xhr) < 30:
                        norm = _normalize_same_origin_path(base, req_url)
                        if norm and norm not in captured_xhr:
                            captured_xhr.append(norm)
                    await route.continue_()

                await context.route("**/*", _route_guard)
                page = await context.new_page()

                async def _on_dialog(dialog: Any) -> None:
                    if len(dialog_messages) < 10:
                        dialog_messages.append(f"{dialog.type}:{dialog.message}")
                    try:
                        await dialog.dismiss()
                    except Exception:
                        pass

                page.on("dialog", _on_dialog)
                page.on(
                    "console",
                    lambda msg: (
                        console_messages.append(f"{msg.type}:{msg.text[:300]}")
                        if len(console_messages) < 40
                        else None,
                        console_errors.append(str(msg.text)[:300])
                        if msg.type == "error" and len(console_errors) < MAX_CONSOLE_ERRORS
                        else None,
                    ),
                )

                response = await page.goto(
                    full_url, wait_until="networkidle", timeout=timeout_ms
                )
                if response is not None:
                    document_status = int(response.status)
                    document_headers = dict(await response.all_headers())

                # 受控轻交互（最多 4 步：fill / click / press / wait）
                for act in (actions or [])[:4]:
                    if not isinstance(act, dict):
                        continue
                    kind = str(act.get("type") or "").lower()
                    selector = str(act.get("selector") or "").strip()
                    value = str(act.get("value") or "")
                    try:
                        if kind == "fill" and selector:
                            await page.locator(selector).first.fill(value, timeout=4000)
                        elif kind == "click" and selector:
                            await page.locator(selector).first.click(timeout=4000)
                        elif kind == "press" and selector:
                            await page.locator(selector).first.press(value or "Enter", timeout=4000)
                        elif kind == "wait":
                            wait_ms = max(100, min(int(act.get("ms") or 600), 3000))
                            await page.wait_for_timeout(wait_ms)
                    except Exception:
                        continue

                await page.wait_for_timeout(500)
                final_url = str(page.url or full_url)

                try:
                    execution_observed = bool(await page.evaluate("Boolean(window.__aipentest_exec)"))
                except Exception:
                    execution_observed = False
                try:
                    raw_csp = await page.evaluate("window.__aipentest_csp_violations || []")
                    if isinstance(raw_csp, list):
                        csp_violations = [
                            {
                                "directive": str(item.get("directive") or ""),
                                "blockedURI": str(item.get("blockedURI") or ""),
                            }
                            for item in raw_csp[:10]
                            if isinstance(item, dict)
                        ]
                except Exception:
                    csp_violations = []

                if expect_dom_selector.strip():
                    try:
                        cnt = await page.locator(expect_dom_selector.strip()).count()
                        dom_selector_matched = cnt > 0
                    except Exception:
                        dom_selector_matched = False

                if expect_dom_text.strip():
                    try:
                        body_text = (await page.inner_text("body"))[:100_000]
                        dom_text_matched = expect_dom_text.strip() in body_text
                    except Exception:
                        dom_text_matched = False
            finally:
                await context.close()
        finally:
            await browser.close()

    dialog_observed = len(dialog_messages) > 0
    console_matched = bool(
        expect_console.strip()
        and any(expect_console.strip() in m for m in console_messages)
    )

    checks: list[tuple[str, bool, str]] = []
    if expect_dialog:
        checks.append(
            ("dialog", dialog_observed, f"弹窗触发={'是' if dialog_observed else '否'} {dialog_messages[:3]}")
        )
    if expect_console.strip():
        checks.append(
            ("console", console_matched, f"Console 命中 {expect_console[:40]!r}={'是' if console_matched else '否'}")
        )
    if expect_dom_selector.strip():
        checks.append(
            ("dom_selector", dom_selector_matched, f"DOM 选择器 {expect_dom_selector[:50]!r} 命中={'是' if dom_selector_matched else '否'}")
        )
    if expect_dom_text.strip():
        checks.append(
            ("dom_text", dom_text_matched, f"页面文本命中 {expect_dom_text[:40]!r}={'是' if dom_text_matched else '否'}")
        )

    if checks:
        verified = all(ok for _, ok, _ in checks)
    else:
        verified = dialog_observed or execution_observed

    summary_parts = [detail for _, _, detail in checks]
    if dialog_observed and not expect_dialog:
        summary_parts.append(f"捕获真实浏览器弹窗：{dialog_messages[:3]}")
    if execution_observed:
        summary_parts.append("捕获真实浏览器 JS 执行标记")
    if csp_violations and not verified:
        summary_parts.append(f"载荷被浏览器 CSP 拦截：{csp_violations[:2]}")

    verification_text = (
        "；".join(summary_parts)
        if summary_parts
        else (
            "浏览器验证通过"
            if verified
            else "浏览器加载完成，但未观测到预期弹窗/JS 执行/DOM 特征"
        )
    )

    evidence = {
        "evidence_kind": "browser",
        "url": final_url,
        "status": document_status,
        "headers": document_headers,
        "dialog_observed": dialog_observed,
        "dialog_messages": dialog_messages[:5],
        "execution_observed": execution_observed,
        "csp_violations": csp_violations,
        "dom_matched": dom_selector_matched or dom_text_matched,
        "console_errors": console_errors[:10],
        "endpoints": captured_xhr[:20],
        "verification": verification_text,
        "browser_verify_passed": verified,
    }

    return {
        "status": "completed",
        "verified": verified,
        "final_url": final_url,
        "document_status": document_status,
        "dialog_observed": dialog_observed,
        "dialog_messages": dialog_messages[:5],
        "execution_observed": execution_observed,
        "csp_violations": csp_violations,
        "dom_selector_matched": dom_selector_matched,
        "dom_text_matched": dom_text_matched,
        "console_matched": console_matched,
        "captured_xhr": captured_xhr[:20],
        "blocked_requests": blocked_requests,
        "verification": verification_text,
        "evidence": evidence,
    }
