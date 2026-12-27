from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlsplit


_MAX_FINDINGS_PER_SCRIPT = 30

_SECRET_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "硬编码 AWS Access Key",
        "CWE-798",
        "HIGH",
        re.compile(r"AKIA[0-9A-Z]{16}"),
    ),
    (
        "硬编码 JWT 令牌",
        "CWE-798",
        "MEDIUM",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"),
    ),
    (
        "疑似硬编码密钥/令牌",
        "CWE-798",
        "MEDIUM",
        re.compile(
            r"""(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key)"""
            r"""\s*[:=]\s*["']([^"']{16,})["']""",
            re.IGNORECASE,
        ),
    ),
)

_SINK_PATTERNS: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    ("DOM 注入点 innerHTML 赋值", "xss", "CWE-79", "LOW", re.compile(r"\.innerHTML\s*=")),
    ("DOM 注入点 outerHTML 赋值", "xss", "CWE-79", "LOW", re.compile(r"\.outerHTML\s*=")),
    (
        "DOM 注入点 insertAdjacentHTML",
        "xss",
        "CWE-79",
        "LOW",
        re.compile(r"insertAdjacentHTML\s*\("),
    ),
    ("document.write 注入点", "xss", "CWE-79", "LOW", re.compile(r"document\.write\s*\(")),
    (
        "React dangerouslySetInnerHTML",
        "xss",
        "CWE-79",
        "LOW",
        re.compile(r"dangerouslySetInnerHTML"),
    ),
    ("动态执行 eval", "injection", "CWE-95", "LOW", re.compile(r"(?<![\w.])eval\s*\(")),
    (
        "动态执行 new Function",
        "injection",
        "CWE-95",
        "LOW",
        re.compile(r"new\s+Function\s*\("),
    ),
)

_SOURCE_MAP = re.compile(r"""(?:\/\/|\/\*)#?\s*sourceMappingURL=([^\s*"']+)""")
_PLACEHOLDER = re.compile(
    r"your|example|placeholder|changeme|change_me|xxxx|\$\{|\{\{|<[^>]*>|process\.env",
    re.IGNORECASE,
)


def _script_path(script_url: str) -> str:
    path = urlsplit(script_url).path
    return path or "/"


def _redact(value: str) -> str:
    text = value.strip()
    if len(text) <= 6:
        return "***"
    return f"{text[:4]}***（{len(text)} 字符）"


def _fingerprint(rule: str, script_path: str, token: str) -> str:
    digest = hashlib.sha256(f"{rule}|{script_path}|{token}".encode()).hexdigest()[:24]
    return f"js-analysis:{digest}"


def _make_finding(
    *,
    title: str,
    severity: str,
    category: str,
    cwe: str,
    endpoint: str,
    script_url: str,
    rule: str,
    match_preview: str,
    impact: str,
    remediation: str,
    fingerprint: str,
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "status": "NEEDS_REVIEW",
        "category": category,
        "cwe": cwe,
        "endpoint": endpoint,
        "evidence": {
            "verification": "static-js-scan",
            "source": "js-analysis",
            "script_url": script_url,
            "rule": rule,
            "match_preview": match_preview,
            "note": "静态扫描线索，敏感值已脱敏，需人工或受控验证确认可利用性。",
        },
        "impact": impact,
        "remediation": remediation,
        "fingerprint": fingerprint,
    }


def analyze_javascript(script: str, script_url: str) -> list[dict[str, Any]]:
    """Static scan of a same-origin JavaScript bundle.

    Returns finding specs shaped to construct ``FindingCandidate`` rows. All
    matches are ``NEEDS_REVIEW`` hints (never auto-confirmed) and secret values
    are redacted before being stored as evidence.
    """

    if not script:
        return []
    endpoint = _script_path(script_url)
    bundle = endpoint.rsplit("/", 1)[-1] or endpoint
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(finding: dict[str, Any]) -> None:
        fingerprint = str(finding["fingerprint"])
        if fingerprint in seen:
            return
        seen.add(fingerprint)
        findings.append(finding)

    for rule, cwe, severity, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(script):
            value = match.group(1) if pattern.groups else match.group(0)
            if not value or _PLACEHOLDER.search(value):
                continue
            add(
                _make_finding(
                    title=f"{rule}：{bundle}",
                    severity=severity,
                    category="information-disclosure",
                    cwe=cwe,
                    endpoint=endpoint,
                    script_url=script_url,
                    rule=rule,
                    match_preview=_redact(value),
                    impact="前端打包产物中可能硬编码凭据，若被打包分发可被任意访问者提取并冒用。",
                    remediation="移除前端硬编码密钥，改为服务端下发短期令牌，并轮换已泄露凭据。",
                    fingerprint=_fingerprint(rule, endpoint, value[:64]),
                )
            )
            if len(findings) >= _MAX_FINDINGS_PER_SCRIPT:
                return findings

    source_map = _SOURCE_MAP.search(script)
    if source_map:
        target = source_map.group(1).strip()
        add(
            _make_finding(
                title=f"前端源码映射 (sourceMappingURL) 暴露：{bundle}",
                severity="LOW",
                category="information-disclosure",
                cwe="CWE-540",
                endpoint=endpoint,
                script_url=script_url,
                rule="sourceMappingURL 暴露",
                match_preview=target[:120],
                impact="source map 可能还原原始源码、注释与内部结构，辅助攻击者定位逻辑缺陷。",
                remediation="生产构建关闭 source map 输出，或限制其仅内网可访问。",
                fingerprint=_fingerprint("sourcemap", endpoint, target),
            )
        )

    for rule, category, cwe, severity, pattern in _SINK_PATTERNS:
        match = pattern.search(script)
        if match is None:
            continue
        snippet = script[max(0, match.start() - 20) : match.end() + 20]
        add(
            _make_finding(
                title=f"{rule}：{bundle}",
                severity=severity,
                category=category,
                cwe=cwe,
                endpoint=endpoint,
                script_url=script_url,
                rule=rule,
                match_preview=snippet.replace("\n", " ")[:120],
                impact="前端存在动态 HTML/代码拼接点，若拼接不可信数据可能导致 DOM XSS 或代码执行。",
                remediation="改用安全 API（textContent、安全模板）并对输入做上下文编码与白名单校验。",
                fingerprint=_fingerprint(rule, endpoint, snippet[:80]),
            )
        )
        if len(findings) >= _MAX_FINDINGS_PER_SCRIPT:
            break

    return findings


_JS_LIBRARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jquery", re.compile(r"jQuery\s+v?(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.IGNORECASE)),
    ("angular", re.compile(r"AngularJS\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("lodash", re.compile(r"lodash[^0-9]{0,20}(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("moment", re.compile(r"moment\.js[^0-9]{0,20}(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("bootstrap", re.compile(r"Bootstrap\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("vue", re.compile(r"Vue\.js\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("react", re.compile(r"React\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("dompurify", re.compile(r"DOMPurify\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("axios", re.compile(r"axios\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("handlebars", re.compile(r"handlebars\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
)


def extract_js_libraries(script: str, script_url: str = "") -> list[dict[str, str]]:
    """从前端 JS 源码或内联 package.json 片段中静态提取第三方依赖名称与版本。"""
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for name, pattern in _JS_LIBRARY_PATTERNS:
        match = pattern.search(script)
        if match:
            version = match.group(1)
            key = (name, version)
            if key not in seen:
                seen.add(key)
                found.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "npm",
                        "source": _script_path(script_url) if script_url else "inline",
                    }
                )
    return found


def parse_sourcemap_json(raw_text: str) -> dict[str, Any]:
    """解析公开暴露的 .map SourceMap 文件，统计原始源码路径与是否内嵌源码内容。"""
    import json

    try:
        data = json.loads(raw_text)
    except ValueError:
        return {"valid": False, "sources": [], "has_sources_content": False}
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return {"valid": False, "sources": [], "has_sources_content": False}
    sources = [str(s)[:240] for s in data.get("sources") or [] if s][:200]
    contents = data.get("sourcesContent")
    has_content = isinstance(contents, list) and any(
        isinstance(item, str) and item.strip() for item in contents
    )
    return {
        "valid": True,
        "version": data.get("version"),
        "file": str(data.get("file") or "")[:180],
        "sources": sources,
        "source_count": len(data.get("sources") or []),
        "has_sources_content": has_content,
    }
