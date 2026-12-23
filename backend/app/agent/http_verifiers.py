"""Per-class deterministic re-exploit verifiers (3-request differential).

借鉴 Xalgorix 的 verify_* 范式：基线(baseline) + 引发特征(payload) + 对照(control)
的请求差分，只有"基线干净 + payload 命中特征 + 对照恢复/负例不命中"才判 confirmed。

每个 verifier 接收一个 client（需实现 async request(method, url, params=None, json=None)），
从已记录流量推导可注入参数（query 或 JSON body 的第一个字符串字段）。
"""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SQL_ERROR_SIGS = (
    "you have an error in your sql",
    "sql syntax",
    "sqlstate",
    "ora-0",
    "ora-1",
    "ora-2",
    "psql:",
    "pg::",
    "postgresql",
    "sqlite_error",
    "sqlite error",
    "unrecognized token",
    "syntax error at or near",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "mysql_fetch",
    "you have an error in your sql syntax",
    "sqlalchemy",
    "operationalerror",
)


def looks_like_sql_error(text: str) -> bool:
    low = str(text or "").lower()
    return any(sig in low for sig in _SQL_ERROR_SIGS)


def derive_injection_target(
    match: dict[str, Any],
) -> dict[str, Any] | None:
    """从一条已记录流量推一个可注入参数：优先 query 首参，其次 JSON body 首个字符串字段。"""
    url = str(match.get("url") or "")
    if not url:
        return None
    method = str(match.get("method") or "GET").upper()
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if query:
        return {"location": "query", "param": query[0][0], "method": method, "url": url, "body": None}
    raw_body = match.get("request_body")
    if raw_body:
        try:
            payload = json.loads(raw_body)
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, dict):
            for key, value in payload.items():
                if isinstance(value, str):
                    return {"location": "body", "param": key, "method": method, "url": url, "body": payload}
    return None


def _apply(target: dict[str, Any], payload: str) -> tuple[str, dict[str, str] | None]:
    url = target["url"]
    if target["location"] == "query":
        parts = urlsplit(url)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query[target["param"]] = payload
        new_url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
        )
        return new_url, None
    body = dict(target["body"] or {})
    body[target["param"]] = payload
    return url, body


async def _send(client: Any, method: str, url: str, params=None, json_body=None):
    resp = await client.request(method, url, params=params, json=json_body)
    return int(resp.status_code), str(resp.text or "")


def _verified(cwe: str, reason: str, validator: str) -> dict[str, Any]:
    return {"status": "verified", "validator": validator, "cwe": cwe, "reason": reason}


def _inconclusive(reason: str, validator: str) -> dict[str, Any]:
    return {"status": "needs_review", "validator": validator, "reason": reason}


async def verify_sqli_diff(client: Any, target: dict[str, Any]) -> dict[str, Any]:
    """baseline 干净 + 单引号报 DBMS 错 + 双引号复原 → SQLi 成立。"""
    validator = "http-diff-sqli"
    method = target["method"]
    baseline_url, baseline_body = _apply(target, "aipbase")
    broken_url, broken_body = _apply(target, "aipbase'")
    balanced_url, balanced_body = _apply(target, "aipbase''")
    _, base_text = await _send(client, method, baseline_url, json_body=baseline_body)
    _, broken_text = await _send(client, method, broken_url, json_body=broken_body)
    _, balanced_text = await _send(client, method, balanced_url, json_body=balanced_body)
    if looks_like_sql_error(base_text):
        return _inconclusive("基线响应已含 SQL 错误，无法归因于注入", validator)
    if not looks_like_sql_error(broken_text):
        return _inconclusive("单引号未触发数据库错误特征", validator)
    if looks_like_sql_error(balanced_text):
        return _inconclusive("双引号未复原（仍报错），可能非注入", validator)
    return _verified("CWE-89", "基线干净、单引号报 DBMS 错、双引号复原 → SQL 注入成立", validator)


async def verify_ssti_diff(client: Any, target: dict[str, Any]) -> dict[str, Any]:
    """数学表达式被服务端求值（差分：7*7=49 且 7*6=42）→ SSTI 成立。"""
    validator = "http-diff-ssti"
    method = target["method"]
    cases = (("{{7*7}}", "49", "{{7*6}}", "42"), ("${7*7}", "49", "${7*6}", "42"), ("<%= 7*7 %>", "49", "<%= 7*6 %>", "42"))
    base_url, base_body = _apply(target, "aipbase")
    _, baseline = await _send(client, method, base_url, json_body=base_body)
    for payload, expect, control, cexpect in cases:
        if expect in baseline or cexpect in baseline:
            continue
        url, body = _apply(target, payload)
        _, text = await _send(client, method, url, json_body=body)
        curl, cbody = _apply(target, control)
        _, ctext = await _send(client, method, curl, json_body=cbody)
        if expect in text and expect not in ctext and cexpect in ctext and cexpect not in text:
            return _verified("CWE-1336", f"模板表达式 {payload} 被求值为 {expect}（对照 {control}→{cexpect}）", validator)
    return _inconclusive("未观测到模板表达式被求值", validator)


async def verify_timing_diff(client: Any, target: dict[str, Any]) -> dict[str, Any]:
    """基线 vs 时间盲注 payload 的延迟差 ≥3.5s → 时间盲注成立。"""
    validator = "http-diff-timing"
    method = target["method"]
    url, body = _apply(target, "aipbase")
    t0 = time.monotonic()
    await _send(client, method, url, json_body=body)
    baseline = time.monotonic() - t0
    payloads = ("' AND SLEEP(5)-- -", "'; WAITFOR DELAY '0:0:5'--", "'||pg_sleep(5)--")
    for payload in payloads:
        delays: list[float] = []
        for _ in range(2):
            purl, pbody = _apply(target, payload)
            t1 = time.monotonic()
            await _send(client, method, purl, json_body=pbody)
            delays.append(time.monotonic() - t1)
        if min(delays) - baseline >= 3.5:
            return _verified(
                "CWE-89",
                f"时间盲注 payload 连续两次延迟 {delays[0]:.1f}s/{delays[1]:.1f}s（基线 {baseline:.1f}s）",
                validator,
            )
    return _inconclusive("未观测到显著时间延迟差分", validator)


async def verify_path_traversal_diff(client: Any, target: dict[str, Any]) -> dict[str, Any]:
    """字面 ../ 读到敏感文件特征 + 缺失文件对照不命中 → 路径穿越成立。"""
    validator = "http-diff-traversal"
    method = target["method"]
    markers = ("root:x:0:0", "root:*:0:0", "[fonts]", "[extensions]")
    for payload in ("../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd"):
        url, body = _apply(target, payload)
        _, text = await _send(client, method, url, json_body=body)
        hit = next((m for m in markers if m in text), "")
        if hit:
            curl, cbody = _apply(target, "aip_not_exist_zzz/../../etc/passwd")
            _, ctext = await _send(client, method, curl, json_body=cbody)
            if hit not in ctext and "root:x:0:0" not in ctext:
                return _verified("CWE-22", f"穿越 payload 读到文件特征 {hit!r}，缺失文件对照未命中", validator)
    return _inconclusive("未读到目标文件内容（或对照也命中）", validator)


VERIFIERS_BY_BUCKET = {
    "sqli": (verify_sqli_diff, verify_timing_diff),
    "ssti": (verify_ssti_diff,),
    "path_traversal": (verify_path_traversal_diff,),
}


_BUCKET_ALIASES = {"fileread": "path_traversal"}


async def verify_by_bucket(client: Any, bucket: str, matches: list[dict[str, Any]]) -> dict[str, Any] | None:
    """按问题桶选 per-class verifier，取第一条可推导参数的流量做差分。"""
    verifiers = VERIFIERS_BY_BUCKET.get(_BUCKET_ALIASES.get(bucket, bucket))
    if not verifiers:
        return None
    for match in matches:
        target = derive_injection_target(match)
        if target is None:
            continue
        for verifier in verifiers:
            verdict = await verifier(client, target)
            if verdict.get("status") == "verified":
                return verdict
    return None
