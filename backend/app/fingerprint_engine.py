from __future__ import annotations

import json
import re
import threading
import time
import tomllib
from contextvars import ContextVar
from pathlib import Path
from typing import Any

import regex

from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .knowledge_store import get_knowledge_item, list_knowledge_relations
from .store import (
    build_task_graph,
    get_events,
    get_source,
    get_task,
    get_task_graph,
    list_tool_executions,
)


VERSION_PATTERN = re.compile(r"\d+(?:\.\d+){0,4}")
CONDITION_PATTERN = re.compile(r"(<=|>=|<|>|==|=)?\s*v?(\d+(?:\.\d+)*)")
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_DEPENDENCIES = 250
SUPPORTED_MATCHER_ENGINES = (
    "wappalyzer",
    "kscan",
    "fingerprinthub-web",
    "goby",
    "dismap",
    "fofa",
    "fingers",
    "p1finger",
    "tide",
    "nuclei-http",
    "ehole",
    "whatweb",
)
_MATCHER_TASK_ID: ContextVar[str | None] = ContextVar(
    "fingerprint_matcher_task_id", default=None
)
_matcher_failures: set[tuple[str, str]] = set()
_MATCHER_INDEX_LOCK = threading.Lock()
_TASK_SYNC_LOCKS: dict[str, threading.Lock] = {}
_TASK_SYNC_LOCKS_GUARD = threading.Lock()
_ASCII_INDEX_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_MATCHER_RESIDUAL_TOKEN = "zzmatcherfullscan"
_CONTEXT_STOP_TOKENS = {
    "script",
    "style",
    "class",
    "href",
    "html",
    "head",
    "body",
    "meta",
    "link",
    "image",
    "width",
    "height",
    "type",
    "text",
    "content",
    "http",
    "https",
    "www",
    "function",
    "return",
    "const",
    "async",
    "await",
    "window",
    "document",
    "data",
    "value",
    "title",
    "name",
}


def _decode_observation(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["confidence"] = float(decoded.get("confidence") or 0)
    decoded["evidence"] = json.loads(decoded.pop("evidence_json") or "{}")
    return decoded


def _product_and_version(raw: str) -> tuple[str, str]:
    text = re.sub(
        r"^(?:server|x-powered-by|generator)\s*:\s*",
        "",
        raw.strip(),
        flags=re.IGNORECASE,
    )
    match = VERSION_PATTERN.search(text)
    if not match:
        return text.strip(), ""
    product = text[: match.start()].strip(" /-_:")
    if not product:
        product = text[: match.start()].strip() or text.strip()
    return product, match.group(0)


def _recon_candidates(task_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for event in get_events(task_id, limit=1000):
        payload = event.get("payload") or {}
        if payload.get("tool") != "http-recon":
            continue
        for fingerprint in payload.get("fingerprint") or []:
            if not isinstance(fingerprint, dict):
                continue
            kind = str(fingerprint.get("type") or "")
            name = str(fingerprint.get("name") or "")
            value = str(fingerprint.get("value") or "").strip()
            if not value:
                continue
            if kind == "header" and name.lower() == "server":
                for part in [item.strip() for item in value.split(",") if item.strip()]:
                    product, version = _product_and_version(part)
                    if not product:
                        continue
                    candidates.append(
                        {
                            "product": product[:120],
                            "version": version[:60],
                            "confidence": 0.55 if version else 0.45,
                            "source_tool": "http-recon",
                            "evidence": {
                                "kind": kind,
                                "name": name,
                                "value": part[:300],
                                "task_event_id": event["id"],
                            },
                        }
                    )
                continue
            elif kind == "header" and name.lower() == "x-powered-by":
                product, version = _product_and_version(value)
                confidence = 0.5 if version else 0.45
            elif kind == "html" and name.lower() == "generator":
                product, version = _product_and_version(value)
                confidence = 0.55 if version else 0.45
            elif kind == "signature":
                product, version = value, ""
                confidence = 0.45
            else:
                continue
            product = product.strip()
            if product:
                candidates.append(
                    {
                        "product": product[:120],
                        "version": version[:60],
                        "confidence": confidence,
                        "source_tool": "http-recon",
                        "evidence": {
                            "kind": kind,
                            "name": name,
                            "value": value[:300],
                            "task_event_id": event["id"],
                        },
                    }
                )
    return candidates


def _framework_candidates(task_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for execution in list_tool_executions(task_id):
        for framework in execution.get("coverage", {}).get("frameworks_detected") or []:
            if isinstance(framework, str) and framework.strip():
                candidates.append(
                    {
                        "product": framework.strip()[:120],
                        "version": "",
                        "confidence": 0.65,
                        "source_tool": str(execution["tool_id"]),
                        "evidence": {
                            "kind": "framework_detection",
                            "tool": execution["tool_name"],
                            "execution_id": execution["id"],
                        },
                    }
                )
    return candidates


def _http_recon_context(task_id: str) -> dict[str, Any]:
    for event in reversed(get_events(task_id, limit=1000)):
        payload = event.get("payload") or {}
        if payload.get("tool") != "http-recon":
            continue
        headers = {
            str(key).lower(): str(value)
            for key, value in (payload.get("headers") or {}).items()
        }
        body = str(payload.get("body_excerpt") or "")
        title = str(payload.get("title") or "")
        favicon = payload.get("favicon") or {}
        return {
            "status": int(payload.get("status") or 0),
            "headers": headers,
            "header_text": "\n".join(f"{k}: {v}" for k, v in headers.items()),
            "body": body,
            "title": title,
            "script_src": " ".join(
                re.findall(
                    r"""<script[^>]+src\s*=\s*["']([^"']+)["']""",
                    body,
                    re.IGNORECASE,
                )
            ),
            "meta": " ".join(
                re.findall(r"<meta\b[^>]*>", body, re.IGNORECASE)
            ),
            "favicon_hashes": {
                f"{kind}:{value}"
                for kind in ("md5", "mmh3")
                if (value := favicon.get(kind)) not in (None, "")
            },
        }
    return {
        "status": 0,
        "headers": {},
        "header_text": "",
        "body": "",
        "title": "",
        "script_src": "",
        "meta": "",
        "favicon_hashes": set(),
    }


def _regex_search(pattern: str, text: str) -> bool:
    if not pattern or not text:
        return False
    try:
        return regex.search(pattern, text, regex.IGNORECASE, timeout=0.05) is not None
    except (regex.error, TimeoutError) as exc:
        task_id = _MATCHER_TASK_ID.get()
        failure = (str(exc), pattern)
        if task_id and failure not in _matcher_failures:
            _matcher_failures.add(failure)
            audit(
                "proj_default",
                "fingerprint-engine",
                "fingerprint.matcher_rejected",
                "task",
                task_id,
                {
                    "reason": "timeout" if isinstance(exc, TimeoutError) else "invalid_regex",
                    "pattern": pattern[:500],
                    "text_length": len(text),
                },
            )
        return False


def _word_match(words: object, text: str, condition: str = "or") -> bool:
    if not isinstance(words, list) or not words:
        return False
    results = [
        str(word).lower() in text.lower()
        for word in words
        if str(word).strip()
    ]
    if not results:
        return False
    return all(results) if condition == "and" else any(results)


def _field_text(field: str, context: dict[str, Any]) -> str:
    lowered = field.lower()
    if lowered in {"header", "headers"}:
        return context.get("header_text", "")
    if lowered in {"title"}:
        return context.get("title", "")
    if lowered in {"script", "scripts", "scriptsrc"}:
        return context.get("script_src", "")
    if lowered in {"meta"}:
        return context.get("meta", "")
    if lowered in {"body", "html", "response"}:
        return context.get("body", "")
    return ""


def _eval_wappalyzer(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    detections = matcher.get("detections")
    if isinstance(detections, dict):
        for field, patterns in detections.items():
            text = _field_text(str(field), context)
            if field == "headers" and isinstance(patterns, dict):
                for header, pattern in patterns.items():
                    if _regex_search(str(pattern), context["headers"].get(str(header).lower(), "")):
                        return True
            elif field == "cookies" and isinstance(patterns, dict):
                cookie_text = context["headers"].get("set-cookie", "") + " " + context.get("body", "")
                if any(_regex_search(str(pattern), cookie_text) for pattern in patterns.values()):
                    return True
            elif isinstance(patterns, list) and any(
                _regex_search(str(pattern), text) for pattern in patterns
            ):
                return True
        return False
    field = str(matcher.get("field") or "")
    value = str(matcher.get("value") or "")
    if field == "js":
        return False
    if field == "headers":
        key = str(matcher.get("key") or "").lower()
        return _regex_search(value, context["headers"].get(key, context["header_text"]))
    return _regex_search(value, _field_text(field, context))


def _eval_kscan(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for rule in matcher.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        conditions = [item for item in rule.get("conditions") or [] if isinstance(item, dict)]
        if not conditions:
            continue
        passed = True
        for condition in conditions:
            text = _field_text(str(condition.get("field") or ""), context)
            value = str(condition.get("value") or "")
            operator = str(condition.get("op") or "contains").lower()
            if operator in {"contains", "contain"}:
                matched = value.lower() in text.lower()
            elif operator in {"regex", "matches"}:
                matched = _regex_search(value, text)
            elif operator in {"equals", "equal"}:
                matched = text.strip().lower() == value.strip().lower()
            else:
                matched = False
            if not matched:
                passed = False
                break
        if passed:
            return True
    return False


def _eval_fingerprinthub(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    http = matcher.get("http")
    if not isinstance(http, dict):
        return False
    for entry in http.get("matchers") or []:
        if not isinstance(entry, dict):
            continue
        text = _field_text(str(entry.get("part") or "body"), context)
        if entry.get("type") == "regex":
            patterns = entry.get("regex") or []
            if isinstance(patterns, list) and any(_regex_search(str(p), text) for p in patterns):
                return True
        elif entry.get("type") == "word":
            if _word_match(
                entry.get("words"),
                text,
                str(entry.get("condition") or "or").lower(),
            ):
                return True
    return False


def _eval_goby(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    rules = [item for item in matcher.get("rules") or [] if isinstance(item, dict)]
    if not rules:
        return False
    values: dict[str, bool] = {}
    for rule in rules:
        label = str(rule.get("label") or "")
        text = _field_text(str(rule.get("field") or ""), context)
        value = str(rule.get("value") or "")
        matched = _regex_search(value, text) if rule.get("type") == "regex" else value.lower() in text.lower()
        if rule.get("negate"):
            matched = not matched
        values[label] = matched
    logic = str(matcher.get("logic") or "")
    if "||" in logic:
        return any(values.values())
    if "&&" in logic:
        return bool(values) and all(values.values())
    return any(values.values())


_GENERIC_FP_NOISE_WORDS = frozenset(
    {
        "web",
        "theme",
        "themes",
        "content",
        "content=",
        "html",
        "body",
        "head",
        "title",
        "index",
        "login",
        "admin",
        "api",
        "app",
        "js",
        "css",
        "json",
        "text/html",
        "application/json",
        "utf-8",
        "ok",
        "error",
        "success",
        "true",
        "false",
        "null",
        "default",
        "style",
        "script",
        "meta",
        "link",
        "href",
        "src",
        "form",
        "input",
        "button",
        "icon",
        "logo",
        "home",
        "page",
        "site",
        "server",
        "http",
        "https",
    }
)


def _is_generic_noise_term(term: str) -> bool:
    cleaned = str(term or "").strip().lower()
    if not cleaned:
        return True
    if cleaned in _GENERIC_FP_NOISE_WORDS:
        return True
    # 纯 ASCII 且少于 4 字符的词（如 "web", "app", "js"）在正文匹配中极易误报
    if cleaned.isascii() and len(cleaned) < 4:
        return True
    return False


def _eval_dismap(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    entries = [
        entry for entry in (matcher.get("matchers") or []) if isinstance(entry, dict)
    ]
    if not entries:
        return False
    mode = str(matcher.get("mode") or "or").strip().lower()
    results: list[bool] = []
    for entry in entries:
        text = _field_text(str(entry.get("field") or ""), context)
        value = str(entry.get("value") or "")
        if not value or _is_generic_noise_term(value):
            results.append(False)
            continue
        if entry.get("type") == "regex":
            results.append(bool(_regex_search(value, text)))
        else:
            results.append(value.lower() in text.lower())
    return all(results) if mode == "and" else any(results)


def _eval_fofa(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    expression = str(matcher.get("value") or "")
    if not expression:
        return False
    pattern = re.compile(
        r'(body|header|title|cert|product)\s*={1,2}\s*"((?:\\.|[^"])*)"',
        re.IGNORECASE,
    )
    clauses = list(pattern.finditer(expression))
    if not clauses:
        return False
    # 畸形表达式（如 body="content="Axous"）会让正则把取值截断成 content=，
    # 从而对任意 HTML 误命中。闭合引号后只能跟 &&、||、) 或结束，否则整条作废。
    for match in clauses:
        tail = expression[match.end():].lstrip()
        if tail and not tail.startswith(("&&", "||", ")")):
            return False
        if not match.group(2).strip():
            return False
    results = []
    for match in clauses:
        field, raw_value = match.group(1), match.group(2)
        value = raw_value.replace('\\"', '"').replace("\\\\", "\\")
        text = _field_text(field, context)
        results.append(bool(text) and value.lower() in text.lower())
    if "&&" in expression and "||" not in expression:
        return all(results)
    return any(results)


def _filter_regex_noise_branches(pattern: str) -> str:
    raw = str(pattern or "").strip()
    if not raw:
        return ""
    if "|" not in raw:
        return "" if _is_generic_noise_term(raw) else raw
    # 仅过滤顶层字面量噪声分支（如 "h5s视频平台|web" -> "h5s视频平台"）
    if "(" not in raw and "[" not in raw:
        kept = [
            branch.strip()
            for branch in raw.split("|")
            if branch.strip() and not _is_generic_noise_term(branch)
        ]
        return "|".join(kept)
    return raw


def _eval_fingers(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for rule in matcher.get("rules") or []:
        regexps = rule.get("regexps") if isinstance(rule, dict) else None
        if not isinstance(regexps, dict):
            continue
        for field, patterns in regexps.items():
            text = _field_text(str(field), context)
            if not isinstance(patterns, list):
                continue
            for pattern in patterns:
                cleaned = _filter_regex_noise_branches(str(pattern))
                if cleaned and _regex_search(cleaned, text):
                    return True
    return False


def _eval_p1finger(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for entry in matcher.get("matchers") or []:
        if not isinstance(entry, dict):
            continue
        text = _field_text(str(entry.get("location") or "body"), context)
        if _word_match(entry.get("words"), text, "or"):
            return True
    return False


def _eval_nuclei_single(entry: dict[str, Any], context: dict[str, Any]) -> bool:
    entry_type = str(entry.get("type") or "word")
    part = str(entry.get("part") or "body")
    if entry_type == "status":
        expected = [int(s) for s in (entry.get("status") or []) if str(s).isdigit()]
        return int(context.get("status") or 0) in expected
    if part == "header":
        text = context.get("header_text", "")
    elif part.startswith("header_"):
        header_name = part[len("header_"):].lower()
        text = str((context.get("headers") or {}).get(header_name, ""))
    else:
        text = _field_text(part, context)
    negative = bool(entry.get("negative"))
    if entry_type == "regex":
        patterns = [str(p) for p in (entry.get("regex") or []) if str(p)]
        cond = str(entry.get("condition") or "or").lower()
        hits = [_regex_search(pattern, text) for pattern in patterns]
    else:
        words = [str(w) for w in (entry.get("words") or []) if str(w)]
        cond = str(entry.get("condition") or "or").lower()
        hits = [
            (word.lower() in text.lower())
            for word in words
        ]
    if not hits:
        return False
    matched = all(hits) if cond == "and" else any(hits)
    return (not matched) if negative else matched


def _eval_nuclei_http(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for request in matcher.get("http") or []:
        if not isinstance(request, dict):
            continue
        entries = [
            entry for entry in (request.get("matchers") or [])
            if isinstance(entry, dict)
        ]
        if not entries:
            continue
        condition = str(request.get("matchers-condition") or "or").lower()
        results = [_eval_nuclei_single(entry, context) for entry in entries]
        if (all(results) if condition == "and" else any(results)):
            return True
    return False


def _eval_ehole(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    text = _field_text(str(matcher.get("location") or "body"), context)
    keywords = [
        str(kw)
        for kw in (matcher.get("keywords") or [])
        if not _is_generic_noise_term(str(kw))
    ]
    if not keywords:
        return False
    return _word_match(keywords, text, "or")


def _eval_whatweb(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for entry in matcher.get("matches") or []:
        text = str(entry.get("text") or "") if isinstance(entry, dict) else ""
        if text and (
            text.lower() in context.get("body", "").lower()
            or text.lower() in context.get("header_text", "").lower()
        ):
            return True
    return False


def _evaluate_matcher(engine: str, matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    if engine == "wappalyzer":
        return _eval_wappalyzer(matcher, context)
    if engine == "kscan":
        return _eval_kscan(matcher, context)
    if engine == "fingerprinthub-web":
        return _eval_fingerprinthub(matcher, context)
    if engine == "goby":
        return _eval_goby(matcher, context)
    if engine == "dismap":
        return _eval_dismap(matcher, context)
    if engine == "fofa":
        return _eval_fofa(matcher, context)
    if engine == "fingers":
        return _eval_fingers(matcher, context)
    if engine == "p1finger":
        return _eval_p1finger(matcher, context)
    if engine == "tide":
        return _eval_fofa({"value": matcher.get("expr") or ""}, context)
    if engine == "nuclei-http":
        return _eval_nuclei_http(matcher, context)
    if engine == "ehole":
        return _eval_ehole(matcher, context)
    if engine == "whatweb":
        return _eval_whatweb(matcher, context)
    return False


def _index_tokens(value: str) -> list[str]:
    lowered = value.lower()
    tokens = {
        token
        for token in _ASCII_INDEX_TOKEN_RE.findall(lowered)
        if token not in {"true", "false", "null"}
    }
    for run in _CJK_RUN_RE.findall(lowered):
        if len(run) == 2:
            tokens.add(run)
            continue
        tokens.update(run[index : index + 2] for index in range(len(run) - 1))
    return sorted(tokens)


def _matcher_tokens(matcher_json: str) -> list[str]:
    try:
        matcher = json.loads(matcher_json)
    except json.JSONDecodeError:
        return _index_tokens(matcher_json)
    strings: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, str):
            strings.append(value)
        elif isinstance(value, dict):
            for nested in value.values():
                collect(nested)
        elif isinstance(value, list):
            for nested in value:
                collect(nested)

    collect(matcher)
    tokens: set[str] = set()
    for value in strings:
        tokens.update(_index_tokens(value))
    return sorted(tokens) or [_MATCHER_RESIDUAL_TOKEN]


def _context_tokens(context: dict[str, Any]) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    headers = context.get("headers") or {}
    meta = str(context.get("meta") or "")
    generators = re.findall(
        r"""name=["']generator["'][^>]*content=["']([^"']+)["']""",
        meta,
        re.IGNORECASE,
    )
    title_tokens = set(_index_tokens(str(context.get("title") or "")))
    primary_sources = (
        str(context.get("title") or ""),
        str(headers.get("server") or ""),
        str(headers.get("x-powered-by") or ""),
        str(headers.get("x-generator") or ""),
        str(headers.get("x-aspnet-version") or ""),
        str(headers.get("via") or ""),
        *generators,
    )
    for value in primary_sources:
        for token in _index_tokens(value):
            if token in seen:
                continue
            seen.add(token)
            ordered.append(token)
            if len(ordered) >= 40:
                return ordered
    if len(title_tokens) >= 2:
        return ordered
    if len(ordered) >= 6:
        return ordered
    script_tokens = [
        token
        for token in _index_tokens(str(context.get("script_src") or ""))
        if token
        not in {
            "main",
            "scripts",
            "script",
            "polyfills",
            "runtime",
            "chunks",
            "chunk",
            "bundle",
            "bundles",
            "vendor",
            "vendors",
        }
    ]
    for token in script_tokens:
        if token in seen:
            continue
        seen.add(token)
        ordered.append(token)
        if len(ordered) >= 12:
            return ordered
    if len(ordered) < 6:
        body_tokens = [
            token
            for token in _index_tokens(str(context.get("body") or "")[:8000])
            if token not in seen and token not in _CONTEXT_STOP_TOKENS
        ]
        for token in sorted(set(body_tokens), key=lambda item: (-len(item), item))[:12]:
            seen.add(token)
            ordered.append(token)
    return ordered


_LEGACY_HTTP_MATCHER_ENGINES = frozenset(
    {"fingers", "p1finger", "tide", "nuclei-http", "ehole", "whatweb"}
)


def _matcher_entries_for_payload(
    payload: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    match = payload.get("match")
    entries: list[dict[str, Any]] = []
    if isinstance(match, dict):
        engine = str(match.get("engine") or match.get("type") or "")
        if engine == "unified" or isinstance(match.get("matchers"), list):
            entries = [
                entry
                for entry in (match.get("matchers") or [])
                if isinstance(entry, dict)
            ]
        elif match.get("type") == "wappalyzer" and isinstance(
            match.get("detections"), dict
        ):
            entries = [
                {"engine": "wappalyzer", "detections": match["detections"]}
            ]
        elif str(match.get("type") or "") in _LEGACY_HTTP_MATCHER_ENGINES:
            entries = [{"engine": str(match["type"]), **match}]
    if not entries and isinstance(payload.get("http"), list):
        entries = [{"engine": "nuclei-http", "http": payload["http"]}]
    rows: list[tuple[str, dict[str, Any]]] = []
    for entry in entries:
        entry_engine = str(entry.get("engine") or entry.get("type") or "")
        if entry_engine == "favicon" or entry_engine in SUPPORTED_MATCHER_ENGINES:
            rows.append((entry_engine, entry))
    return rows


def _write_fingerprint_matchers(
    connection: Any, item_ids: list[str], *, replace: bool
) -> int:
    unique_ids = list(dict.fromkeys(item_ids))
    if not unique_ids:
        return 0
    if replace:
        for offset in range(0, len(unique_ids), 400):
            chunk = unique_ids[offset : offset + 400]
            placeholders = ",".join("?" for _ in chunk)
            connection.execute(
                f"DELETE FROM fingerprint_matcher_fts WHERE rowid IN ("
                f"SELECT id FROM fingerprint_matchers "
                f"WHERE knowledge_item_id IN ({placeholders}))",
                chunk,
            )
            connection.execute(
                f"DELETE FROM fingerprint_matchers "
                f"WHERE knowledge_item_id IN ({placeholders})",
                chunk,
            )
    else:
        existing: set[str] = set()
        for offset in range(0, len(unique_ids), 400):
            chunk = unique_ids[offset : offset + 400]
            placeholders = ",".join("?" for _ in chunk)
            existing.update(
                str(row[0])
                for row in connection.execute(
                    f"SELECT DISTINCT knowledge_item_id FROM fingerprint_matchers "
                    f"WHERE knowledge_item_id IN ({placeholders})",
                    chunk,
                )
            )
        unique_ids = [item_id for item_id in unique_ids if item_id not in existing]
        if not unique_ids:
            return 0
    rows: dict[str, tuple[str, str]] = {}
    for offset in range(0, len(unique_ids), 400):
        chunk = unique_ids[offset : offset + 400]
        placeholders = ",".join("?" for _ in chunk)
        for row in connection.execute(
            f"SELECT id, payload_json, product FROM knowledge_items "
            f"WHERE kind = 'fingerprint' AND id IN ({placeholders})",
            chunk,
        ):
            rows[str(row["id"])] = (
                str(row["payload_json"] or "{}"),
                str(row["product"] or ""),
            )
    created = 0
    for item_id in unique_ids:
        row = rows.get(item_id)
        if not row:
            continue
        try:
            payload = json.loads(row[0])
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        for engine, entry in _matcher_entries_for_payload(payload):
            match_key = (
                f"{entry.get('hash_type') or 'mmh3'}:{entry.get('value') or ''}"
                if engine == "favicon"
                else ""
            )
            matcher_json = json.dumps(
                entry, ensure_ascii=False, separators=(",", ":")
            )
            cursor = connection.execute(
                "INSERT INTO fingerprint_matchers "
                "(knowledge_item_id, engine, match_key, matcher_json, product) "
                "VALUES (?, ?, ?, ?, ?)",
                (item_id, engine, match_key, matcher_json, row[1]),
            )
            connection.execute(
                "INSERT INTO fingerprint_matcher_fts(rowid, tokens) VALUES (?, ?)",
                (int(cursor.lastrowid), " ".join(_matcher_tokens(matcher_json))),
            )
            created += 1
    return created


def ensure_fingerprint_matchers(item_ids: list[str]) -> int:
    if not item_ids:
        return 0
    with transaction() as connection:
        return _write_fingerprint_matchers(connection, item_ids, replace=False)


def replace_fingerprint_matchers(item_ids: list[str]) -> int:
    if not item_ids:
        return 0
    with transaction() as connection:
        return _write_fingerprint_matchers(connection, item_ids, replace=True)


def _ensure_matcher_search_index() -> None:
    matcher_count = int(
        (fetch_one("SELECT COUNT(*) AS count FROM fingerprint_matchers") or {}).get(
            "count"
        )
        or 0
    )
    fts_count = int(
        (
            fetch_one(
                "SELECT COUNT(*) AS count FROM fingerprint_matcher_fts"
            )
            or {}
        ).get("count")
        or 0
    )
    if matcher_count == fts_count:
        return
    with _MATCHER_INDEX_LOCK:
        matcher_count = int(
            (
                fetch_one(
                    "SELECT COUNT(*) AS count FROM fingerprint_matchers"
                )
                or {}
            ).get("count")
            or 0
        )
        fts_count = int(
            (
                fetch_one(
                    "SELECT COUNT(*) AS count FROM fingerprint_matcher_fts"
                )
                or {}
            ).get("count")
            or 0
        )
        if matcher_count == fts_count:
            return
        with transaction() as connection:
            connection.execute("DELETE FROM fingerprint_matcher_fts")
            rows = connection.execute(
                "SELECT id, matcher_json FROM fingerprint_matchers ORDER BY id"
            ).fetchall()
            connection.executemany(
                "INSERT INTO fingerprint_matcher_fts(rowid, tokens) VALUES (?, ?)",
                (
                    (
                        int(row["id"]),
                        " ".join(_matcher_tokens(str(row["matcher_json"] or ""))),
                    )
                    for row in rows
                ),
            )


def _matcher_candidates_with_status(
    task_id: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    context = _http_recon_context(task_id)
    if not (
        context["body"]
        or context["title"]
        or context["header_text"]
        or context["script_src"]
        or context["favicon_hashes"]
    ):
        return [], {
            "status": "complete",
            "candidate_rows": 0,
            "evaluated_rows": 0,
            "matched_rows": 0,
            "limited": False,
        }
    try:
        _ensure_matcher_search_index()
    except Exception as exc:  # noqa: BLE001 - 失败必须显式上报，不伪装无命中
        audit(
            "proj_default",
            "fingerprint-engine",
            "fingerprint.matcher_failed",
            "task",
            task_id,
            {"reason": "matcher_index_unavailable", "error": str(exc)[:500]},
        )
        return [], {
            "status": "failed",
            "candidate_rows": 0,
            "evaluated_rows": 0,
            "matched_rows": 0,
            "limited": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    rows: list[dict[str, Any]] = []
    if context["favicon_hashes"]:
        placeholders = ",".join("?" for _ in context["favicon_hashes"])
        rows.extend(
            fetch_all(
                f"""
                SELECT id, knowledge_item_id, engine, matcher_json
                FROM fingerprint_matchers
                WHERE engine = 'favicon' AND match_key IN ({placeholders})
                LIMIT 200
                """,
                tuple(sorted(context["favicon_hashes"])),
            )
        )
    tokens = _context_tokens(context)
    if _MATCHER_RESIDUAL_TOKEN not in tokens:
        tokens.append(_MATCHER_RESIDUAL_TOKEN)
    match_query = " OR ".join(f'"{token}"' for token in tokens)
    candidate_limit = 50_000
    seen_rows = {int(row["id"]) for row in rows}
    indexed_rows = fetch_all(
        """
        SELECT fm.id, fm.knowledge_item_id, fm.engine, fm.matcher_json
        FROM fingerprint_matcher_fts
        JOIN fingerprint_matchers AS fm ON fm.id = fingerprint_matcher_fts.rowid
        WHERE fingerprint_matcher_fts MATCH ?
        LIMIT ?
        """,
        (match_query, candidate_limit + 1),
    )
    limited = len(indexed_rows) > candidate_limit
    for row in indexed_rows[:candidate_limit]:
        row_id = int(row["id"])
        if row_id in seen_rows:
            continue
        seen_rows.add(row_id)
        rows.append(row)

    def _is_weak_noise_matcher(engine: str, matcher: dict[str, Any]) -> bool:
        if engine == "favicon":
            return False
        expr_value = str(matcher.get("value") or matcher.get("expression") or "").strip()
        if expr_value:
            return len(expr_value) < 4
        part = str(matcher.get("part") or "body").lower()
        keywords = [
            str(k).strip()
            for k in (
                matcher.get("keyword")
                or matcher.get("words")
                or matcher.get("keywords")
                or []
            )
            if str(k).strip()
        ]
        regexes = [
            str(r).strip()
            for r in (matcher.get("regex") or matcher.get("regexes") or [])
            if str(r).strip()
        ]
        favicon = matcher.get("favicon_hash") or matcher.get("favicon")
        if not keywords and not regexes and not favicon:
            # 仅靠 HTTP 状态码匹配（无任何正文/头/标题/图标特征）属于高噪音规则
            return True
        if part == "body" and not regexes and not favicon and len(keywords) == 1:
            if len(keywords[0]) < 4:
                return True
        return False

    matched_rows: list[dict[str, Any]] = []
    invalid_rows = 0
    for row in rows:
        try:
            matcher = json.loads(row["matcher_json"])
        except json.JSONDecodeError:
            invalid_rows += 1
            continue
        if _is_weak_noise_matcher(str(row["engine"] or ""), matcher):
            continue
        if _evaluate_matcher(row["engine"], matcher, context):
            matched_rows.append(row)
    candidates: list[dict[str, Any]] = []
    selected_rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in matched_rows[:100]:
        item_id = str(row["knowledge_item_id"])
        if item_id in seen:
            continue
        seen.add(item_id)
        selected_rows.append(row)
    items_by_id: dict[str, dict[str, Any]] = {}
    if selected_rows:
        placeholders = ",".join("?" for _ in selected_rows)
        for item_row in fetch_all(
            f"SELECT id, product, title FROM knowledge_items WHERE id IN ({placeholders})",
            tuple(str(r["knowledge_item_id"]) for r in selected_rows),
        ):
            items_by_id[str(item_row["id"])] = item_row
    for row in selected_rows:
        item_id = str(row["knowledge_item_id"])
        item = items_by_id.get(item_id)
        if not item:
            continue
        product = str(item.get("product") or item.get("title") or "").strip()
        if not product:
            continue
        matcher_obj = json.loads(row["matcher_json"])
        part = str(matcher_obj.get("part") or "body").lower()
        confidence = 0.8 if (row["engine"] == "favicon" or part in {"header", "headers", "title"}) else 0.65
        candidates.append(
            {
                "product": product[:120],
                "version": "",
                "confidence": confidence,
                "source_tool": f"matcher:{row['engine']}",
                "evidence": {
                    "kind": "matcher",
                    "engine": row["engine"],
                    "knowledge_item_id": item_id,
                    "matcher": matcher_obj,
                },
            }
        )
    full_limit = len(matched_rows) > 100 or limited or invalid_rows > 0
    status = "partial" if full_limit else "complete"
    if status == "partial":
        audit(
            "proj_default",
            "fingerprint-engine",
            "fingerprint.matcher_partial",
            "task",
            task_id,
            {
                "reason": (
                    "matched_limit"
                    if len(matched_rows) > 100
                    else "candidate_limit"
                    if limited
                    else "invalid_matcher_rows"
                ),
                "candidate_rows": len(rows),
                "evaluated_rows": len(rows),
                "matched_rows": len(matched_rows),
                "invalid_rows": invalid_rows,
            },
        )
    return candidates, {
        "status": status,
        "candidate_rows": len(rows),
        "evaluated_rows": len(rows),
        "matched_rows": len(matched_rows),
        "limited": full_limit,
        "invalid_rows": invalid_rows,
    }


def _matcher_candidates(task_id: str) -> list[dict[str, Any]]:
    return _matcher_candidates_with_status(task_id)[0]


def _declared_dependencies(task: dict[str, Any]) -> list[dict[str, Any]]:
    source_id = task.get("source_id")
    if not source_id:
        return []
    source = get_source(source_id)
    if not source:
        return []
    root = Path(source["snapshot_path"])
    if not root.is_dir():
        return []
    dependencies: list[tuple[str, str, str, float]] = []

    package_json = root / "package.json"
    if (
        package_json.is_file()
        and not package_json.is_symlink()
        and package_json.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        parsed = json.loads(package_json.read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies"):
            values = parsed.get(section)
            if not isinstance(values, dict):
                continue
            for name, constraint in values.items():
                if not isinstance(name, str) or not isinstance(constraint, str):
                    continue
                version_match = VERSION_PATTERN.search(constraint)
                version = version_match.group(0) if version_match else ""
                dependencies.append(
                    (
                        name,
                        version,
                        f"{section}:{constraint}",
                        0.7 if constraint.startswith(("=", "==")) else 0.55,
                    )
                )

    requirements = root / "requirements.txt"
    if (
        requirements.is_file()
        and not requirements.is_symlink()
        and requirements.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        for line in requirements.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            cleaned = line.split("#", 1)[0].strip()
            if not cleaned or cleaned.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", cleaned)
            if not match:
                continue
            name, constraint = match.groups()
            version_match = VERSION_PATTERN.search(constraint)
            version = version_match.group(0) if version_match else ""
            dependencies.append(
                (
                    name,
                    version,
                    constraint or "requirements.txt",
                    0.75 if constraint.startswith("==") else 0.55,
                )
            )

    pyproject = root / "pyproject.toml"
    if (
        pyproject.is_file()
        and not pyproject.is_symlink()
        and pyproject.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = parsed.get("project") or {}
        for dependency in project.get("dependencies") or []:
            if not isinstance(dependency, str):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", dependency.strip())
            if not match:
                continue
            name, constraint = match.groups()
            version_match = VERSION_PATTERN.search(constraint)
            version = version_match.group(0) if version_match else ""
            dependencies.append(
                (
                    name,
                    version,
                    constraint,
                    0.7 if "==" in constraint else 0.55,
                )
            )

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for name, version, constraint, confidence in dependencies[:MAX_DEPENDENCIES]:
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            {
                "product": name[:120],
                "version": version[:60],
                "confidence": confidence,
                "source_tool": "source-manifest",
                "evidence": {
                    "kind": "declared_dependency",
                    "manifest": "source snapshot",
                    "constraint": constraint[:200],
                },
            }
        )
    return candidates


def _target_asset_id(task_id: str) -> str | None:
    graph = get_task_graph(task_id)
    if not graph["assets"]:
        build_task_graph(task_id)
        graph = get_task_graph(task_id)
    for anchor in graph["anchors"]:
        if anchor["role"] == "target":
            return str(anchor["asset_id"])
    return None


def _task_sync_lock(task_id: str) -> threading.Lock:
    with _TASK_SYNC_LOCKS_GUARD:
        return _TASK_SYNC_LOCKS.setdefault(task_id, threading.Lock())


def sync_task_fingerprints_state(task_id: str) -> dict[str, Any]:
    lock = _task_sync_lock(task_id)
    with lock:
        return _sync_task_fingerprints_locked(task_id)


def _sync_task_fingerprints_locked(task_id: str) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        return {
            "observations": [],
            "status": "complete",
            "matcher": {"status": "complete"},
        }
    asset_id = _target_asset_id(task_id)
    if not asset_id:
        return {
            "observations": list_fingerprint_observations(task_id=task_id),
            "status": "complete",
            "matcher": {"status": "complete"},
        }
    token = _MATCHER_TASK_ID.set(task_id)
    try:
        matcher_candidates, matcher_state = _matcher_candidates_with_status(task_id)
        candidates = [
            *_recon_candidates(task_id),
            *_framework_candidates(task_id),
            *_declared_dependencies(task),
            *matcher_candidates,
        ]
    finally:
        _MATCHER_TASK_ID.reset(token)
    current_keys = {
        (candidate["product"], candidate["version"], candidate["source_tool"])
        for candidate in candidates
    }
    timestamp = now_iso()
    with transaction() as connection:
        for candidate in candidates:
            connection.execute(
                """
                INSERT INTO fingerprint_observations
                  (id, task_id, organization_id, asset_id, product, version,
                   confidence, status, source_tool, evidence_json, created_at,
                   updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?, ?, ?)
                ON CONFLICT(task_id, asset_id, product, version, source_tool)
                DO UPDATE SET
                  confidence = excluded.confidence,
                  evidence_json = excluded.evidence_json,
                  updated_at = excluded.updated_at
                """,
                (
                    new_id("fp"),
                    task_id,
                    task["organization_id"],
                    asset_id,
                    candidate["product"],
                    candidate["version"],
                    candidate["confidence"],
                    candidate["source_tool"],
                    json.dumps(candidate["evidence"], ensure_ascii=False),
                    timestamp,
                    timestamp,
                ),
            )
        generated_sources = sorted(
            {
                candidate["source_tool"]
                for candidate in candidates
                if str(matcher_state.get("status") or "") == "complete"
                or not str(candidate["source_tool"]).startswith("matcher:")
            }
        )
        if generated_sources:
            placeholders = ",".join("?" for _ in generated_sources)
            existing = connection.execute(
                f"""
                SELECT id, product, version, source_tool
                FROM fingerprint_observations
                WHERE task_id = ? AND status = 'candidate'
                  AND source_tool IN ({placeholders})
                """,
                (task_id, *generated_sources),
            ).fetchall()
            for row in existing:
                key = (row["product"], row["version"], row["source_tool"])
                if key not in current_keys:
                    connection.execute(
                        "DELETE FROM fingerprint_observations WHERE id = ?",
                        (row["id"],),
                    )
        if str(matcher_state.get("status") or "") == "complete":
            existing_matchers = connection.execute(
                """
                SELECT id, product, version, source_tool
                FROM fingerprint_observations
                WHERE task_id = ? AND status = 'candidate'
                  AND source_tool LIKE 'matcher:%'
                """,
                (task_id,),
            ).fetchall()
            for row in existing_matchers:
                key = (row["product"], row["version"], row["source_tool"])
                if key not in current_keys:
                    connection.execute(
                        "DELETE FROM fingerprint_observations WHERE id = ?",
                        (row["id"],),
                    )
    return {
        "observations": list_fingerprint_observations(task_id=task_id),
        "status": str(matcher_state.get("status") or "complete"),
        "matcher": matcher_state,
    }


def sync_task_fingerprints(task_id: str) -> list[dict[str, Any]]:
    return list(sync_task_fingerprints_state(task_id).get("observations") or [])


def list_fingerprint_observations(
    *,
    task_id: str | None = None,
    organization_id: str | None = None,
    product: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if task_id:
        clauses.append("f.task_id = ?")
        params.append(task_id)
    if organization_id:
        clauses.append("f.organization_id = ?")
        params.append(organization_id)
    if product:
        clauses.append("lower(f.product) = lower(?)")
        params.append(product.strip())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = fetch_all(
        f"""
        SELECT f.*, a.label AS asset_label, a.kind AS asset_kind
        FROM fingerprint_observations f
        JOIN asset_nodes a ON a.id = f.asset_id
        {where}
        ORDER BY f.status = 'confirmed' DESC, f.confidence DESC, f.updated_at DESC
        """,
        tuple(params),
    )
    return [_decode_observation(row) for row in rows]


def review_fingerprint_observation(
    observation_id: str,
    *,
    status: str,
    reviewer: str,
) -> dict[str, Any] | None:
    if status not in {"candidate", "confirmed", "rejected"}:
        raise ValueError("不支持的指纹状态")
    existing = fetch_one(
        "SELECT * FROM fingerprint_observations WHERE id = ?",
        (observation_id,),
    )
    if not existing:
        return None
    timestamp = now_iso()
    execute(
        """
        UPDATE fingerprint_observations
        SET status = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, reviewer, timestamp, timestamp, observation_id),
    )
    audit(
        "proj_default",
        reviewer,
        "fingerprint.reviewed",
        "fingerprint_observation",
        observation_id,
        {
            "task_id": existing["task_id"],
            "product": existing["product"],
            "version": existing["version"],
            "from": existing["status"],
            "to": status,
        },
    )
    row = fetch_one(
        """
        SELECT f.*, a.label AS asset_label, a.kind AS asset_kind
        FROM fingerprint_observations f
        JOIN asset_nodes a ON a.id = f.asset_id
        WHERE f.id = ?
        """,
        (observation_id,),
    )
    return _decode_observation(row) if row else None


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = VERSION_PATTERN.search(value)
    if not match:
        return None
    numbers = [int(part) for part in match.group(0).split(".")]
    return tuple(numbers + [0] * (4 - len(numbers)))


def version_in_range(version: str, range_expression: str) -> bool | None:
    if not str(range_expression or "").strip():
        return None
    current = _version_tuple(version)
    if current is None:
        return None
    branches = [
        branch.strip()
        for branch in re.split(r"\|\|", str(range_expression))
        if branch.strip()
    ]
    unknown = False
    for branch in branches:
        branch = branch.strip().strip("()")
        if not branch:
            continue
        if branch in {"*", "x", "X"}:
            return True
        hyphen = re.fullmatch(
            r"v?(\d+(?:\.\d+)*)\s*-\s*v?(\d+(?:\.\d+)*)",
            branch,
        )
        if hyphen:
            low = _version_tuple(hyphen.group(1))
            high = _version_tuple(hyphen.group(2))
            if low is None or high is None:
                unknown = True
                continue
            if low <= current <= high:
                return True
            continue
        wildcard = re.fullmatch(
            r"v?(\d+(?:\.\d+)*)?(?:\.(?:x|X|\*))+",
            branch,
        )
        if wildcard:
            prefix_text = wildcard.group(1) or ""
            prefix = tuple(
                int(part) for part in prefix_text.split(".") if part.isdigit()
            )
            if not prefix or current[: len(prefix)] == prefix:
                return True
            continue
        caret = re.fullmatch(
            r"(\^|~)\s*v?(\d+(?:\.\d+)*)",
            branch,
        )
        if caret:
            base = [int(part) for part in caret.group(2).split(".")]
            low = tuple((base + [0] * 4)[:4])
            if caret.group(1) == "~":
                upper = (
                    [base[0] + 1]
                    if len(base) == 1
                    else [base[0], base[1] + 1]
                )
            elif base[0] > 0:
                upper = [base[0] + 1]
            elif len(base) >= 2 and base[1] > 0:
                upper = [0, base[1] + 1]
            elif len(base) >= 3:
                upper = [0, 0, base[2] + 1]
            else:
                upper = [0, 0, 1]
            high = tuple((upper + [0] * 4)[:4])
            if low <= current < high:
                return True
            continue
        conditions = CONDITION_PATTERN.findall(branch)
        if not conditions:
            unknown = True
            continue
        branch_matches = True
        branch_unknown = False
        for operator, raw_target in conditions:
            target = _version_tuple(raw_target)
            if target is None:
                branch_unknown = True
                break
            if operator in {"", "=", "=="}:
                result = current == target
            elif operator == ">":
                result = current > target
            elif operator == ">=":
                result = current >= target
            elif operator == "<":
                result = current < target
            else:
                result = current <= target
            if not result:
                branch_matches = False
                break
        if branch_unknown:
            unknown = True
            continue
        if branch_matches:
            return True
    return None if unknown else False


def _related_knowledge(item_id: str) -> list[dict[str, Any]]:
    relations = list_knowledge_relations(
        source_type="knowledge_item",
        source_id=item_id,
    )
    related: list[dict[str, Any]] = []
    for relation in relations:
        if relation["target_type"] != "knowledge_item":
            continue
        target = get_knowledge_item(relation["target_id"])
        if target:
            related.append(
                {
                    "relation": relation["relation"],
                    "item": {
                        "id": target["id"],
                        "kind": target["kind"],
                        "external_id": target["external_id"],
                        "title": target["title"],
                        "status": target["status"],
                    },
                }
            )
    return related


def _normalize_product(value: str) -> str:
    return re.sub(r"[_\s-]+", " ", value.strip().lower()).strip()


def _product_lookup_keys(product: str) -> list[str]:
    raw = str(product or "").strip().lower()
    keys = []
    for value in (raw, _normalize_product(raw), re.sub(r"[\s_-]+", " ", raw), re.sub(r"\s+", "-", _normalize_product(raw))):
        if value and value not in keys:
            keys.append(value)
    return keys


def match_product_version(
    observation_product: str,
    observation_version: str,
    item: dict[str, Any],
    *,
    strict_product: bool = False,
) -> dict[str, Any] | None:
    def normalize(value: str) -> str:
        return _normalize_product(value)

    raw_target = str(observation_product or "").strip().lower()
    target_tail = (
        raw_target.split("/", 1)[1]
        if raw_target.startswith("@") and "/" in raw_target
        else raw_target
    )
    target = normalize(observation_product)
    target_tail_norm = normalize(target_tail)

    def name_matches(name: str) -> bool:
        norm_name = normalize(name)
        if not norm_name or not target:
            return False
        if norm_name in {target, target_tail_norm}:
            return True
        if strict_product:
            return False
        shorter, longer = (
            (target, norm_name)
            if len(target) <= len(norm_name)
            else (norm_name, target)
        )
        # 兼容 "Apache Log4j" 对 "Log4j2"：厂商前缀可省略，尾部主版本数字可省略（2/2.0 等）。
        shorter_base = re.sub(r"\d+(?:\.\d+)*$", "", shorter)
        longer_base = re.sub(r"\d+(?:\.\d+)*$", "", longer)
        return (
            (len(shorter) >= 4 and shorter in longer)
            or (bool(shorter_base) and len(shorter_base) >= 4 and shorter_base in longer_base)
        )

    candidates: list[tuple[str, str]] = []
    affected = (item.get("payload") or {}).get("affected_products")
    if isinstance(affected, list):
        for affected_product in affected:
            if not isinstance(affected_product, dict):
                continue
            names = {
                str(affected_product.get("product") or ""),
                str(affected_product.get("display_name") or ""),
                " ".join(
                    value
                    for value in (
                        str(affected_product.get("vendor") or ""),
                        str(affected_product.get("product") or ""),
                    )
                    if value
                ),
            }
            if any(name_matches(name) for name in names if name.strip()):
                candidates.append(
                    (
                        str(affected_product.get("display_name") or ""),
                        str(affected_product.get("version_range") or ""),
                    )
                )
    payload = item.get("payload") or {}
    aliases: list[str] = []
    for value in (
        payload.get("aliases"),
        payload.get("alias"),
        (payload.get("meta") or {}).get("aliases")
        if isinstance(payload.get("meta"), dict)
        else None,
    ):
        if isinstance(value, list):
            aliases.extend(str(alias) for alias in value if str(alias).strip())
    if not candidates and any(name_matches(alias) for alias in aliases if alias.strip()):
        candidates.append((str(item.get("product") or ""), ""))
    if not candidates and name_matches(str(item.get("product") or "")):
        candidates.append(
            (
                str(item.get("product") or ""),
                str(item.get("version_range") or ""),
            )
        )
    for _, range_expression in candidates:
        version_result = version_in_range(
            observation_version,
            range_expression,
        )
        if version_result is False:
            continue
        match_basis = ["product_exact"]
        if version_result is True:
            match_basis.append("version_in_range")
            factor = 1.0
        elif version_result is None:
            unconstrained = not range_expression.strip()
            match_basis.append(
                "version_unconstrained" if unconstrained else "version_unknown"
            )
            factor = 0.55 if unconstrained else 0.3
        else:
            factor = 0.5
        return {
            "version_match": "matched" if version_result is True else "unknown",
            "match_basis": match_basis,
            "factor": factor,
            "version_range": range_expression,
        }
    return None


def match_knowledge_for_task(
    task_id: str, *, refresh: bool = False
) -> list[dict[str, Any]]:
    observations = (
        sync_task_fingerprints(task_id)
        if refresh
        else list_fingerprint_observations(task_id=task_id)
    )
    if not observations:
        return []
    products = sorted(
        {
            str(observation.get("product") or "").strip()
            for observation in observations
            if str(observation.get("product") or "").strip()
        }
    )
    lookup_keys = sorted(
        {key for product in products for key in _product_lookup_keys(product)}
    )
    fingerprint_rows: list[dict[str, Any]] = []
    for start in range(0, len(lookup_keys), 200):
        chunk = lookup_keys[start : start + 200]
        placeholders = ",".join("?" for _ in chunk)
        fingerprint_rows.extend(
            fetch_all(
                f"""
                SELECT * FROM knowledge_items
                WHERE status = 'active' AND kind = 'fingerprint'
                  AND LOWER(product) IN ({placeholders})
                ORDER BY confidence DESC, updated_at DESC
                LIMIT 5000
                """,
                tuple(chunk),
            )
        )
    vulnerability_rows = fetch_all(
        """
        SELECT * FROM knowledge_items
        WHERE status = 'active' AND kind = 'vulnerability'
        ORDER BY confidence DESC, updated_at DESC
        LIMIT 5000
        """
    )
    knowledge_rows: list[dict[str, Any]] = []
    seen_knowledge_ids: set[str] = set()
    for row in [*fingerprint_rows, *vulnerability_rows]:
        if row["id"] in seen_knowledge_ids:
            continue
        seen_knowledge_ids.add(row["id"])
        knowledge_rows.append(row)
    matches: list[dict[str, Any]] = []
    decoded_cache: dict[str, dict[str, Any]] = {}
    for observation in observations:
        for row in knowledge_rows:
            row_id = str(row["id"])
            if row_id not in decoded_cache:
                try:
                    payload = json.loads(row.get("payload_json") or "{}")
                except (TypeError, ValueError):
                    payload = {}
                decoded_cache[row_id] = payload if isinstance(payload, dict) else {}
            payload = decoded_cache[row_id]
            version_match = match_product_version(
                observation["product"],
                observation["version"],
                {
                    "product": row.get("product"),
                    "version_range": row.get("version_range"),
                    "payload": payload,
                },
            )
            if not version_match:
                continue
            matches.append(
                {
                    "observation": observation,
                    "row": row,
                    "payload": payload,
                    "version_match": version_match["version_match"],
                    "match_basis": version_match["match_basis"],
                    "confidence": round(
                        observation["confidence"]
                        * float(row.get("confidence") or 0.5)
                        * version_match["factor"],
                        4,
                    ),
                }
            )
    matches.sort(key=lambda item: item["confidence"], reverse=True)
    result: list[dict[str, Any]] = []
    for match in matches[:100]:
        item = get_knowledge_item(match["row"]["id"])
        if not item:
            continue
        result.append(
            {
                "observation": match["observation"],
                "knowledge_item": item,
                "version_match": match["version_match"],
                "match_basis": match["match_basis"],
                "confidence": match["confidence"],
                "related": _related_knowledge(item["id"]),
            }
        )
    return result
