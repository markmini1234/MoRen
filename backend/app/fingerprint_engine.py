from __future__ import annotations

import json
import re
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


def _eval_dismap(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for entry in matcher.get("matchers") or []:
        if not isinstance(entry, dict):
            continue
        text = _field_text(str(entry.get("field") or ""), context)
        value = str(entry.get("value") or "")
        if entry.get("type") == "regex":
            if _regex_search(value, text):
                return True
        elif value.lower() in text.lower():
            return True
    return False


def _eval_fofa(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    expression = str(matcher.get("value") or "")
    if not expression:
        return False
    clauses = re.findall(
        r'(body|header|title|cert|product)\s*=\s*"((?:\\.|[^"])*)"',
        expression,
        re.IGNORECASE,
    )
    if not clauses:
        return False
    results = []
    for field, raw_value in clauses:
        value = raw_value.replace('\\"', '"').replace("\\\\", "\\")
        text = _field_text(field, context)
        results.append(bool(text) and value.lower() in text.lower())
    if "&&" in expression and "||" not in expression:
        return all(results)
    return any(results)


def _eval_fingers(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for rule in matcher.get("rules") or []:
        regexps = rule.get("regexps") if isinstance(rule, dict) else None
        if not isinstance(regexps, dict):
            continue
        for field, patterns in regexps.items():
            text = _field_text(str(field), context)
            if isinstance(patterns, list) and any(
                _regex_search(str(pattern), text) for pattern in patterns
            ):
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


def _eval_nuclei_http(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    for request in matcher.get("http") or []:
        if not isinstance(request, dict):
            continue
        for entry in request.get("matchers") or []:
            if not isinstance(entry, dict):
                continue
            text = _field_text(str(entry.get("part") or "body"), context)
            if entry.get("type") == "regex":
                patterns = entry.get("regex") or []
                if isinstance(patterns, list) and any(
                    _regex_search(str(pattern), text) for pattern in patterns
                ):
                    return True
            elif entry.get("type") == "word":
                if _word_match(
                    entry.get("words"),
                    text,
                    str(entry.get("condition") or "or").lower(),
                ):
                    return True
    return False


def _eval_ehole(matcher: dict[str, Any], context: dict[str, Any]) -> bool:
    text = _field_text(str(matcher.get("location") or "body"), context)
    return _word_match(matcher.get("keywords"), text, "or")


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


def _matcher_candidates(task_id: str) -> list[dict[str, Any]]:
    context = _http_recon_context(task_id)
    if not (
        context["body"]
        or context["title"]
        or context["header_text"]
        or context["script_src"]
        or context["favicon_hashes"]
    ):
        return []
    rows: list[dict[str, Any]] = []
    deadline = time.monotonic() + 5
    if context["favicon_hashes"]:
        placeholders = ",".join("?" for _ in context["favicon_hashes"])
        rows.extend(
            fetch_all(
                f"""
                SELECT knowledge_item_id, engine, matcher_json
                FROM fingerprint_matchers
                WHERE engine = 'favicon' AND match_key IN ({placeholders})
                LIMIT 200
                """,
                tuple(sorted(context["favicon_hashes"])),
            )
        )
    placeholders = ",".join("?" for _ in SUPPORTED_MATCHER_ENGINES)
    for row in fetch_all(
        f"""
        SELECT knowledge_item_id, engine, matcher_json
        FROM fingerprint_matchers
        WHERE engine IN ({placeholders})
        LIMIT 150000
        """,
        SUPPORTED_MATCHER_ENGINES,
    ):
        if time.monotonic() >= deadline:
            audit(
                "proj_default",
                "fingerprint-engine",
                "fingerprint.matcher_partial",
                "task",
                task_id,
                {
                    "reason": "matcher_budget_exhausted",
                    "budget_seconds": 5,
                    "matched_count": len(rows),
                },
            )
            break
        try:
            matcher = json.loads(row["matcher_json"])
        except json.JSONDecodeError:
            continue
        if _evaluate_matcher(row["engine"], matcher, context):
            rows.append(row)
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows[:100]:
        item_id = str(row["knowledge_item_id"])
        if item_id in seen:
            continue
        seen.add(item_id)
        item = get_knowledge_item(item_id)
        if not item:
            continue
        product = str(item.get("product") or item.get("title") or "").strip()
        if not product:
            continue
        candidates.append(
            {
                "product": product[:120],
                "version": "",
                "confidence": 0.7,
                "source_tool": f"matcher:{row['engine']}",
                "evidence": {
                    "kind": "matcher",
                    "engine": row["engine"],
                    "knowledge_item_id": item_id,
                    "matcher": json.loads(row["matcher_json"]),
                },
            }
        )
    return candidates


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


def sync_task_fingerprints(task_id: str) -> list[dict[str, Any]]:
    task = get_task(task_id)
    if not task:
        return []
    asset_id = _target_asset_id(task_id)
    if not asset_id:
        return list_fingerprint_observations(task_id=task_id)
    token = _MATCHER_TASK_ID.set(task_id)
    try:
        candidates = [
            *_recon_candidates(task_id),
            *_framework_candidates(task_id),
            *_declared_dependencies(task),
            *_matcher_candidates(task_id),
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
        generated_sources = sorted({candidate["source_tool"] for candidate in candidates})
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
    return list_fingerprint_observations(task_id=task_id)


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
    if not range_expression.strip():
        return None
    current = _version_tuple(version)
    if current is None:
        return None
    branches = [branch.strip() for branch in range_expression.split("||") if branch.strip()]
    matched_any = False
    for branch in branches:
        conditions = CONDITION_PATTERN.findall(branch)
        if not conditions:
            return None
        branch_matches = True
        for operator, raw_target in conditions:
            target = _version_tuple(raw_target)
            if target is None:
                return None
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
        if branch_matches:
            matched_any = True
            break
    return matched_any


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


def match_product_version(
    observation_product: str,
    observation_version: str,
    item: dict[str, Any],
) -> dict[str, Any] | None:
    def normalize(value: str) -> str:
        return _normalize_product(value)

    target = normalize(observation_product)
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
            if target in {normalize(name) for name in names if name.strip()}:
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
    if not candidates and target in {normalize(alias) for alias in aliases}:
        candidates.append((str(item.get("product") or ""), ""))
    if not candidates and normalize(str(item.get("product") or "")) == target:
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
            _normalize_product(str(observation.get("product") or ""))
            for observation in observations
            if str(observation.get("product") or "").strip()
        }
    )
    fingerprint_rows: list[dict[str, Any]] = []
    for start in range(0, len(products), 200):
        chunk = products[start : start + 200]
        placeholders = ",".join("?" for _ in chunk)
        fingerprint_rows.extend(
            fetch_all(
                f"""
                SELECT * FROM knowledge_items
                WHERE status = 'active' AND kind = 'fingerprint'
                  AND product IN ({placeholders})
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
    for observation in observations:
        for row in knowledge_rows:
            version_match = match_product_version(
                observation["product"],
                observation["version"],
                row,
            )
            if not version_match:
                continue
            item = get_knowledge_item(row["id"])
            if not item:
                continue
            matches.append(
                {
                    "observation": observation,
                    "knowledge_item": item,
                    "version_match": version_match["version_match"],
                    "match_basis": version_match["match_basis"],
                    "confidence": round(
                        observation["confidence"]
                        * item["confidence"]
                        * version_match["factor"],
                        4,
                    ),
                    "related": _related_knowledge(item["id"]),
                }
            )
    matches.sort(key=lambda item: item["confidence"], reverse=True)
    return matches[:100]
