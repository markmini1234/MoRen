from __future__ import annotations

import re
import time
from collections.abc import Iterable
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx

from .agent.js_analysis import analyze_javascript
from .agent.scanner import FetchedPage
from .openapi_spec import SpecParseError, extract_openapi_operations
from .scope import target_is_authorized, validate_safe_path
from .upload_forms import (
    extract_js_upload_forms,
    extract_upload_forms,
    merge_upload_forms,
)


MAX_SCRIPT_BYTES = 512 * 1024
MAX_SCRIPT_COUNT = 8
MAX_OPENAPI_DOCUMENTS = 3
MAX_OPERATIONS = 200
MAX_RECON_REQUESTS = 50
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
API_HINT = re.compile(
    r"/(?:api|rest|service|services|gateway|graphql|v\d|web|admin|backend|open)\b",
    re.IGNORECASE,
)
ASSET_EXT = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|svg|gif|woff2?|ttf|ico|map|json|mp4|webp)(?:\?|$)",
    re.IGNORECASE,
)
SCRIPT_REFERENCE = re.compile(
    r"""(?:src|href)\s*=\s*["']([^"'#]+\.m?js(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)
DYNAMIC_CHUNK_REFERENCE = re.compile(
    r"""(?:import\s*\(\s*["'`]|["'`])([^"'`\s<>]{1,400}?\.m?js(?:\?[^"'`\s<>]*)?)["'`]""",
    re.IGNORECASE,
)
QUOTED_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}$:]+)(?:\?[^"'`\s]*)?["'`]""")
CONCAT_PATH = re.compile(r"""["'](/[A-Za-z0-9_\-./]+/)["']\s*\+""")
TEMPLATE_SEGMENT = re.compile(r"\$\{([^}]{1,120})\}")
DYNAMIC_SEGMENTS = re.compile(r"[{}$:]")
REQUEST_CALL = re.compile(
    r"""(?P<client>fetch|axios(?:\.[A-Za-z]+)?|ky(?:\.[A-Za-z]+)?|"""
    r"""(?:http|api|client|request|service)\.[A-Za-z]+)"""
    r"""\s*\(\s*(?P<quote>["'`])(?P<path>/[^"'`\s]{1,300})(?P=quote)"""
    r"""(?=(?P<tail>.{0,900}))""",
    re.DOTALL,
)
XHR_OPEN = re.compile(
    r"""\.open\s*\(\s*(?P<quote>["'])(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"""
    r"""(?P=quote)\s*,\s*(?P<path_quote>["'`])(?P<path>/[^"'`\s]{1,300})"""
    r"""(?P=path_quote)(?=(?P<tail>.{0,700}))""",
    re.IGNORECASE | re.DOTALL,
)
EVENT_SOURCE = re.compile(
    r"""\b(WebSocket|EventSource)\s*\(\s*(?P<quote>["'`])(?P<path>/[^"'`\s]{1,300})"""
    r"""(?P=quote)""",
    re.DOTALL,
)
ROUTE_REFERENCE = re.compile(
    r"""\b(?:path|to|redirect|href)\s*:\s*["'](/[A-Za-z0-9_\-/:]*)["']"""
)
OPENAPI_STRING = re.compile(r"""["'`]([^"'`\s<>]{1,320})["'`]""")
OPENAPI_COMMON_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
)


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _same_origin(left: str, right: str) -> bool:
    return _origin(left) == _origin(right)


def _parameter_name(raw: str) -> str:
    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_-]*", raw)
    return identifiers[-1][:80] if identifiers else "param"


def _normalize_path(raw_path: str) -> str:
    without_fragment = raw_path.split("#", 1)[0]
    without_query = without_fragment.split("?", 1)[0]
    return TEMPLATE_SEGMENT.sub(
        lambda match: "{" + _parameter_name(match.group(1)) + "}",
        without_query,
    )


def _usable_endpoint_path(path: str) -> bool:
    if not path.startswith("/"):
        return False
    try:
        validate_safe_path(path)
    except ValueError:
        return False
    return True


def _path_parameters(path: str) -> list[dict[str, Any]]:
    names = re.findall(r"\{([A-Za-z_][A-Za-z0-9_-]{0,79})\}", path)
    return [
        {
            "name": name,
            "location": "path",
            "required": True,
            "type": "",
        }
        for name in dict.fromkeys(names)
    ]


def _query_parameters(raw_path: str) -> list[dict[str, Any]]:
    if "?" not in raw_path:
        return []
    query = raw_path.split("?", 1)[1].split("#", 1)[0]
    names = [name for name, _ in parse_qsl(query, keep_blank_values=True)]
    return [
        {
            "name": name[:80],
            "location": "query",
            "required": False,
            "type": "",
        }
        for name in dict.fromkeys(names)
        if name
    ]


def _top_level_object_fields(source: str, start: int = 0, limit: int = 1400) -> list[str]:
    opening = source.find("{", start, start + limit)
    if opening < 0:
        return []
    end = min(len(source), opening + limit)
    stack: list[str] = ["{"]
    quote = ""
    escaped = False
    segment_start = opening + 1
    segments: list[str] = []
    for index in range(opening + 1, end):
        char = source[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in {"'", '"', "`"}:
            quote = char
            continue
        if char in "{[(":
            stack.append(char)
            continue
        if char in "}])" and stack:
            expected = {")": "(", "]": "[", "}": "{"}[char]
            if stack[-1] == expected:
                stack.pop()
            if not stack:
                segments.append(source[segment_start:index])
                break
            continue
        if char == "," and len(stack) == 1:
            segments.append(source[segment_start:index])
            segment_start = index + 1
    fields: list[str] = []
    for segment in segments:
        cleaned = segment.strip()
        if not cleaned or cleaned.startswith("..."):
            continue
        match = re.match(
            r"""(?:["'](?P<quoted>[^"']{1,80})["']|(?P<plain>[A-Za-z_$][\w$-]{0,79}))"""
            r"""\s*(?::|$)""",
            cleaned,
        )
        if not match:
            continue
        fields.append(str(match.group("quoted") or match.group("plain")))
    return list(dict.fromkeys(fields))[:80]


def _property_object_fields(source: str, property_name: str) -> list[str]:
    pattern = re.compile(rf"\b{re.escape(property_name)}\s*:\s*")
    fields: list[str] = []
    for match in pattern.finditer(source):
        fields.extend(_top_level_object_fields(source, match.end(), 1000))
        if fields:
            break
    return list(dict.fromkeys(fields))[:80]


def _append_body_fields(tail: str) -> list[str]:
    fields = _property_object_fields(tail, "body")
    for match in re.finditer(
        r"""\.append\s*\(\s*["']([A-Za-z0-9_.\-[\]]{1,80})["']""",
        tail,
    ):
        fields.append(match.group(1))
    return list(dict.fromkeys(fields))[:80]


def _method_for_call(client: str, tail: str) -> str:
    lowered = client.lower()
    suffix = lowered.rsplit(".", 1)[-1].upper()
    if suffix in HTTP_METHODS:
        return suffix
    match = re.search(
        r"""\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""",
        tail,
        re.IGNORECASE,
    )
    return match.group(1).upper() if match else "GET"


def _bounded_call_tail(tail: str) -> str:
    stack = ["("]
    quote = ""
    escaped = False
    for index, char in enumerate(tail):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in {"'", '"', "`"}:
            quote = char
            continue
        if char in "([{":
            stack.append(char)
            continue
        if char in ")]}" and stack:
            expected = {")": "(", "]": "[", "}": "{"}[char]
            if stack[-1] == expected:
                stack.pop()
            if not stack:
                return tail[: index + 1]
    return tail


def _call_kind(client: str) -> str:
    lowered = client.lower()
    if lowered.startswith("fetch"):
        return "fetch"
    if lowered.startswith("axios"):
        return "axios"
    if lowered.startswith("ky"):
        return "ky"
    if lowered.startswith("xmlhttprequest"):
        return "xhr"
    return lowered.split(".", 1)[0]


def _merge_parameters(
    current: list[dict[str, Any]],
    incoming: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {
        (str(item.get("location") or ""), str(item.get("name") or "")): dict(item)
        for item in current
    }
    for item in incoming:
        name = str(item.get("name") or "").strip()
        location = str(item.get("location") or "").strip()
        if not name or not location:
            continue
        existing = merged.get((location, name), {})
        merged[(location, name)] = {
            **existing,
            **item,
            "required": bool(existing.get("required")) or bool(item.get("required")),
        }
    return list(merged.values())[:120]


def _operation_key(method: str, path: str) -> tuple[str, str]:
    return method.upper(), path


def _merge_operation(
    operations: dict[tuple[str, str], dict[str, Any]],
    operation: dict[str, Any],
) -> None:
    method = str(operation.get("method") or "GET").upper()
    if method not in HTTP_METHODS:
        method = "GET"
    path = _normalize_path(str(operation.get("path") or ""))
    if not _usable_endpoint_path(path):
        return
    incoming = {**operation, "method": method, "path": path}
    incoming_source = str(incoming.get("source") or "javascript")
    incoming_confidence = str(incoming.get("confidence") or "low")
    key = _operation_key(method, path)
    existing = operations.get(key)
    if existing is None:
        raw_parameters = list(incoming.get("parameters") or [])
        for match in TEMPLATE_SEGMENT.finditer(
            str(incoming.get("raw_path") or operation.get("path") or "")
        ):
            raw_value = match.group(1).strip()
            name = _parameter_name(raw_value)
            if (
                raw_value
                and not raw_value.startswith("$")
                and raw_value != name
            ):
                for parameter in raw_parameters:
                    if (
                        isinstance(parameter, dict)
                        and parameter.get("name") == name
                        and not parameter.get("example")
                    ):
                        parameter["example"] = raw_value
        incoming = {
            **incoming,
            "sources": [incoming_source],
            "parameters": _merge_parameters([], raw_parameters),
            "body_fields": list(dict.fromkeys(incoming.get("body_fields") or []))[:80],
        }
        operations[key] = incoming
        return

    priority = {"low": 1, "medium": 2, "high": 3}
    prefer_incoming = priority.get(incoming_confidence, 0) > priority.get(
        str(existing.get("confidence") or "low"),
        0,
    )
    sources = list(
        dict.fromkeys([*(existing.get("sources") or []), incoming_source])
    )
    merged = {
        **existing,
        **(incoming if prefer_incoming else {}),
        "sources": sources,
        "parameters": _merge_parameters(
            existing.get("parameters") or [],
            incoming.get("parameters") or [],
        ),
        "body_fields": list(
            dict.fromkeys(
                [
                    *(existing.get("body_fields") or []),
                    *(incoming.get("body_fields") or []),
                ]
            )
        )[:80],
        "confidence": (
            incoming_confidence
            if prefer_incoming
            else str(existing.get("confidence") or "low")
        ),
    }
    existing_uploads = [
        item
        for item in (existing.get("upload_fields") or [])
        if isinstance(item, dict) and str(item.get("name") or "").strip()
    ]
    incoming_uploads = [
        item
        for item in (incoming.get("upload_fields") or [])
        if isinstance(item, dict) and str(item.get("name") or "").strip()
    ]
    if existing_uploads or incoming_uploads:
        by_name: dict[str, dict[str, Any]] = {}
        for item in [*existing_uploads, *incoming_uploads]:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            current = by_name.setdefault(
                name,
                {
                    "name": name,
                    "accept": str(item.get("accept") or ""),
                    "multiple": bool(item.get("multiple")),
                    "required": bool(item.get("required")),
                },
            )
            for key in ("accept", "multiple", "required"):
                if item.get(key):
                    current[key] = item[key]
        merged["upload_fields"] = list(by_name.values())
    if incoming.get("enctype") or existing.get("enctype"):
        merged["enctype"] = str(
            incoming.get("enctype") or existing.get("enctype") or ""
        )
    for field in ("operation_id", "summary", "security", "document_url", "base_url"):
        if incoming.get(field) and not merged.get(field):
            merged[field] = incoming[field]
    operations[key] = merged


def _js_operation(
    *,
    method: str,
    raw_path: str,
    path: str,
    client: str,
    script_url: str,
    tail: str,
) -> dict[str, Any]:
    parameters = [
        *_path_parameters(path),
        *_query_parameters(raw_path),
    ]
    parameters = _merge_parameters(
        parameters,
        [
            {
                "name": name,
                "location": "query",
                "required": False,
                "type": "",
            }
            for name in _property_object_fields(tail, "params")
        ],
    )
    header_fields = _property_object_fields(tail, "headers")
    parameters = _merge_parameters(
        parameters,
        [
            {
                "name": name,
                "location": "header",
                "required": False,
                "type": "",
            }
            for name in header_fields
        ],
    )
    body_fields = _append_body_fields(tail) if method not in {"GET", "HEAD"} else []
    if (
        method not in {"GET", "HEAD"}
        and not body_fields
        and client.lower().startswith(("axios.", "ky."))
    ):
        body_fields = _top_level_object_fields(tail, 0, 900)
    return {
        "method": method,
        "path": path,
        "source": "javascript",
        "sources": ["javascript"],
        "confidence": "medium",
        "call_kind": _call_kind(client),
        "script_url": script_url,
        "parameters": parameters,
        "body_fields": body_fields,
    }


def _extract_javascript_inventory(
    script: str,
    script_url: str,
) -> tuple[
    dict[tuple[str, str], dict[str, Any]],
    set[str],
    set[str],
]:
    operations: dict[tuple[str, str], dict[str, Any]] = {}
    endpoints: set[str] = set()
    routes: set[str] = set()

    for match in REQUEST_CALL.finditer(script):
        raw_path = match.group("path")
        path = _normalize_path(raw_path)
        client = match.group("client")
        tail = _bounded_call_tail(match.group("tail"))
        method = _method_for_call(client, tail)
        endpoints.add(path)
        _merge_operation(
            operations,
            _js_operation(
                method=method,
                raw_path=raw_path,
                path=path,
                client=client,
                script_url=script_url,
                tail=tail,
            ),
        )

    for match in XHR_OPEN.finditer(script):
        raw_path = match.group("path")
        path = _normalize_path(raw_path)
        tail = _bounded_call_tail(match.group("tail"))
        endpoints.add(path)
        _merge_operation(
            operations,
            _js_operation(
                method=match.group("method").upper(),
                raw_path=raw_path,
                path=path,
                client="XMLHttpRequest",
                script_url=script_url,
                tail=tail,
            ),
        )

    for match in EVENT_SOURCE.finditer(script):
        path = _normalize_path(match.group("path"))
        endpoints.add(path)
        _merge_operation(
            operations,
            {
                "method": "GET",
                "path": path,
                "source": "javascript",
                "sources": ["javascript"],
                "confidence": "medium",
                "call_kind": match.group(1),
                "script_url": script_url,
                "parameters": _path_parameters(path),
                "body_fields": [],
            },
        )

    for match in QUOTED_PATH.findall(script):
        if ASSET_EXT.search(match):
            continue
        if not (API_HINT.search(match) or match.count("/") >= 2):
            continue
        path = _normalize_path(match)
        endpoints.add(path)
        if not any(key[1] == path for key in operations):
            _merge_operation(
                operations,
                {
                    "method": "GET",
                    "path": path,
                    "source": "javascript",
                    "sources": ["javascript"],
                    "confidence": "low",
                    "call_kind": "static-string",
                    "script_url": script_url,
                    "parameters": _path_parameters(path),
                    "body_fields": [],
                },
            )

    for match in CONCAT_PATH.findall(script):
        if API_HINT.search(match):
            endpoints.add(_normalize_path(match))
    for match in ROUTE_REFERENCE.finditer(script):
        route = _normalize_path(match.group(1))
        if not ASSET_EXT.search(route) and not API_HINT.search(route):
            routes.add(route)
    endpoints = {path for path in endpoints if _usable_endpoint_path(path)}
    routes = {path for path in routes if _usable_endpoint_path(path)}
    return operations, endpoints, routes


def _safe_probe_path(target: str, path: str) -> str | None:
    if (
        not path.startswith("/")
        or len(path) > 160
        or "?" in path
        or "#" in path
        or DYNAMIC_SEGMENTS.search(path)
        or ASSET_EXT.search(path)
    ):
        return None
    try:
        validated = validate_safe_path(path)
    except ValueError:
        return None
    target_path = urlsplit(target).path.rstrip("/") or "/"
    if target_path == "/":
        return validated
    if validated == target_path:
        return "/"
    if validated.startswith(f"{target_path}/"):
        return validated[len(target_path) :]
    return None


def _add_script_url(
    raw_reference: str,
    *,
    page_url: str,
    origin: str,
    scopes: list[str],
    seen: set[str],
    queue: list[str],
) -> None:
    reference = raw_reference.strip()
    if not reference or reference.startswith(("data:", "blob:", "javascript:")):
        return
    absolute = urljoin(page_url, reference)
    parsed = urlsplit(absolute)
    if f"{parsed.scheme}://{parsed.netloc}" != origin:
        return
    if not target_is_authorized(absolute, scopes):
        return
    if absolute in seen:
        return
    seen.add(absolute)
    queue.append(absolute)


def _collect_script_references(
    content: str,
    *,
    page_url: str,
    origin: str,
    scopes: list[str],
    seen: set[str],
    queue: list[str],
) -> None:
    for reference in SCRIPT_REFERENCE.findall(content):
        _add_script_url(
            reference,
            page_url=page_url,
            origin=origin,
            scopes=scopes,
            seen=seen,
            queue=queue,
        )
    for reference in DYNAMIC_CHUNK_REFERENCE.findall(content):
        _add_script_url(
            reference,
            page_url=page_url,
            origin=origin,
            scopes=scopes,
            seen=seen,
            queue=queue,
        )


def _looks_like_openapi_reference(reference: str) -> bool:
    cleaned = reference.strip()
    lower = cleaned.lower()
    if not cleaned or len(cleaned) > 320 or any(char in cleaned for char in "<>\\"):
        return False
    if "${" in cleaned or "{{" in cleaned:
        return False
    path_part = lower.split("?", 1)[0]
    if path_part.endswith(
        (
            ".js",
            ".mjs",
            ".css",
            ".map",
            ".png",
            ".jpg",
            ".jpeg",
            ".svg",
            ".gif",
            ".woff",
            ".woff2",
        )
    ):
        return False
    if "swagger-ui" in lower and not path_part.endswith((".json", ".yaml", ".yml")):
        return False
    return any(
        marker in lower
        for marker in ("openapi", "swagger", "api-docs", "api/docs", "api-docs.json")
    )


def _collect_openapi_urls(
    content: str,
    *,
    page_url: str,
    origin: str,
    scopes: list[str],
    seen: set[str],
    result: list[str],
) -> None:
    for reference in OPENAPI_STRING.findall(content):
        if not _looks_like_openapi_reference(reference):
            continue
        absolute = urljoin(page_url, reference)
        parsed = urlsplit(absolute)
        if f"{parsed.scheme}://{parsed.netloc}" != origin:
            continue
        if not target_is_authorized(absolute, scopes):
            continue
        if absolute in seen:
            continue
        seen.add(absolute)
        result.append(absolute)


def _common_openapi_urls(target: str) -> list[str]:
    parsed = urlsplit(target)
    origin = _origin(target)
    bases = [origin]
    target_path = parsed.path.rstrip("/")
    if target_path and target_path != "/":
        bases.insert(0, f"{origin}{target_path}")
    return [
        urljoin(base + "/", path.lstrip("/"))
        for base in bases
        for path in OPENAPI_COMMON_PATHS
    ]


def _join_endpoint_path(base_path: str, spec_path: str) -> str:
    base = base_path.rstrip("/")
    child = spec_path if spec_path.startswith("/") else f"/{spec_path}"
    combined = f"{base}{child}" if base else child
    return re.sub(r"/{2,}", "/", combined) or "/"


def _operation_parameter_names(
    parameters: list[dict[str, Any]],
    location: str,
) -> list[str]:
    return [
        str(parameter["name"])
        for parameter in parameters
        if parameter.get("location") == location
    ]


def _ingest_openapi_document(
    *,
    document: dict[str, Any],
    source_url: str,
    target: str,
    scopes: list[str],
    operations: dict[tuple[str, str], dict[str, Any]],
    documents: list[dict[str, Any]],
    endpoints: set[str],
) -> int:
    origin = _origin(target)
    base_urls = [
        urljoin(source_url, base)
        for base in (document.get("base_urls") or [_origin(source_url)])
    ]
    included = 0
    external_skipped = 0
    write_count = 0
    for operation in document.get("operations") or []:
        if not isinstance(operation, dict):
            continue
        spec_path = str(operation.get("path") or "")
        if not spec_path.startswith("/"):
            continue
        for base_url in base_urls:
            same_origin = _same_origin(base_url, target)
            if not same_origin:
                external_skipped += 1
                continue
            base_path = urlsplit(base_url).path
            resolved_path = _join_endpoint_path(base_path, spec_path)
            absolute_url = f"{origin}{resolved_path}"
            if not target_is_authorized(absolute_url, scopes):
                external_skipped += 1
                continue
            parameters = operation.get("parameters") or []
            normalized_path = _normalize_path(resolved_path)
            method = str(operation.get("method") or "GET").upper()
            merged = {
                **operation,
                "method": method,
                "path": normalized_path,
                "spec_path": spec_path,
                "base_url": base_url,
                "absolute_url": absolute_url,
                "source": "openapi",
                "sources": ["openapi"],
                "confidence": "high",
                "call_kind": "openapi",
                "document_url": source_url,
                "parameters": parameters,
                "path_parameters": _operation_parameter_names(parameters, "path"),
                "query_parameters": _operation_parameter_names(parameters, "query"),
                "header_parameters": _operation_parameter_names(parameters, "header"),
                "cookie_parameters": _operation_parameter_names(parameters, "cookie"),
                "body_fields": list(operation.get("body_fields") or []),
            }
            _merge_operation(operations, merged)
            endpoints.add(normalized_path)
            included += 1
            write_count += int(method not in {"GET", "HEAD", "OPTIONS"})
    documents.append(
        {
            "url": source_url,
            "format": document.get("format", ""),
            "version": document.get("version", ""),
            "title": document.get("title", ""),
            "base_urls": base_urls,
            "operation_count": int(document.get("operation_count") or 0),
            "included_operation_count": included,
            "write_operation_count": write_count,
            "external_operations_skipped": external_skipped,
        }
    )
    return external_skipped


async def _fetch_limited(
    client: httpx.AsyncClient,
    url: str,
    scopes: list[str],
    *,
    limit: int,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    if not target_is_authorized(url, scopes):
        raise ValueError(f"API Recon 请求越过授权边界：{url}")
    started = time.monotonic()
    truncated = False
    try:
        async with client.stream("GET", url) as response:
            body = bytearray()
            async for chunk in response.aiter_bytes():
                remaining = limit - len(body)
                if remaining <= 0:
                    truncated = True
                    break
                body.extend(chunk[:remaining])
                if len(chunk) >= remaining:
                    truncated = True
                    break
            status = response.status_code
            response_headers = {
                name.lower(): value for name, value in response.headers.items()
            }
    except httpx.InvalidURL as exc:
        raise ValueError(f"请求 URL 无效：{url}") from exc
    response_body = bytes(body)
    if on_page is not None:
        on_page(
            FetchedPage(
                path=urlsplit(url).path or "/",
                url=url,
                status=status,
                headers=response_headers,
                set_cookies=[],
                content_type=response_headers.get("content-type", "")
                .split(";", 1)[0]
                .strip()
                .lower(),
                body=response_body,
                truncated=truncated,
                duration_ms=int((time.monotonic() - started) * 1000),
                method="GET",
            )
        )
    return status, response_headers, response_body


async def run_static_api_recon(
    target: str,
    scopes: list[str],
    *,
    max_requests: int = 6,
    headers: dict[str, str] | None = None,
    on_page: Callable[[FetchedPage], None] | None = None,
) -> dict[str, Any]:
    if max_requests < 1:
        raise ValueError("API Recon 请求预算不足")
    if max_requests > MAX_RECON_REQUESTS:
        raise ValueError(
            f"API Recon 单次请求上限为 {MAX_RECON_REQUESTS}，防止误配为无界采集"
        )
    timeout = httpx.Timeout(8.0, connect=4.0)
    requests_made = 0
    scripts: list[str] = []
    skipped_scripts = 0
    operations: dict[tuple[str, str], dict[str, Any]] = {}
    endpoints: set[str] = set()
    routes: set[str] = set()
    openapi_documents: list[dict[str, Any]] = []
    openapi_urls: list[str] = []
    openapi_seen: set[str] = set()
    script_queue: list[str] = []
    script_seen: set[str] = set()
    js_findings: list[dict[str, Any]] = []
    upload_forms: list[dict[str, Any]] = []
    limitations: list[str] = []
    origin = _origin(target)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={
            "User-Agent": "AIPentest-API-Recon/0.2",
            "Accept": "text/html,application/json,application/yaml,application/javascript,*/*;q=0.8",
            **(headers or {}),
        },
    ) as client:
        status, headers, html_bytes = await _fetch_limited(
            client,
            target,
            scopes,
            limit=MAX_SCRIPT_BYTES,
            on_page=on_page,
        )
        requests_made += 1
        page_url = target
        if 300 <= status < 400:
            location = str(headers.get("location") or "")
            next_url = urljoin(target, location) if location else ""
            if (
                next_url
                and target_is_authorized(next_url, scopes)
                and requests_made < max_requests
            ):
                status, headers, html_bytes = await _fetch_limited(
                    client,
                    next_url,
                    scopes,
                    limit=MAX_SCRIPT_BYTES,
                    on_page=on_page,
                )
                requests_made += 1
                page_url = next_url
            else:
                limitations.append(
                    f"首页返回 HTTP {status}，未跟随跳转，继续静态采集"
                )
                html_bytes = b""
        elif not 200 <= status < 300:
            limitations.append(
                f"首页返回 HTTP {status}，继续尝试脚本与 OpenAPI 采集"
            )
            html_bytes = b""
        html = html_bytes.decode("utf-8", errors="replace")
        upload_forms.extend(
            extract_upload_forms(html, page_url=page_url)
        )
        _collect_script_references(
            html,
            page_url=page_url,
            origin=origin,
            scopes=scopes,
            seen=script_seen,
            queue=script_queue,
        )
        _collect_openapi_urls(
            html,
            page_url=page_url,
            origin=origin,
            scopes=scopes,
            seen=openapi_seen,
            result=openapi_urls,
        )
        try:
            initial_spec = extract_openapi_operations(html_bytes, source_url=target)
        except SpecParseError:
            initial_spec = None
        if initial_spec is not None:
            _ingest_openapi_document(
                document=initial_spec,
                source_url=target,
                target=target,
                scopes=scopes,
                operations=operations,
                documents=openapi_documents,
                endpoints=endpoints,
            )

        while (
            script_queue
            and requests_made < max_requests
            and len(scripts) < MAX_SCRIPT_COUNT
        ):
            script_url = script_queue.pop(0)
            requests_made += 1
            try:
                script_status, _, script_bytes = await _fetch_limited(
                    client,
                    script_url,
                    scopes,
                    limit=MAX_SCRIPT_BYTES,
                    on_page=on_page,
                )
            except (httpx.HTTPError, OSError, ValueError) as exc:
                skipped_scripts += 1
                limitations.append(f"JavaScript 采集失败：{script_url}（{exc}）")
                continue
            if not 200 <= script_status < 300:
                skipped_scripts += 1
                continue
            script = script_bytes.decode("utf-8", errors="replace")
            scripts.append(script)
            upload_forms.extend(
                extract_js_upload_forms(script, page_url=script_url)
            )
            js_findings.extend(analyze_javascript(script, script_url))
            script_operations, script_endpoints, script_routes = (
                _extract_javascript_inventory(script, script_url)
            )
            for operation in script_operations.values():
                _merge_operation(operations, operation)
            endpoints.update(script_endpoints)
            routes.update(script_routes)
            _collect_script_references(
                script,
                page_url=script_url,
                origin=origin,
                scopes=scopes,
                seen=script_seen,
                queue=script_queue,
            )
            _collect_openapi_urls(
                script,
                page_url=script_url,
                origin=origin,
                scopes=scopes,
                seen=openapi_seen,
                result=openapi_urls,
            )
            if len(script_queue) + len(scripts) > MAX_SCRIPT_COUNT:
                excess = len(script_queue) + len(scripts) - MAX_SCRIPT_COUNT
                del script_queue[-excess:]
                skipped_scripts += excess
        skipped_scripts += len(script_queue)
        if script_queue:
            limitations.append(
                f"受请求预算或脚本数量上限影响，跳过 {len(script_queue)} 个 JavaScript 资源。"
            )

        for openapi_url in _common_openapi_urls(target):
            if (
                requests_made >= max_requests
                or len(openapi_documents) >= MAX_OPENAPI_DOCUMENTS
            ):
                break
            if openapi_url in openapi_seen:
                continue
            if not target_is_authorized(openapi_url, scopes):
                continue
            openapi_seen.add(openapi_url)
            openapi_urls.append(openapi_url)

        for openapi_url in openapi_urls:
            if (
                requests_made >= max_requests
                or len(openapi_documents) >= MAX_OPENAPI_DOCUMENTS
            ):
                break
            requests_made += 1
            try:
                spec_status, _, spec_bytes = await _fetch_limited(
                    client,
                    openapi_url,
                    scopes,
                    limit=MAX_SCRIPT_BYTES,
                    on_page=on_page,
                )
            except (httpx.HTTPError, OSError, ValueError) as exc:
                limitations.append(f"OpenAPI 文档采集失败：{openapi_url}（{exc}）")
                continue
            if not 200 <= spec_status < 300:
                continue
            try:
                parsed = extract_openapi_operations(spec_bytes, source_url=openapi_url)
            except SpecParseError as exc:
                limitations.append(f"OpenAPI 文档解析失败：{openapi_url}（{exc}）")
                continue
            if parsed is None:
                continue
            external_skipped = _ingest_openapi_document(
                document=parsed,
                source_url=openapi_url,
                target=target,
                scopes=scopes,
                operations=operations,
                documents=openapi_documents,
                endpoints=endpoints,
            )
            if external_skipped:
                limitations.append(
                    f"OpenAPI 文档中有 {external_skipped} 个跨源或越权操作未进入资产清单：{openapi_url}"
                )

    upload_forms = merge_upload_forms(upload_forms)
    for form in upload_forms:
        action = str(form.get("action") or "").strip()
        if not action.startswith("/"):
            continue
        path = _normalize_path(action.split("?", 1)[0])
        if not _usable_endpoint_path(path):
            continue
        if not target_is_authorized(urljoin(target, path), scopes):
            continue
        file_fields = [
            item
            for item in (form.get("file_fields") or [])
            if isinstance(item, dict) and str(item.get("name") or "").strip()
        ]
        field_names = [
            str(item.get("name") or "") for item in file_fields
        ] + [
            str(item.get("name") or "")
            for item in (form.get("fields") or [])
            if isinstance(item, dict) and str(item.get("name") or "").strip()
        ]
        method = str(form.get("method") or "POST").upper()
        if method not in HTTP_METHODS:
            method = "POST"
        source = str(form.get("source") or "html-form")
        _merge_operation(
            operations,
            {
                "method": method,
                "path": path,
                "source": source,
                "confidence": "high" if file_fields else "medium",
                "parameters": [],
                "body_fields": list(dict.fromkeys(field_names))[:80],
                "upload_fields": file_fields,
                "enctype": str(form.get("enctype") or "multipart/form-data"),
            },
        )
        endpoints.add(path)

    probe_paths = list(
        dict.fromkeys(
            path
            for operation in operations.values()
            if operation.get("method") == "GET"
            for path in [_safe_probe_path(target, str(operation["path"]))]
            if path is not None
        )
    )
    for endpoint in sorted(endpoints):
        safe = _safe_probe_path(target, endpoint)
        if safe is not None and safe not in probe_paths:
            probe_paths.append(safe)
    sorted_operations = sorted(
        operations.values(),
        key=lambda item: (str(item["path"]), str(item["method"])),
    )[:MAX_OPERATIONS]
    limitations.extend(
        [
            "仅执行同源静态 HTML/JavaScript 与 OpenAPI/Swagger 文档采集；未绕过认证、未执行运行时浏览器枚举。",
            "动态拼接、加密字符串、外链规范和未被引用的服务端路由可能无法发现。",
            "接口方法、参数和请求体字段仅用于后续受控规划；写操作不会在 API Recon 阶段自动执行。",
        ]
    )
    return {
        "engine": "artex-api-recon-native",
        "scripts_fetched": len(scripts),
        "scripts_skipped": skipped_scripts,
        "requests_made": requests_made,
        "endpoints": sorted(endpoints)[:200],
        "routes": sorted(routes)[:80],
        "operations": sorted_operations,
        "operation_count": len(operations),
        "write_operation_count": sum(
            1
            for operation in operations.values()
            if operation.get("method") not in {"GET", "HEAD", "OPTIONS"}
        ),
        "openapi_documents": openapi_documents,
        "probe_paths": probe_paths[:24],
        "js_findings": js_findings[:80],
        "js_finding_count": len(js_findings),
        "upload_forms": upload_forms[:80],
        "limitations": list(dict.fromkeys(limitations)),
    }
