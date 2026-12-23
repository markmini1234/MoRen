from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin, urlsplit

import yaml


HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_SCHEMA_DEPTH = 8


class SpecParseError(ValueError):
    pass


def parse_api_spec(data: bytes) -> dict[str, Any] | None:
    text = data.decode("utf-8", errors="replace")
    try:
        raw: Any = json.loads(text)
    except json.JSONDecodeError:
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SpecParseError(f"OpenAPI/Swagger 文档不是有效 JSON 或 YAML：{exc}") from exc
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("openapi"), str):
        return raw
    if str(raw.get("swagger", "")).startswith("2"):
        return raw
    return None


def _resolve_ref(
    document: dict[str, Any],
    value: Any,
    *,
    depth: int = 0,
    seen: tuple[str, ...] = (),
) -> Any:
    if depth > MAX_SCHEMA_DEPTH:
        raise SpecParseError("OpenAPI $ref 解析超过最大深度")
    if not isinstance(value, dict) or not isinstance(value.get("$ref"), str):
        return value
    reference = str(value["$ref"])
    if not reference.startswith("#/") or reference in seen:
        return value
    current: Any = document
    for raw_part in reference[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise SpecParseError(f"OpenAPI $ref 无法解析：{reference}")
        current = current[part]
    return _resolve_ref(
        document,
        current,
        depth=depth + 1,
        seen=(*seen, reference),
    )


def _schema_fields(
    document: dict[str, Any],
    schema: Any,
    *,
    depth: int = 0,
) -> list[str]:
    if depth > MAX_SCHEMA_DEPTH or not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        schema = _resolve_ref(document, schema)
        if not isinstance(schema, dict):
            return []
    fields: list[str] = []
    properties = schema.get("properties")
    if isinstance(properties, dict):
        fields.extend(str(name) for name in properties)
    for key in ("allOf", "oneOf", "anyOf"):
        variants = schema.get(key)
        if isinstance(variants, list):
            for variant in variants:
                fields.extend(
                    _schema_fields(document, variant, depth=depth + 1)
                )
    items = schema.get("items")
    if isinstance(items, dict):
        fields.extend(
            f"[]{name}"
            for name in _schema_fields(document, items, depth=depth + 1)
        )
    return list(dict.fromkeys(fields))[:80]


def _resolved_server_url(raw_url: str, *, source_url: str | None) -> str | None:
    value = raw_url.strip()
    if not value:
        return None
    if source_url:
        value = urljoin(source_url, value)
    parsed = urlsplit(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return value.rstrip("/")
    if value.startswith("/") and not parsed.scheme and not parsed.netloc:
        return value.rstrip("/") or "/"
    return None


def _server_urls(
    document: dict[str, Any],
    *,
    source_url: str | None,
) -> list[str]:
    if isinstance(document.get("servers"), list):
        urls: list[str] = []
        for server in document["servers"]:
            if not isinstance(server, dict) or not server.get("url"):
                continue
            url = str(server["url"])
            variables = server.get("variables")
            if isinstance(variables, dict):
                for name, value in variables.items():
                    if isinstance(value, dict) and value.get("default") is not None:
                        url = url.replace(
                            "{" + str(name) + "}",
                            str(value["default"]),
                        )
            resolved = _resolved_server_url(url, source_url=source_url)
            if resolved:
                urls.append(resolved)
        return list(dict.fromkeys(urls))
    host = str(document.get("host") or "").strip()
    if not host:
        return []
    base_path = str(document.get("basePath") or "").strip()
    schemes = document.get("schemes")
    if isinstance(schemes, list):
        scheme_values = [
            str(value) for value in schemes if str(value) in {"http", "https"}
        ]
    else:
        source_scheme = urlsplit(source_url).scheme if source_url else ""
        scheme_values = [source_scheme] if source_scheme in {"http", "https"} else ["https"]
    return list(
        dict.fromkeys(
            f"{scheme}://{host}{base_path}".rstrip("/")
            for scheme in scheme_values
        )
    )


def _request_body_fields(document: dict[str, Any], operation: dict[str, Any]) -> list[str]:
    request_body = _resolve_ref(document, operation.get("requestBody"))
    fields: list[str] = []
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            preferred = [
                media
                for media in (
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "multipart/form-data",
                )
                if isinstance(content.get(media), dict)
            ]
            remaining = [
                media for media in content if media not in preferred
            ]
            for media in [*preferred, *remaining]:
                media_spec = content.get(media)
                if isinstance(media_spec, dict):
                    fields.extend(
                        _schema_fields(document, media_spec.get("schema"))
                    )
                if len(fields) >= 80:
                    break
    return list(dict.fromkeys(fields))[:80]


def _operation_parameters(
    document: dict[str, Any],
    path_parameters: Any,
    operation: dict[str, Any],
) -> list[dict[str, Any]]:
    raw_parameters: list[Any] = []
    if isinstance(path_parameters, list):
        raw_parameters.extend(path_parameters)
    if isinstance(operation.get("parameters"), list):
        raw_parameters.extend(operation["parameters"])
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in raw_parameters:
        parameter = _resolve_ref(document, raw)
        if not isinstance(parameter, dict):
            continue
        location = str(parameter.get("in") or "")
        name = str(parameter.get("name") or "")
        if location not in {"path", "query", "header", "cookie"} or not name:
            continue
        schema = parameter.get("schema")
        if not isinstance(schema, dict):
            schema = parameter
        else:
            resolved_schema = _resolve_ref(document, schema)
            if isinstance(resolved_schema, dict):
                schema = resolved_schema
        merged[(location, name)] = {
            "name": name,
            "location": location,
            "required": location == "path" or bool(parameter.get("required")),
            "type": str(schema.get("type") or ""),
        }
    return list(merged.values())[:80]


def parse_openapi_operations(
    document: dict[str, Any],
    *,
    source_url: str | None = None,
) -> dict[str, Any]:
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise SpecParseError("OpenAPI/Swagger 文档缺少 paths 对象")
    operations: list[dict[str, Any]] = []
    root_security = document.get("security")
    for path, raw_path_item in paths.items():
        path_item = _resolve_ref(document, raw_path_item)
        if not isinstance(path_item, dict):
            continue
        path_parameters = path_item.get("parameters")
        for method in HTTP_METHODS:
            operation = _resolve_ref(document, path_item.get(method))
            if not isinstance(operation, dict):
                continue
            parameters = _operation_parameters(
                document,
                path_parameters,
                operation,
            )
            body_fields = _request_body_fields(document, operation)
            swagger_body = operation.get("parameters")
            if isinstance(swagger_body, list):
                for raw in swagger_body:
                    parameter = _resolve_ref(document, raw)
                    if not isinstance(parameter, dict):
                        continue
                    if parameter.get("in") == "body":
                        body_fields.extend(
                            _schema_fields(document, parameter.get("schema"))
                        )
                    if parameter.get("in") == "formData" and parameter.get("name"):
                        body_fields.append(str(parameter["name"]))
            security = operation.get("security", root_security)
            scheme_names: list[str] = []
            if isinstance(security, list):
                for requirement in security:
                    if isinstance(requirement, dict):
                        scheme_names.extend(
                            str(name) for name in requirement if str(name)
                        )
            operations.append(
                {
                    "method": method.upper(),
                    "path": str(path),
                    "operation_id": str(operation.get("operationId") or ""),
                    "summary": str(
                        operation.get("summary") or operation.get("description") or ""
                    )[:300],
                    "parameters": parameters,
                    "body_fields": list(dict.fromkeys(body_fields))[:80],
                    "security": list(dict.fromkeys(scheme_names))[:20],
                    "source": "openapi",
                    "confidence": "high",
                }
            )
    return {
        "format": "openapi" if "openapi" in document else "swagger",
        "version": str(document.get("openapi") or document.get("swagger") or ""),
        "title": str(
            (document.get("info") or {}).get("title")
            if isinstance(document.get("info"), dict)
            else ""
        )[:200],
        "base_urls": _server_urls(document, source_url=source_url),
        "operations": operations[:300],
        "operation_count": len(operations),
        "write_operation_count": sum(
            1
            for operation in operations
            if operation["method"] not in {"GET", "HEAD", "OPTIONS"}
        ),
    }


def extract_openapi_operations(
    data: bytes,
    *,
    source_url: str | None = None,
) -> dict[str, Any] | None:
    document = parse_api_spec(data)
    if document is None:
        return None
    return parse_openapi_operations(document, source_url=source_url)
