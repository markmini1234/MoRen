from __future__ import annotations

import hashlib
from typing import Any

from .request_spec import PlannedProbe


GET_STATE_CHANGE_PATH_WORDS = {
    "approve",
    "clear",
    "close",
    "commit",
    "confirm",
    "create",
    "createdb",
    "delete",
    "disable",
    "drop",
    "enable",
    "execute",
    "flush",
    "import",
    "init",
    "install",
    "logout",
    "modify",
    "migrate",
    "purge",
    "remove",
    "reset",
    "revoke",
    "seed",
    "setup",
    "shutdown",
    "transfer",
    "update",
    "wipe",
}
GET_STATE_CHANGE_QUERY_KEYS = GET_STATE_CHANGE_PATH_WORDS | {"destroy"}
GET_STATE_CHANGE_ACTION_KEYS = {"action", "cmd", "operation", "op"}


def _request_get_has_state_change_hint(request: PlannedProbe) -> bool:
    path_segments = [
        segment.lower()
        for segment in request.path.split("/")
        if segment
    ]
    if any(
        segment in GET_STATE_CHANGE_PATH_WORDS
        or any(
            segment.startswith(f"{word}-")
            for word in GET_STATE_CHANGE_PATH_WORDS
        )
        for segment in path_segments
    ):
        return True
    for raw_key, raw_value in request.query.items():
        key = raw_key.lower()
        value = str(raw_value).strip().lower()
        if key in {"_method", "http_method", "method"} and value in {
            "delete",
            "patch",
            "post",
            "put",
        }:
            return True
        if key in GET_STATE_CHANGE_QUERY_KEYS:
            return True
        if (
            key in GET_STATE_CHANGE_ACTION_KEYS
            and value in GET_STATE_CHANGE_QUERY_KEYS
        ):
            return True
    return False


def request_risk_signals(request: PlannedProbe) -> list[str]:
    signals: list[str] = []
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        signals.append(f"state_change:{request.method}")
    elif request.method == "GET" and _request_get_has_state_change_hint(request):
        signals.append("state_change:GET")
    signals.extend(request.risk_signals)
    return signals


def request_is_destructive_read(
    request: PlannedProbe, *, aggressive: bool = False
) -> bool:
    # aggressive=True 仅用于本地可丢弃靶场：此时不再对 GET 做“破坏性只读”
    # 硬拒绝，改由普通 L3 会话审批兜底，避免误杀 /reset-password、/address/create
    # 这类在靶场里本就需要访问的端点。
    if aggressive:
        return False
    return (
        request.method in {"GET", "HEAD", "OPTIONS"}
        and _request_get_has_state_change_hint(request)
    )


def request_action_level(request: PlannedProbe) -> int:
    return 3 if request_risk_signals(request) else 1


def request_approval_reason(request: PlannedProbe) -> str:
    labels = {
        "sql_injection": "疑似 SQL 注入或数据库修改 payload",
        "xss": "疑似 XSS 或页面脏数据 payload",
        "command_injection": "疑似命令注入 payload",
        "template_injection": "疑似模板或表达式注入 payload",
        "path_traversal": "疑似路径遍历 payload",
        "nosql_injection": "疑似 NoSQL 注入或数据库查询篡改 payload",
        "ssrf_probe": "疑似内网或本地 SSRF payload",
    }
    reasons = []
    for signal in request_risk_signals(request):
        if signal.startswith("state_change:"):
            reasons.append(
                f"状态变更请求（{signal.split(':', 1)[1]}）"
            )
        else:
            reasons.append(labels.get(signal, signal))
    if not reasons:
        return ""
    return "可能修改或污染目标数据，需人工确认：" + "；".join(reasons)


def request_approval_action(request: PlannedProbe) -> str:
    details = [f"{request.method} {request.path}"]
    if request.query:
        details.append(
            "查询参数 " + ", ".join(sorted(request.query))
        )
    if request.headers:
        details.append(
            "请求头 " + ", ".join(sorted(request.headers))
        )
    if request.body_base64:
        details.append(
            f"二进制请求体 {request.content_type or 'application/octet-stream'}"
            f" {len(request.encoded_body() or b'')}B"
        )
    elif request.body is not None:
        if isinstance(request.body, dict):
            details.append(
                "请求体字段 "
                + ", ".join(
                    sorted(str(key) for key in request.body)[:12]
                )
            )
        details.append(
            f"请求体 {request.content_type or 'unknown'}"
            f" {len(request.encoded_body() or b'')}B"
        )
    return " · ".join(details)[:500]


def request_audit_payload(request: PlannedProbe) -> dict[str, Any]:
    return {
        "method": request.method,
        "path": request.path,
        "query_keys": sorted(request.query),
        "header_names": sorted(request.headers),
        "body_sha256": (
            hashlib.sha256(request.encoded_body() or b"").hexdigest()
            if request.body is not None or request.body_base64
            else ""
        ),
        "request_key": request.canonical_key,
        "risk_signals": request_risk_signals(request),
        "validation_kind": (
            request.validation.kind
            if request.validation
            else ""
        ),
    }


def request_guard_payload(request: PlannedProbe) -> dict[str, Any]:
    payload = request_audit_payload(request)
    payload.pop("risk_signals")
    return payload
