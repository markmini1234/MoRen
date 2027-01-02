"""Minimal stdio MCP server exposing AIPentest's controlled tools to Codex.

Codex 只能通过这里的工具向目标发包：scope 校验、破坏性拦截、流量记录都在此强制执行。
Env: AIPENTEST_TASK_ID
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from ..agent.request_spec import (
    MAX_RAW_BODY_BYTES,
    PlannedProbe,
    decode_upload_files,
    summarize_upload_files,
)
from ..agent.request_policy import request_risk_signals
from ..domain_probes import build_domain_probes
from ..environment_status import sandbox_status
from ..http_validation import materialize_probe_case
from ..finding_dedupe import canonical_finding_fingerprint
from ..knowledge_query import KnowledgeQuerySpec
from ..knowledge_router import resolve_stage_knowledge
from ..scope import (
    host_is_loopback_lab,
    target_base_url,
    target_is_authorized,
    target_origin,
)
from ..store import (
    add_event,
    add_exploration_edge,
    add_payload_repeat_guard,
    create_approval,
    find_approval_grant,
    find_pending_scoped_tool_approval,
    find_rejected_scoped_tool_approval,
    finish_worker_settling,
    get_auth_profile_secret,
    get_agent_evidence,
    get_agent_session,
    get_organization,
    get_settings,
    get_source,
    get_task,
    get_worker_settling,
    list_agent_sessions,
    list_auth_profiles,
    list_findings,
    list_runtime_intents,
    list_tool_executions,
    merge_agent_session_cookies,
    create_agent_session,
    mark_worker_settling,
    put_agent_evidence,
    payload_repeat_count,
    record_tool_execution,
    record_tool_guard_decision,
    reserve_intent_requests,
    reserve_intent_tool_call,
    task_has_scoped_tool_approval,
    update_task,
    upsert_finding,
    upsert_exploration_node,
)
from ..tool_guard import evaluate_tool_guard
from ..traffic_store import (
    bind_finding_traffic,
    get_traffic_exchange,
    list_traffic_page,
    read_traffic_exchange_body,
    record_traffic_exchange,
)
from ..honeypot import honeypot_is_active, quarantine_policy, reserve_quarantine_slot
from ..waf import (
    RATE_LIMIT_STATUSES,
    build_probe_variants,
    detect_waf,
    evaluate_waf_attempt,
)
from .attack_skills import route_and_prompt
from .http_guard import evaluate_http_probe_guard
from .oob_oracle import get_oob
from .sandbox_exec import (
    DEFAULT_TIMEOUT_SECONDS as SANDBOX_DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS as SANDBOX_MAX_TIMEOUT_SECONDS,
    read_sandbox_workspace_file,
    run_artifact_analysis,
    run_sandbox_command,
)


def _task() -> dict[str, Any]:
    task_id = os.environ.get("AIPENTEST_TASK_ID", "").strip()
    task = get_task(task_id) if task_id else None
    if not task:
        raise RuntimeError("AIPENTEST_TASK_ID 未指向有效任务")
    return task


# 会话句柄表：login 成功后保存 Authorization/Cookie（DB 为准，进程内缓存加速），
# probe 用 session=id 复用，避免模型手抄超长 JWT 导致字符损坏。并行 Worker 共享同一会话池。
_SESSIONS: dict[str, dict[str, Any]] = {}
_SESSION_SEQ = [0]
_VERIFIED_SPECS: dict[str, dict[str, Any]] = {}
_VERIFIED_BROWSER: dict[str, dict[str, Any]] = {}
_REPEAT_INFLIGHT_GUARD = threading.Lock()
_REPEAT_INFLIGHT_LOCKS: dict[str, threading.Lock] = {}


def _repeat_inflight_lock(task_id: str, worker_id: str, repeat_key: str) -> threading.Lock:
    key = f"{task_id}|{worker_id}|{repeat_key}"
    with _REPEAT_INFLIGHT_GUARD:
        lock = _REPEAT_INFLIGHT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            if len(_REPEAT_INFLIGHT_LOCKS) > 2048:
                _REPEAT_INFLIGHT_LOCKS.clear()
            _REPEAT_INFLIGHT_LOCKS[key] = lock
        return lock


def _worker_finished(task_id: str, worker_id: str) -> bool:
    return f"{task_id}:{worker_id}" in _FINISHED_WORKERS

DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _new_session(
    task: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> str:
    task_id = str((task or {}).get("id") or "")
    if task_id:
        session_id = create_agent_session(
            task_id, headers=headers, cookies=cookies
        )
    else:
        _SESSION_SEQ[0] += 1
        session_id = f"s{_SESSION_SEQ[0]}"
    _SESSIONS[session_id] = {
        "headers": dict(headers or {}),
        "cookies": dict(cookies or {}),
    }
    return session_id


def _parse_cookie_header(value: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in str(value or "").split(";"):
        if "=" not in part:
            continue
        name, _, cookie_value = part.partition("=")
        name = name.strip()
        if name:
            cookies[name] = cookie_value.strip()
    return cookies


def _profile_sessions(task: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """把授权单位下预置的认证身份转换成可复用 session（含 Cookie/自定义头）。"""
    sessions: dict[str, dict[str, Any]] = {}
    try:
        profiles = list_auth_profiles(organization_id=task["organization_id"])
    except Exception:  # noqa: BLE001 - 配置读取失败不影响匿名探测
        return sessions
    for profile in profiles:
        secret = get_auth_profile_secret(str(profile["id"])) or {}
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        for name, value in (secret.get("secret_headers") or {}).items():
            if str(name).lower() == "cookie":
                cookies.update(_parse_cookie_header(str(value)))
            else:
                headers[str(name)] = str(value)
        sessions[f"auth:{profile['id']}"] = {
            "headers": headers,
            "cookies": cookies,
            "name": str(profile.get("name") or ""),
            "role": str(profile.get("role") or ""),
        }
    return sessions


def _resolve_session(task: dict[str, Any], session_id: str) -> dict[str, Any] | None:
    if not session_id:
        return None
    task_id = str(task.get("id") or "")
    if task_id and not session_id.startswith("auth:"):
        stored = get_agent_session(task_id, session_id)
        if stored is not None:
            _SESSIONS[session_id] = stored
            return stored
    if session_id in _SESSIONS:
        return _SESSIONS[session_id]
    for key, session in _profile_sessions(task).items():
        if session_id == key or session.get("name") == session_id:
            return session
    return None


def _cache_evidence(
    task_id: str, kind: str, cache_key: str, payload: dict[str, Any]
) -> None:
    if not task_id or not cache_key:
        return
    put_agent_evidence(task_id, kind, cache_key, payload)


def _lookup_evidence(
    task_id: str, kind: str, cache_key: str
) -> dict[str, Any] | None:
    if not task_id or not cache_key:
        return None
    return get_agent_evidence(task_id, kind, cache_key)


def _extract_token(data: Any) -> str:
    """从登录响应里递归找令牌，兼容 {token} / {authentication:{token}} 等结构。"""

    if not isinstance(data, dict):
        return ""
    for key in ("token", "access_token", "auth_token", "jwt", "id_token"):
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    for key in ("authentication", "user", "data", "result"):
        nested = data.get(key)
        if isinstance(nested, dict):
            token = _extract_token(nested)
            if token:
                return token
    return ""


# ---- Worker settling 与重复 payload 熔断 -------------------------------
from .sandbox_proxy import response_signature as _response_signature

PAYLOAD_REPEAT_LIMIT = 3
SETTLING_ALLOWED_TOOLS = frozenset(
    {"report_finding", "report_fact", "verify_spec", "finish", "get_state"}
)


def _worker_id() -> str:
    return os.environ.get("AIPENTEST_WORKER", "").strip()


def _intent_id(args: dict[str, Any] | None = None) -> str:
    explicit = str((args or {}).get("intent_id") or "").strip()
    return explicit or os.environ.get("AIPENTEST_INTENT_ID", "").strip()


def _settling_block(name: str, task: dict[str, Any] | None = None) -> dict[str, Any] | None:
    worker_id = _worker_id()
    if not worker_id:
        return None
    current_task = task or _task()
    task_id = str(current_task["id"])
    control = get_worker_settling(task_id, worker_id)
    if control is None:
        return None
    if name == "verify_spec":
        return None
    if name in SETTLING_ALLOWED_TOOLS:
        return None
    return {
        "blocked": True,
        "settling": True,
        "rule": "worker_settling",
        "reason": (
            "已进入收尾阶段，禁止新探测，请立即 report_finding 上报未交证据、"
            "report_fact 写回结论并用 finish 总结交卷"
        ),
    }


def _reserve_worker_requests(
    count: int = 1, *, intent_id: str | None = None
) -> dict[str, Any] | None:
    """按当前 Worker 领取的 Intent 原子预占 max_requests 请求预算。"""
    resolved_intent_id = (intent_id if intent_id is not None else _intent_id()).strip()
    if not resolved_intent_id:
        return None
    allowed, used, max_requests = reserve_intent_requests(resolved_intent_id, count)
    if allowed:
        return None
    return {
        "blocked": True,
        "approval_required": False,
        "rule": "intent_request_budget_exhausted",
        "intent_id": resolved_intent_id,
        "requests_used": used,
        "max_requests": max_requests,
        "reason": (
            f"当前意图 HTTP 请求预算已达上限（{used}/{max_requests}），禁止继续发包。"
            "请立即用已收集证据调用 verify_spec/report_finding 上报，report_fact 总结并结束本意图。"
        ),
    }


def _payload_repeat_key(
    task_id: str,
    target_base: str,
    method: str,
    path: str,
    probe: PlannedProbe,
    files: list[Any] | None,
) -> str:
    query_text = ""
    if probe.query:
        query_text = urlencode(
            sorted((str(k), str(v)) for k, v in (probe.query or {}).items())
        )
    if probe.body_base64:
        raw_body = base64.b64decode(probe.body_base64)
        body_material = raw_body.decode("utf-8", errors="replace")
    elif isinstance(probe.body, (dict, list)):
        body_material = json.dumps(probe.body, sort_keys=True, ensure_ascii=False)
    else:
        body_material = str(probe.body or "")
    file_material = json.dumps(
        [
            {
                "field": str((item or {}).get("field") or ""),
                "filename": str((item or {}).get("filename") or ""),
                "content": str(
                    (item or {}).get("content")
                    or (item or {}).get("content_base64")
                    or ""
                )[:4096],
            }
            for item in (files or [])
            if isinstance(item, dict)
        ],
        sort_keys=True,
        ensure_ascii=False,
    )
    if not (query_text or body_material or (files and file_material != "[]")):
        return ""
    normalized_path = path.split("?", 1)[0] or "/"
    material = (
        f"{target_base.lower()}|{method.upper()}|{normalized_path}|"
        f"{query_text}|{body_material}|{file_material}"
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    return f"{method.upper()}|{normalized_path}|{digest}"


def _payload_repeat_reason(count: int) -> str:
    return (
        f"该 payload 已被服务端原样过滤/忽略（连续 {count} 次响应一致），"
        "禁止重复发送，请改变注入结构或换端点"
    )


def _payload_repeat_count(
    task_id: str, repeat_key: str, *, worker_id: str | None = None
) -> int:
    if not repeat_key:
        return 0
    return payload_repeat_count(
        task_id, worker_id if worker_id is not None else _worker_id(), repeat_key
    )


def _payload_repeat_observe(
    task_id: str,
    repeat_key: str,
    status_code: int,
    body: bytes,
    *,
    worker_id: str | None = None,
) -> int:
    if not repeat_key:
        return 0
    return add_payload_repeat_guard(
        task_id,
        worker_id if worker_id is not None else _worker_id(),
        repeat_key,
        _response_signature(status_code, body),
    )


def _port_scan_summary(task: dict[str, Any]) -> dict[str, Any]:
    return (task.get("coverage") or {}).get("port_scan") or {}


def _task_web_port_schemes(task: dict[str, Any]) -> dict[int, str]:
    summary = _port_scan_summary(task)
    schemes: dict[int, str] = {}
    for service in summary.get("services") or []:
        if not isinstance(service, dict) or not service.get("web"):
            continue
        raw_port = str(service.get("port") or "")
        if raw_port.isdigit():
            port = int(raw_port)
            if port:
                schemes[port] = str(service.get("scheme") or "")
    for raw_port in summary.get("web_ports") or []:
        text = str(raw_port)
        if not text.isdigit():
            continue
        port = int(text)
        if port and port not in schemes:
            schemes[port] = "https" if port in {443, 8443, 9443} else "http"
    return schemes


def _web_port_block(task: dict[str, Any], port: int) -> dict[str, Any] | None:
    entry = urlsplit(str(task.get("target") or ""))
    entry_port = entry.port or (443 if entry.scheme == "https" else 80)
    if port == entry_port:
        return None
    web_ports = _task_web_port_schemes(task)
    if port in web_ports:
        return None
    discovered = "、".join(
        f"{item}({web_ports[item] or 'http'})" for item in sorted(web_ports)
    ) or "无"
    status = str(_port_scan_summary(task).get("status") or "not_scanned")
    hint = (
        "请先安装 Nmap（brew install nmap / sudo apt install -y nmap）并重跑任务。"
        if status == "not_installed"
        else ""
    )
    return {
        "blocked": True,
        "rule": "probe_non_web_port",
        "port": port,
        "web_ports": sorted(web_ports),
        "reason": (
            f"端口 {port} 未被 Nmap 识别为 Web 端口"
            f"（端口扫描状态 {status}，已识别 Web 端口：{discovered}）。"
            "probe 只允许对入口端口或已发现 Web 端口发 HTTP 请求。"
            + hint
        ),
    }


def _probe_target_base(
    task: dict[str, Any],
    args: dict[str, Any],
) -> tuple[str, dict[str, Any] | None]:
    target = str(task.get("target") or "").rstrip("/")
    entry = urlsplit(target)
    entry_port = entry.port or (443 if entry.scheme == "https" else 80)
    raw_scheme = args.get("scheme")
    scheme: str | None = None
    if raw_scheme not in (None, ""):
        scheme = str(raw_scheme).strip().lower()
        if scheme not in {"http", "https"}:
            return "", {
                "blocked": True,
                "rule": "invalid_scheme",
                "reason": "scheme 只能是 http 或 https",
            }
    raw_port = args.get("port")
    if raw_port in (None, ""):
        port = entry_port
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            return "", {
                "blocked": True,
                "rule": "invalid_port",
                "reason": "port 必须是 1-65535 的整数",
            }
        if not 1 <= port <= 65535:
            return "", {
                "blocked": True,
                "rule": "invalid_port",
                "reason": "port 必须在 1-65535 之间",
            }
    block = _web_port_block(task, port)
    if block is not None:
        return "", block
    if port != entry_port and scheme is None:
        scheme = _task_web_port_schemes(task).get(port) or None
    try:
        base = target_base_url(target, port=port, scheme=scheme)
    except ValueError as exc:
        return "", {"blocked": True, "rule": "invalid_target", "reason": str(exc)}
    return base, None


def _authorized_sandbox_endpoints(task: dict[str, Any]) -> tuple[str, ...]:
    """从任务目标与授权范围提取 host:port 白名单，供沙箱出网代理强制执行。"""

    endpoints: list[str] = []

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if not text or "*" in text:
            return
        try:
            parsed = urlsplit(text if "://" in text else f"//{text}")
            host = (parsed.hostname or "").strip()
            explicit_port = parsed.port
        except ValueError:
            return
        if not host:
            return
        if explicit_port:
            ports = [explicit_port]
        elif parsed.scheme == "https":
            ports = [443]
        elif parsed.scheme == "http":
            ports = [80]
        else:
            ports = [80, 443]
        for port in ports:
            formatted = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            endpoints.append(formatted)

    _add(str(task.get("target") or ""))
    for scope in task.get("scope_snapshot") or []:
        _add(str(scope))
    target = urlsplit(str(task.get("target") or ""))
    host = (target.hostname or "").lower()
    scopes = [str(scope) for scope in task.get("scope_snapshot") or []]
    if host:
        for port in _task_web_port_schemes(task):
            if any(
                target_is_authorized(
                    f"{target_origin(str(task.get('target') or ''), port=port, scheme=scheme)}/",
                    scopes,
                )
                for scheme in ("http", "https")
            ):
                _add(f"{host}:{port}")
    return tuple(dict.fromkeys(endpoints))


def _record_sandbox_egress(task: dict[str, Any], result: dict[str, Any]) -> int:
    path = Path(str(result.get("egress_log_path") or ""))
    if not path.is_file():
        return 0
    recorded = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if recorded >= 200:
            break
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not entry.get("allowed") or int(entry.get("status") or 0) <= 0:
            continue
        method = str(entry.get("method") or "GET").upper()
        url = str(entry.get("url") or "")
        if method == "CONNECT":
            url = f"https://{url}/"
            response_body = b""
            request_body: bytes | None = None
        elif url.startswith(("http://", "https://")):
            response_body = base64.b64decode(entry.get("response_body_base64") or "")
            request_body = base64.b64decode(entry.get("request_body_base64") or "")
        else:
            continue
        response_headers = {
            str(key): str(value)
            for key, value in (entry.get("response_headers") or {}).items()
        }
        request_headers = {
            str(key): str(value)
            for key, value in (entry.get("request_headers") or {}).items()
        }
        record_traffic_exchange(
            task_id=str(task["id"]),
            organization_id=str(task["organization_id"]),
            tool_id="sandbox-egress",
            method=method,
            url=url,
            response_status=int(entry.get("status") or 0),
            response_headers=response_headers,
            response_body=response_body,
            response_truncated=bool(entry.get("response_truncated")),
            duration_ms=int(entry.get("duration_ms") or 0),
            content_type=response_headers.get("content-type", ""),
            request_headers=request_headers,
            request_body=request_body,
            worker_id=_worker_id() or None,
        )
        recorded += 1
    return recorded


def _tool_defs() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {
            "name": "probe",
            "description": (
                "向授权目标发送一个受控 HTTP 请求。自动做 scope 校验、破坏性拦截并记录流量。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "default": "GET"},
                    "path": {"type": "string"},
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": (
                            "可选：目标端口。仅允许任务入口端口或 Nmap 已识别的 Web 端口；"
                            "非 Web 端口会被拒绝"
                        ),
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                        "description": "可选：探测协议；默认沿用入口协议或 Nmap 服务指纹",
                    },
                    "query": {
                        "type": "object",
                        "description": "URL 查询参数（GET 注入/反射 XSS/搜索都用它）",
                    },
                    "headers": {
                        "type": "object",
                        "description": "附加请求头（如 Origin/Referer 做 CSRF 对照、X-Requested-With 等）",
                    },
                    "raw_body": {
                        "type": "string",
                        "description": "原始请求体文本（配合 content_type 做 XML/JSON 原始注入、XXE 等）",
                    },
                    "body_base64": {
                        "type": "string",
                        "description": (
                            "原始二进制请求体的 Base64 编码（用于反序列化字节流、T3/RMI、二进制 payload 等，"
                            "配合任意 content_type，如 application/x-java-serialized-object、application/octet-stream）"
                        ),
                    },
                    "workspace_path": {
                        "type": "string",
                        "description": (
                            "直接读取本任务 sandbox_exec 在 /workspace 下生成的文件作为请求体"
                            "（如 ysoserial 生成的 payload.bin），免去手工转 Base64"
                        ),
                    },
                    "content_type": {
                        "type": "string",
                        "description": "请求体 Content-Type（支持任意类型及参数，如 application/xml、application/x-java-serialized-object、text/plain;charset=UTF-8）",
                    },
                    "files": {
                        "type": "array",
                        "description": (
                            "multipart/form-data 文件上传（自动生成 boundary，勿手写 multipart raw_body）："
                            "每项 {field,filename,content|content_base64,content_type}；"
                            "二进制文件用 content_base64。单文件上限 5MiB、总上传 20MiB。"
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "field": {"type": "string"},
                                "filename": {"type": "string"},
                                "content": {"type": "string"},
                                "content_base64": {
                                    "type": "string",
                                    "description": "文件内容的 Base64 编码（二进制上传优先使用）",
                                },
                                "content_type": {"type": "string"},
                            },
                        },
                    },
                    "session": {
                        "type": "string",
                        "description": "会话句柄：login 返回，或 probe 自动保存 Set-Cookie 后返回，自动带上对应 Authorization/Cookie",
                    },
                    "token": {"type": "string"},
                    "body": {"type": "object"},
                    "body_offset": {
                        "type": "integer",
                        "description": "读取响应正文的起始字符偏移，默认 0；大响应可分段读取",
                    },
                    "body_limit": {
                        "type": "integer",
                        "description": "本次返回的正文字符数上限，默认 4000，最大 20000",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "probe_batch",
            "description": (
                "并发批量执行受控 HTTP 探针（单批最多 64 个），共享目标 scope 校验、工具门禁与流量落库。"
                "适合布尔盲注对照、多参数注入、多身份越权对照，比逐条 probe 快一个数量级。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "probes": {
                        "type": "array",
                        "maxItems": 64,
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string"},
                                "path": {"type": "string"},
                                "port": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 65535,
                                },
                                "scheme": {
                                    "type": "string",
                                    "enum": ["http", "https"],
                                },
                                "query": {"type": "object"},
                                "headers": {"type": "object"},
                                "body": {},
                                "raw_body": {"type": "string"},
                                "body_base64": {"type": "string"},
                                "workspace_path": {"type": "string"},
                                "content_type": {"type": "string"},
                                "files": {
                                    "type": "array",
                                    "description": "multipart 文件上传：每项 {field,filename,content|content_base64,content_type}",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "field": {"type": "string"},
                                            "filename": {"type": "string"},
                                            "content": {"type": "string"},
                                            "content_base64": {"type": "string"},
                                            "content_type": {"type": "string"},
                                        },
                                    },
                                },
                                "session": {"type": "string"},
                                "token": {"type": "string"},
                                "label": {"type": "string", "description": "可选标记，如 control / test"},
                            },
                            "required": ["path"],
                        },
                    }
                },
                "required": ["probes"],
            },
        },
        {
            "name": "probe_race",
            "description": (
                "并发竞态探针：受控同时发出 2-15 个相同请求（默认 10），用于点赞并发、"
                "验证码/限流绕过、优惠券并发核销等竞态验证。返回每个 exchange_id、"
                "状态码分布与正文哈希分布，多请求同时成功或响应不一致时标记 anomaly=true。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "default": "POST"},
                    "path": {"type": "string"},
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                    },
                    "query": {"type": "object"},
                    "headers": {"type": "object"},
                    "body": {},
                    "raw_body": {"type": "string"},
                    "body_base64": {"type": "string"},
                    "workspace_path": {"type": "string"},
                    "content_type": {"type": "string"},
                    "session": {"type": "string"},
                    "token": {"type": "string"},
                    "concurrency": {
                        "type": "integer",
                        "minimum": 2,
                        "maximum": 15,
                        "default": 10,
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "waf_probe",
            "description": (
                "识别 WAF 并做有界变异重试。先发基线请求并识别 WAF 指纹；"
                "若被 403/406/429/503 或挑战页拦截，依次尝试双编码、大小写、"
                "SQL 注释、HTML 实体、空白替换、Content-Type 切换、"
                "参数污染与路径归一化，最多 10 个变异，"
                "每个请求都走 scope 校验、工具门禁与流量落库；"
                "只有到达应用层（非 WAF 拦截页）才返回 bypassed=true。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "default": "GET"},
                    "path": {"type": "string"},
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                    },
                    "query": {"type": "object"},
                    "headers": {"type": "object"},
                    "body": {},
                    "raw_body": {"type": "string"},
                    "content_type": {"type": "string"},
                    "session": {"type": "string"},
                    "token": {"type": "string"},
                    "max_variants": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "default": 8,
                        "description": "最多尝试的变异数量",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "plan_domain_probes",
            "description": (
                "基于任务侦察到的 OpenAPI/接口参数与 body 字段，确定性生成按域最小验证探针"
                "（越权/注入/批量赋值/SSRF/上传/业务逻辑等），返回 control/test 对照对，"
                "可直接交给 probe_batch 批量执行。无需模型逐条手写参数。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "问题域标识（如 access_control、injection、ssrf、file、mass_assignment 等），留空表示常用域",
                    },
                    "max_probes": {"type": "integer", "minimum": 1, "maximum": 300, "default": 80},
                    "focus": {"type": "string", "description": "可选重点方向，命中攻击技能时附带对应方法与载荷提示"},
                },
            },
        },
        {
            "name": "login",
            "description": "用用户名/口令登录（自动尝试常见登录路径，可指定 path/headers/totp），返回可复用的 session 句柄。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "username": {"type": "string"},
                    "password": {"type": "string"},
                    "totp": {"type": "string", "description": "可选：管理员登录所需的一次性验证码"},
                    "path": {"type": "string", "description": "可选：显式指定登录接口路径"},
                    "headers": {"type": "object", "description": "可选：附加请求头"},
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": "可选：登录接口所在端口（必须是入口或已发现 Web 端口）",
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                    },
                    "credential_source": {
                        "type": "string",
                        "enum": ["guess", "discovered", "operator"],
                        "default": "guess",
                        "description": (
                            "口令来源：guess=弱口令猜测（登录成功自动落 CWE-521 发现）；"
                            "discovered=从目标泄露数据/配置中获得；operator=操作员提供"
                        ),
                    },
                },
                "required": ["username", "password"],
            },
        },
        {
            "name": "sandbox_exec",
            "description": (
                "在离线 Docker 沙箱（无网络、只读根文件系统、/workspace 可写）中执行脚本/命令，"
                "容器无网络、非 root、只读根文件系统；/workspace 可写，源码任务会把源码快照只读挂载到 /source。"
                "用于生成反序列化 payload（Java ysoserial、.NET ysoserial.net、PHP phpggc、Python pickle）、"
                "离线哈希/JWT 计算与本地原型。把产物写入 /workspace"
                "（如 java -jar /opt/payload-tools/ysoserial.jar CommonsCollections6 'id' > payload.bin），"
                "返回的 workspace_files 含文件路径与 content_base64；随后在 probe / verify_spec 中用 "
                "workspace_path 发送给授权目标，不能直接在容器里向目标发包。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "在当前任务沙箱内执行的 Shell 命令",
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": SANDBOX_MAX_TIMEOUT_SECONDS,
                        "default": SANDBOX_DEFAULT_TIMEOUT_SECONDS,
                    },
                },
                "required": ["command"],
            },
        },
        {
            "name": "sandbox_analyze",
            "description": (
                "在无网络 Docker 离线沙箱中解析下载样本或工作区文件："
                "二进制魔数/字符串、ZIP 清单与 Zip-Slip/加密检测、PNG/JPEG/PDF 元数据、"
                "JS 静态指标与 Base64 片段解码；输入 exchange_id 或沙箱路径，不在宿主执行任何脚本。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "exchange_id": {
                        "type": "string",
                        "description": "当前任务 traffic exchange_id；自动取响应正文到沙箱分析",
                    },
                    "path": {
                        "type": "string",
                        "description": "沙箱工作区相对路径，或 source/<path> 指向源码快照",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "binary", "zip", "image", "js", "pdf"],
                        "default": "auto",
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": SANDBOX_MAX_TIMEOUT_SECONDS,
                        "default": SANDBOX_DEFAULT_TIMEOUT_SECONDS,
                    },
                },
            },
        },
        {
            "name": "report_finding",
            "description": "登记一条待复核发现（需说明由哪次请求证明）。标题命名规范：遵循系统语言（默认中文），格式为「标准漏洞类型 — 触发点/成因简述」（如「JWT 认证绕过 — 接受 alg=none 伪造令牌」），英文模式为「Standard Type — Cause」，禁止在标题中重复写端点路径或 URL。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string",
                        "description": "遵循「标准漏洞类型 — 触发点/成因简述」格式，12-28字，禁止包含完整路径或 URL",
                    },
                    "severity": {"type": "string"},
                    "endpoint": {"type": "string"},
                    "method": {"type": "string", "description": "产生该发现的 HTTP 方法，用于精确匹配流量"},
                    "exchange_id": {"type": "string", "description": "probe/probe_batch 返回的 exchange_id，优先作为直接证据"},
                    "oob_token": {
                        "type": "string",
                        "description": "oob_mint 返回的 token；若 oob_poll 已收到目标回连，将作为 OOB 证据落库并可自动确认",
                    },
                    "evidence": {"type": "string"},
                    "reproduction": {
                        "type": "object",
                        "description": "结构化复现：入口点、前置条件、按顺序的真实请求/响应、预期与证明，以及可选 exchange_id",
                        "properties": {
                            "entry_point": {"type": "string"},
                            "prerequisites": {
                                "type": "array",
                                "items": {"type": "string"},
                            },
                            "steps": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "request": {"type": "string"},
                                        "response": {"type": "string"},
                                        "expected": {"type": "string"},
                                        "proves": {"type": "string"},
                                        "exchange_id": {"type": "string"},
                                    },
                                },
                            },
                            "provenance": {"type": "string"},
                        },
                    },
                },
                "required": ["title", "endpoint", "evidence"],
            },
        },
        {
            "name": "knowledge_query",
            "description": (
                "查询 AP 本地知识中枢中的指纹、规则、Playbook、Payload、CVE 与验证器。"
                "默认只返回本地紧凑知识包；include_live=true 时同时实时查询在线 CVE 情报源"
                "（NVD、OSV、CISA KEV、EPSS、GitHub Advisory、CVE Project 等）。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "product": {"type": "string"},
                    "version": {"type": "string"},
                    "cwe": {"type": "string"},
                    "text": {"type": "string"},
                    "domains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "可选：technique|cve|vulnerability|payload|tool|rule|validator"
                        ),
                    },
                    "limit": {"type": "integer", "minimum": 1, "maximum": 8},
                    "include_live": {
                        "type": "boolean",
                        "description": "为 true 时联网实时查询最新 CVE 情报（用于本地未收录的新 CVE）",
                    },
                },
            },
        },
        {
            "name": "poc_lookup",
            "description": (
                "查找 PoC 正文与公开利用脚本（本地知识中枢索引 + PoC Index 仓库 + "
                "0day Rubbish 仓库 + Exploit-DB raw + GitHub 搜索，返回可读文本与代码片段）。"
                "用法：knowledge_query 只有链接没有正文、或本地找不到 PoC 时调用；"
                "返回的代码只作参考，改写成 probe / verify_spec 请求验证，不要直接执行外部脚本。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "CVE 编号（如 CVE-2024-12345）、产品名或漏洞关键词",
                    },
                    "url": {
                        "type": "string",
                        "description": "可选：指定要抓取正文的 PoC / 公告 / GitHub URL（可与 query 一起或单独使用）",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 6,
                        "description": "返回候选条数，默认 4",
                    },
                },
            },
        },
        {
            "name": "browser_recon",
            "description": "受控无头浏览器只读侦察（Playwright）：渲染现代 SPA、采集运行时 XHR/Fetch 端点、SPA 路由、控制台错误、防点击劫持头与无害 DOM 反射线索。未安装 Playwright 时如实返回 unavailable。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "站内起始路径，默认 /",
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                    },
                    "session": {
                        "type": "string",
                        "description": "可选会话标识（auth:<id> 或 login 返回的 session）",
                    },
                    "max_pages": {
                        "type": "integer",
                        "description": "最多访问同源 SPA 路由数（1-5，默认 3）",
                    },
                },
            },
        },
        {
            "name": "browser_verify",
            "description": (
                "受控无头浏览器主动验证器（Playwright）：用于真实验证 DOM XSS、Reflected/Stored XSS、"
                "CSP 拦截与 SPA 隐藏路由/前端交互。强制限制在授权范围内（拦截所有外站请求），"
                "捕获真实弹窗（dialog）、JS 执行标记、CSP 违规与 DOM 特征；验证通过后紧接着调用 report_finding 可自动晋升已确认。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "站内路径（支持查询串与 SPA # hash 路由，如 /#/search?q=...）",
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "scheme": {
                        "type": "string",
                        "enum": ["http", "https"],
                    },
                    "session": {
                        "type": "string",
                        "description": "可选会话标识（auth:<id> 或 login 返回的 session）",
                    },
                    "actions": {
                        "type": "array",
                        "description": "可选轻交互步骤（最多 4 步）：[{type:'fill'|'click'|'press'|'wait', selector?, value?, ms?}]",
                        "items": {"type": "object"},
                    },
                    "expect_dialog": {
                        "type": "boolean",
                        "description": "是否期望触发浏览器 alert/confirm/prompt 弹窗（验证 XSS 执行）",
                    },
                    "expect_console": {
                        "type": "string",
                        "description": "期望浏览器 console 日志中包含的子串",
                    },
                    "expect_dom_selector": {
                        "type": "string",
                        "description": "期望渲染后 DOM 中匹配的 CSS 选择器",
                    },
                    "expect_dom_text": {
                        "type": "string",
                        "description": "期望渲染后页面可见文本中包含的子串",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "dependency_audit",
            "description": "只读供应链与前端依赖漏洞分析（SCA）：输入依赖列表或 package.json / JS 文本，自动提取组件版本并比对本地知识库与 OSV 漏洞库，返回命中的 CVE/版本范围；命中明确版本 CVE 时自动生成待复核发现记录（无需再手动 report_finding）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dependencies": {
                        "type": "array",
                        "description": "依赖列表，每项含 name、version、可选 ecosystem（默认 npm）",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "version": {"type": "string"},
                                "ecosystem": {"type": "string"},
                            },
                            "required": ["name"],
                        },
                    },
                    "package_json": {
                        "type": "string",
                        "description": "可选：原始 package.json 文本，自动解析 dependencies / devDependencies",
                    },
                    "js_text": {
                        "type": "string",
                        "description": "可选：前端 JS 文本，自动提取已知前端库版本",
                    },
                },
            },
        },
        {
            "name": "oob_mint",
            "description": (
                "生成一个带外回连（OOB）回调地址，用于盲 SSRF、盲 XXE、无回显注入的客观证明。"
                "把 callback_url 注入目标参数后，用 oob_poll(token) 查询是否收到回连；"
                "同一次会话内完成 mint → 注入 → poll。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "note": {"type": "string", "description": "可选：标注该 token 的用途"},
                },
            },
        },
        {
            "name": "oob_poll",
            "description": "查询 oob_mint 生成 token 是否收到目标回连（盲 SSRF/XXE/无回显注入）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token": {"type": "string"},
                    "wait_seconds": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 10,
                        "default": 0,
                    },
                },
                "required": ["token"],
            },
        },
        {
            "name": "verify_spec",
            "description": (
                "受控执行声明式最小影响验证规约（Baseline 对照组 + Probe 实验组 + 可选写后回读 + 客观机检断言）。"
                "支持在 baseline/probe 中使用 extract（如 {\"token\":\"json:authentication.token\"}）提取变量，"
                "并在后续步骤的 path/query/headers/body 中通过 {{token}} 复用，用于多步因果验证。"
                "baseline/probe/follow_up_read 均支持 files（multipart/form-data，含 content_base64 二进制文件），"
                "也支持 body_base64 或 workspace_path（直接读取 sandbox_exec 在 /workspace 生成的二进制 payload 文件）"
                "配合任意 content_type，可完成二进制反序列化/序列化攻击与“上传 -> 回读”闭环验证。"
                "所有请求均过范围/审批/预算门禁；未通过或仅状态码断言时返回具体反证，且绝不阻断发现落库。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "cwe": {"type": "string"},
                    "category": {"type": "string"},
                    "baseline": {
                        "type": "object",
                        "description": "可选对照组请求 {method, path, port, scheme, query, headers, body, body_base64, workspace_path, content_type, files, session, extract}；port 仅允许入口或已发现 Web 端口",
                    },
                    "probe": {
                        "type": "object",
                        "description": "必填实验请求 {method, path, port, scheme, query, headers, body, body_base64, workspace_path, content_type, files, session, extract}；port 仅允许入口或已发现 Web 端口；files 每项 {field,filename,content|content_base64,content_type}",
                    },
                    "follow_up_read": {
                        "type": "object",
                        "description": "可选写后回读或第2步验真请求（支持 {{var}} 引用前序 extract 变量，同样支持 files）",
                    },
                    "assertions": {
                        "type": "array",
                        "description": "客观机检断言列表，op 支持 status_in / status_diff_from_baseline / json_field_equals / json_field_present / body_equals_baseline / body_diff_from_baseline / body_contains / header_contains / follow_up_changed",
                        "items": {"type": "object"},
                    },
                },
                "required": ["title", "probe", "assertions"],
            },
        },
        {
            "name": "get_state",
            "description": "读取当前任务已记录的端点、发现、会话、端口扫描（port_scan.web_ports）、8 域覆盖账本（coverage_ledger）与链式深挖线索（follow_up_leads）。",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "report_fact",
            "description": (
                "向探索图写回一条结构化 Fact（结论 + 已尝试手段 + 未解疑点 + exchange_ids），"
                "供 Planner 下一轮规划参考。完成或即将结束当前意图前必须调用一次。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string", "description": "一句话核心结论（含目标端点与判断）"},
                    "conclusion": {"type": "string", "description": "详细结论说明"},
                    "attempts": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "已尝试的手段/编码/参数/路径列表",
                    },
                    "open_questions": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "未解疑点或值得 Planner 后续跟进的方向",
                    },
                    "outcome": {
                        "type": "string",
                        "enum": ["confirmed", "refuted", "partial", "blocked"],
                        "default": "partial",
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["observed", "inferred"],
                        "default": "observed",
                    },
                    "exchange_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "支撑该结论的关键 traffic exchange_id 列表",
                    },
                    "blockers": {"type": "string", "description": "卡点说明（WAF/权限/过滤等）"},
                },
                "required": ["summary"],
            },
        },
        {
            "name": "finish",
            "description": "当前意图已完成或已进入收尾，确认证据与 Fact 已交回，结束本次 Worker 会话。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string", "description": "本意图执行总结"},
                    "goal_met": {"type": "boolean", "description": "本意图的 success_criteria 是否已达成"},
                },
                "required": ["summary"],
            },
        },
    ]
    if not shutil.which("docker"):
        tools = [
            item
            for item in tools
            if item.get("name") not in {"sandbox_exec", "sandbox_analyze"}
        ]
    return tools


_PATH_TOKEN = re.compile(r"/[^\s，,、和]+")


def _template_matches_path(template: str, path: str) -> bool:
    tseg = [s for s in template.strip("/").split("/") if s]
    pseg = [s for s in path.strip("/").split("/") if s]
    if len(tseg) != len(pseg):
        return False
    for piece, actual in zip(tseg, pseg):
        if piece.startswith("{") and piece.endswith("}"):
            continue
        if piece != actual:
            return False
    return True


def _task_traffic(task_id: str, tool_id: str | None = "codex") -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    offset = 0
    page_size = 1000
    while True:
        rows, total = list_traffic_page(
            task_id=task_id, limit=page_size, offset=offset
        )
        collected.extend(rows)
        offset += len(rows)
        if not rows or offset >= int(total or 0):
            break
    return [
        row
        for row in collected
        if tool_id is None or row.get("tool_id") == tool_id
    ]


def _codex_traffic(task_id: str) -> list[dict[str, Any]]:
    return _task_traffic(task_id, None)


def _source_snapshot_for_task(task: dict[str, Any]) -> Path | None:
    source_id = str(task.get("source_id") or "")
    if not source_id:
        return None
    source = get_source(source_id)
    organization = get_organization(str(task["organization_id"]))
    if (
        not source
        or not organization
        or source["organization_id"] != task["organization_id"]
    ):
        raise ValueError("任务关联的源码快照不存在或不属于当前授权单位")
    snapshot = Path(source["snapshot_path"]).resolve()
    workspace_root = Path(organization["workspace_path"]).resolve()
    if not snapshot.is_dir() or not snapshot.is_relative_to(workspace_root):
        raise ValueError("源码快照目录缺失或不在授权单位工作区内")
    return snapshot


def _sandbox_unavailable() -> dict[str, Any] | None:
    """任务启动时的沙箱预检结果：不可用时直接给出原因，不创建容器、不写执行台账。"""
    status = sandbox_status()
    if status["image_ready"]:
        return None
    return {
        "blocked": True,
        "sandbox_unavailable": True,
        "reason": (
            f"{status['detail']}任务启动预检已标记沙箱不可用，本次调用未启动容器；"
            "请改用 probe / probe_batch / verify_spec / browser_verify 等非沙箱工具。"
        ),
    }


def _mask_password(password: str) -> str:
    if not password:
        return ""
    return f"{password[0]}{'*' * (len(password) - 1)}"


def _record_guess_credential_finding(
    task: dict[str, Any],
    *,
    username: str,
    password: str,
    login_path: str,
    exchange: dict[str, Any],
    intent_id: str = "",
) -> dict[str, Any]:
    """弱口令猜测登录成功后自动落一条 CWE-521 发现，证据绑定成功登录的 exchange。"""
    evidence = {
        "evidence_kind": "web",
        "method": "POST",
        "url": str(exchange.get("url") or ""),
        "status": int(exchange.get("response_status") or 0),
        "headers": {},
        "verification": (
            f"使用常见弱口令 {username}:{_mask_password(password)} 登录 {login_path} 成功，"
            "目标返回可复用的会话令牌或 Cookie。"
        ),
        "traffic_exchange_id": str(exchange.get("id") or ""),
        "credential": {
            "username": username,
            "password_masked": _mask_password(password),
            "source": "guess",
        },
        "related_cwe": ["CWE-798"],
        "engine": "codex",
    }
    if intent_id:
        evidence["intent_id"] = intent_id
    evidence["worker_id"] = _worker_id()
    saved = upsert_finding(
        task_id=str(task["id"]),
        project_id=str(task["project_id"]),
        organization_id=str(task["organization_id"]),
        title=f"弱口令可直接登录：{username}"[:200],
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="credential",
        cwe="CWE-521",
        cve="",
        asset=str(task["target"]),
        endpoint=login_path,
        evidence=evidence,
        reproduction={
            "steps": [
                {
                    "action": "弱口令登录",
                    "method": "POST",
                    "url": str(exchange.get("url") or ""),
                    "body": {
                        "username": username,
                        "password": _mask_password(password),
                    },
                    "exchange_id": str(exchange.get("id") or ""),
                }
            ]
        },
        impact=(
            "登录接口接受常见/默认弱口令，攻击者可直接获得该账号权限；"
            "若为管理员账号，等同于目标后台失陷。"
        ),
        remediation=(
            "强制口令复杂度与最小长度、禁用默认口令与常见弱口令、启用登录失败锁定与多因素认证，"
            "并排查该账号近期登录记录。"
        ),
        source="Codex Agent",
        fingerprint=canonical_finding_fingerprint(
            str(task["target"]), f"弱口令可直接登录：{username}", login_path
        ),
    )
    exchange_id = str(exchange.get("id") or "")
    if exchange_id:
        bind_finding_traffic(
            saved["id"],
            [{"exchange_id": exchange_id, "role": "verification", "note": "弱口令登录成功响应"}],
        )
    add_event(
        str(task["id"]),
        "tool",
        "弱口令登录成功，已自动落库",
        (
            f"{username} 使用常见口令登录 {login_path} 成功；"
            f"已登记 CWE-521 发现（finding {saved['id']}，exchange {exchange_id}）。"
        ),
        {
            "tool": "login",
            "finding_id": saved["id"],
            "exchange_id": exchange_id,
            "credential_source": "guess",
        },
    )
    return saved


def _sandbox_exec(task: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    command = str(args.get("command") or "").strip()
    if not command:
        return {"blocked": True, "reason": "sandbox command 不能为空"}
    timeout_value = args.get("timeout_seconds", SANDBOX_DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout_value, bool):
        return {"blocked": True, "reason": "timeout_seconds 必须是整数"}
    try:
        timeout_seconds = int(timeout_value)
    except (TypeError, ValueError):
        return {"blocked": True, "reason": "timeout_seconds 必须是整数"}
    if not 1 <= timeout_seconds <= SANDBOX_MAX_TIMEOUT_SECONDS:
        return {
            "blocked": True,
            "reason": f"timeout_seconds 必须在 1-{SANDBOX_MAX_TIMEOUT_SECONDS} 之间",
        }
    unavailable = _sandbox_unavailable()
    if unavailable is not None:
        return unavailable

    tool_id = "sandbox-exec"
    risk_class = "sandbox:exec"
    arguments = {
        "command": command,
        "timeout_seconds": timeout_seconds,
    }
    arguments_text = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
    arguments_hash = hashlib.sha256(arguments_text.encode("utf-8")).hexdigest()
    rejected = find_rejected_scoped_tool_approval(
        task["id"],
        tool_id,
        arguments_hash,
    )
    auto_approve = bool(
        get_settings(include_secret=True).get("auto_approve_session", 1)
    )
    approval_granted = False
    session_grant = None
    if rejected is None:
        if auto_approve:
            approval_granted = True
        else:
            approval_granted = task_has_scoped_tool_approval(
                task["id"],
                tool_id,
                arguments_hash,
            )
            if not approval_granted:
                session_grant = find_approval_grant(
                    task["id"],
                    tool_id,
                    risk_class,
                )
                approval_granted = session_grant is not None

    lab_mode = host_is_loopback_lab(str(task.get("target") or ""))
    decision = evaluate_tool_guard(
        tool_id=tool_id,
        action_level=3,
        target=str(task["target"]),
        arguments_text=arguments_text,
        approval_granted=approval_granted,
        approval_rejected=rejected is not None,
        lab_mode=lab_mode,
    )
    approval_id = rejected["id"] if rejected else None
    reason = decision.reason
    if session_grant and decision.decision == "allow":
        reason += f"；命中本会话审批授权（{session_grant['scope']}）"
    if decision.decision == "ask":
        pending = find_pending_scoped_tool_approval(
            task["id"],
            tool_id,
            arguments_hash,
        )
        if pending:
            approval_id = pending["id"]
        else:
            task_config = task.get("task_config") or {}
            approval = create_approval(
                task_id=task["id"],
                project_id=task["project_id"],
                organization_id=task["organization_id"],
                action="sandbox_exec 执行沙箱命令",
                reason=reason,
                target=str(task["target"]),
                level=3,
                tool_id=tool_id,
                risk_class=risk_class,
                arguments_hash=arguments_hash,
                conversation_root_id=str(
                    task_config.get("conversation_root_id") or task["id"]
                ),
            )
            approval_id = approval["id"]
    record_tool_guard_decision(
        task_id=task["id"],
        worker_id=None,
        tool_id=tool_id,
        action_level=3,
        decision=decision.decision,
        rule=decision.rule,
        reason=reason,
        target=str(task["target"]),
        arguments_hash=arguments_hash,
        approval_id=approval_id,
    )
    if decision.decision != "allow":
        return {
            "blocked": True,
            "approval_required": decision.decision == "ask",
            "approval_id": approval_id or "",
            "rule": decision.rule,
            "reason": reason,
        }

    try:
        source_snapshot = _source_snapshot_for_task(task)
    except ValueError as exc:
        return {"blocked": True, "reason": str(exc)}

    sandbox_network = "none"
    allowed_endpoints: tuple[str, ...] = ()
    intent_id = _intent_id(args)
    allow_egress_default = bool(intent_id) or (
        os.environ.get("AIPENTEST_SANDBOX_INTENT_EGRESS", "") == "1"
    )
    proxy_egress = (
        allow_egress_default
        or os.environ.get("AIPENTEST_SANDBOX_LAB_EGRESS", "") == "1"
        or bool((task.get("task_config") or {}).get("sandbox_lab_egress"))
    ) and (allow_egress_default or lab_mode)
    max_requests = 0
    initial_requests_used = 0
    if proxy_egress:
        if intent_id:
            for intent_row in list_runtime_intents(task["id"], limit=500):
                if str(intent_row["id"]) == intent_id:
                    meta = intent_row.get("metadata") or {}
                    max_requests = max(1, min(int(meta.get("max_requests") or 80), 80))
                    initial_requests_used = max(0, int(meta.get("requests_used") or 0))
                    break
            budget_block = _reserve_worker_requests(0)
            if budget_block is not None:
                return budget_block
        sandbox_network = "lab-egress"
        allowed_endpoints = _authorized_sandbox_endpoints(task)
        add_event(
            task["id"],
            "tool",
            "沙箱受控出网已启用（白名单代理）",
            "沙箱接入内部网络，只能经白名单录制代理访问授权 Scope 内的 host:port；"
            "公网直连被切断，流量自动入库并受意图请求预算与重复 payload 熔断约束。",
            {
                "network": "proxy(allowlist)",
                "allowed_endpoints": list(allowed_endpoints),
                "intent_id": intent_id,
            },
        )
    result = run_sandbox_command(
        task_id=task["id"],
        command=command,
        timeout_seconds=min(
            timeout_seconds,
            max(1, int((task.get("task_config") or {}).get("intent_timeout_remaining") or timeout_seconds)),
        ),
        source_snapshot=source_snapshot,
        network=sandbox_network,
        allowed_endpoints=allowed_endpoints,
        workspace_subdir=_worker_id() or intent_id,
        max_requests=max_requests,
        initial_requests_used=initial_requests_used,
    )
    result["egress_recorded"] = _record_sandbox_egress(task, result)
    if intent_id:
        sandbox_used = int((result.get("egress") or {}).get("allowed") or 0) + int(
            (result.get("egress") or {}).get("failed") or 0
        )
        reserve_intent_requests(intent_id, max(0, sandbox_used))
        result["intent_requests_used"] = sandbox_used
    status_map = {
        "completed": "COMPLETED",
        "failed": "FAILED",
        "timed_out": "FAILED",
        "blocked": "BLOCKED",
    }
    execution = record_tool_execution(
        task_id=task["id"],
        tool_id=tool_id,
        tool_name="受控研究沙箱",
        action_level=3,
        status=status_map.get(str(result.get("status")), "FAILED"),
        exit_code=result.get("exit_code"),
        output_path=str(result.get("output_path") or ""),
        finding_count=0,
        duration_ms=int(result.get("duration_ms") or 0),
        coverage={
            "run_id": result.get("run_id") or "",
            "image": result.get("image") or "",
            "network": result.get("network") or "none",
            "workspace": "/workspace",
            "source_snapshot": result.get("source_snapshot") or "",
            "egress": result.get("egress") or {},
            "egress_recorded": result["egress_recorded"],
            "stdout_truncated": bool(result.get("stdout_truncated")),
            "stderr_truncated": bool(result.get("stderr_truncated")),
            "stdout_total_bytes": int(result.get("stdout_total_bytes") or 0),
            "stderr_total_bytes": int(result.get("stderr_total_bytes") or 0),
        },
        error=str(result.get("error") or ""),
    )
    add_event(
        task["id"],
        "tool",
        (
            "研究沙箱命令完成"
            if result.get("status") == "completed"
            else "研究沙箱命令未成功"
        ),
        (
            f"{result.get('image') or ''} · exit {result.get('exit_code')} · "
            f"{int(result.get('duration_ms') or 0)} ms · "
            f"{'白名单出网代理' if sandbox_network != 'none' else '无网络'}"
            if result.get("status") != "blocked"
            else str(result.get("error") or "研究沙箱不可用")
        ),
        {
            "tool": tool_id,
            "execution_id": execution["id"],
            "run_id": result.get("run_id") or "",
            "status": result.get("status") or "",
            "output_path": result.get("output_path") or "",
            "egress_recorded": result["egress_recorded"],
        },
    )
    response = {
        **result,
        "tool_execution_id": execution["id"],
        "approval_id": approval_id or "",
    }
    if proxy_egress and sandbox_network != "none":
        response["network_hint"] = (
            "容器内访问本地靶场请用 http://host.docker.internal:<端口>/"
            "；该模式仅供可丢弃本地靶场，请勿用于真实目标。"
        )
    return response


def _sandbox_analyze(
    task: dict[str, Any], args: dict[str, Any]
) -> dict[str, Any]:
    exchange_id = str(args.get("exchange_id") or "").strip()
    relative_path = str(args.get("path") or "").strip()
    mode = str(args.get("mode") or "auto").strip().lower()
    if mode not in {"auto", "binary", "zip", "image", "js", "pdf"}:
        return {"blocked": True, "reason": "不支持的离线分析模式"}
    timeout_value = args.get(
        "timeout_seconds", SANDBOX_DEFAULT_TIMEOUT_SECONDS
    )
    if isinstance(timeout_value, bool):
        return {"blocked": True, "reason": "timeout_seconds 必须是整数"}
    try:
        timeout_seconds = int(timeout_value)
    except (TypeError, ValueError):
        return {"blocked": True, "reason": "timeout_seconds 必须是整数"}
    if not 1 <= timeout_seconds <= SANDBOX_MAX_TIMEOUT_SECONDS:
        return {
            "blocked": True,
            "reason": f"timeout_seconds 必须在 1-{SANDBOX_MAX_TIMEOUT_SECONDS} 之间",
        }
    if not exchange_id and not relative_path:
        return {
            "blocked": True,
            "reason": "sandbox_analyze 需要 exchange_id 或 path",
        }
    unavailable = _sandbox_unavailable()
    if unavailable is not None:
        return unavailable
    artifact_bytes: bytes | None = None
    filename = "artifact.bin"
    source_snapshot: Path | None = None
    if exchange_id:
        exchange = get_traffic_exchange(exchange_id)
        if not exchange or str(exchange.get("task_id")) != str(task["id"]):
            return {
                "blocked": True,
                "reason": "exchange_id 不存在或不属于当前任务",
            }
        try:
            artifact_bytes = read_traffic_exchange_body(exchange)
        except (ValueError, OSError) as exc:
            return {"blocked": True, "reason": str(exc)}
        filename = (
            Path(urlsplit(str(exchange.get("url") or "")).path).name
            or f"{exchange_id}.bin"
        )
        relative_path = ""
    elif relative_path.startswith("source/"):
        relative_path = "/source/" + relative_path[len("source/") :]
    if relative_path.startswith("/source/"):
        try:
            source_snapshot = _source_snapshot_for_task(task)
        except ValueError as exc:
            return {"blocked": True, "reason": str(exc)}
    try:
        result = run_artifact_analysis(
            task_id=str(task["id"]),
            artifact_bytes=artifact_bytes,
            relative_path=relative_path,
            filename=filename,
            mode=mode,
            timeout_seconds=timeout_seconds,
            source_snapshot=source_snapshot,
        )
    except ValueError as exc:
        return {"blocked": True, "reason": str(exc)}
    status_map = {
        "completed": "COMPLETED",
        "failed": "FAILED",
        "timed_out": "FAILED",
        "blocked": "BLOCKED",
    }
    analysis = result.get("analysis") if isinstance(result.get("analysis"), dict) else {}
    execution = record_tool_execution(
        task_id=str(task["id"]),
        tool_id="sandbox-analyze",
        tool_name="Docker 离线样本解析",
        action_level=2,
        status=status_map.get(str(result.get("status")), "FAILED"),
        exit_code=result.get("exit_code"),
        output_path=str(result.get("output_path") or ""),
        finding_count=0,
        duration_ms=int(result.get("duration_ms") or 0),
        coverage={
            "run_id": result.get("run_id") or "",
            "image": result.get("image") or "",
            "network": "none",
            "mode": mode,
            "analysis_type": analysis.get("type") or "",
            "size": int(analysis.get("size") or 0),
        },
        error=str(result.get("error") or result.get("analysis_error") or ""),
    )
    add_event(
        str(task["id"]),
        "tool",
        (
            "离线样本解析完成"
            if result.get("status") == "completed"
            else "离线样本解析未成功"
        ),
        (
            f"{analysis.get('type') or 'unknown'} · {int(analysis.get('size') or 0)} bytes · "
            f"{int(result.get('duration_ms') or 0)} ms"
            if result.get("status") == "completed"
            else str(result.get("error") or "分析失败")
        ),
        {
            "tool": "sandbox-analyze",
            "execution_id": execution["id"],
            "run_id": result.get("run_id") or "",
            "status": result.get("status") or "",
        },
    )
    return {
        **result,
        "tool_execution_id": execution["id"],
    }


def _request_budget_exhausted(task: dict[str, Any]) -> dict[str, Any] | None:
    configured = int(
        ((task.get("task_config") or {}).get("budget") or {}).get("max_http_requests") or 0
    )
    if configured <= 0:
        return None
    _rows, total = list_traffic_page(task_id=str(task["id"]), limit=1)
    if int(total or 0) >= configured:
        return {
            "blocked": True,
            "approval_required": False,
            "rule": "request_budget_exhausted",
            "reason": f"任务请求预算已用尽（{total}/{configured}）",
        }
    return None


def _execute_probe_item(
    task: dict[str, Any],
    args: dict[str, Any],
) -> dict[str, Any]:
    budget_block = _request_budget_exhausted(task)
    if budget_block is not None:
        return budget_block
    quarantine = quarantine_policy(task)
    request_timeout = 20.0
    if quarantine.get("quarantined"):
        delay = reserve_quarantine_slot(
            str(task["id"]),
            int(quarantine.get("request_interval_ms") or 1000),
        )
        if delay > 0:
            time.sleep(min(delay, 2.0))
        request_timeout = min(
            20.0, float(quarantine.get("timeout_seconds") or 20.0)
        )
    target, port_block = _probe_target_base(task, args)
    if port_block is not None:
        return port_block
    scopes = task["scope_snapshot"]
    method = str(args.get("method", "GET")).upper()
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
        method = "GET"
    path = str(args.get("path", "/"))
    query_arg = args.get("query")
    params: dict[str, Any] = (
        dict(query_arg) if isinstance(query_arg, dict) else {}
    )
    body_arg = args.get("body")
    raw_body_arg = args.get("raw_body")
    binary_body: bytes | None = None
    body_source_label = ""
    workspace_path_arg = str(args.get("workspace_path") or "").strip()
    body_base64_arg = str(args.get("body_base64") or "").strip()
    if body_base64_arg and workspace_path_arg:
        return {
            "blocked": True,
            "reason": "body_base64 与 workspace_path 不能同时提供",
        }
    if (body_base64_arg or workspace_path_arg) and (
        raw_body_arg is not None or body_arg is not None or args.get("files")
    ):
        return {
            "blocked": True,
            "reason": "body_base64 / workspace_path 不能与 body / raw_body / files 混用",
        }
    if workspace_path_arg:
        try:
            binary_body = read_sandbox_workspace_file(
                str(task["id"]), workspace_path_arg
            )
        except (ValueError, OSError) as exc:
            return {"blocked": True, "reason": str(exc)}
        body_source_label = f"workspace:{workspace_path_arg}"
    elif body_base64_arg:
        try:
            binary_body = base64.b64decode(
                "".join(body_base64_arg.split()), validate=True
            )
        except (ValueError, binascii.Error):
            return {"blocked": True, "reason": "body_base64 不是合法 Base64"}
        if len(binary_body) > MAX_RAW_BODY_BYTES:
            return {
                "blocked": True,
                "reason": f"二进制请求体超过 {MAX_RAW_BODY_BYTES} 字节上限",
            }
        body_source_label = "body_base64"
    if binary_body is not None and method in {"GET", "HEAD", "OPTIONS"}:
        return {
            "blocked": True,
            "reason": f"{method} 请求不能携带二进制请求体",
        }
    if raw_body_arg is None and body_arg is not None:
        if method in {"GET", "HEAD", "OPTIONS"} and isinstance(body_arg, dict):
            for key, value in body_arg.items():
                params.setdefault(str(key), str(value))
            body_arg = None
        elif isinstance(body_arg, (dict, list)):
            raw_body_arg = json.dumps(body_arg, ensure_ascii=False)
        elif body_arg is not None:
            raw_body_arg = str(body_arg)
    content_type = str(args.get("content_type") or "").strip()
    if content_type and (
        len(content_type) > 200
        or any(ord(char) < 32 or ord(char) == 127 for char in content_type)
    ):
        return {"blocked": True, "reason": "content_type 格式无效"}
    extra_headers = args.get("headers")
    headers: dict[str, str] = {}
    if isinstance(extra_headers, dict):
        for key, value in extra_headers.items():
            headers[str(key)] = str(value)
    cookies: dict[str, str] = {}
    session_id = str(args.get("session") or "").strip()
    if session_id:
        session = _resolve_session(task, session_id)
        if not session:
            return {
                "error": f"未知 session={session_id}，请先 login 或使用 get_state 返回的 auth:<id>"
            }
        headers = {**(session.get("headers") or {}), **headers}
        cookies.update(session.get("cookies") or {})
    token = str(args.get("token") or "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.setdefault("User-Agent", DEFAULT_BROWSER_UA)

    spec_content_type = (
        content_type.split(";", 1)[0].strip().lower() or None
    )
    header_content_type = next(
        (value for key, value in headers.items() if key.lower() == "content-type"),
        None,
    )
    probe_kwargs: dict[str, Any] = {
        "method": method,
        "path": path,
        "purpose": "codex tool call",
        "query": params,
    }
    if session_id and not session_id.startswith("auth:"):
        probe_kwargs["session_id"] = session_id
    if binary_body is not None:
        probe_kwargs["body_base64"] = base64.b64encode(binary_body).decode("ascii")
        probe_kwargs["content_type"] = (
            spec_content_type
            or (
                header_content_type.split(";", 1)[0].strip().lower()
                if header_content_type
                else None
            )
            or "application/octet-stream"
        )
    else:
        normalized_spec_ct = (
            header_content_type.split(";", 1)[0].strip().lower()
            if not content_type and header_content_type
            else spec_content_type
        )
        spec_body: Any = None
        if method not in {"GET", "HEAD", "OPTIONS"} and raw_body_arg is not None:
            spec_body = str(raw_body_arg)
        probe_kwargs["body"] = spec_body
        if spec_body is not None and normalized_spec_ct == "application/json":
            try:
                probe_kwargs["body"] = json.loads(str(raw_body_arg))
                probe_kwargs["content_type"] = "application/json"
            except ValueError:
                probe_kwargs["content_type"] = "text/plain"
        elif spec_body is not None and normalized_spec_ct == "application/x-www-form-urlencoded":
            probe_kwargs["body"] = dict(parse_qsl(str(raw_body_arg), keep_blank_values=True))
            probe_kwargs["content_type"] = "application/x-www-form-urlencoded"
        elif spec_body is not None:
            probe_kwargs["content_type"] = normalized_spec_ct or "text/plain"

    try:
        probe = PlannedProbe(**probe_kwargs)
        multipart_files = decode_upload_files(args.get("files"))
    except ValueError as exc:
        return {"blocked": True, "reason": f"请求参数校验失败：{exc}"}
    if multipart_files and method in {"GET", "HEAD", "OPTIONS"}:
        return {
            "blocked": True,
            "reason": "文件上传仅支持 POST/PUT/PATCH 等方法",
        }
    files_arg = args.get("files")
    if not target_is_authorized(f"{target}{path if path.startswith('/') else '/' + path}", scopes):
        return {"error": "越界，拒绝", "blocked": True, "reason": "目标超出授权范围"}
    allowed, guard_result = evaluate_http_probe_guard(
        task,
        probe,
        target_base=target,
        extra_headers=headers,
        extra_files=files_arg if isinstance(files_arg, list) else None,
    )
    if not allowed:
        return guard_result or {"blocked": True, "reason": "门禁拦截"}

    repeat_key = "" if args.get("_skip_repeat_check") else _payload_repeat_key(
        str(task["id"]), target, method, path, probe, files_arg
    )
    repeat_count = _payload_repeat_count(str(task["id"]), repeat_key)
    if repeat_count >= PAYLOAD_REPEAT_LIMIT:
        return {
            "blocked": True,
            "circuit_breaker": "payload_repeat",
            "consecutive_count": repeat_count,
            "reason": _payload_repeat_reason(repeat_count),
        }
    inflight_lock = (
        _repeat_inflight_lock(str(task["id"]), _worker_id(), repeat_key)
        if repeat_key
        else None
    )
    if inflight_lock is not None:
        inflight_lock.acquire()
    try:
        return _execute_probe_http(
            task=task,
            method=method,
            path=path,
            params=params,
            headers=headers,
            cookies=cookies,
            content_type=content_type,
            header_content_type=header_content_type,
            binary_body=binary_body,
            raw_body_arg=raw_body_arg,
            body_arg=body_arg,
            multipart_files=multipart_files,
            session_id=session_id,
            repeat_key=repeat_key,
            request_timeout=request_timeout,
            target=target,
            args=args,
        )
    finally:
        if inflight_lock is not None:
            inflight_lock.release()


def _execute_probe_http(
    *,
    task: dict[str, Any],
    method: str,
    path: str,
    params: dict[str, Any],
    headers: dict[str, str],
    cookies: dict[str, str],
    content_type: str,
    header_content_type: str | None,
    binary_body: bytes | None,
    raw_body_arg: Any,
    body_arg: Any,
    multipart_files: list[Any],
    session_id: str,
    repeat_key: str,
    request_timeout: float,
    target: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    repeat_count = _payload_repeat_count(str(task["id"]), repeat_key)
    if repeat_count >= PAYLOAD_REPEAT_LIMIT:
        return {
            "blocked": True,
            "circuit_breaker": "payload_repeat",
            "consecutive_count": repeat_count,
            "reason": _payload_repeat_reason(repeat_count),
        }
    intent_budget = _reserve_worker_requests(1)
    if intent_budget is not None:
        return intent_budget

    url = f"{target}/{path.lstrip('/')}"
    if multipart_files:
        headers = {
            key: value
            for key, value in headers.items()
            if key.lower() != "content-type"
        }
    elif content_type:
        headers = {
            key: value
            for key, value in headers.items()
            if key.lower() != "content-type"
        }
        headers["Content-Type"] = content_type
    if binary_body is not None:
        effective_content_type = (
            content_type
            or header_content_type
            or "application/octet-stream"
        )
        headers = {
            key: value
            for key, value in headers.items()
            if key.lower() != "content-type"
        }
        headers["Content-Type"] = effective_content_type

    form_data: dict[str, str] = {}
    if multipart_files and isinstance(body_arg, dict):
        form_data.update({str(k): str(v) for k, v in body_arg.items()})

    started = time.monotonic()
    with httpx.Client(timeout=request_timeout, follow_redirects=False) as client:
        request_kwargs: dict[str, Any] = {
            "headers": headers,
            "params": params or None,
            "cookies": cookies or None,
        }
        if multipart_files:
            request_kwargs["data"] = form_data or None
            request_kwargs["files"] = multipart_files
        elif binary_body is not None and method not in {"GET", "HEAD", "OPTIONS"}:
            request_kwargs["content"] = binary_body
        elif raw_body_arg is not None and method not in {"GET", "HEAD", "OPTIONS"}:
            request_kwargs["content"] = str(raw_body_arg).encode("utf-8")
            if not any(key.lower() == "content-type" for key in headers):
                headers["Content-Type"] = (
                    "application/json"
                    if str(raw_body_arg).lstrip().startswith(("{", "["))
                    else "text/plain"
                )
        resp = client.request(method, url, **request_kwargs)
    consecutive_count = _payload_repeat_observe(
        str(task["id"]), repeat_key, resp.status_code, resp.content
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    effective_url = str(resp.request.url)
    sent_headers = dict(resp.request.headers)
    request_headers_meta = {
        str(k): ("<redacted>" if str(k).lower() in {"authorization", "cookie", "x-api-key"} else str(v))
        for k, v in sent_headers.items()
    }
    if multipart_files:
        request_body_text = json.dumps(
            {
                "multipart": True,
                "fields": form_data,
                "files": [
                    {
                        "field": field,
                        "filename": value[0],
                        "content_type": value[2],
                        "size": len(value[1]),
                    }
                    for field, value in multipart_files
                ],
            },
            ensure_ascii=False,
        )
    else:
        request_body_text = resp.request.content
    exchange = record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="codex",
        method=method,
        url=effective_url,
        response_status=resp.status_code,
        response_headers=dict(resp.headers),
        response_body=resp.content,
        response_truncated=False,
        duration_ms=duration_ms,
        content_type=resp.headers.get("content-type", ""),
        request_headers=request_headers_meta,
        request_body=request_body_text or None,
        worker_id=_worker_id() or None,
    )
    resp_cookies = {str(k): str(v) for k, v in resp.cookies.items()}
    response_session = session_id
    if resp_cookies:
        if response_session and response_session in _SESSIONS:
            if task["id"]:
                merged_cookies = merge_agent_session_cookies(
                    str(task["id"]), response_session, resp_cookies
                )
                _SESSIONS[response_session]["cookies"] = dict(
                    merged_cookies if merged_cookies is not None else resp_cookies
                )
            else:
                _SESSIONS[response_session]["cookies"].update(resp_cookies)
        else:
            response_session = _new_session(task, cookies=resp_cookies)
    text = resp.text
    offset = max(0, int(args.get("body_offset") or 0))
    limit = min(max(int(args.get("body_limit") or 4000), 200), 20000)
    return {
        "status": resp.status_code,
        "url": effective_url,
        "exchange_id": exchange["id"],
        "headers": {str(k): str(v) for k, v in resp.headers.items()},
        "body": text[offset : offset + limit],
        "body_total_length": len(text),
        "body_offset": offset,
        "body_truncated": offset + limit < len(text),
        "session": response_session or None,
    }


def _waf_attempt_item(
    name: str,
    result: dict[str, Any],
    detection: Any,
    description: str = "",
    info: dict[str, Any] | None = None,
    *,
    variant_id: str = "",
    original_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    detail = info or {}
    item: dict[str, Any] = {
        "variant": name,
        "variant_id": variant_id or name,
        "status": int(result.get("status") or 0),
        "exchange_id": str(result.get("exchange_id") or ""),
        "waf": detection.to_dict(),
        "reached_origin": bool(
            detail.get("reached_origin", not detection.blocked)
        ),
        "reached_application": bool(
            detail.get("reached_application", not detection.blocked)
        ),
        "protocol_rejected": bool(detail.get("protocol_rejected", False)),
        "block_page_match": bool(detail.get("block_page_match", False)),
        "bypassed": bool(detail.get("bypassed", False)),
        "outcome": str(
            detail.get("outcome")
            or ("waf_blocked" if detection.blocked else "reached_application")
        ),
        "body_preview": str(result.get("body") or "")[:300],
    }
    if description:
        item["description"] = description
    if original_payload is not None:
        item["original_payload"] = original_payload
    return item


def _retry_after_seconds(
    headers: dict[str, Any],
    *,
    default: float = 0.5,
) -> float:
    value = ""
    for key, item in headers.items():
        if str(key).lower() == "retry-after":
            value = str(item).strip()
            break
    seconds = default
    if re.fullmatch(r"\d+(?:\.\d+)?", value):
        seconds = float(value)
    return max(0.0, min(seconds, 5.0))


def _persist_waf_probe(
    task: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    task_id = str(task.get("id") or "")
    if not task_id:
        return
    coverage = dict(task.get("coverage") or {})
    existing = dict(coverage.get("waf") or {})
    current = dict(payload.get("waf") or {})
    if (
        current.get("vendor") == "none"
        and not current.get("blocked")
        and not existing
    ):
        return
    merged = dict(existing)
    if (
        current.get("vendor") not in {"none", "unknown", ""}
        or not existing
    ):
        merged.update(current)
    attempts = list(payload.get("attempts") or [])
    variant_attempts = [
        item for item in attempts
        if item.get("variant") != "base"
    ]
    merged.update(
        {
            "probe_tool": "waf_probe",
            "probe_attempts": len(attempts),
            "probe_variants": len(variant_attempts),
            "probe_variant_ids": [
                str(item.get("variant_id") or "")
                for item in variant_attempts
                if item.get("variant_id")
            ],
            "probe_bypassed": bool(payload.get("bypassed")),
            "probe_successful_variant_id": str(
                (payload.get("successful_variant") or {}).get("variant_id")
                or ""
            ),
            "probe_successful_variant": str(
                (payload.get("successful_variant") or {}).get("name")
                or ""
            ),
            "probe_stopped_reason": str(
                payload.get("stopped_reason") or ""
            ),
            "probe_outcome": str(payload.get("outcome") or ""),
            "probe_last_status": (
                int(attempts[-1].get("status") or 0)
                if attempts
                else 0
            ),
        }
    )
    coverage["waf"] = merged
    task["coverage"] = coverage
    update_task(task_id, coverage=coverage)


def _waf_probe_args(args: dict[str, Any]) -> dict[str, Any]:
    normalized = {
        key: args[key]
        for key in (
            "method",
            "path",
            "query",
            "headers",
            "body",
            "raw_body",
            "content_type",
            "session",
            "token",
            "port",
            "scheme",
        )
        if key in args
    }
    content_type = (
        str(normalized.get("content_type") or "")
        .split(";", 1)[0]
        .strip()
        .lower()
    )
    if (
        content_type == "application/x-www-form-urlencoded"
        and isinstance(normalized.get("body"), dict)
    ):
        normalized["raw_body"] = urlencode(
            normalized["body"],
            doseq=True,
        )
        normalized.pop("body", None)
    normalized["body_limit"] = 8000
    return normalized


def _waf_base_probe(args: dict[str, Any]) -> PlannedProbe:
    method = str(args.get("method", "GET")).upper()
    raw_query = args.get("query")
    query = dict(raw_query) if isinstance(raw_query, dict) else {}
    raw_headers = args.get("headers")
    headers = (
        {str(key): str(value) for key, value in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    content_type = str(args.get("content_type") or "").strip() or None
    raw_body = args.get("raw_body")
    body_arg = args.get("body")
    body: Any = None
    if raw_body is not None and method not in {"GET", "HEAD", "OPTIONS"}:
        spec_ct = (content_type or "").split(";", 1)[0].strip().lower()
        if spec_ct == "application/json":
            body = json.loads(str(raw_body))
        elif spec_ct == "application/x-www-form-urlencoded":
            body = dict(parse_qsl(str(raw_body), keep_blank_values=True))
        else:
            body = str(raw_body)
    elif body_arg is not None:
        if method in {"GET", "HEAD", "OPTIONS"}:
            if isinstance(body_arg, dict):
                for key, value in body_arg.items():
                    query.setdefault(str(key), str(value))
        else:
            body = body_arg
            if content_type is None:
                content_type = (
                    "application/json"
                    if isinstance(body, (dict, list))
                    else "text/plain"
                )
    return PlannedProbe(
        method=method,
        path=str(args.get("path", "/")),
        query=query,
        headers=headers,
        body=body,
        content_type=content_type if body is not None else None,
        purpose="WAF 有界变异基线",
    )


def _waf_variant_args(
    probe: PlannedProbe,
    base_args: dict[str, Any],
) -> dict[str, Any]:
    out: dict[str, Any] = {
        key: base_args[key]
        for key in ("session", "token", "body_limit", "port", "scheme")
        if key in base_args
    }
    out["method"] = probe.method
    out["path"] = probe.path
    if probe.query:
        out["query"] = dict(probe.query)
    if probe.headers:
        out["headers"] = dict(probe.headers)
    if probe.body is not None:
        out["raw_body"] = probe.encoded_body().decode(
            "utf-8",
            errors="replace",
        )
        out["content_type"] = probe.content_type
    return out


def _waf_probe(task: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    honeypot = (task.get("coverage") or {}).get("honeypot") or {}
    if honeypot_is_active(task):
        return {
            "blocked": True,
            "approval_required": False,
            "rule": "honeypot_quarantine",
            "reason": (
                "目标疑似蜜罐，已进入隔离模式，停止 WAF 变异重试；"
                "请先人工复核目标真实性。"
            ),
            "honeypot": honeypot,
        }
    base_args = _waf_probe_args(args)
    base_result = _execute_probe_item(task, base_args)
    if base_result.get("blocked") or base_result.get("error"):
        return base_result
    base_status = int(base_result.get("status") or 0)
    base_detection = detect_waf(
        base_status,
        base_result.get("headers") or {},
        base_result.get("body") or "",
    )
    attempts = [_waf_attempt_item("base", base_result, base_detection)]
    payload: dict[str, Any] = {
        "blocked": base_detection.blocked,
        "waf": base_detection.to_dict(),
        "bypassed": False,
        "reached_application": not base_detection.blocked,
        "attempts": attempts,
        "tool": "waf_probe",
        "outcome": (
            "not_waf_blocked"
            if not base_detection.blocked
            else "waf_blocked"
        ),
    }
    if not base_detection.blocked:
        payload["usage"] = "基线请求未被 WAF 拦截，无需变异。"
        _persist_waf_probe(task, payload)
        return payload
    if base_status in RATE_LIMIT_STATUSES:
        payload["stopped_reason"] = "rate_limited"
        payload["retry_after"] = _retry_after_seconds(
            base_result.get("headers") or {}
        )
        payload["usage"] = (
            "基线请求被限流（429/503），未继续发送变异，避免放大封禁。"
        )
        _persist_waf_probe(task, payload)
        return payload
    try:
        base_probe = _waf_base_probe(base_args)
    except ValueError as exc:
        payload["error"] = f"无法构造变异基线：{exc}"
        _persist_waf_probe(task, payload)
        return payload
    max_variants = min(max(int(args.get("max_variants") or 8), 1), 10)
    variants = build_probe_variants(
        base_probe,
        max_variants=max_variants,
        vendor=base_detection.vendor,
    )
    payload["variant_count"] = len(variants)
    payload["variant_plan"] = {
        "vendor": base_detection.vendor,
        "names": [variant.name for variant in variants],
    }
    rate_limit_hits = 0
    for variant in variants:
        result = _execute_probe_item(
            task,
            _waf_variant_args(variant.probe, base_args),
        )
        if result.get("blocked") or result.get("error"):
            payload["attempts"].append(
                {
                    "variant": variant.name,
                    "variant_id": variant.variant_id,
                    "description": variant.description,
                    "original_payload": variant.original_payload,
                    "blocked": bool(result.get("blocked")),
                    "approval_required": bool(result.get("approval_required")),
                    "reason": str(
                        result.get("reason") or result.get("error") or ""
                    ),
                }
            )
            if (
                result.get("approval_required")
                or result.get("rule") == "request_budget_exhausted"
            ):
                payload["approval_required"] = bool(
                    result.get("approval_required")
                )
                payload["stopped_reason"] = str(result.get("reason") or "")
                break
            continue
        status = int(result.get("status") or 0)
        detection, info = evaluate_waf_attempt(
            base_body=base_result.get("body") or "",
            status=status,
            headers=result.get("headers") or {},
            body=result.get("body") or "",
        )
        payload["attempts"].append(
            _waf_attempt_item(
                variant.name,
                result,
                detection,
                variant.description,
                info,
                variant_id=variant.variant_id,
                original_payload=variant.original_payload,
            )
        )
        if status in RATE_LIMIT_STATUSES:
            rate_limit_hits += 1
            wait = _retry_after_seconds(
                result.get("headers") or {},
                default=0.5 * rate_limit_hits,
            )
            payload["retry_after"] = wait
            if rate_limit_hits >= 2:
                payload["stopped_reason"] = "repeated_rate_limit"
                break
            if wait > 0:
                time.sleep(wait)
            continue
        if info["bypassed"]:
            payload["bypassed"] = True
            payload["reached_application"] = True
            payload["outcome"] = "bypassed"
            payload["successful_variant"] = {
                "name": variant.name,
                "variant_id": variant.variant_id,
                "description": variant.description,
                "original_payload": variant.original_payload,
                "status": int(result.get("status") or 0),
                "exchange_id": str(result.get("exchange_id") or ""),
                "session": result.get("session"),
            }
            break
    if payload["outcome"] == "waf_blocked":
        payload["outcome"] = (
            "bypassed"
            if payload["bypassed"]
            else str(payload.get("stopped_reason") or "not_bypassed")
        )
    payload["usage"] = (
        "bypassed=true 表示该变异请求到达应用层（非 WAF 拦截页，"
        "且不是 400/404/405/415 或基线拦截页复现），"
        "请把 successful_variant.exchange_id 作为后续验证证据；"
        "bypassed=false 时不要臆造绕过结论。"
    )
    _persist_waf_probe(task, payload)
    return payload


def _current_worker_intent(task_id: str) -> dict[str, Any] | None:
    worker_id = _worker_id()
    if not worker_id:
        return None
    intent_id = _intent_id()
    for row in list_runtime_intents(task_id, status="RUNNING", limit=100):
        if str(row.get("source") or "") != "codex-planner":
            continue
        if intent_id and str(row.get("id")) == intent_id:
            return row
        if str(row.get("worker_id") or "") == worker_id:
            return row
    return None


def _exec_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if os.environ.get("AIPENTEST_PLANNER") == "1":
        return {
            "blocked": True,
            "rule": "planner_no_tools",
            "reason": "Planner 仅输出 JSON 决策，禁止调用探测工具",
        }
    task = _task()
    task_id = task["id"]
    settling_block = _settling_block(name, task)
    if settling_block is not None:
        return settling_block
    if name not in {"report_finding", "report_fact", "verify_spec", "finish", "get_state"}:
        intent_row = _current_worker_intent(task_id)
        if intent_row is not None:
            meta = intent_row.get("metadata") or {}
            cap = max(1, min(int(meta.get("max_turns") or 25), 25))
            ok, used, cap = reserve_intent_tool_call(str(intent_row["id"]), cap)
            if not ok:
                return {
                    "blocked": True,
                    "rule": "intent_turn_budget_exhausted",
                    "intent_id": intent_row["id"],
                    "tool_calls_used": used,
                    "max_turns": cap,
                    "reason": (
                        f"当前意图模型动作回合已达硬上限（{used}/{cap} 次工具调用），禁止继续探测。"
                        "请立即用已有 exchange_id 调用 report_finding 上报证据、report_fact 写回结论并用 finish 交卷。"
                    ),
                }
    target = str(task["target"]).rstrip("/")
    scopes = task["scope_snapshot"]
    if name == "sandbox_exec":
        return _sandbox_exec(task, args)
    if name == "sandbox_analyze":
        return _sandbox_analyze(task, args)
    if name == "probe":
        return _execute_probe_item(task, args)
    if name == "probe_race":
        concurrency = min(max(int(args.get("concurrency") or 10), 2), 15)
        budget_block = _request_budget_exhausted(task)
        if budget_block is not None:
            return budget_block
        configured_budget = int(
            ((task.get("task_config") or {}).get("budget") or {}).get(
                "max_http_requests"
            )
            or 0
        )
        if configured_budget > 0:
            _rows, used = list_traffic_page(task_id=str(task["id"]), limit=1)
            if int(used or 0) + concurrency > configured_budget:
                return {
                    "blocked": True,
                    "approval_required": False,
                    "rule": "request_budget_exhausted",
                    "reason": (
                        f"并发竞态需要 {concurrency} 次请求，剩余预算不足"
                        f"（{used}/{configured_budget}）"
                    ),
                }
        barrier = threading.Barrier(concurrency)

        def _fire(index: int) -> dict[str, Any]:
            barrier.wait(timeout=10)
            started = time.monotonic()
            result = _execute_probe_item(task, {**args, "_skip_repeat_check": True})
            return {
                "index": index,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                **result,
            }

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=concurrency
        ) as pool:
            futures = [pool.submit(_fire, index) for index in range(concurrency)]
            results: list[dict[str, Any]] = []
            for future in futures:
                try:
                    results.append(future.result())
                except (
                    httpx.HTTPError,
                    OSError,
                    threading.BrokenBarrierError,
                ) as exc:
                    results.append({"error": str(exc)[:300]})
        completed = [
            result
            for result in results
            if not result.get("blocked") and not result.get("error")
        ]
        status_counts = Counter(
            int(result.get("status") or 0) for result in completed
        )
        body_hashes = Counter(
            hashlib.sha256(
                str(result.get("body") or "").encode("utf-8", "replace")
            ).hexdigest()[:12]
            for result in completed
        )
        success_count = sum(
            1 for result in completed if 200 <= int(result.get("status") or 0) < 300
        )
        return {
            "concurrency": concurrency,
            "executed": len(completed),
            "success_count": success_count,
            "status_counts": {str(key): value for key, value in status_counts.items()},
            "body_hash_counts": dict(body_hashes),
            "multiple_successes": success_count > 1,
            "anomaly": len(status_counts) > 1 or len(body_hashes) > 1,
            "results": [
                {
                    "index": result.get("index"),
                    "status": result.get("status"),
                    "exchange_id": result.get("exchange_id"),
                    "elapsed_ms": result.get("elapsed_ms"),
                    "session": result.get("session"),
                    "body_preview": str(result.get("body") or "")[:200],
                    **(
                        {"error": result["error"]}
                        if result.get("error")
                        else {}
                    ),
                    **(
                        {
                            "blocked": True,
                            "reason": result.get("reason"),
                        }
                        if result.get("blocked")
                        else {}
                    ),
                }
                for result in results
            ],
            "usage": (
                "multiple_successes=true 表示多个并发请求同时返回 2xx（如优惠券被重复核销）；"
                "anomaly=true 表示并发请求出现状态码或正文差异。请结合业务语义判断竞态是否成立，"
                "并把 results[].exchange_id 传给 report_finding。"
            ),
        }
    if name == "oob_mint":
        oracle = get_oob()
        token, callback_url = oracle.mint()
        return {
            "token": token,
            "callback_url": callback_url,
            "listener": oracle.base_url,
            "note": str(args.get("note") or ""),
            "usage": (
                "把 callback_url 注入 url/uri/link/callback/webhook/host 等参数，"
                "目标服务端请求该地址后用 oob_poll(token) 确认回连。"
            ),
        }
    if name == "oob_poll":
        token = str(args.get("token") or "").strip()
        if not token:
            return {"error": "oob_poll 需要 token"}
        wait_seconds = min(max(float(args.get("wait_seconds") or 0), 0.0), 10.0)
        oracle = get_oob()
        hits = oracle.poll(token)
        deadline = time.monotonic() + wait_seconds
        while not hits and time.monotonic() < deadline:
            time.sleep(0.25)
            hits = oracle.poll(token)
        return {
            "token": token,
            "callback_received": bool(hits),
            "hit_count": len(hits),
            "hits": hits,
            "usage": (
                "callback_received=true 表示目标确实回连了 OOB 地址，"
                "可将 token 作为 report_finding(oob_token=...) 的客观证据。"
                if hits
                else "尚未收到回连：确认 callback_url 可被目标访问，或稍后再次 oob_poll。"
            ),
        }
    if name == "waf_probe":
        return _waf_probe(task, args)
    if name == "probe_batch":
        raw_items = args.get("probes")
        if not isinstance(raw_items, list) or not raw_items:
            return {"error": "probe_batch 需要非空 probes 数组"}
        items = [item for item in raw_items[:64] if isinstance(item, dict)]
        results: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(_execute_probe_item, task, item) for item in items]
            for index, future in enumerate(futures):
                item_args = items[index]
                try:
                    result = future.result()
                except httpx.HTTPError as exc:
                    result = {"error": str(exc)[:300]}
                preview_limit = int(item_args.get("body_limit") or 1200)
                preview_limit = min(max(preview_limit, 100), 8000)
                if isinstance(result.get("body"), str):
                    result = {
                        **result,
                        "body": result["body"][:preview_limit],
                        "body_returned": min(
                            len(result["body"]), preview_limit
                        ),
                    }
                results.append(
                    {
                        "index": index,
                        "label": str(item_args.get("label") or ""),
                        "method": item_args.get("method") or "GET",
                        "path": item_args.get("path") or "/",
                        **result,
                    }
                )
        return {
            "count": len(results),
            "executed": sum(1 for r in results if not r.get("blocked") and not r.get("error")),
            "blocked": sum(1 for r in results if r.get("blocked")),
            "results": results,
        }
    if name == "plan_domain_probes":
        coverage = task.get("coverage") or {}
        api_recon = coverage.get("api_recon") or {}
        operations = list(api_recon.get("operations") or [])
        if not operations:
            return {
                "error": "当前任务尚未采集到 OpenAPI/接口操作，无法生成参数化探针；请先探测接口规范或用 probe 手工测试。",
                "operations_available": 0,
            }
        domains = args.get("domains")
        domain_set = (
            {str(d) for d in domains if str(d).strip()}
            if isinstance(domains, list) and domains
            else {
                "auth",
                "access_control",
                "injection",
                "ssrf",
                "file",
                "business_logic",
                "mass_assignment",
            }
        )
        max_probes = min(max(int(args.get("max_probes") or 80), 1), 300)
        profiles = [
            {
                "id": str(p.get("id") or ""),
                "name": str(p.get("name") or ""),
                "role": str(p.get("role") or ""),
            }
            for p in list_auth_profiles(organization_id=task["organization_id"])
            if p.get("id")
        ]
        known_values: dict[str, str] = {}
        for endpoint in api_recon.get("endpoints") or []:
            parts = [seg for seg in str(endpoint).strip("/").split("/") if seg and not seg.startswith("{")]
            if len(parts) >= 2:
                known_values.setdefault(parts[-2].lower(), parts[-1])
        probes = build_domain_probes(
            operations,
            domains=domain_set,
            auth_profiles=profiles,
            known_path_values=known_values,
            max_probes=max_probes,
        )
        rendered = []
        for probe in probes:
            case = materialize_probe_case(str(task["id"]), probe)
            test = case.test
            item: dict[str, Any] = {
                "method": test.method,
                "path": test.path,
                "purpose": probe.purpose,
                "semantic": probe.semantic,
                "validation_kind": probe.validation.kind if probe.validation else "",
                "risk_signals": list(test.risk_signals),
            }
            if test.query:
                item["query"] = dict(test.query)
            if test.body is not None:
                item["body"] = test.body
            if test.headers:
                item["headers"] = dict(test.headers)
            if test.content_type:
                item["content_type"] = test.content_type
            if test.auth_profile_id:
                item["session"] = f"auth:{test.auth_profile_id}"
            if case.control is not None:
                control = case.control
                control_item: dict[str, Any] = {
                    "method": control.method,
                    "path": control.path,
                    "label": "control",
                }
                if control.query:
                    control_item["query"] = dict(control.query)
                if control.body is not None:
                    control_item["body"] = control.body
                if control.headers:
                    control_item["headers"] = dict(control.headers)
                if control.content_type:
                    control_item["content_type"] = control.content_type
                control_auth = (
                    control.auth_profile_id or test.auth_profile_id
                )
                if control_auth:
                    control_item["session"] = f"auth:{control_auth}"
                test_item = {
                    k: v for k, v in item.items()
                    if k not in {"purpose", "semantic", "risk_signals", "validation_kind"}
                }
                test_item["label"] = "test"
                item["test"] = test_item
                item["control"] = control_item
            rendered.append(item)
        focus = str(args.get("focus") or "")
        skill_hint = route_and_prompt(focus, min_confidence=0.25) if focus else {}
        return {
            "operations_available": len(operations),
            "probe_count": len(rendered),
            "domains": sorted(domain_set),
            "probes": rendered,
            "skill_method": skill_hint.get("prompt") or "",
            "usage": (
                "将每个探针的 control 与 test 放入 probe_batch.probes（每批最多 64 个）并发执行，"
                "对比状态码、长度与响应体差异；命中线索后用 report_finding 携带 exchange_id 上报。"
            ),
        }
    if name == "login":
        target, port_block = _probe_target_base(task, args)
        if port_block is not None:
            return port_block
        username = str(args.get("username", "") or "")
        password = str(args.get("password", "") or "")
        totp = str(args.get("totp", "") or "")
        credential_source = str(args.get("credential_source") or "guess").strip().lower()
        if credential_source not in {"guess", "discovered", "operator"}:
            return {
                "blocked": True,
                "reason": "credential_source 只能是 guess / discovered / operator",
            }
        explicit_path = str(args.get("path", "") or "").strip()
        login_headers: dict[str, str] = {}
        extra_headers = args.get("headers")
        if isinstance(extra_headers, dict):
            for key, value in extra_headers.items():
                login_headers[str(key)] = str(value)
        login_headers.setdefault("User-Agent", DEFAULT_BROWSER_UA)
        candidate_paths = (
            (explicit_path,)
            if explicit_path
            else (
                "/api/v1/auth/login",
                "/api/v1/login",
                "/api/auth/login",
                "/api/login",
                "/auth/login",
                "/rest/user/login",
                "/users/v1/login",
                "/login",
                "/signin",
            )
        )
        token = ""
        used_path = ""
        success_exchange: dict[str, Any] | None = None
        cookies: dict[str, str] = {}
        last_status = 0
        last_body = ""
        attempts: list[dict[str, Any]] = []
        body_variants: list[dict[str, str]] = []
        if totp:
            body_variants = [
                {"email": username, "password": password, "totp": totp},
                {"username": username, "password": password, "totp": totp},
            ]
        else:
            body_variants = [
                {"email": username, "password": password},
                {"username": username, "password": password},
            ]
        budget_block = _request_budget_exhausted(task)
        if budget_block is not None:
            return budget_block
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for raw_login_path in candidate_paths:
                login_path = (
                    raw_login_path
                    if raw_login_path.startswith("/")
                    else f"/{raw_login_path}"
                )
                try:
                    raw_probe = PlannedProbe(
                        method="POST",
                        path=login_path,
                        body=body_variants[0],
                        purpose="codex login",
                    )
                except ValueError as exc:
                    return {"blocked": True, "reason": f"登录路径校验失败：{exc}"}
                url = f"{target}{login_path}"
                if not target_is_authorized(url, scopes):
                    continue
                # 登录接口本身含 password 字段，不能因字段名触发 credential_write L3 审批；
                # 但携带其他任何风险信号（注入/XSS/命令/路径穿越等，含 totp）仍必须走 L3 门禁。
                non_cred_signals = set(request_risk_signals(raw_probe)) - {"credential_write"}
                guard_probe = (
                    raw_probe
                    if non_cred_signals
                    else PlannedProbe(
                        method="POST",
                        path=login_path,
                        body={"username": "operator"},
                        purpose="codex login",
                    )
                )
                allowed, block_reason = evaluate_http_probe_guard(
                    task,
                    guard_probe,
                    tool_id="http-probe",
                    target_base=target,
                    extra_headers=login_headers,
                )
                if not allowed:
                    return block_reason
                for body_variant in body_variants:
                    intent_budget = _reserve_worker_requests(1)
                    if intent_budget is not None:
                        return intent_budget
                    try:
                        resp = client.post(url, json=body_variant, headers=login_headers)
                    except httpx.HTTPError as exc:
                        attempts.append({"path": login_path, "error": str(exc)[:200]})
                        continue
                    last_status = resp.status_code
                    last_body = resp.text[:800]
                    exchange = record_traffic_exchange(
                        task_id=task_id,
                        organization_id=task["organization_id"],
                        tool_id="codex",
                        method="POST",
                        url=url,
                        response_status=resp.status_code,
                        response_headers=dict(resp.headers),
                        response_body=resp.content,
                        response_truncated=False,
                        duration_ms=0,
                        content_type=resp.headers.get("content-type", ""),
                        request_headers={"content-type": "application/json"},
                        request_body=json.dumps(body_variant, ensure_ascii=False),
                    )
                    data: Any = {}
                    if resp.headers.get("content-type", "").startswith("application/json"):
                        try:
                            data = resp.json()
                        except ValueError:
                            data = {}
                    token = _extract_token(data)
                    resp_cookies = {str(k): str(v) for k, v in resp.cookies.items()}
                    attempts.append(
                        {
                            "path": login_path,
                            "field": "totp" if totp else ("email" if "email" in body_variant else "username"),
                            "status": resp.status_code,
                            "code": str((data.get("error") or {}).get("code") or "")
                            if isinstance(data, dict) and isinstance(data.get("error"), dict)
                            else "",
                        }
                    )
                    if token or (200 <= resp.status_code < 300 and resp_cookies):
                        used_path = login_path
                        cookies = resp_cookies
                        success_exchange = exchange
                        break
                if token or cookies:
                    break
        if not token and not cookies:
            return {
                "got_token": False,
                "session": None,
                "status": last_status,
                "body": last_body,
                "attempts": attempts[-8:],
                "reason": "所有候选登录路径均未返回令牌或 Cookie",
            }
        session_headers: dict[str, str] = {}
        if token:
            session_headers["Authorization"] = f"Bearer {token}"
            # 同时写 token Cookie：Juice Shop 等应用只认 Cookie 里的 JWT，
            # 仅带 Authorization 会让 /rest/user/whoami 返回 {}、Password Hash 类无法触发。
            cookies.setdefault("token", token)
        session_id = _new_session(task, headers=session_headers, cookies=cookies)
        if credential_source == "guess" and success_exchange is not None:
            _record_guess_credential_finding(
                task,
                username=username,
                password=password,
                login_path=used_path or "/",
                exchange=success_exchange,
                intent_id=_intent_id(args),
            )
        return {
            "got_token": bool(token),
            "session": session_id,
            "auth_kind": "bearer" if token else "cookie",
            "path_used": used_path,
            "status": last_status,
            "body": last_body,
            "attempts": attempts[-8:],
        }
    if name == "report_finding":
        raw_endpoint = str(args.get("endpoint") or "")
        # 先剥离全角/半角括号备注与 HTTP 方法前缀，避免 "/api/Users（Authorization: alg=none）" 匹配失败
        cleaned_endpoint = re.sub(r"[（(][^）)]*[）)]", "", raw_endpoint).strip()
        endpoint = re.sub(
            r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+",
            "",
            cleaned_endpoint,
            flags=re.IGNORECASE,
        ).strip()
        if "://" in endpoint:
            match_path = urlsplit(endpoint).path or "/"
        else:
            token_match = _PATH_TOKEN.search(endpoint)
            match_path = token_match.group(0) if token_match else endpoint
        match_path = match_path.split("?", 1)[0].split("#", 1)[0].rstrip("。.;；")
        # 查询当前任务全部真实流量（含 codex / recon / api-recon / http-probe），不漏掉同任务侦察流量
        traffic_rows = _codex_traffic(task_id)
        traffic_by_id = {str(row.get("id")): row for row in traffic_rows}
        exchange_arg = str(args.get("exchange_id") or "").strip()
        if not exchange_arg and isinstance(args.get("reproduction"), dict):
            steps = (args["reproduction"] or {}).get("steps") or []
            for step in steps if isinstance(steps, list) else []:
                if isinstance(step, dict) and step.get("exchange_id"):
                    exchange_arg = str(step["exchange_id"])
                    break
        matched: dict[str, Any] | None = traffic_by_id.get(exchange_arg)
        method_arg = str(args.get("method") or "").upper()
        raw_method_match = re.match(
            r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+",
            cleaned_endpoint,
            flags=re.IGNORECASE,
        )
        if not method_arg and raw_method_match:
            method_arg = raw_method_match.group(1).upper()
        if matched is None and match_path:
            for row in reversed(traffic_rows):
                if int(row.get("response_status") or 0) <= 0:
                    continue
                path = urlsplit(str(row.get("url") or "")).path or "/"
                if not _template_matches_path(match_path, path):
                    continue
                if method_arg and str(row.get("method") or "").upper() != method_arg:
                    continue
                matched = row
                break
        if matched is None and match_path and method_arg:
            for row in reversed(traffic_rows):
                if int(row.get("response_status") or 0) <= 0:
                    continue
                path = urlsplit(str(row.get("url") or "")).path or "/"
                if _template_matches_path(match_path, path):
                    matched = row
                    break
        matched_status = int(matched.get("response_status") or 0) if matched else 0
        browser_ev = _VERIFIED_BROWSER.get(match_path) or _lookup_evidence(
            task_id, "browser", match_path
        )
        title_lower = str(args.get("title") or "").lower()
        if browser_ev is None and any(k in title_lower for k in ("xss", "dom", "csp", "clickjack", "spa", "跨站", "路由")):
            browser_ev = _VERIFIED_BROWSER.get("__latest__") or _lookup_evidence(
                task_id, "browser", "__latest__"
            )
        non_web_tools = [
            ex
            for ex in list_tool_executions(task_id)
            if ex.get("status") == "COMPLETED"
            and ex.get("tool_id") in {"sandbox-exec", "browser-recon", "browser-verify", "dependency-audit"}
        ]
        is_non_web_finding = (
            not endpoint.startswith("/")
            or any(
                k in title_lower
                for k in ("cve", "dependency", "library", "package", "依赖", "供应链", "组件", "xss", "dom", "spa", "source", "源码", "clickjack")
            )
        )
        oob_token = str(args.get("oob_token") or "").strip()
        oob_hits: list[dict[str, Any]] = []
        if oob_token:
            oob_hits = get_oob().poll(oob_token)
            if not oob_hits:
                return {
                    "rejected": True,
                    "blocked": True,
                    "oob_received": False,
                    "reason": (
                        f"OOB token {oob_token} 尚未收到任何回连；请先用 oob_poll 确认 "
                        "callback_received=true 再上报，或去掉 oob_token 以普通证据保留待复核。"
                    ),
                }
        # No tool evidence, no finding：HTTP 端点必须有真实流量或 browser_verify 证据；非 Web 类发现允许绑定工具执行
        if (
            (matched is None or matched_status <= 0)
            and browser_ev is None
            and not oob_hits
            and not (non_web_tools and is_non_web_finding)
        ):
            return {
                "rejected": True,
                "blocked": True,
                "reason": (
                    "未在当前任务中找到对应端点的真实 HTTP 流量记录或浏览器验证证据，"
                    "禁止提交无实证支撑的发现；请先调用 probe/verify_spec/browser_verify/dependency_audit "
                    "获取真实响应后再携带 exchange_id 上报。"
                ),
            }
        # 响应一致性校验：防“发了 404/410 却硬报漏洞”以及“声称返回 200/201 但真实流量为 4xx/5xx”
        if matched and matched_status > 0:
            evidence_text = str(args.get("evidence") or "")
            if matched_status in {404, 410}:
                return {
                    "rejected": True,
                    "blocked": True,
                    "reason": (
                        f"匹配到的真实流量状态码为 HTTP {matched_status}（端点不存在或已下线），"
                        "不能作为有效漏洞证据落库；请核实真实可访问路径或携带正确的 exchange_id。"
                    ),
                }
            claims_2xx = bool(
                re.search(
                    r"(?:返回|status|http)\s*[:：]?\s*20[01]\b|\b200\s+ok\b|\b201\s+created\b",
                    evidence_text,
                    re.IGNORECASE,
                )
            )
            if claims_2xx and matched_status >= 400:
                return {
                    "rejected": True,
                    "blocked": True,
                    "reason": (
                        f"证据描述声称返回 200/201，但绑定的真实流量状态码为 HTTP {matched_status}，"
                        "证据与真实响应矛盾，已拒收；请核对实际响应或传正确的 exchange_id。"
                    ),
                }
        exchange_id = str(matched.get("id") or "") if (matched and matched_status > 0) else ""
        matched_headers = matched.get("response_headers") if (matched and matched_status > 0) else None
        if oob_hits:
            evidence = {
                "evidence_kind": "oob",
                "method": str(matched.get("method") or args.get("method") or "") if matched else str(args.get("method") or ""),
                "url": str(matched.get("url") or raw_endpoint) if matched else (endpoint or raw_endpoint),
                "status": matched_status,
                "headers": {},
                "callback_token": oob_token,
                "callback_received": True,
                "callback_hits": oob_hits,
                "verification": str(args.get("evidence") or f"目标服务端回连了注入的 OOB 地址（token={oob_token}）"),
                "traffic_exchange_id": exchange_id,
                "engine": "codex",
            }
        elif browser_ev is not None:
            evidence = {
                **browser_ev,
                "verification": str(args.get("evidence") or browser_ev.get("verification") or ""),
                "traffic_exchange_id": exchange_id,
                "engine": "codex",
            }
        elif matched and matched_status > 0:
            evidence = {
                "evidence_kind": "web",
                "method": matched.get("method", ""),
                "url": matched.get("url", raw_endpoint),
                "status": matched_status,
                "headers": dict(matched_headers) if isinstance(matched_headers, dict) else {},
                "verification": str(args.get("evidence", "")),
                "traffic_exchange_id": exchange_id,
                "engine": "codex",
            }
            spec_evidence = _VERIFIED_SPECS.get(exchange_id) or _lookup_evidence(
                task_id, "spec", exchange_id
            )
            if isinstance(spec_evidence, dict):
                for key in (
                    "verification_spec",
                    "assertion_results",
                    "baseline_exchange_id",
                    "follow_up_exchange_id",
                ):
                    if spec_evidence.get(key):
                        evidence[key] = spec_evidence[key]
                if spec_evidence.get("verification") and not evidence["verification"]:
                    evidence["verification"] = str(spec_evidence["verification"])
        else:
            evidence = {
                "evidence_kind": "tool",
                "endpoint": endpoint or raw_endpoint,
                "url": raw_endpoint,
                "verification": str(args.get("evidence", "")),
                "tool_execution_id": str(non_web_tools[-1].get("id") or ""),
                "tool_id": str(non_web_tools[-1].get("tool_id") or ""),
                "engine": "codex",
            }
        reproduction = args.get("reproduction")
        if not isinstance(reproduction, dict):
            reproduction = {}
        severity = str(args.get("severity", "medium")).upper()
        fingerprint = canonical_finding_fingerprint(
            task["target"], str(args.get("title", "")), endpoint
        )
        active_intent_id = _intent_id(args)
        if active_intent_id:
            evidence["intent_id"] = active_intent_id
        evidence["worker_id"] = _worker_id()
        saved = upsert_finding(
            task_id=task_id,
            project_id=task["project_id"],
            organization_id=task["organization_id"],
            title=str(args.get("title", "Codex 发现"))[:200],
            severity=severity,
            status="NEEDS_REVIEW",
            category="codex",
            cwe="",
            cve="",
            asset=task["target"],
            endpoint=endpoint,
            evidence=evidence,
            reproduction=reproduction,
            impact="由 Codex 主 Agent 提出，待复核。",
            remediation="按证据复核并修复。",
            source="Codex Agent",
            fingerprint=fingerprint,
        )
        if exchange_id:
            bindings = [
                {
                    "exchange_id": exchange_id,
                    "role": "verification",
                    "note": "Codex report_finding 证据绑定",
                }
            ]
            if evidence.get("baseline_exchange_id"):
                bindings.append(
                    {
                        "exchange_id": str(evidence["baseline_exchange_id"]),
                        "role": "baseline",
                        "note": "verify_spec 对照组流量",
                    }
                )
            if evidence.get("follow_up_exchange_id"):
                bindings.append(
                    {
                        "exchange_id": str(evidence["follow_up_exchange_id"]),
                        "role": "follow_up",
                        "note": "verify_spec 写后回读流量",
                    }
                )
            bind_finding_traffic(saved["id"], bindings)
        if active_intent_id:
            finding_node_id = f"finding:{saved['id']}"
            upsert_exploration_node(
                task_id,
                node_id=finding_node_id,
                kind="finding",
                title=str(saved.get("title") or ""),
                payload={
                    "finding_id": saved["id"],
                    "severity": saved.get("severity"),
                    "status": saved.get("status"),
                    "endpoint": saved.get("endpoint"),
                    "intent_id": active_intent_id,
                    "worker_id": _worker_id(),
                },
                status=str(saved.get("status") or "needs_review").lower(),
            )
            add_exploration_edge(
                task_id,
                source_id=f"intent:{active_intent_id}",
                target_id=finding_node_id,
                relation="yields",
            )
        return {
            "saved": True,
            "finding_id": saved["id"],
            "has_evidence": bool(exchange_id),
            "matched_exchange": exchange_id,
        }
    if name == "knowledge_query":
        domains = args.get("domains")
        domain_tuple = (
            tuple(str(value) for value in domains)
            if isinstance(domains, list)
            else ()
        )
        lookup_values = (
            str(args.get("product") or ""),
            str(args.get("version") or ""),
            str(args.get("cwe") or ""),
            str(args.get("text") or ""),
        )
        if not any(value.strip() for value in lookup_values):
            return {
                "error": "knowledge_query 至少需要 product、version、cwe、text 之一"
            }
        if args.get("include_live"):
            from ..knowledge_query import query_research_knowledge

            return asyncio.run(
                query_research_knowledge(
                    "vulnerability_research",
                    KnowledgeQuerySpec(
                        product=lookup_values[0],
                        version=lookup_values[1],
                        cwe=lookup_values[2],
                        text=lookup_values[3],
                        limit=max(1, min(int(args.get("limit") or 5), 8)),
                        include_live=True,
                        domains=domain_tuple,
                    ),
                )
            )
        return resolve_stage_knowledge(
            role_id="vulnerability_research",
            stage_id="research",
            product=lookup_values[0],
            version=lookup_values[1],
            cwe=lookup_values[2],
            text=lookup_values[3],
            limit=max(1, min(int(args.get("limit") or 5), 8)),
            queries=(
                KnowledgeQuerySpec(
                    product=lookup_values[0],
                    version=lookup_values[1],
                    cwe=lookup_values[2],
                    text=lookup_values[3],
                    limit=max(1, min(int(args.get("limit") or 5), 8)),
                    domains=domain_tuple,
                ),
            ),
        )
    if name == "poc_lookup":
        from .poc_lookup import poc_lookup

        query = str(args.get("query") or "")
        url = str(args.get("url") or "")
        if not query.strip() and not url.strip():
            return {"error": "poc_lookup 至少需要 query 或 url 之一"}
        return poc_lookup(
            query,
            url=url,
            limit=max(1, min(int(args.get("limit") or 4), 6)),
        )
    if name == "browser_recon":
        from .browser_probe import run_browser_recon

        budget_block = _request_budget_exhausted(task)
        if budget_block is not None:
            return budget_block
        target, port_block = _probe_target_base(task, args)
        if port_block is not None:
            return port_block
        start_path = str(args.get("path") or "/").strip() or "/"
        if not start_path.startswith("/"):
            start_path = f"/{start_path}"
        start_url = f"{target}{start_path}" if start_path != "/" else target
        if not target_is_authorized(start_url, scopes):
            return {"blocked": True, "reason": "浏览器侦察起始路径超出授权范围"}
        browser_headers: dict[str, str] = {}
        session_id = str(args.get("session") or "").strip()
        if session_id:
            session = _resolve_session(task, session_id)
            if not session:
                return {"error": f"未知 session={session_id}"}
            browser_headers.update(session.get("headers") or {})
        max_pages = max(1, min(int(args.get("max_pages") or 3), 5))
        try:
            res = asyncio.run(
                run_browser_recon(
                    start_url,
                    scopes,
                    headers=browser_headers or None,
                    max_pages=max_pages,
                )
            )
            if res.get("status") == "completed":
                record_tool_execution(
                    task_id=task_id,
                    tool_id="browser-recon",
                    tool_name="Playwright Browser Recon",
                    action_level=1,
                    status="COMPLETED",
                    exit_code=0,
                    output_path="",
                    finding_count=len(res.get("findings") or []),
                    duration_ms=0,
                    coverage={"pages_visited": res.get("pages_visited", 0)},
                )
            return res
        except ValueError as exc:
            return {"blocked": True, "reason": str(exc)}
    if name == "browser_verify":
        from .browser_probe import run_browser_verify

        budget_block = _request_budget_exhausted(task)
        if budget_block is not None:
            return budget_block
        target, port_block = _probe_target_base(task, args)
        if port_block is not None:
            return port_block
        verify_path = str(args.get("path") or "/").strip() or "/"
        if not verify_path.startswith("/"):
            verify_path = f"/{verify_path}"
        browser_headers: dict[str, str] = {}
        browser_cookies: dict[str, str] = {}
        session_id = str(args.get("session") or "").strip()
        if session_id:
            session = _resolve_session(task, session_id)
            if not session:
                return {"error": f"未知 session={session_id}"}
            browser_headers.update(session.get("headers") or {})
            browser_cookies.update(session.get("cookies") or {})
        try:
            res = asyncio.run(
                run_browser_verify(
                    target,
                    scopes,
                    path=verify_path,
                    headers=browser_headers or None,
                    cookies=browser_cookies or None,
                    actions=args.get("actions") if isinstance(args.get("actions"), list) else None,
                    expect_dialog=bool(args.get("expect_dialog")),
                    expect_console=str(args.get("expect_console") or ""),
                    expect_dom_selector=str(args.get("expect_dom_selector") or ""),
                    expect_dom_text=str(args.get("expect_dom_text") or ""),
                )
            )
            if res.get("status") == "completed":
                record_tool_execution(
                    task_id=task_id,
                    tool_id="browser-verify",
                    tool_name="Playwright Browser Verify",
                    action_level=2,
                    status="COMPLETED",
                    exit_code=0,
                    output_path="",
                    finding_count=1 if res.get("verified") else 0,
                    duration_ms=0,
                    coverage={
                        "verified": bool(res.get("verified")),
                        "dialog_observed": bool(res.get("dialog_observed")),
                        "csp_violations": len(res.get("csp_violations") or []),
                    },
                )
                if res.get("verified") and isinstance(res.get("evidence"), dict):
                    norm_key = verify_path.split("?", 1)[0].split("#", 1)[0] or "/"
                    _VERIFIED_BROWSER[norm_key] = res["evidence"]
                    _VERIFIED_BROWSER["__latest__"] = res["evidence"]
                    _cache_evidence(task_id, "browser", norm_key, res["evidence"])
                    _cache_evidence(task_id, "browser", "__latest__", res["evidence"])
            return res
        except ValueError as exc:
            return {"blocked": True, "reason": str(exc)}
    if name == "dependency_audit":
        from .js_analysis import extract_js_libraries
        from ..fingerprint_engine import match_product_version
        from ..knowledge_store import list_knowledge_page

        deps: list[dict[str, str]] = []
        raw_deps = args.get("dependencies")
        if isinstance(raw_deps, list):
            for entry in raw_deps[:50]:
                if isinstance(entry, dict) and str(entry.get("name") or "").strip():
                    deps.append(
                        {
                            "name": str(entry["name"]).strip(),
                            "version": str(entry.get("version") or "").strip().lstrip("^~>=< "),
                            "ecosystem": str(entry.get("ecosystem") or "npm").strip(),
                        }
                    )
        pkg_text = str(args.get("package_json") or "").strip()
        if pkg_text:
            try:
                pkg = json.loads(pkg_text)
            except ValueError:
                pkg = {}
            if isinstance(pkg, dict):
                for section in ("dependencies", "devDependencies"):
                    block = pkg.get(section)
                    if isinstance(block, dict):
                        for dep_name, dep_ver in list(block.items())[:50]:
                            deps.append(
                                {
                                    "name": str(dep_name).strip(),
                                    "version": str(dep_ver or "").strip().lstrip("^~>=< "),
                                    "ecosystem": "npm",
                                }
                            )
        js_text = str(args.get("js_text") or "")
        if js_text:
            deps.extend(extract_js_libraries(js_text))

        deduped: list[dict[str, str]] = []
        seen_deps: set[tuple[str, str]] = set()
        for dep in deps:
            key = (dep["name"].lower(), dep["version"])
            if key not in seen_deps:
                seen_deps.add(key)
                deduped.append(dep)

        matches: list[dict[str, Any]] = []
        for dep in deduped[:30]:
            items, _ = list_knowledge_page(
                query=dep["name"],
                kind="vulnerability",
                status="active",
                limit=15,
                offset=0,
            )
            for item in items:
                hit = match_product_version(
                    dep["name"],
                    dep["version"],
                    item,
                    strict_product=True,
                )
                if hit is not None:
                    matches.append(
                        {
                            "dependency": dep["name"],
                            "version": dep["version"],
                            "ecosystem": dep["ecosystem"],
                            "external_id": item.get("external_id") or "",
                            "title": item.get("title") or "",
                            "severity": item.get("severity") or "",
                            "cwe": item.get("cwe") or "",
                            "version_range": item.get("version_range") or "",
                            "version_match": hit.get("version_match") or "",
                        }
                    )
        execution = record_tool_execution(
            task_id=task_id,
            tool_id="dependency-audit",
            tool_name="Dependency Audit (SCA)",
            action_level=1,
            status="COMPLETED",
            exit_code=0,
            output_path="",
            finding_count=len(matches),
            duration_ms=0,
            coverage={"dependencies_analyzed": len(deduped)},
        )
        persisted: list[dict[str, str]] = []
        seen_matches: set[tuple[str, str]] = set()
        for match in matches:
            if match.get("version_match") != "matched":
                continue
            dep_name = str(match.get("dependency") or "")
            external_id = str(match.get("external_id") or "")
            match_key = (dep_name.lower(), external_id)
            if match_key in seen_matches:
                continue
            seen_matches.add(match_key)
            version = str(match.get("version") or "")
            ecosystem = str(match.get("ecosystem") or "npm")
            endpoint = f"dependency/{ecosystem}/{dep_name}@{version}"
            title = (
                f"依赖组件漏洞 — {dep_name} {version} 命中 {external_id}"
                if external_id
                else f"依赖组件漏洞 — {dep_name} {version}"
            )
            evidence = {
                "evidence_kind": "tool",
                "endpoint": endpoint,
                "url": (
                    f"https://osv.dev/vulnerability/{external_id}"
                    if external_id
                    else task["target"]
                ),
                "verification": (
                    f"依赖清单 {dep_name}@{version} 命中知识库 "
                    f"{external_id or match.get('title')}：受影响版本范围 "
                    f"{match.get('version_range') or '未收录'}，匹配方式 "
                    f"{match.get('version_match') or '版本匹配'}。"
                ),
                "tool_execution_id": str(execution["id"]),
                "tool_id": "dependency-audit",
                "dependency": dep_name,
                "version": version,
                "ecosystem": ecosystem,
                "cve": external_id,
                "cwe": str(match.get("cwe") or ""),
                "version_range": str(match.get("version_range") or ""),
                "engine": "codex",
            }
            saved = upsert_finding(
                task_id=task_id,
                project_id=task["project_id"],
                organization_id=task["organization_id"],
                title=title[:200],
                severity=str(match.get("severity") or "medium").upper(),
                status="NEEDS_REVIEW",
                category="dependency",
                cwe=str(match.get("cwe") or ""),
                cve=external_id,
                asset=task["target"],
                endpoint=endpoint,
                evidence=evidence,
                reproduction={
                    "entry_point": f"{dep_name}@{version}",
                    "steps": [
                        {
                            "request": (
                                f"核对依赖 {dep_name}@{version} 与受影响版本范围 "
                                f"{match.get('version_range') or '未收录'}"
                            ),
                            "expected": f"升级 {dep_name} 至受影响范围之外的版本",
                            "proves": f"命中 {external_id or match.get('title')}",
                        }
                    ],
                },
                impact="使用已知存在漏洞的依赖版本，可能被对应 CVE 利用。",
                remediation="升级该依赖到不受影响版本，并复核传递依赖与构建产物。",
                source="Codex Agent",
                fingerprint=canonical_finding_fingerprint(
                    task["target"], title, endpoint
                ),
            )
            persisted.append(
                {
                    "finding_id": str(saved["id"]),
                    "cve": external_id,
                    "dependency": dep_name,
                    "version": version,
                }
            )
        return {
            "dependencies_analyzed": len(deduped),
            "dependencies": deduped[:30],
            "vulnerability_matches": matches[:50],
            "match_count": len(matches),
            "persisted_findings": persisted,
            "persisted_count": len(persisted),
            "hint": (
                f"已自动落库 {len(persisted)} 条依赖漏洞发现（待复核），无需重复调用 "
                "report_finding；可继续补充人工验证证据。"
                if persisted
                else ""
            ),
        }
    if name == "verify_spec":
        from ..verification_spec import VerificationSpec, execute_verification_spec

        budget_block = _request_budget_exhausted(task)
        if budget_block is not None:
            return budget_block
        try:
            spec = VerificationSpec(**args)
        except Exception as exc:
            return {"verified": False, "blocked": True, "reason": f"验证规约校验失败：{exc}"}

        def _guard_spec(
            planned: PlannedProbe,
            hdrs: dict[str, str],
            files: list[dict[str, Any]] | None = None,
            target_base: str = "",
        ) -> tuple[bool, dict[str, Any] | None]:
            parsed_base = urlsplit(target_base)
            port = parsed_base.port or (
                443 if parsed_base.scheme == "https" else 80
            )
            port_block = _web_port_block(task, port)
            if port_block is not None:
                return False, port_block
            worker_id = _worker_id()
            if worker_id and get_worker_settling(task_id, worker_id) is not None:
                allowed_paths = {
                    (intent_row.get("paths") or [""])[0]
                    for intent_row in list_runtime_intents(task_id, limit=500)
                    if str(intent_row.get("worker_id") or "") == worker_id
                }
                for row in _codex_traffic(task_id):
                    if str(row.get("worker_id") or "") == worker_id:
                        allowed_paths.add(urlsplit(str(row.get("url") or "")).path or "/")
                allowed_paths.discard("")
                target_path = urlsplit(planned.path).path or "/"
                if target_path not in allowed_paths:
                    return False, {
                        "blocked": True,
                        "rule": "settling_verify_scope",
                        "reason": "已进入收尾阶段，verify_spec 仅限复核本意图已有线索端点",
                    }
            intent_budget = _reserve_worker_requests(1)
            if intent_budget is not None:
                return False, intent_budget
            return evaluate_http_probe_guard(
                task,
                planned,
                target_base=target_base or None,
                extra_headers=hdrs,
                extra_files=files,
            )

        def _record_spec(req: Any, resp: Any) -> str:
            upload_files = summarize_upload_files(getattr(req, "files", None))
            if upload_files:
                request_body = json.dumps(
                    {
                        "form": req.body if isinstance(req.body, dict) else {},
                        "files": upload_files,
                    },
                    ensure_ascii=False,
                )
            elif isinstance(req.body, dict):
                request_body = json.dumps(req.body, ensure_ascii=False)
            elif req.body_base64:
                request_body = base64.b64decode(req.body_base64)
            else:
                request_body = str(req.body or "")
            ex = record_traffic_exchange(
                task_id=task_id,
                organization_id=task["organization_id"],
                tool_id="codex",
                method=resp.method,
                url=resp.url,
                request_headers=req.headers,
                request_body=request_body,
                response_status=resp.status,
                response_headers=resp.headers,
                response_body=resp.body_text.encode("utf-8", errors="replace"),
                response_truncated=False,
                duration_ms=0,
                content_type=resp.headers.get("content-type", ""),
                worker_id=_worker_id() or None,
            )
            return str(ex["id"])

        async def _run_spec() -> dict[str, Any]:
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
                return await execute_verification_spec(
                    spec,
                    target=target,
                    scopes=scopes,
                    client=client,
                    session_resolver=lambda sid: _resolve_session(task, sid),
                    workspace_reader=lambda relative: read_sandbox_workspace_file(
                        str(task_id), relative, workspace_subdir=_worker_id()
                    ),
                    guard_fn=_guard_spec,
                    record_fn=_record_spec,
                )

        spec_res = asyncio.run(_run_spec())
        if spec_res.get("verified") and isinstance(spec_res.get("evidence"), dict):
            ev = spec_res["evidence"]
            if spec_res.get("exchange_id"):
                _VERIFIED_SPECS[str(spec_res["exchange_id"])] = ev
                _cache_evidence(
                    task_id, "spec", str(spec_res["exchange_id"]), ev
                )
            if ev.get("follow_up_exchange_id"):
                _VERIFIED_SPECS[str(ev["follow_up_exchange_id"])] = ev
                _cache_evidence(
                    task_id, "spec", str(ev["follow_up_exchange_id"]), ev
                )
        return spec_res
    if name == "report_fact":
        summary = str(args.get("summary") or args.get("conclusion") or "").strip()
        if not summary:
            return {"error": "report_fact 需要非空 summary"}
        outcome = str(args.get("outcome") or "partial").strip().lower()
        if outcome not in {"confirmed", "refuted", "partial", "blocked"}:
            outcome = "partial"
        confidence = str(args.get("confidence") or "observed").strip().lower()
        if confidence not in {"observed", "inferred"}:
            confidence = "observed"
        exchange_ids: list[str] = []
        for raw_id in args.get("exchange_ids") or []:
            ex_id = str(raw_id or "").strip()
            if not ex_id or ex_id in exchange_ids:
                continue
            exchange = get_traffic_exchange(ex_id)
            if exchange and str(exchange.get("task_id")) == str(task_id):
                exchange_ids.append(ex_id)
        attempts = [
            str(item)[:500]
            for item in (args.get("attempts") or [])
            if str(item or "").strip()
        ][:30]
        open_questions = [
            str(item)[:500]
            for item in (args.get("open_questions") or [])
            if str(item or "").strip()
        ][:20]
        blockers = str(args.get("blockers") or "")[:1000]
        active_intent_id = _intent_id(args)
        fact_id = f"fact_{os.urandom(6).hex()}"
        node_id = f"fact:{fact_id}"
        status = "refuted" if outcome == "refuted" else (
            "blocked" if outcome == "blocked" else "confirmed"
        )
        payload = {
            "fact_id": fact_id,
            "intent_id": active_intent_id,
            "worker_id": _worker_id(),
            "summary": summary[:600],
            "conclusion": str(args.get("conclusion") or summary)[:3000],
            "attempts": attempts,
            "open_questions": open_questions,
            "outcome": outcome,
            "confidence": confidence,
            "exchange_ids": exchange_ids[:40],
            "blockers": blockers,
        }
        upsert_exploration_node(
            task_id,
            node_id=node_id,
            kind="fact",
            title=summary[:500],
            payload=payload,
            status=status,
        )
        if active_intent_id:
            add_exploration_edge(
                task_id,
                source_id=f"intent:{active_intent_id}",
                target_id=node_id,
                relation="yields",
            )
        else:
            add_exploration_edge(
                task_id,
                source_id=f"goal:{task_id}",
                target_id=node_id,
                relation="derived_from",
            )
        return {"recorded": True, "fact_id": fact_id, "node_id": node_id}
    if name == "finish":
        summary = str(args.get("summary") or "意图已交卷").strip()[:2000]
        worker_id = _worker_id()
        intent_id = _intent_id()
        if worker_id:
            mark_worker_settling(
                task_id, worker_id, reason="Worker 已调用 finish 交卷"
            )
        if intent_id:
            upsert_exploration_node(
                task_id,
                node_id=f"intent:{intent_id}:handoff",
                kind="checkpoint",
                title=f"Worker 交卷：{summary[:120]}",
                payload={
                    "intent_id": intent_id,
                    "worker_id": worker_id,
                    "summary": summary,
                    "goal_met": bool(args.get("goal_met")),
                },
                status="completed",
            )
        return {
            "finished": True,
            "intent_id": intent_id,
            "message": "已确认交卷，会话即将结束，无需再调用其他工具。",
        }
    if name == "get_state":
        traffic = _codex_traffic(task_id)
        findings = [
            f for f in list_findings(task_id=task_id, limit=200)
            if str(f.get("source") or "") == "Codex Agent"
        ]
        endpoints: list[dict[str, Any]] = []
        seen: set[tuple[str, str, int]] = set()
        for row in reversed(traffic):
            path = urlsplit(str(row.get("url") or "")).path or "/"
            key = (
                str(row.get("method") or ""),
                path,
                int(row.get("response_status") or 0),
            )
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(
                {"method": key[0], "path": key[1], "status": key[2]}
            )
            if len(endpoints) >= 40:
                break
        profile_sessions = _profile_sessions(task)
        from ..target_contract import (
            compute_domain_coverage_ledger,
            derive_follow_up_leads,
        )

        all_executions = list_tool_executions(task_id)
        sandbox_runs = [
            {
                "id": execution["id"],
                "status": execution["status"],
                "exit_code": execution["exit_code"],
                "duration_ms": execution["duration_ms"],
                "output_path": execution["output_path"],
            }
            for execution in all_executions
            if execution["tool_id"] == "sandbox-exec"
        ][-10:]
        target_contract = (task.get("coverage") or {}).get("target_contract") or {}
        coverage_ledger = compute_domain_coverage_ledger(
            contract=target_contract,
            traffic_rows=traffic,
            findings=findings,
            tool_executions=all_executions,
        )
        follow_up_leads = derive_follow_up_leads(
            traffic_rows=traffic,
            findings=findings,
            tool_executions=all_executions,
        )
        port_scan = dict(_port_scan_summary(task))
        if port_scan:
            port_scan["services"] = list(port_scan.get("services") or [])[:50]
            port_scan["web_ports"] = sorted(_task_web_port_schemes(task))
        session_list = [
            {
                "session": session_id,
                "name": session.get("name") or "",
                "role": session.get("role") or "",
                "source": "auth_profile",
            }
            for session_id, session in profile_sessions.items()
        ]
        runtime_sessions = {
            row["session_id"]: row for row in list_agent_sessions(task_id)
        }
        for session_id, session in _SESSIONS.items():
            runtime_sessions.setdefault(
                session_id,
                {
                    "session_id": session_id,
                    "name": session.get("name") or "",
                    "role": session.get("role") or "",
                },
            )
        session_list.extend(
            {
                "session": session_id,
                "name": row.get("name") or "",
                "role": row.get("role") or "",
                "source": "runtime",
            }
            for session_id, row in sorted(runtime_sessions.items())
        )
        return {
            "worker": os.environ.get("AIPENTEST_WORKER", ""),
            "traffic_count": len(traffic),
            "endpoints": endpoints,
            "sessions": session_list,
            "sandbox_runs": sandbox_runs,
            "port_scan": port_scan,
            "waf": (task.get("coverage") or {}).get("waf") or {},
            "honeypot": (task.get("coverage") or {}).get("honeypot") or {},
            "target_contract": target_contract,
            "coverage_ledger": coverage_ledger,
            "follow_up_leads": follow_up_leads,
            "findings": [
                {
                    "title": f.get("title"),
                    "endpoint": f.get("endpoint"),
                    "status": f.get("status"),
                }
                for f in findings
            ],
        }
    return {"error": f"未知工具 {name}"}


def _write(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = request.get("method")
        request_id = request.get("id")
        if method == "initialize":
            _write({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "aipentest-codex-tools", "version": "0.1.0"},
                },
            })
        elif method == "tools/list":
            _write({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": _tool_defs()},
            })
        elif method == "tools/call":
            params = request.get("params") or {}
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                result = _exec_tool(name, args)
                text = json.dumps(result, ensure_ascii=False)
                is_error = False
            except Exception as exc:  # noqa: BLE001
                text = f"工具执行失败：{exc}"
                is_error = True
            _write({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": is_error,
                },
            })
        elif method == "notifications/initialized":
            continue
        elif request_id is not None:
            _write({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"未知方法 {method}"},
            })


if __name__ == "__main__":
    main()
