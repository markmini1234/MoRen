"""Minimal stdio MCP server exposing AIPentest's controlled tools to Codex.

Codex 只能通过这里的工具向目标发包：scope 校验、破坏性拦截、流量记录都在此强制执行。
Env: AIPENTEST_TASK_ID
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..agent.request_spec import PlannedProbe
from ..agent.request_policy import (
    request_action_level,
    request_is_destructive_read,
)
from ..scope import target_is_authorized
from ..store import (
    create_approval,
    get_auth_profile_secret,
    get_settings,
    get_task,
    list_auth_profiles,
    list_findings,
    upsert_finding,
)
from ..tool_guard import evaluate_tool_guard
from ..traffic_store import list_traffic_page, record_traffic_exchange
from ..finding_dedupe import canonical_finding_fingerprint
import os


def _task() -> dict[str, Any]:
    task_id = os.environ.get("AIPENTEST_TASK_ID", "").strip()
    task = get_task(task_id) if task_id else None
    if not task:
        raise RuntimeError("AIPENTEST_TASK_ID 未指向有效任务")
    return task


# 会话句柄表：login 成功后在网关进程内保存 Authorization/Cookie，probe 用 session=id
# 复用，避免模型手抄超长 JWT 导致字符损坏。进程随单次 Codex 任务存活。
_SESSIONS: dict[str, dict[str, Any]] = {}
_SESSION_SEQ = [0]

DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _new_session(
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> str:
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
    if session_id in _SESSIONS:
        return _SESSIONS[session_id]
    for key, session in _profile_sessions(task).items():
        if session_id == key or session.get("name") == session_id:
            return session
    return None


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


def _tool_defs() -> list[dict[str, Any]]:
    return [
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
                    "content_type": {
                        "type": "string",
                        "description": "配合 raw_body 的 Content-Type，如 application/xml",
                    },
                    "files": {
                        "type": "array",
                        "description": "multipart 文件上传：每项 {field,filename,content,content_type}，用于上传/XXE 等场景",
                        "items": {
                            "type": "object",
                            "properties": {
                                "field": {"type": "string"},
                                "filename": {"type": "string"},
                                "content": {"type": "string"},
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
                },
                "required": ["username", "password"],
            },
        },
        {
            "name": "report_finding",
            "description": "登记一条待复核发现（需说明由哪次请求证明）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {"type": "string"},
                    "endpoint": {"type": "string"},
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
            "name": "get_state",
            "description": "读取当前任务已记录的端点与发现摘要。",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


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


def _codex_traffic(task_id: str) -> list[dict[str, Any]]:
    rows, _ = list_traffic_page(task_id=task_id, limit=500)
    return [row for row in rows if row.get("tool_id") == "codex"]


def _approval_required(
    task: dict[str, Any],
    *,
    tool_id: str,
    action_level: int,
    target: str,
    arguments: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    arguments_hash = hashlib.sha256(
        json.dumps(arguments, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    approval = create_approval(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        action=f"{tool_id} 工具调用",
        reason=reason,
        target=target,
        level=action_level,
        tool_id=tool_id,
        arguments_hash=arguments_hash,
    )
    return {
        "blocked": True,
        "approval_required": True,
        "approval_id": approval["id"],
        "reason": reason,
    }


def _exec_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    task = _task()
    task_id = task["id"]
    target = str(task["target"]).rstrip("/")
    scopes = task["scope_snapshot"]
    if name == "probe":
        method = str(args.get("method", "GET")).upper()
        if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
            method = "GET"
        path = str(args.get("path", "/"))
        probe = PlannedProbe(method=method, path=path, purpose="codex tool call")
        if request_is_destructive_read(probe):
            return {"blocked": True, "reason": "破坏性只读端点被拦截"}
        url = f"{target}/{path.lstrip('/')}"
        if not target_is_authorized(url, scopes):
            return {"error": "越界，拒绝"}
        action_level = request_action_level(probe)
        auto_approve = bool(
            get_settings(include_secret=True).get("auto_approve_session", 1)
        )
        decision = evaluate_tool_guard(
            tool_id="http-probe",
            action_level=action_level,
            target=url,
            arguments_text=json.dumps(args, ensure_ascii=False),
            approval_granted=auto_approve,
        )
        if decision.decision == "deny":
            return {
                "blocked": True,
                "rule": decision.rule,
                "reason": decision.reason,
            }
        if decision.decision == "ask":
            return _approval_required(
                task,
                tool_id="http-probe",
                action_level=action_level,
                target=url,
                arguments={"method": method, "path": path},
                reason=decision.reason or "需要人工审批（当前未开启会话级自动放行）",
            )
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        session_id = str(args.get("session") or "").strip()
        if session_id:
            session = _resolve_session(task, session_id)
            if not session:
                return {
                    "error": f"未知 session={session_id}，请先 login、用 probe 自动建立会话，或使用 get_state 返回的 auth:<id>"
                }
            headers.update(session.get("headers") or {})
            cookies.update(session.get("cookies") or {})
        token = str(args.get("token") or "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        extra_headers = args.get("headers")
        if isinstance(extra_headers, dict):
            for key, value in extra_headers.items():
                headers[str(key)] = str(value)
        headers.setdefault("User-Agent", DEFAULT_BROWSER_UA)

        query = args.get("query")
        params = query if isinstance(query, dict) else None
        raw_body = args.get("raw_body")
        content_type = str(args.get("content_type") or "").strip()
        json_body: Any = None
        content: str | None = None
        if raw_body is not None:
            content = str(raw_body)
            if content_type:
                headers["Content-Type"] = content_type
        else:
            body = args.get("body")
            if isinstance(body, (dict, list)):
                if method in {"GET", "HEAD", "OPTIONS"}:
                    if params is None and isinstance(body, dict):
                        params = body
                else:
                    json_body = body

        files_arg = args.get("files")
        multipart_files: list[tuple[str, tuple[str, bytes, str]]] = []
        form_data: dict[str, str] = {}
        if isinstance(files_arg, list) and files_arg:
            for item in files_arg:
                if not isinstance(item, dict):
                    continue
                field = str(item.get("field") or "file")
                filename = str(item.get("filename") or "upload.bin")
                fcontent = str(item.get("content") or "").encode(
                    "utf-8", "surrogateescape"
                )
                fct = str(item.get("content_type") or "application/octet-stream")
                multipart_files.append((field, (filename, fcontent, fct)))
            if isinstance(json_body, dict):
                for key, value in json_body.items():
                    form_data[str(key)] = str(value)
                json_body = None

        with httpx.Client(timeout=20.0, follow_redirects=False) as client:
            request_kwargs: dict[str, Any] = {
                "headers": headers,
                "params": params,
                "cookies": cookies or None,
            }
            if multipart_files:
                request_kwargs["data"] = form_data or None
                request_kwargs["files"] = multipart_files
            else:
                request_kwargs["json"] = json_body
                request_kwargs["content"] = content
            resp = client.request(method, url, **request_kwargs)
        effective_url = str(resp.request.url)
        request_headers_meta: dict[str, str] = {}
        if "Authorization" in headers:
            request_headers_meta["authorization"] = "<redacted>"
        if cookies:
            request_headers_meta["cookie"] = "<redacted>"
        request_body_text = ""
        if content is not None:
            request_body_text = str(content)
        elif json_body is not None:
            request_body_text = json.dumps(json_body, ensure_ascii=False)
        exchange = record_traffic_exchange(
            task_id=task_id,
            organization_id=task["organization_id"],
            tool_id="codex",
            method=method,
            url=effective_url,
            response_status=resp.status_code,
            response_headers=dict(resp.headers),
            response_body=resp.content,
            response_truncated=False,
            duration_ms=0,
            content_type=resp.headers.get("content-type", ""),
            request_headers=request_headers_meta,
            request_body=request_body_text or None,
        )
        resp_cookies = {str(k): str(v) for k, v in resp.cookies.items()}
        response_session = session_id
        if resp_cookies:
            if response_session and response_session in _SESSIONS:
                _SESSIONS[response_session]["cookies"].update(resp_cookies)
            else:
                response_session = _new_session(cookies=resp_cookies)
        text = resp.text
        offset = max(0, int(args.get("body_offset") or 0))
        limit = int(args.get("body_limit") or 4000)
        limit = min(max(limit, 200), 20000)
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
    if name == "login":
        login_probe = PlannedProbe(
            method="POST",
            path=str(args.get("path") or "/login"),
            purpose="codex login",
        )
        auto_approve = bool(
            get_settings(include_secret=True).get("auto_approve_session", 1)
        )
        login_decision = evaluate_tool_guard(
            tool_id="http-probe",
            action_level=request_action_level(login_probe),
            target=target,
            arguments_text=json.dumps(
                {"username": str(args.get("username") or ""), "path": str(args.get("path") or "")},
                ensure_ascii=False,
            ),
            approval_granted=auto_approve,
        )
        if login_decision.decision == "deny":
            return {
                "blocked": True,
                "rule": login_decision.rule,
                "reason": login_decision.reason,
            }
        if login_decision.decision == "ask":
            return _approval_required(
                task,
                tool_id="http-probe",
                action_level=request_action_level(login_probe),
                target=target,
                arguments={
                    "username": str(args.get("username") or ""),
                    "path": str(args.get("path") or ""),
                },
                reason=login_decision.reason or "登录需要人工审批",
            )
        username = str(args.get("username", "") or "")
        password = str(args.get("password", "") or "")
        totp = str(args.get("totp", "") or "")
        explicit_path = str(args.get("path", "") or "").strip()
        login_headers: dict[str, str] = {}
        extra_headers = args.get("headers")
        if isinstance(extra_headers, dict):
            for key, value in extra_headers.items():
                login_headers[str(key)] = str(value)
        login_headers.setdefault("User-Agent", DEFAULT_BROWSER_UA)
        token = ""
        used_path = ""
        cookies: dict[str, str] = {}
        last_status = 0
        last_body = ""
        attempts: list[dict[str, Any]] = []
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
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for login_path in candidate_paths:
                url = f"{target}{login_path}"
                if not target_is_authorized(url, scopes):
                    continue
                for body_variant in body_variants:
                    try:
                        resp = client.post(url, json=body_variant, headers=login_headers)
                    except httpx.HTTPError as exc:
                        attempts.append({"path": login_path, "error": str(exc)[:200]})
                        continue
                    last_status = resp.status_code
                    last_body = resp.text[:800]
                    record_traffic_exchange(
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
                        request_headers={"authorization": "<redacted>"}
                        if totp
                        else {},
                        request_body=json.dumps(body_variant, ensure_ascii=False),
                    )
                    data: Any = {}
                    if resp.headers.get("content-type", "").startswith(
                        "application/json"
                    ):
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
        session_id = _new_session(headers=session_headers, cookies=cookies)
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
        endpoint = re.sub(
            r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+",
            "",
            raw_endpoint.strip(),
            flags=re.IGNORECASE,
        )
        if "://" in endpoint:
            match_path = urlsplit(endpoint).path or "/"
        else:
            token_match = _PATH_TOKEN.search(endpoint)
            match_path = token_match.group(0) if token_match else endpoint
        match_path = match_path.rstrip("。.;；")
        matched: dict[str, Any] | None = None
        if match_path:
            for row in reversed(_codex_traffic(task_id)):
                path = urlsplit(str(row.get("url") or "")).path or "/"
                if _template_matches_path(match_path, path):
                    matched = row
                    break
        exchange_id = str(matched.get("id") or "") if matched else ""
        evidence = {
            "evidence_kind": "web",
            "method": matched.get("method", "") if matched else "",
            "url": matched.get("url", raw_endpoint) if matched else raw_endpoint,
            "status": int(matched.get("response_status") or 0) if matched else 0,
            "headers": {},
            "verification": str(args.get("evidence", "")),
            "traffic_exchange_id": exchange_id,
            "engine": "codex",
        }
        reproduction = args.get("reproduction")
        if not isinstance(reproduction, dict):
            reproduction = {}
        severity = str(args.get("severity", "medium")).upper()
        fingerprint = canonical_finding_fingerprint(
            task["target"], str(args.get("title", "")), endpoint
        )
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
        return {
            "saved": True,
            "finding_id": saved["id"],
            "has_evidence": bool(exchange_id),
            "matched_exchange": exchange_id,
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
        session_list = [
            {
                "session": session_id,
                "name": session.get("name") or "",
                "role": session.get("role") or "",
                "source": "auth_profile",
            }
            for session_id, session in profile_sessions.items()
        ]
        session_list.extend(
            {"session": session_id, "name": "", "role": "", "source": "runtime"}
            for session_id in sorted(_SESSIONS)
        )
        return {
            "traffic_count": len(traffic),
            "endpoints": endpoints,
            "sessions": session_list,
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
