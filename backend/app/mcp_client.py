from __future__ import annotations

import json
import os
from typing import Any

import httpx

from .netguard import assert_safe_endpoint


MCP_PROTOCOL_VERSION = "2025-03-26"
MAX_MCP_RESPONSE_BYTES = 512 * 1024
MAX_MCP_TEXT_CHARS = 128_000


def resolve_mcp_headers(
    *,
    headers: dict[str, str] | None = None,
    env_headers: dict[str, str] | None = None,
    bearer_token_env: str = "",
) -> dict[str, str]:
    resolved = dict(headers or {})
    for header_name, env_name in (env_headers or {}).items():
        value = os.environ.get(env_name, "").strip()
        if not value:
            raise ValueError(f"缺少 MCP 环境变量：{env_name}")
        resolved[header_name] = value
    if bearer_token_env:
        token = os.environ.get(bearer_token_env, "").strip()
        if not token:
            raise ValueError(f"缺少 MCP Bearer 令牌环境变量：{bearer_token_env}")
        if not any(name.lower() == "authorization" for name in resolved):
            resolved["Authorization"] = f"Bearer {token}"
    return resolved


def _decode_mcp_body(content_type: str, body: bytes) -> dict[str, Any]:
    text = body.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type:
        event_data: list[str] = []
        for line in [*text.splitlines(), ""]:
            if line.startswith("data:"):
                event_data.append(line[5:].strip())
                continue
            if line == "" and event_data:
                candidate = "\n".join(event_data)
                event_data.clear()
                payload = json.loads(candidate)
                if isinstance(payload, dict) and (
                    "result" in payload or "error" in payload
                ):
                    return payload
        raise ValueError("MCP SSE 响应中没有 JSON-RPC 数据")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise TypeError("MCP 响应顶层不是 JSON 对象")
    return payload


async def _post_json(
    client: httpx.AsyncClient,
    endpoint: str,
    payload: dict[str, Any],
    headers: dict[str, str],
) -> tuple[int, httpx.Headers, bytes]:
    async with client.stream(
        "POST",
        endpoint,
        headers=headers,
        json=payload,
    ) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > MAX_MCP_RESPONSE_BYTES:
                raise ValueError(
                    f"MCP 响应超过 {MAX_MCP_RESPONSE_BYTES // 1024} KiB 上限"
                )
            body.extend(chunk)
        return response.status_code, response.headers, bytes(body)


async def _rpc(
    client: httpx.AsyncClient,
    endpoint: str,
    method: str,
    params: dict[str, Any] | None,
    session_id: str | None,
    auth_headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any], str | None]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        **(auth_headers or {}),
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    status_code, response_headers, body = await _post_json(
        client,
        endpoint,
        headers=headers,
        payload={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    if status_code >= 400:
        raise ValueError(f"MCP 服务返回 HTTP {status_code}")
    payload = _decode_mcp_body(response_headers.get("content-type", ""), body)
    if "error" in payload:
        error = payload["error"]
        raise ValueError(f"MCP JSON-RPC 错误：{error}")
    result = payload.get("result")
    if not isinstance(result, dict):
        raise TypeError("MCP JSON-RPC 响应缺少 result")
    return result, response_headers.get("mcp-session-id") or session_id


async def _initialize_session(
    client: httpx.AsyncClient,
    endpoint: str,
    resolved_headers: dict[str, str],
) -> str | None:
    _, session_id = await _rpc(
        client,
        endpoint,
        "initialize",
        {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "AIPentest", "version": "0.1.0"},
        },
        None,
        resolved_headers,
    )
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        **resolved_headers,
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    status_code, _, _ = await _post_json(
        client,
        endpoint,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers,
    )
    if status_code >= 400:
        raise ValueError(f"MCP 服务返回 HTTP {status_code}")
    return session_id


def normalize_mcp_tool_result(result: dict[str, Any]) -> dict[str, Any]:
    content = result.get("content")
    if not isinstance(content, list):
        raise TypeError("MCP tools/call 响应缺少 content 数组")
    text_parts: list[str] = []
    content_types: list[str] = []
    has_text_content = False
    for item in content:
        if not isinstance(item, dict):
            continue
        content_type = str(item.get("type") or "unknown")
        content_types.append(content_type)
        if content_type == "text" and isinstance(item.get("text"), str):
            text_parts.append(item["text"])
            has_text_content = True
        elif content_type == "resource":
            resource = item.get("resource")
            if isinstance(resource, dict):
                uri = str(resource.get("uri") or "未提供 URI")
                mime_type = str(resource.get("mimeType") or "未知类型")
                resource_text = resource.get("text")
                if isinstance(resource_text, str):
                    text_parts.append(f"资源 {uri} ({mime_type})\n{resource_text}")
                    has_text_content = True
                else:
                    text_parts.append(f"资源 {uri} ({mime_type})，二进制内容已省略")
        else:
            mime_type = str(item.get("mimeType") or "未提供 MIME")
            text_parts.append(f"{content_type} 内容已省略（{mime_type}）")
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and not has_text_content:
        text_parts.append(json.dumps(structured, ensure_ascii=False))
    text = "\n\n".join(part for part in text_parts if part)
    truncated = len(text) > MAX_MCP_TEXT_CHARS
    return {
        "is_error": result.get("isError") is True,
        "text": text[:MAX_MCP_TEXT_CHARS],
        "truncated": truncated,
        "content_types": list(dict.fromkeys(content_types)),
    }


async def probe_mcp_server(
    endpoint: str,
    *,
    headers: dict[str, str] | None = None,
    env_headers: dict[str, str] | None = None,
    bearer_token_env: str = "",
) -> list[dict[str, Any]]:
    assert_safe_endpoint(endpoint)
    resolved_headers = resolve_mcp_headers(
        headers=headers,
        env_headers=env_headers,
        bearer_token_env=bearer_token_env,
    )
    timeout = httpx.Timeout(10.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        session_id = await _initialize_session(client, endpoint, resolved_headers)
        discovered: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(20):
            result, _ = await _rpc(
                client,
                endpoint,
                "tools/list",
                {"cursor": cursor} if cursor else {},
                session_id,
                resolved_headers,
            )
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise TypeError("MCP tools/list 响应缺少 tools 数组")
            for tool in tools:
                if isinstance(tool, dict):
                    discovered.append(
                        {
                            "name": str(tool.get("name") or "unnamed"),
                            "description": str(tool.get("description") or "")[:500],
                            "annotations": (
                                tool.get("annotations")
                                if isinstance(tool.get("annotations"), dict)
                                else {}
                            ),
                        }
                    )
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            cursor = next_cursor
        return discovered


async def call_mcp_tool(
    endpoint: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    env_headers: dict[str, str] | None = None,
    bearer_token_env: str = "",
) -> dict[str, Any]:
    if not tool_name.strip():
        raise ValueError("MCP 工具名称不能为空")
    if not isinstance(arguments, dict):
        raise TypeError("MCP 工具参数必须是 JSON 对象")
    assert_safe_endpoint(endpoint)
    resolved_headers = resolve_mcp_headers(
        headers=headers,
        env_headers=env_headers,
        bearer_token_env=bearer_token_env,
    )
    timeout = httpx.Timeout(20.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        session_id = await _initialize_session(client, endpoint, resolved_headers)
        result, _ = await _rpc(
            client,
            endpoint,
            "tools/call",
            {"name": tool_name, "arguments": arguments},
            session_id,
            resolved_headers,
        )
    return normalize_mcp_tool_result(result)
