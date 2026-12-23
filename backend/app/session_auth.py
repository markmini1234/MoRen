from __future__ import annotations

from typing import Any
from urllib.parse import urlencode, urljoin

import httpx

from .scope import target_is_authorized, validate_safe_path


def _login_url(target: str, path: str) -> str:
    validate_safe_path(path)
    base = target.rstrip("/")
    return f"{base}/{path.lstrip('/')}"


def _cookie_header(set_cookies: list[str]) -> str:
    pairs: list[str] = []
    for raw in set_cookies:
        first = str(raw).split(";", 1)[0].strip()
        if first and "=" in first:
            pairs.append(first)
    return "; ".join(pairs)


def _extract_bearer_token(payload: dict[str, Any]) -> str:
    for key in (
        "authorization",
        "auth_token",
        "access_token",
        "token",
        "jwt",
        "id_token",
    ):
        value = payload.get(key)
        if not isinstance(value, str):
            continue
        candidate = value.strip()
        if not candidate:
            continue
        if candidate.lower().startswith("bearer "):
            return candidate
        if len(candidate) >= 8:
            return f"Bearer {candidate}"
    for key in ("authentication", "data", "result", "user"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            token = _extract_bearer_token(nested)
            if token:
                return token
    return ""


async def login_auth_profile(
    *,
    target: str,
    scopes: list[str],
    profile: dict[str, Any],
) -> dict[str, Any]:
    login_path = str(profile.get("login_path") or "").strip()
    base_headers = {
        "User-Agent": "AIPentest-Session/0.1 (authorized login)",
        "Accept": "application/json,text/plain,*/*",
        **(profile.get("secret_headers") or {}),
    }
    if not login_path:
        return {
            "headers": dict(base_headers),
            "logged_in": False,
            "cookie_count": 0,
        }
    url = _login_url(target, login_path)
    if not target_is_authorized(url, scopes):
        raise ValueError(f"登录路径不在授权范围内：{login_path}")
    method = str(profile.get("login_method") or "POST").upper()
    content_type = str(
        profile.get("login_content_type") or "application/json"
    )
    body = profile.get("login_body_json") or {}
    request_headers = {
        **base_headers,
        "Content-Type": content_type,
    }
    content: bytes | None = None
    if content_type == "application/x-www-form-urlencoded":
        content = urlencode(body, doseq=True).encode("utf-8")
    else:
        import json

        content = json.dumps(
            body,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=5.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        response = await client.request(
            method,
            url,
            headers=request_headers,
            content=content,
        )
        set_cookies = list(response.headers.get_list("set-cookie"))
        if 300 <= response.status_code < 400:
            location = str(response.headers.get("location") or "")
            next_url = urljoin(url, location) if location else ""
            if not next_url or not target_is_authorized(next_url, scopes):
                raise RuntimeError(
                    f"认证身份 {profile.get('name') or profile.get('id')} "
                    f"登录跳转不可用：HTTP {response.status_code}"
                )
            follow_headers = dict(request_headers)
            cookie = _cookie_header(set_cookies)
            if cookie:
                follow_headers["cookie"] = cookie
            response = await client.get(next_url, headers=follow_headers)
            set_cookies.extend(response.headers.get_list("set-cookie"))
    if not (200 <= response.status_code < 300):
        raise RuntimeError(
            f"认证身份 {profile.get('name') or profile.get('id')} "
            f"登录失败：HTTP {response.status_code}"
        )
    session_headers = dict(base_headers)
    cookie = _cookie_header(set_cookies)
    if cookie:
        session_headers["cookie"] = cookie
    authorization = response.headers.get("authorization")
    if authorization:
        session_headers["authorization"] = authorization
    if "authorization" not in session_headers:
        content_type_header = response.headers.get("content-type", "")
        if "json" in content_type_header:
            try:
                payload = response.json()
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                bearer = _extract_bearer_token(payload)
                if bearer:
                    session_headers["authorization"] = bearer
                elif login_path and not cookie:
                    status = str(payload.get("status") or "").lower()
                    message = str(payload.get("message") or "").strip()
                    if status == "fail" or message:
                        raise RuntimeError(
                            f"认证身份 "
                            f"{profile.get('name') or profile.get('id')} "
                            f"登录未获得令牌：{message or status or '未知原因'}"
                        )
    if login_path and "authorization" not in session_headers and not cookie:
        raise RuntimeError(
            f"认证身份 {profile.get('name') or profile.get('id')} "
            "登录成功但未返回可用的会话令牌或 Cookie"
        )
    return {
        "headers": session_headers,
        "logged_in": True,
        "cookie_count": len(set_cookies),
    }


def harvest_credentials(
    payload: Any,
) -> list[dict[str, str]]:
    """从暴露的 JSON 中提取 username/password 组合，用于派生测试会话。"""

    pairs: list[dict[str, str]] = []
    stack = [payload]
    while stack and len(pairs) < 20:
        current = stack.pop()
        if isinstance(current, dict):
            lowered = {
                str(key).lower(): value for key, value in current.items()
            }
            username = next(
                (
                    str(lowered[key])
                    for key in ("username", "user", "login", "name", "email")
                    if isinstance(lowered.get(key), str)
                    and str(lowered[key]).strip()
                ),
                "",
            )
            password = next(
                (
                    str(lowered[key])
                    for key in ("password", "passwd", "pwd", "pass")
                    if isinstance(lowered.get(key), str)
                    and str(lowered[key]).strip()
                ),
                "",
            )
            if username and password:
                pairs.append(
                    {"username": username, "password": password}
                )
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current[:20])
    unique: dict[tuple[str, str], dict[str, str]] = {}
    for pair in pairs:
        unique[(pair["username"], pair["password"])] = pair
    return list(unique.values())
