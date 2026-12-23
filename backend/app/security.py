from __future__ import annotations

import hmac
import os
import secrets
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import config


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
DEFAULT_HOSTS = {"localhost", "127.0.0.1", "::1", "testserver"}
DEV_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}


TOKEN_COOKIE = "aipentest_token"
TOKEN_HEADER = "x-aipentest-token"
PUBLIC_API_PATHS = {"/api/health", "/api/session"}


def token_path() -> Path:
    return config.data_dir / ".api_token"


def get_api_token() -> str:
    """Per-installation API token, persisted in the data dir with 0600 permissions."""
    path = token_path()
    if path.exists():
        value = path.read_text().strip()
        if value:
            return value
    value = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
    path.chmod(0o600)
    return value


def harden_permissions() -> None:
    """Restrict the data dir and SQLite files (API keys / auth headers live there)."""
    config.data_dir.chmod(0o700)
    for suffix in ("", "-wal", "-shm"):
        candidate = config.db_path.with_name(config.db_path.name + suffix)
        if candidate.exists():
            candidate.chmod(0o600)


def _request_token(headers: dict[str, str]) -> str:
    if value := headers.get(TOKEN_HEADER):
        return value
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    cookie = SimpleCookie()
    try:
        cookie.load(headers.get("cookie", ""))
    except CookieError:
        return ""
    morsel = cookie.get(TOKEN_COOKIE)
    return morsel.value if morsel else ""


def _hostname(value: str) -> str:
    # Works for "host:port", "[::1]:8000" and bare hosts.
    return (urlsplit(f"//{value}").hostname or "").lower()


class LocalGuardMiddleware:
    """Reject DNS-rebinding (bad Host) and cross-site writes (bad Origin).

    Extra hosts can be allowed with AIPENTEST_ALLOWED_HOSTS=a.example,b.example.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        extra = {
            item.strip().lower()
            for item in os.environ.get("AIPENTEST_ALLOWED_HOSTS", "").split(",")
            if item.strip()
        }
        self.hosts = DEFAULT_HOSTS | extra

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        host = _hostname(headers.get("host", ""))
        if host not in self.hosts:
            await self._deny(scope, receive, send, "Host 不在允许列表内")
            return
        origin = headers.get("origin")
        if origin and scope["method"] not in SAFE_METHODS:
            origin_host = _hostname(origin.split("://", 1)[-1])
            same_site = origin_host == host and origin_host in self.hosts
            if not (same_site or origin in DEV_ORIGINS):
                await self._deny(scope, receive, send, "跨站写请求已被拒绝")
                return
        path = scope.get("path", "")
        if path.startswith("/api/") and path not in PUBLIC_API_PATHS:
            supplied = _request_token(headers)
            if not supplied or not hmac.compare_digest(supplied, get_api_token()):
                await self._deny(scope, receive, send, "缺少或无效的 API 令牌", 401)
                return
        await self.app(scope, receive, send)

    @staticmethod
    async def _deny(
        scope: Scope, receive: Receive, send: Send, detail: str, status: int = 403
    ) -> None:
        await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)
