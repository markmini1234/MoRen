"""OOB (out-of-band) 盲打回连 oracle：补"无回显"类漏洞（盲 SSRF 等）。

本地起一个 HTTP 回连监听（127.0.0.1 随机端口），mint 唯一 token URL 注入目标参数；
目标服务端若真的去请求该 URL，监听会收到 hit → 确认漏洞。对外部目标可换公共回调域名。
"""

from __future__ import annotations

import asyncio
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .http_verifiers import _apply


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        oracle = getattr(self.server, "oracle", None)
        if oracle is not None:
            oracle._record(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: Any) -> None:
        return


class OOBOracle:
    def __init__(self) -> None:
        self._hits: dict[str, list[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port = 0

    def start(self) -> "OOBOracle":
        if self._httpd is not None:
            return self
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        httpd.oracle = self  # type: ignore[attr-defined]
        self._port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self._httpd = httpd
        self._thread = thread
        return self

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}"

    def mint(self) -> tuple[str, str]:
        token = secrets.token_hex(8)
        with self._lock:
            self._hits.setdefault(token, [])
        return token, f"{self.base_url}/oob/{token}"

    def _record(self, path: str) -> None:
        if "/oob/" not in path:
            return
        token = path.split("/oob/", 1)[1].split("?")[0].split("/")[0]
        with self._lock:
            self._hits.setdefault(token, []).append({"path": path, "time": time.time()})

    def poll(self, token: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._hits.get(token, []))

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd = None


_OOB: OOBOracle | None = None


def get_oob() -> OOBOracle:
    global _OOB
    if _OOB is None:
        _OOB = OOBOracle().start()
    return _OOB


_URL_PARAM_MARKERS = ("url", "uri", "link", "redirect", "callback", "webhook", "next", "target", "endpoint", "fetch", "proxy", "host")


def _derive_url_target(match: dict[str, Any]) -> dict[str, Any] | None:
    """优先找 url 类参数的注入点（query 或 JSON body）。"""
    url = str(match.get("url") or "")
    if not url:
        return None
    method = str(match.get("method") or "GET").upper()
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    for key, _ in query:
        if any(m in key.lower() for m in _URL_PARAM_MARKERS):
            return {"location": "query", "param": key, "method": method, "url": url, "body": None}
    raw_body = match.get("request_body")
    if raw_body:
        try:
            import json

            body = json.loads(raw_body)
        except (TypeError, ValueError):
            body = None
        if isinstance(body, dict):
            for key, value in body.items():
                if any(m in str(key).lower() for m in _URL_PARAM_MARKERS):
                    return {"location": "body", "param": key, "method": method, "url": url, "body": body}
    return None


async def verify_oob_ssrf(
    client: Any,
    matches: list[dict[str, Any]],
    *,
    oracle: OOBOracle | None = None,
    wait_seconds: float = 3.0,
) -> dict[str, Any] | None:
    """把回连 URL 注入 url 类参数，若本地监听收到命中 → 盲 SSRF 成立。"""
    oracle = oracle or get_oob()
    for match in matches:
        target = _derive_url_target(match)
        if target is None:
            continue
        token, callback_url = oracle.mint()
        injected_url, body = _apply(target, callback_url)
        try:
            await client.request(target["method"], injected_url, json=body)
        except Exception:  # noqa: BLE001 - 请求异常则视为未命中
            continue
        waited = 0.0
        while waited < wait_seconds:
            await asyncio.sleep(0.25)
            waited += 0.25
            if oracle.poll(token):
                return {
                    "status": "verified",
                    "validator": "oob-ssrf",
                    "cwe": "CWE-918",
                    "reason": f"目标服务端回连了注入的 OOB 地址（{target['param']} 参数），盲 SSRF 成立",
                }
    return None
