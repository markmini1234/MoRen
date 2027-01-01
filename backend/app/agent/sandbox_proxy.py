"""Scope-enforcing egress proxy for the research sandbox.

Runs as a sidecar container on an internal Docker network. The sandbox
container has no external route; this proxy is its only way out and refuses
any host:port outside the authorized target list.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx


MAX_LOG_BODY_BYTES = 64 * 1024
MAX_LOG_ENTRIES = 500
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
SENSITIVE_LOG_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def parse_allowlist(values: list[str]) -> dict[str, set[int]]:
    rules: dict[str, set[int]] = {}
    for value in values:
        host, separator, port_text = value.rpartition(":")
        if not separator or not host or not port_text.isdigit():
            raise ValueError(f"授权目标必须是 host:port：{value}")
        rules.setdefault(host.strip("[]").lower(), set()).add(int(port_text))
    return rules


def host_allowed(
    rules: dict[str, set[int]],
    host: str,
    port: int,
) -> bool:
    return port in rules.get(str(host or "").strip("[]").lower(), set())


def connect_host(host: str, *, rewrite_loopback: bool) -> str:
    normalized = str(host or "").strip("[]").lower()
    if rewrite_loopback and normalized in LOOPBACK_HOSTS:
        return "host.docker.internal"
    return host


def _encode_body(body: bytes) -> str:
    if not body:
        return ""
    return base64.b64encode(body[:MAX_LOG_BODY_BYTES]).decode("ascii")


def _log_headers(headers) -> dict[str, str]:
    logged: dict[str, str] = {}
    for name, value in headers:
        if name.lower() in HOP_BY_HOP:
            continue
        logged[name.lower()] = (
            "<redacted>" if name.lower() in SENSITIVE_LOG_HEADERS else str(value)[:2000]
        )
    return logged


class ScopeProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        rules: dict[str, set[int]],
        log_path: str,
        rewrite_loopback: bool,
    ) -> None:
        super().__init__(server_address, ScopeProxyHandler)
        self.rules = rules
        self.log_path = log_path
        self.rewrite_loopback = rewrite_loopback
        self.log_lock = threading.Lock()
        self.entry_count = 0
        if log_path:
            with open(log_path, "w", encoding="utf-8"):
                pass

    def record(self, entry: dict[str, Any]) -> None:
        if not self.log_path:
            return
        with self.log_lock:
            if self.entry_count >= MAX_LOG_ENTRIES:
                return
            self.entry_count += 1
            entry = {"ts": time.time(), **entry}
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


class ScopeProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AIPentestScopeProxy/1.0"
    server: ScopeProxyServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _request_body(self) -> bytes | None:
        transfer = str(self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer:
            self._send_json(411, {"error": "chunked request bodies are not supported"})
            return None
        length_text = str(self.headers.get("Content-Length") or "0").strip()
        try:
            length = max(0, int(length_text))
        except ValueError:
            self._send_json(400, {"error": "invalid Content-Length"})
            return None
        if length > 20 * 1024 * 1024:
            self._send_json(413, {"error": "request body too large"})
            return None
        return self.rfile.read(length) if length else b""

    def _deny(self, host: str, port: int, reason: str) -> None:
        self.server.record(
            {
                "allowed": False,
                "method": self.command,
                "url": self.path,
                "host": host,
                "port": port,
                "reason": reason,
            }
        )
        self._send_json(
            403,
            {
                "error": "egress denied by scope",
                "host": host,
                "port": port,
                "reason": reason,
            },
        )

    def _proxy_http(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.scheme != "http" or not parsed.hostname:
            self._send_json(400, {"error": "absolute http:// URL required"})
            return
        host = parsed.hostname
        port = parsed.port or 80
        if not host_allowed(self.server.rules, host, port):
            self._deny(host, port, "host:port 不在授权目标内")
            return
        body = self._request_body()
        if body is None:
            return
        upstream_host = connect_host(
            host, rewrite_loopback=self.server.rewrite_loopback
        )
        netloc = (
            f"[{upstream_host}]:{port}"
            if ":" in upstream_host
            else f"{upstream_host}:{port}"
        )
        upstream_url = urlunsplit(
            ("http", netloc, parsed.path or "/", parsed.query, "")
        )
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in HOP_BY_HOP
        }
        headers["Host"] = parsed.netloc
        started = time.monotonic()
        try:
            with httpx.Client(
                trust_env=False,
                follow_redirects=False,
                timeout=30.0,
            ) as client:
                with client.stream(
                    self.command,
                    upstream_url,
                    headers=headers,
                    content=body,
                ) as response:
                    response_body = bytearray()
                    response_truncated = False
                    for chunk in response.iter_bytes():
                        if len(response_body) + len(chunk) > MAX_RESPONSE_BYTES:
                            response_truncated = True
                            break
                        response_body.extend(chunk)
                    response_status = response.status_code
                    response_headers = list(response.headers.items())
        except httpx.HTTPError as exc:
            self.server.record(
                {
                    "allowed": True,
                    "method": self.command,
                    "url": self.path,
                    "status": 0,
                    "error": str(exc)[:300],
                    "duration_ms": int((time.monotonic() - started) * 1000),
                }
            )
            self._send_json(502, {"error": "upstream request failed"})
            return
        self.send_response(response_status)
        for name, value in response_headers:
            if name.lower() not in HOP_BY_HOP:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response_body)
        self.server.record(
            {
                "allowed": True,
                "method": self.command,
                "url": self.path,
                "status": response_status,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "request_headers": _log_headers(self.headers.items()),
                "request_body_base64": _encode_body(body),
                "response_headers": _log_headers(response_headers),
                "response_body_base64": _encode_body(bytes(response_body)),
                "response_truncated": response_truncated
                or len(response_body) > MAX_LOG_BODY_BYTES,
            }
        )

    def _proxy_connect(self) -> None:
        host, _, port_text = self.path.rpartition(":")
        if not host:
            self._send_json(400, {"error": "CONNECT requires host:port"})
            return
        try:
            port = int(port_text or "443")
        except ValueError:
            self._send_json(400, {"error": "invalid CONNECT port"})
            return
        if not host_allowed(self.server.rules, host, port):
            self._deny(host, port, "host:port 不在授权目标内")
            return
        upstream_host = connect_host(
            host, rewrite_loopback=self.server.rewrite_loopback
        )
        try:
            upstream = socket.create_connection(
                (upstream_host, port), timeout=10
            )
        except OSError as exc:
            self.server.record(
                {
                    "allowed": True,
                    "method": "CONNECT",
                    "url": self.path,
                    "status": 0,
                    "error": str(exc)[:300],
                }
            )
            self._send_json(502, {"error": "upstream connect failed"})
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        sockets = [self.connection, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 30)
                if not readable:
                    break
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    target = upstream if source is self.connection else self.connection
                    target.sendall(data)
        finally:
            upstream.close()
            self.server.record(
                {
                    "allowed": True,
                    "method": "CONNECT",
                    "url": self.path,
                    "status": 200,
                    "note": "tls tunnel (bodies not logged)",
                }
            )

    def do_CONNECT(self) -> None:
        self._proxy_connect()

    def do_GET(self) -> None:
        self._proxy_http()

    def do_HEAD(self) -> None:
        self._proxy_http()

    def do_POST(self) -> None:
        self._proxy_http()

    def do_PUT(self) -> None:
        self._proxy_http()

    def do_PATCH(self) -> None:
        self._proxy_http()

    def do_DELETE(self) -> None:
        self._proxy_http()

    def do_OPTIONS(self) -> None:
        self._proxy_http()


def start_proxy_server(
    *,
    listen_host: str,
    listen_port: int,
    allow: list[str],
    log_path: str,
    rewrite_loopback: bool,
) -> ScopeProxyServer:
    return ScopeProxyServer(
        (listen_host, listen_port),
        rules=parse_allowlist(allow),
        log_path=log_path,
        rewrite_loopback=rewrite_loopback,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="0.0.0.0:18080")
    parser.add_argument("--allow", action="append", default=[])
    parser.add_argument("--log", default="/var/log/aipentest-proxy/egress.jsonl")
    parser.add_argument("--rewrite-loopback", action="store_true")
    args = parser.parse_args()
    host, _, port_text = args.listen.rpartition(":")
    server = start_proxy_server(
        listen_host=host or "0.0.0.0",
        listen_port=int(port_text or "18080"),
        allow=args.allow,
        log_path=args.log,
        rewrite_loopback=args.rewrite_loopback
        or os.environ.get("AIPENTEST_PROXY_REWRITE_LOOPBACK") == "1",
    )
    print(server.server_address[1], flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
