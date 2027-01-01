import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.agent.sandbox_proxy import (
    connect_host,
    host_allowed,
    parse_allowlist,
    start_proxy_server,
)


class _UpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"upstream-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


def test_allowlist_parsing_and_loopback_rewrite() -> None:
    rules = parse_allowlist(["127.0.0.1:3000", "[::1]:8443", "Example.COM:443"])

    assert host_allowed(rules, "127.0.0.1", 3000)
    assert host_allowed(rules, "::1", 8443)
    assert host_allowed(rules, "example.com", 443)
    assert not host_allowed(rules, "127.0.0.1", 3001)
    assert connect_host("localhost", rewrite_loopback=True) == "host.docker.internal"
    assert connect_host("example.com", rewrite_loopback=True) == "example.com"

    with pytest.raises(ValueError):
        parse_allowlist(["example.com"])


def test_proxy_enforces_allowlist_and_logs_traffic(tmp_path) -> None:
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    upstream_port = upstream.server_address[1]
    log_path = tmp_path / "egress.jsonl"
    proxy = start_proxy_server(
        listen_host="127.0.0.1",
        listen_port=0,
        allow=[f"127.0.0.1:{upstream_port}"],
        log_path=str(log_path),
        rewrite_loopback=False,
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    proxy_port = proxy.server_address[1]
    try:
        connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        connection.request(
            "GET",
            f"http://127.0.0.1:{upstream_port}/hello",
            headers={"Authorization": "Bearer secret"},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.read() == b"upstream-ok"
        connection.close()

        denied = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        denied.request("GET", "http://127.0.0.1:1/blocked")
        denied_response = denied.getresponse()
        assert denied_response.status == 403
        denied_response.read()
        denied.close()
    finally:
        proxy.shutdown()
        proxy.server_close()
        upstream.shutdown()
        upstream.server_close()

    entries = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    allowed = [entry for entry in entries if entry.get("allowed")]
    denied_entries = [entry for entry in entries if not entry.get("allowed")]
    assert len(allowed) == 1
    assert allowed[0]["status"] == 200
    assert allowed[0]["request_headers"]["authorization"] == "<redacted>"
    assert len(denied_entries) == 1
    assert denied_entries[0]["port"] == 1
