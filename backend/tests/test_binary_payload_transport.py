from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from app.agent import codex_mcp_server as mcp
from app.agent import request_spec, sandbox_exec
from app import traffic_store
from app.verification_spec import SpecRequest, VerificationSpec, execute_verification_spec


def test_http_request_spec_accepts_binary_body_and_arbitrary_content_type() -> None:
    payload = b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap"
    spec = request_spec.HttpRequestSpec(
        method="POST",
        path="/api/deserialize",
        body_base64=base64.b64encode(payload).decode("ascii"),
        content_type="application/x-java-serialized-object",
    )
    assert spec.encoded_body() == payload
    assert spec.content_type == "application/x-java-serialized-object"


def test_http_request_spec_rejects_invalid_binary_combinations() -> None:
    with pytest.raises(ValidationError):
        request_spec.HttpRequestSpec(
            method="POST",
            path="/x",
            body={"a": 1},
            body_base64=base64.b64encode(b"xx").decode("ascii"),
        )
    with pytest.raises(ValidationError):
        request_spec.HttpRequestSpec(
            method="GET",
            path="/x",
            body_base64=base64.b64encode(b"xx").decode("ascii"),
        )
    with pytest.raises(ValidationError):
        request_spec.HttpRequestSpec(
            method="POST",
            path="/x",
            body_base64="not-base64!!",
        )
    with pytest.raises(ValidationError):
        request_spec.HttpRequestSpec(
            method="POST",
            path="/x",
            body_base64=base64.b64encode(b"x" * (2 * 1024 * 1024 + 1)).decode("ascii"),
        )
    with pytest.raises(ValidationError):
        request_spec.HttpRequestSpec(
            method="POST",
            path="/x",
            body_base64=base64.b64encode(b"xx").decode("ascii"),
            content_type="text/plain\r\nX-Injected: 1",
        )


def test_workspace_relative_path_rejects_traversal_and_absolute() -> None:
    for bad in ("../secret", "/etc/passwd", "a/../../b", "", "workspace/../x"):
        with pytest.raises(ValueError):
            sandbox_exec._resolve_workspace_relative(bad)


def test_read_workspace_file_is_scoped_to_task(tmp_path, monkeypatch) -> None:
    test_config = replace(sandbox_exec.config, workspaces_dir=tmp_path)
    monkeypatch.setattr(sandbox_exec, "config", test_config)
    workspace = tmp_path / "task_a" / "sandbox" / "workspace"
    workspace.mkdir(parents=True)
    (workspace / "payload.bin").write_bytes(b"\x00\x01\x02payload")
    secret = tmp_path / "task_a" / "secret.txt"
    secret.write_text("outside-workspace")

    assert sandbox_exec.read_sandbox_workspace_file("task_a", "payload.bin") == b"\x00\x01\x02payload"
    with pytest.raises(ValueError):
        sandbox_exec.read_sandbox_workspace_file("task_a", "../secret.txt")
    with pytest.raises(ValueError):
        sandbox_exec.read_sandbox_workspace_file("task_b", "payload.bin")


def test_verify_spec_accepts_body_base64_and_workspace_path() -> None:
    b64 = base64.b64encode(b"\xac\xed\x00\x05").decode("ascii")
    spec = SpecRequest(
        method="POST",
        path="/api/deserialize",
        body_base64=b64,
        content_type="application/x-java-serialized-object",
    )
    assert spec.body_base64 == b64
    ws_spec = SpecRequest(
        method="POST",
        path="/api/deserialize",
        workspace_path="payload.bin",
        content_type="application/octet-stream",
    )
    assert ws_spec.workspace_path == "payload.bin"
    with pytest.raises(ValidationError):
        SpecRequest(method="POST", path="/x", body_base64=b64, workspace_path="payload.bin")
    with pytest.raises(ValidationError):
        SpecRequest(method="POST", path="/x", workspace_path="../escape.bin")
    with pytest.raises(ValidationError):
        SpecRequest(method="GET", path="/x", body_base64=b64)
    with pytest.raises(ValidationError):
        SpecRequest(
            method="POST",
            path="/x",
            body={"a": 1},
            content_type="application/json\r\nX-Injected: 1",
        )


def test_verify_spec_json_charset_still_sends_json_body() -> None:
    spec = VerificationSpec(
        title="JSON charset 验证",
        probe={
            "method": "POST",
            "path": "/api/login",
            "body": {"username": "demo"},
            "content_type": "application/json; charset=utf-8",
        },
        assertions=[{"op": "status_in", "expected": [200]}],
    )
    client = _FakeClient(captured=[])

    result = asyncio.run(
        execute_verification_spec(
            spec,
            target="https://target.test",
            scopes=["https://target.test"],
            client=client,
        )
    )

    assert result["blocked"] is False
    sent = client.captured[0]
    assert sent["json"] == {"username": "demo"}
    assert "data" not in sent
    assert sent["headers"]["Content-Type"] == "application/json; charset=utf-8"


class _FakeResponse:
    def __init__(self, request: httpx.Request) -> None:
        self.request = request
        self.status_code = 200
        self.headers = {"content-type": "application/json"}
        self.text = '{"ok":true}'


@dataclass
class _FakeClient:
    captured: list[dict[str, Any]]

    async def request(self, method: str, url: str, **kwargs: Any) -> _FakeResponse:
        self.captured.append({"method": method, "url": url, **kwargs})
        return _FakeResponse(httpx.Request(method, url))


def test_execute_verification_spec_sends_binary_workspace_bytes_through_guard() -> None:
    payload = b"\xac\xed\x00\x05sr\x00\x11payload"
    spec = VerificationSpec(
        title="Java 反序列化验证",
        cwe="CWE-502",
        probe={
            "method": "POST",
            "path": "/api/deserialize",
            "workspace_path": "payload.bin",
            "content_type": "application/x-java-serialized-object",
        },
        follow_up_read={"method": "GET", "path": "/api/state"},
        assertions=[{"op": "status_in", "expected": [200]}],
    )
    client = _FakeClient(captured=[])
    guard_calls: list[tuple[Any, dict[str, str]]] = []

    def guard(
        planned: Any,
        headers: dict[str, str],
        files: Any,
        target_base: str,
    ):
        guard_calls.append((planned, headers, target_base))
        return True, None

    result = asyncio.run(
        execute_verification_spec(
            spec,
            target="https://target.test",
            scopes=["https://target.test"],
            client=client,
            workspace_reader=lambda path: payload,
            guard_fn=guard,
            record_fn=lambda req, resp: "ex_1",
        )
    )

    assert guard_calls
    assert guard_calls[0][0].body_base64 == base64.b64encode(payload).decode("ascii")
    assert guard_calls[0][0].content_type == "application/x-java-serialized-object"
    sent = client.captured[0]
    assert sent["method"] == "POST"
    assert sent["content"] == payload
    assert sent["headers"]["Content-Type"] == "application/x-java-serialized-object"
    assert result["blocked"] is False


def test_execute_verification_spec_honors_request_port() -> None:
    spec = VerificationSpec(
        title="端口切换验证",
        probe={"method": "GET", "path": "/api/health", "port": 3000},
        assertions=[{"op": "status_in", "expected": [200]}],
    )
    client = _FakeClient(captured=[])
    guard_bases: list[str] = []

    def guard(planned, headers, files=None, target_base=""):
        guard_bases.append(target_base)
        return True, None

    result = asyncio.run(
        execute_verification_spec(
            spec,
            target="http://10.0.0.5",
            scopes=["10.0.0.5"],
            client=client,
            guard_fn=guard,
        )
    )

    assert result["blocked"] is False
    assert client.captured[0]["url"] == "http://10.0.0.5:3000/api/health"
    assert guard_bases == ["http://10.0.0.5:3000"]


def test_execute_probe_sends_exact_binary_bytes(monkeypatch) -> None:
    monkeypatch.setattr(mcp, "_payload_repeat_count", lambda *a, **k: 0)
    monkeypatch.setattr(mcp, "_payload_repeat_observe", lambda *a, **k: 1)
    payload = b"\x00\x01\xff\xfe binary"
    task = {
        "id": "task_bin",
        "target": "https://target.test",
        "scope_snapshot": ["https://target.test"],
        "organization_id": "org_1",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "target_is_authorized", lambda *args, **kwargs: True)
    monkeypatch.setattr(mcp, "evaluate_http_probe_guard", lambda *args, **kwargs: (True, None))
    monkeypatch.setattr(mcp, "_resolve_session", lambda *args, **kwargs: None)
    captured: dict[str, Any] = {}

    class _Client:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, method: str, url: str, **kwargs: Any):
            captured.update(kwargs, method=method, url=url)
            req = httpx.Request(method, url, headers=kwargs.get("headers"), content=kwargs.get("content"))
            resp = httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"ok": True},
                request=req,
            )
            return resp

    monkeypatch.setattr(mcp.httpx, "Client", _Client)
    recorded: dict[str, Any] = {}

    def fake_record(**kwargs):
        recorded.update(kwargs)
        return {"id": "ex_bin"}

    monkeypatch.setattr(mcp, "record_traffic_exchange", fake_record)

    result = mcp._execute_probe_item(
        task,
        {
            "method": "POST",
            "path": "/api/deserialize",
            "body_base64": base64.b64encode(payload).decode("ascii"),
            "content_type": "application/x-java-serialized-object",
        },
    )

    assert result["status"] == 200
    assert captured["content"] == payload
    assert captured["headers"]["Content-Type"] == "application/x-java-serialized-object"
    assert recorded["request_body"] is not None
    assert recorded["request_headers"]["content-type"] == "application/x-java-serialized-object"


def test_traffic_store_records_binary_request_with_digest_and_base64() -> None:
    payload = b"\xac\xed\x00\x05\x00\x00\x01"
    stored = traffic_store._request_body_text(payload, "application/json")
    assert "<binary body: 7 bytes" in stored
    assert "sha256=" in stored
    assert "body_base64=" in stored
