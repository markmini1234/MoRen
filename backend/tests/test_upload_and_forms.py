import asyncio
import base64

import httpx
import pytest

from app import api_recon
from app.agent import codex_mcp_server as mcp
from app.agent import request_spec
from app.target_contract import build_target_contract, domain_contract_slice
from app.upload_forms import extract_js_upload_forms, extract_upload_forms
from app.verification_spec import (
    SpecRequest,
    VerificationSpec,
    execute_verification_spec,
)


def test_decode_upload_files_supports_base64_and_limits(monkeypatch) -> None:
    png = b"\x89PNG\r\n\x1a\n\x00\x00binary"
    decoded = request_spec.decode_upload_files(
        [
            {
                "field": "file",
                "filename": "probe.png",
                "content_base64": base64.b64encode(png).decode(),
                "content_type": "image/png",
            }
        ]
    )
    assert decoded == [("file", ("probe.png", png, "image/png"))]

    with pytest.raises(ValueError, match="Base64"):
        request_spec.decode_upload_files(
            [{"filename": "bad.bin", "content_base64": "@@not-base64@@"}]
        )
    monkeypatch.setattr(request_spec, "MAX_UPLOAD_FILE_BYTES", 4)
    with pytest.raises(ValueError, match="上限"):
        request_spec.decode_upload_files(
            [{"filename": "big.bin", "content": "12345"}]
        )


def test_execute_probe_item_multipart_base64_ignores_conflicting_boundary(
    monkeypatch,
) -> None:
    monkeypatch.setattr(mcp, "_payload_repeat_count", lambda *a, **k: 0)
    monkeypatch.setattr(mcp, "_payload_repeat_observe", lambda *a, **k: 1)
    png = b"\x89PNG\r\n\x1a\n" + b"0" * 20000
    captured: dict[str, object] = {}

    class FakeRequest:
        url = "http://example.test/upload"
        headers = {"content-type": "multipart/form-data; boundary=httpx-boundary"}
        content = b"multipart-body"

    class FakeResponse:
        status_code = 201
        headers = {"content-type": "application/json"}
        content = b'{"ok":true}'
        text = '{"ok":true}'
        cookies: dict[str, str] = {}
        request = FakeRequest()

    class FakeClient:
        def __init__(self, *args, **kwargs):
            captured["client_kwargs"] = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, method, url, **kwargs):
            captured.update({"method": method, "url": url, "kwargs": kwargs})
            return FakeResponse()

    monkeypatch.setattr(mcp.httpx, "Client", FakeClient)
    monkeypatch.setattr(
        mcp, "evaluate_http_probe_guard", lambda *args, **kwargs: (True, None)
    )
    monkeypatch.setattr(
        mcp,
        "record_traffic_exchange",
        lambda **kwargs: {"id": "traffic_upload"},
    )
    task = {
        "id": "task_upload",
        "target": "http://example.test",
        "scope_snapshot": ["http://example.test"],
        "organization_id": "org",
        "task_config": {},
    }

    result = mcp._execute_probe_item(
        task,
        {
            "method": "POST",
            "path": "/upload",
            "headers": {
                "Content-Type": "multipart/form-data; boundary=WRONG"
            },
            "content_type": "multipart/form-data; boundary=WRONG",
            "body": {"UserId": 1},
            "files": [
                {
                    "field": "file",
                    "filename": "probe.png",
                    "content_base64": base64.b64encode(png).decode(),
                    "content_type": "image/png",
                }
            ],
        },
    )

    assert result["status"] == 201
    sent = captured["kwargs"]
    assert sent["files"] == [("file", ("probe.png", png, "image/png"))]
    assert sent["data"] == {"UserId": "1"}
    assert not any(
        key.lower() == "content-type" for key in sent["headers"]
    )
    assert len(png) > 16 * 1024


def test_execute_probe_item_rejects_oversized_upload(monkeypatch) -> None:
    monkeypatch.setattr(request_spec, "MAX_UPLOAD_FILE_BYTES", 8)
    task = {
        "id": "task_upload_limit",
        "target": "http://example.test",
        "scope_snapshot": ["http://example.test"],
        "organization_id": "org",
        "task_config": {},
    }
    result = mcp._execute_probe_item(
        task,
        {
            "method": "POST",
            "path": "/upload",
            "files": [{"filename": "big.bin", "content": "123456789"}],
        },
    )
    assert result["blocked"] is True
    assert "上限" in result["reason"]


def test_probe_batch_and_verify_spec_schemas_support_files() -> None:
    tools = {item["name"]: item for item in mcp._tool_defs()}
    files_schema = tools["probe"]["inputSchema"]["properties"]["files"][
        "items"
    ]["properties"]
    assert "content_base64" in files_schema
    batch_item = tools["probe_batch"]["inputSchema"]["properties"]["probes"][
        "items"
    ]["properties"]
    assert "files" in batch_item
    batch_files = batch_item["files"]["items"]["properties"]
    assert "content_base64" in batch_files
    assert "files" in tools["verify_spec"]["description"]


def test_verify_spec_multipart_upload_and_readback() -> None:
    stored: dict[str, object] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/upload":
            content_type = request.headers.get("content-type", "")
            assert content_type.startswith("multipart/form-data; boundary=")
            body = request.content
            assert b'name="file"; filename="probe.png"' in body
            assert b"\x89PNG\r\n\x1a\n" in body
            assert b'name="UserId"' in body
            stored.update(
                {
                    "filename": "probe.png",
                    "size": 136,
                    "magic": "89504e47",
                    "UserId": "1",
                }
            )
            return httpx.Response(
                200,
                json={
                    "filename": "probe.png",
                    "size": 136,
                    "magic": "89504e47",
                    "UserId": "1",
                },
            )
        if request.url.path == "/api/upload/last":
            return httpx.Response(200, json=stored or {"missing": True})
        return httpx.Response(404)

    async def _run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test.local"
        ) as client:
            seen_files: list[object] = []

            def guard(planned, headers, files=None, target_base=""):
                seen_files.append(files)
                return True, None

            png = b"\x89PNG\r\n\x1a\n" + b"x" * 128
            spec = VerificationSpec(
                title="multipart upload and readback",
                baseline={"method": "GET", "path": "/api/upload/last"},
                probe={
                    "method": "POST",
                    "path": "/api/upload",
                    "body": {"UserId": "1"},
                    "files": [
                        {
                            "field": "file",
                            "filename": "probe.png",
                            "content_base64": base64.b64encode(png).decode(),
                            "content_type": "image/png",
                        }
                    ],
                },
                follow_up_read={"method": "GET", "path": "/api/upload/last"},
                assertions=[
                    {
                        "op": "status_in",
                        "target": "probe",
                        "expected": [200],
                    },
                    {
                        "op": "json_field_equals",
                        "target": "probe",
                        "field": "size",
                        "expected": len(png),
                    },
                    {
                        "op": "follow_up_changed",
                        "target": "follow_up",
                        "field": "size",
                        "expected": len(png),
                    },
                ],
            )
            result = await execute_verification_spec(
                spec,
                target="http://test.local",
                scopes=["http://test.local"],
                client=client,
                guard_fn=guard,
            )
            assert result["verified"] is True
            assert result["rigorous"] is True
            guarded_files = [item for item in seen_files if item]
            assert guarded_files
            assert guarded_files[0][0]["field"] == "file"
            evidence_spec = result["evidence"]["verification_spec"]
            file_evidence = evidence_spec["probe"]["files"][0]
            assert file_evidence["size"] == len(png)
            assert "content_base64" not in file_evidence
            assert "content" not in file_evidence

    asyncio.run(_run())


def test_spec_request_rejects_files_on_get() -> None:
    with pytest.raises(ValueError, match="files"):
        SpecRequest(
            method="GET",
            path="/upload",
            files=[{"field": "file", "filename": "a.txt", "content": "x"}],
        )


def test_extract_upload_forms_from_html_and_js() -> None:
    html = (
        '<form action="/api/profile/image" method="post" '
        'enctype="multipart/form-data">'
        '<input name="UserId" value="1">'
        '<input type="file" name="avatar" accept="image/*" required>'
        "</form>"
    )
    forms = extract_upload_forms(html, page_url="http://example.test/profile")
    assert len(forms) == 1
    form = forms[0]
    assert form["action"] == "/api/profile/image"
    assert form["method"] == "POST"
    assert form["enctype"] == "multipart/form-data"
    assert form["file_fields"][0]["name"] == "avatar"
    assert form["file_fields"][0]["accept"] == "image/*"
    assert form["file_fields"][0]["required"] is True
    assert any(item["name"] == "UserId" for item in form["fields"])

    script = (
        'const fd = new FormData(); fd.append("file", input.files[0]); '
        'fd.append("note", "x"); '
        'fetch("/file-upload", { method: "POST", body: fd });'
    )
    js_forms = extract_js_upload_forms(
        script, page_url="http://example.test/"
    )
    assert js_forms
    assert js_forms[0]["action"] == "/file-upload"
    assert js_forms[0]["file_fields"][0]["name"] == "file"
    assert any(item["name"] == "note" for item in js_forms[0]["fields"])


def test_build_target_contract_merges_upload_forms_and_domain_slice() -> None:
    contract = build_target_contract(
        target="http://example.test",
        upload_forms=[
            {
                "action": "/file-upload",
                "method": "POST",
                "enctype": "multipart/form-data",
                "file_fields": [
                    {
                        "name": "file",
                        "accept": "image/*",
                        "multiple": False,
                        "required": True,
                    }
                ],
                "fields": [{"name": "UserId", "type": "text"}],
                "source": "html-form",
            }
        ],
    )
    endpoint = next(
        item for item in contract["endpoints"] if item["path"] == "/file-upload"
    )
    assert endpoint["method"] == "POST"
    assert endpoint["upload_fields"][0]["name"] == "file"
    assert endpoint["enctype"] == "multipart/form-data"
    assert "file" in endpoint["body_fields"]
    assert any(
        item["kind"] == "file_upload"
        for item in contract["derived_hypotheses"]
    )
    assert contract["upload_forms"][0]["action"] == "/file-upload"

    sliced = domain_contract_slice(
        contract, ("injection", "file_backup_exposure")
    )
    assert any(
        item["path"] == "/file-upload" for item in sliced["endpoints"]
    )
    assert any(
        item["kind"] == "file_upload"
        for item in sliced["derived_hypotheses"]
    )


def test_api_recon_extracts_upload_forms(monkeypatch) -> None:
    html = (
        b'<html><body>'
        b'<form action="/file-upload" method="post" '
        b'enctype="multipart/form-data">'
        b'<input type="file" name="file" accept="image/*">'
        b"</form></body></html>"
    )

    async def fake_fetch(client, url, scopes, *, limit, on_page=None):
        return 200, {"content-type": "text/html"}, html

    monkeypatch.setattr(api_recon, "_fetch_limited", fake_fetch)
    result = asyncio.run(
        api_recon.run_static_api_recon(
            "http://example.test",
            ["http://example.test"],
            max_requests=1,
        )
    )
    assert result["upload_forms"]
    form = result["upload_forms"][0]
    assert form["action"] == "/file-upload"
    assert form["file_fields"][0]["name"] == "file"
    operation = next(
        item
        for item in result["operations"]
        if item["method"] == "POST" and item["path"] == "/file-upload"
    )
    assert operation["upload_fields"][0]["name"] == "file"
    assert operation["enctype"] == "multipart/form-data"
