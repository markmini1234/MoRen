import json
from dataclasses import replace

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app import config as config_module
from app import main as main_module
from app.mcp_client import call_mcp_tool, probe_mcp_server
from app.mcp_stdio import call_stdio_mcp_tool, probe_stdio_mcp
from app.models import McpServerCreate


async def test_mcp_streamable_http_initialize_and_tool_discovery(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            payload = json.loads(request.content)
            method = payload.get("method")
            if method == "initialize":
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json", "Mcp-Session-Id": "session-1"},
                    json={"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-03-26"}},
                )
            if method == "notifications/initialized":
                return httpx.Response(202)
            if method == "tools/list":
                assert request.headers.get("mcp-session-id") == "session-1"
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [
                                {
                                    "name": "search_docs",
                                    "description": "Search docs",
                                    "annotations": {"readOnlyHint": True},
                                }
                            ]
                        },
                    },
                )
            return httpx.Response(400)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.AsyncClient", client_factory)

    tools = await probe_mcp_server("https://mcp.example.com/mcp")

    assert tools[0]["name"] == "search_docs"
    assert tools[0]["annotations"]["readOnlyHint"] is True


async def test_mcp_probe_resolves_bearer_and_environment_headers(
    monkeypatch,
) -> None:
    real_client = httpx.AsyncClient
    monkeypatch.setenv("MCP_TOKEN", "secret-token")
    monkeypatch.setenv("MCP_TENANT", "tenant-42")

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get("mcp-protocol-version"):
                assert request.headers.get("authorization") == "Bearer secret-token"
                assert request.headers.get("x-tenant") == "tenant-42"
            method = json.loads(request.content).get("method")
            if method == "initialize":
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": 1, "result": {}},
                )
            if method == "notifications/initialized":
                return httpx.Response(202)
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": 1, "result": {"tools": []}},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.AsyncClient", client_factory)

    tools = await probe_mcp_server(
        "https://mcp.example.com/mcp",
        bearer_token_env="MCP_TOKEN",
        env_headers={"X-Tenant": "MCP_TENANT"},
    )

    assert tools == []


async def test_mcp_call_executes_tool_and_normalizes_content(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            payload = json.loads(request.content)
            method = payload.get("method")
            if method == "initialize":
                return httpx.Response(
                    200,
                    headers={"Mcp-Session-Id": "session-2"},
                    json={"jsonrpc": "2.0", "id": 1, "result": {}},
                )
            if method == "notifications/initialized":
                return httpx.Response(202)
            assert method == "tools/call"
            assert request.headers.get("mcp-session-id") == "session-2"
            assert payload["params"] == {
                "name": "search_docs",
                "arguments": {"query": "authorization"},
            }
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [
                            {"type": "text", "text": "官方文档结果"},
                            {"type": "image", "mimeType": "image/png", "data": "AAAA"},
                        ],
                        "structuredContent": {"matches": 2},
                        "isError": False,
                    },
                },
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.AsyncClient", client_factory)

    result = await call_mcp_tool(
        "https://mcp.example.com/mcp",
        "search_docs",
        {"query": "authorization"},
    )

    assert result["is_error"] is False
    assert result["content_types"] == ["text", "image"]
    assert "官方文档结果" in result["text"]
    assert "内容已省略" in result["text"]
    assert '"matches": 2' not in result["text"]


async def test_mcp_call_falls_back_to_structured_content(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            payload = json.loads(request.content)
            method = payload.get("method")
            if method == "initialize":
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": 1, "result": {}},
                )
            if method == "notifications/initialized":
                return httpx.Response(202)
            assert method == "tools/call"
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [
                            {"type": "image", "mimeType": "image/png", "data": "AAAA"}
                        ],
                        "structuredContent": {"found": True, "id": "CVE-2024-1234"},
                        "isError": False,
                    },
                },
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.AsyncClient", client_factory)

    result = await call_mcp_tool(
        "https://mcp.example.com/mcp",
        "lookup",
        {"cve_id": "CVE-2024-1234"},
    )

    assert json.loads(result["text"].split("\n\n")[-1]) == {
        "found": True,
        "id": "CVE-2024-1234",
    }


async def test_mcp_call_rejects_oversized_response(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=b"x" * (512 * 1024 + 1),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.mcp_client.httpx.AsyncClient", client_factory)

    with pytest.raises(ValueError, match="512 KiB"):
        await call_mcp_tool(
            "https://mcp.example.com/mcp",
            "search_docs",
            {},
        )


def test_custom_mcp_model_validates_transport_and_headers() -> None:
    with pytest.raises(ValidationError, match="Streamable HTTP 必须填写 URL"):
        McpServerCreate(name="bad", transport="streamable_http", endpoint="")
    with pytest.raises(ValidationError, match="STDIO 必须填写命令"):
        McpServerCreate(name="bad", transport="stdio", endpoint="")
    with pytest.raises(ValidationError, match="不允许设置请求头"):
        McpServerCreate(
            name="bad",
            transport="streamable_http",
            endpoint="https://mcp.example.com/mcp",
            headers={"Host": "evil.example.com"},
        )


async def test_lightweight_mode_rejects_stdio_mcp_before_registration(monkeypatch) -> None:
    lightweight = replace(config_module.config, enable_stdio_mcp=False)
    monkeypatch.setattr(main_module, "config", lightweight)
    payload = McpServerCreate(
        name="stdio-test",
        transport="stdio",
        stdio_command="node",
        stdio_args=["/server.js"],
    )

    with pytest.raises(HTTPException) as exc:
        await main_module.add_mcp_server(payload)

    assert exc.value.status_code == 400
    assert "轻量模式仅支持 Streamable HTTP" in exc.value.detail


async def test_stdio_mcp_runs_inside_docker_sandbox(tmp_path, monkeypatch) -> None:
    import os

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'image':\n"
        "    sys.exit(0)\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    method = msg.get('method')\n"
        "    if method == 'notifications/initialized':\n"
        "        continue\n"
        "    if method == 'initialize':\n"
        "        result = {}\n"
        "    else:\n"
        "        result = {'tools': [{'name': 'sandbox_tool', 'description': 'demo'}]}\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':msg.get('id'),'result':result}), flush=True)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    tools = await probe_stdio_mcp(
        command="node",
        args=["/server.js"],
        image="node:22-alpine",
    )

    assert tools[0]["name"] == "sandbox_tool"


async def test_stdio_mcp_calls_tool_inside_docker_sandbox(tmp_path, monkeypatch) -> None:
    import os

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'image':\n"
        "    sys.exit(0)\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    method = msg.get('method')\n"
        "    if method == 'notifications/initialized':\n"
        "        continue\n"
        "    if method == 'initialize':\n"
        "        result = {}\n"
        "    elif method == 'tools/call':\n"
        "        assert msg['params']['name'] == 'sandbox_tool'\n"
        "        assert msg['params']['arguments'] == {'path': 'README.md'}\n"
        "        result = {\n"
        "            'content': [{'type': 'text', 'text': 'sandbox result'}],\n"
        "            'isError': False,\n"
        "        }\n"
        "    else:\n"
        "        raise AssertionError(method)\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':msg.get('id'),'result':result}), flush=True)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await call_stdio_mcp_tool(
        command="node",
        args=["/server.js"],
        image="node:22-alpine",
        tool_name="sandbox_tool",
        arguments={"path": "README.md"},
    )

    assert result["is_error"] is False
    assert result["text"] == "sandbox result"
