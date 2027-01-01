from dataclasses import replace

import httpx

from app import api_recon
from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent import orchestrator as orchestrator_module
from app.agent.orchestrator import NativeOrchestrator
from app.agent.scanner import FetchedPage, ReconResult
from app.api_recon import run_static_api_recon


async def test_static_api_recon_extracts_endpoints_with_request_budget(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://example.com/":
                return httpx.Response(
                    200,
                    text='<html><script src="/assets/app.js"></script></html>',
                    headers={"content-type": "text/html"},
                )
            if str(request.url) == "https://example.com/assets/app.js":
                return httpx.Response(
                    200,
                    text=(
                        'fetch("/api/users/");'
                        'const route={path:"/dashboard"};'
                        'const asset="/assets/logo.png";'
                    ),
                    headers={"content-type": "application/javascript"},
                )
            return httpx.Response(404)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=2,
    )

    assert result["requests_made"] == 2
    assert result["scripts_fetched"] == 1
    assert "/api/users/" in result["endpoints"]
    assert "/dashboard" in result["routes"]
    assert "/api/users/" in result["probe_paths"]
    assert "/assets/logo.png" not in result["endpoints"]


async def test_static_api_recon_does_not_exceed_request_budget(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                text='<script src="/a.js"></script><script src="/b.js"></script>',
                headers={"content-type": "text/html"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=1,
    )

    assert result["requests_made"] == 1
    assert result["scripts_fetched"] == 0
    assert result["scripts_skipped"] == 2


async def test_static_api_recon_extracts_methods_parameters_and_call_kinds(
    monkeypatch,
) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://example.com/":
                return httpx.Response(
                    200,
                    text='<script src="/assets/app.js"></script>',
                    headers={"content-type": "text/html"},
                )
            if str(request.url) == "https://example.com/assets/app.js":
                return httpx.Response(
                    200,
                    text=(
                        'fetch(`/api/items/${item.id}?view=full`,'
                        ' {method:"POST", headers:{"X-Trace":"1"},'
                        ' body:JSON.stringify({title:t, nested:{ok:true}})});'
                        'axios.get("/api/search",'
                        ' {params:{q, page:1}, headers:{"X-Client":"web"}});'
                        'const xhr=new XMLHttpRequest();'
                        'xhr.open("PUT","/api/profile");'
                        'new WebSocket("/ws/events");'
                        'new EventSource("/api/stream");'
                    ),
                    headers={"content-type": "application/javascript"},
                )
            return httpx.Response(404)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=2,
    )

    operations = {
        (item["method"], item["path"]): item for item in result["operations"]
    }
    create = operations[("POST", "/api/items/{id}")]
    assert create["call_kind"] == "fetch"
    assert create["body_fields"] == ["title", "nested"]
    assert create["parameters"] == [
        {"name": "id", "location": "path", "required": True, "type": ""},
        {
            "name": "view",
            "location": "query",
            "required": False,
            "type": "",
        },
        {
            "name": "X-Trace",
            "location": "header",
            "required": False,
            "type": "",
        },
    ]
    search = operations[("GET", "/api/search")]
    assert search["call_kind"] == "axios"
    assert search["body_fields"] == []
    assert [
        item["name"]
        for item in search["parameters"]
        if item["location"] == "query"
    ] == ["q", "page"]
    assert operations[("PUT", "/api/profile")]["call_kind"] == "xhr"
    assert operations[("GET", "/ws/events")]["call_kind"] == "WebSocket"
    assert operations[("GET", "/api/stream")]["call_kind"] == "EventSource"
    assert "/api/items/{id}" not in result["probe_paths"]


async def test_static_api_recon_follows_dynamic_javascript_chunks(
    monkeypatch,
) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://example.com/":
                return httpx.Response(
                    200,
                    text='<script src="/assets/index.js"></script>',
                    headers={"content-type": "text/html"},
                )
            if str(request.url) == "https://example.com/assets/index.js":
                return httpx.Response(
                    200,
                    text='import("./chunk-a.js");const u="./chunk-b.js";',
                    headers={"content-type": "application/javascript"},
                )
            if str(request.url) == "https://example.com/assets/chunk-a.js":
                return httpx.Response(
                    200,
                    text='fetch("/api/chunked");',
                    headers={"content-type": "application/javascript"},
                )
            return httpx.Response(404)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=3,
    )

    assert result["requests_made"] == 3
    assert result["scripts_fetched"] == 2
    assert result["scripts_skipped"] == 1
    assert "/api/chunked" in result["endpoints"]


async def test_static_api_recon_discovers_openapi_and_filters_cross_origin(
    monkeypatch,
) -> None:
    real_client = httpx.AsyncClient
    seen_urls: list[str] = []
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0"},
        "servers": [
            {"url": "/api/v1"},
            {"url": "https://external.example.invalid"},
        ],
        "paths": {
            "/orders/{orderId}": {
                "parameters": [
                    {
                        "name": "orderId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "get": {
                    "parameters": [
                        {
                            "name": "include",
                            "in": "query",
                            "schema": {"type": "string"},
                        }
                    ]
                },
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"quantity": {"type": "integer"}},
                                }
                            }
                        }
                    }
                },
            }
        },
    }

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            if str(request.url) == "https://example.com/":
                return httpx.Response(
                    200,
                    text='<script src="/app.js"></script>',
                    headers={"content-type": "text/html"},
                )
            if str(request.url) == "https://example.com/app.js":
                return httpx.Response(
                    200,
                    text='const docs="/api/openapi.json";fetch("/api/ping");',
                    headers={"content-type": "application/javascript"},
                )
            if str(request.url) == "https://example.com/api/openapi.json":
                return httpx.Response(200, json=spec)
            return httpx.Response(404)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=4,
    )

    assert result["requests_made"] <= 4
    assert len(seen_urls) == result["requests_made"]
    assert result["openapi_documents"][0]["url"].endswith("/api/openapi.json")
    assert result["openapi_documents"][0]["external_operations_skipped"] == 2
    operations = {
        (item["method"], item["path"]): item for item in result["operations"]
    }
    get_order = operations[("GET", "/api/v1/orders/{orderId}")]
    post_order = operations[("POST", "/api/v1/orders/{orderId}")]
    assert get_order["source"] == "openapi"
    assert get_order["query_parameters"] == ["include"]
    assert get_order["path_parameters"] == ["orderId"]
    assert post_order["body_fields"] == ["quantity"]
    assert "/api/v1/orders/{orderId}" in result["endpoints"]
    assert all("external.example.invalid" not in url for url in seen_urls)


def test_api_recon_operations_are_synced_into_task_asset_graph(
    tmp_path,
    monkeypatch,
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="API 资产图同步测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.update_task(
        task["id"],
        coverage={
            "api_recon": {
                "status": "completed",
                "scripts_fetched": 1,
                "requests_made": 2,
                "endpoints": ["/api/users/{id}"],
                "operations": [
                    {
                        "method": "GET",
                        "path": "/api/users/{id}",
                        "source": "openapi",
                        "confidence": "high",
                        "call_kind": "openapi",
                        "parameters": [
                            {
                                "name": "id",
                                "location": "path",
                                "required": True,
                                "type": "string",
                            }
                        ],
                        "body_fields": [],
                        "document_url": "https://example.com/openapi.json",
                    }
                ],
                "write_operation_count": 0,
                "openapi_documents": [
                    {
                        "url": "https://example.com/openapi.json",
                        "format": "openapi",
                        "version": "3.0.3",
                        "title": "Users API",
                        "base_urls": ["https://example.com"],
                        "operation_count": 1,
                        "included_operation_count": 1,
                        "write_operation_count": 0,
                    }
                ],
            }
        },
    )

    graph = store_module.build_task_graph(task["id"])

    endpoint = next(asset for asset in graph["assets"] if asset["kind"] == "endpoint")
    assert endpoint["attributes"]["methods"] == ["GET"]
    assert endpoint["attributes"]["operations"][0]["parameters"][0]["name"] == "id"
    spec = next(asset for asset in graph["assets"] if asset["kind"] == "api_spec")
    assert spec["attributes"]["title"] == "Users API"
    relations = {edge["relation"] for edge in graph["asset_edges"]}
    assert {"exposes", "publishes", "defined_in"} <= relations


async def test_web_task_syncs_api_recon_into_asset_graph_before_probing(
    tmp_path,
    monkeypatch,
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    target = f"http://127.0.0.1:{test_config.port}/lab/demo"

    async def fake_run_recon(_target: str, _scopes: list[str]) -> ReconResult:
        base = FetchedPage(
            path="/",
            url=f"{target}/",
            status=200,
            headers={"content-type": "text/html"},
            set_cookies=[],
            content_type="text/html",
            body=b"<html><title>demo</title></html>",
        )
        robots = FetchedPage(
            path="/robots.txt",
            url=f"{target}/robots.txt",
            status=404,
            headers={},
            set_cookies=[],
            content_type="text/plain",
            body=b"",
        )
        return ReconResult(
            base=base,
            robots=robots,
            title="demo",
            technologies=[],
            discovered_paths=[],
            summary={"status": 200, "technologies": []},
        )

    async def fake_api_recon(
        _target: str,
        _scopes: list[str],
        *,
        max_requests: int,
    ) -> dict:
        assert max_requests >= 1
        return {
            "engine": "artex-api-recon-native",
            "scripts_fetched": 1,
            "scripts_skipped": 0,
            "requests_made": 2,
            "endpoints": ["/api/v1/orders/{orderId}"],
            "routes": [],
            "operations": [
                {
                    "method": "GET",
                    "path": "/api/v1/orders/{orderId}",
                    "source": "openapi",
                    "confidence": "high",
                    "call_kind": "openapi",
                    "parameters": [
                        {
                            "name": "orderId",
                            "location": "path",
                            "required": True,
                            "type": "string",
                        },
                        {
                            "name": "include",
                            "location": "query",
                            "required": False,
                            "type": "string",
                        },
                    ],
                    "body_fields": [],
                    "document_url": f"{target}/openapi.json",
                }
            ],
            "operation_count": 1,
            "write_operation_count": 0,
            "openapi_documents": [
                {
                    "url": f"{target}/openapi.json",
                    "format": "openapi",
                    "version": "3.0.3",
                    "title": "Orders",
                    "base_urls": [f"{target}/api/v1"],
                    "operation_count": 1,
                    "included_operation_count": 1,
                    "write_operation_count": 0,
                }
            ],
            "probe_paths": [],
            "limitations": [],
        }

    async def fake_run_probes(
        _target: str,
        _scopes: list[str],
        _paths: list[str],
    ) -> list[FetchedPage]:
        return []

    monkeypatch.setattr(orchestrator_module, "run_recon", fake_run_recon)
    monkeypatch.setattr(orchestrator_module, "run_static_api_recon", fake_api_recon)
    monkeypatch.setattr(orchestrator_module, "run_probes", fake_run_probes)
    monkeypatch.setattr(orchestrator_module, "tool_available", lambda _tool_id: False)
    monkeypatch.setattr(
        orchestrator_module,
        "model_config_from_settings",
        lambda _settings: None,
    )

    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="检查目标 API 接口面并同步资产图",
        target=target,
        scope_snapshot=organization["scopes"],
        task_config={
            "api_recon_enabled": True,
            "budget": {
                "max_http_requests": 20,
                "max_runtime_seconds": 60,
                "max_model_calls": 0,
            },
        },
    )

    await NativeOrchestrator()._run(task["id"])

    completed = store_module.get_task(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    assert completed["coverage"]["api_recon"]["operation_count"] == 1
    graph = store_module.get_task_graph(task["id"])
    endpoint = next(asset for asset in graph["assets"] if asset["kind"] == "endpoint")
    assert endpoint["attributes"]["methods"] == ["GET"]
    assert endpoint["attributes"]["operations"][0]["path"] == "/api/v1/orders/{orderId}"
    assert any(asset["kind"] == "api_spec" for asset in graph["assets"])


async def test_native_api_recon_keeps_anonymous_surface_with_auth_profile(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    profile = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=organization["id"],
        name="test-user",
        role="user",
        headers={"authorization": "Bearer test"},
    )
    target = f"http://127.0.0.1:{test_config.port}/lab/demo"
    calls: list[dict[str, str] | None] = []

    async def fake_auth_context(task, target):
        return [], {profile["id"]: {"authorization": "Bearer test"}}

    async def fake_run_recon(_target, _scopes, *, headers=None):
        page = FetchedPage(
            path="/",
            url=f"{target}/",
            status=200,
            headers={"content-type": "text/html"},
            set_cookies=[],
            content_type="text/html",
            body=b"<html></html>",
        )
        return ReconResult(
            base=page,
            robots=page,
            title="demo",
            technologies=[],
            discovered_paths=[],
            summary={"status": 200, "technologies": []},
        )

    async def fake_api_recon(_target, _scopes, *, max_requests, headers=None):
        calls.append(headers)
        path = "/private" if headers else "/public"
        return {
            "requests_made": 1,
            "scripts_fetched": 1,
            "scripts_skipped": 0,
            "endpoints": [path],
            "routes": [],
            "operations": [{"method": "GET", "path": path, "body_fields": []}],
            "operation_count": 1,
            "write_operation_count": 0,
            "openapi_documents": [],
            "probe_paths": [path],
            "limitations": [],
            "js_findings": [],
        }

    async def fake_run_probes(*args, **kwargs):
        return []

    monkeypatch.setattr(orchestrator_module, "_task_auth_context", fake_auth_context)
    monkeypatch.setattr(orchestrator_module, "run_recon", fake_run_recon)
    monkeypatch.setattr(orchestrator_module, "run_static_api_recon", fake_api_recon)
    monkeypatch.setattr(orchestrator_module, "run_probes", fake_run_probes)
    monkeypatch.setattr(orchestrator_module, "tool_available", lambda _tool_id: False)
    monkeypatch.setattr(
        orchestrator_module, "model_config_from_settings", lambda _settings: None
    )
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="检查匿名和认证 API 入口",
        target=target,
        scope_snapshot=organization["scopes"],
        task_config={
            "auth_profile_ids": [profile["id"]],
            "api_recon_enabled": True,
            "budget": {
                "max_http_requests": 20,
                "max_runtime_seconds": 60,
                "max_model_calls": 0,
            },
        },
    )

    await NativeOrchestrator()._run(task["id"])

    assert calls == [None, {"authorization": "Bearer test"}]
    coverage = store_module.get_task(task["id"])["coverage"]["api_recon"]
    assert coverage["endpoints"] == ["/private", "/public"]
    assert coverage["operation_count"] == 2
    assert coverage["auth_surface"]["new_endpoints"] == ["/private"]


async def test_static_api_recon_surfaces_js_findings(monkeypatch) -> None:
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://example.com/":
                return httpx.Response(
                    200,
                    text='<html><script src="/assets/app.js"></script></html>',
                    headers={"content-type": "text/html"},
                )
            if str(request.url) == "https://example.com/assets/app.js":
                return httpx.Response(
                    200,
                    text='const k="AKIAABCDEFGHIJKLMNOP"; el.innerHTML = data;',
                    headers={"content-type": "application/javascript"},
                )
            return httpx.Response(404)

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.api_recon.httpx.AsyncClient", client_factory)

    result = await run_static_api_recon(
        "https://example.com/",
        ["https://example.com"],
        max_requests=2,
    )

    assert result["js_finding_count"] >= 1
    secret = next(item for item in result["js_findings"] if item["cwe"] == "CWE-798")
    assert "AKIAABCDEFGHIJKLMNOP" not in secret["evidence"]["match_preview"]
    assert secret["status"] == "NEEDS_REVIEW"


async def test_web_task_persists_js_analysis_findings(tmp_path, monkeypatch) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    target = f"http://127.0.0.1:{test_config.port}/lab/demo"

    async def fake_run_recon(_target: str, _scopes: list[str]) -> ReconResult:
        base = FetchedPage(
            path="/",
            url=f"{target}/",
            status=200,
            headers={"content-type": "text/html"},
            set_cookies=[],
            content_type="text/html",
            body=b"<html><title>demo</title></html>",
        )
        robots = FetchedPage(
            path="/robots.txt",
            url=f"{target}/robots.txt",
            status=404,
            headers={},
            set_cookies=[],
            content_type="text/plain",
            body=b"",
        )
        return ReconResult(
            base=base,
            robots=robots,
            title="demo",
            technologies=[],
            discovered_paths=[],
            summary={"status": 200, "technologies": []},
        )

    async def fake_api_recon(_target, _scopes, *, max_requests: int) -> dict:
        assert max_requests >= 1
        return {
            "engine": "artex-api-recon-native",
            "scripts_fetched": 1,
            "scripts_skipped": 0,
            "requests_made": 2,
            "endpoints": [],
            "routes": [],
            "operations": [],
            "operation_count": 0,
            "write_operation_count": 0,
            "openapi_documents": [],
            "probe_paths": [],
            "limitations": [],
            "js_finding_count": 1,
            "js_findings": [
                {
                    "title": "硬编码 AWS Access Key：app.js",
                    "severity": "HIGH",
                    "status": "NEEDS_REVIEW",
                    "category": "information-disclosure",
                    "cwe": "CWE-798",
                    "endpoint": "/assets/app.js",
                    "evidence": {
                        "verification": "static-js-scan",
                        "source": "js-analysis",
                        "script_url": f"{target}/assets/app.js",
                        "rule": "硬编码 AWS Access Key",
                        "match_preview": "AKIA***（20 字符）",
                    },
                    "impact": "前端硬编码密钥可能被提取。",
                    "remediation": "移除硬编码密钥并轮换。",
                    "fingerprint": "js-analysis:test-aws",
                }
            ],
        }

    async def fake_run_probes(_target, _scopes, _paths) -> list[FetchedPage]:
        return []

    monkeypatch.setattr(orchestrator_module, "run_recon", fake_run_recon)
    monkeypatch.setattr(orchestrator_module, "run_static_api_recon", fake_api_recon)
    monkeypatch.setattr(orchestrator_module, "run_probes", fake_run_probes)
    monkeypatch.setattr(orchestrator_module, "tool_available", lambda _tool_id: False)
    monkeypatch.setattr(
        orchestrator_module, "model_config_from_settings", lambda _settings: None
    )

    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="分析前端的js文件，检查硬编码密钥",
        target=target,
        scope_snapshot=organization["scopes"],
        task_config={
            "api_recon_enabled": True,
            "budget": {
                "max_http_requests": 20,
                "max_runtime_seconds": 60,
                "max_model_calls": 0,
            },
        },
    )

    await NativeOrchestrator()._run(task["id"])

    completed = store_module.get_task(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    assert completed["coverage"]["scenario"]["id"] == "js_analysis"
    findings = store_module.list_findings(task_id=task["id"])
    js_finding = next(item for item in findings if item["cwe"] == "CWE-798")
    assert js_finding["source"] == "Native Agent"
    assert js_finding["status"] in {"NEEDS_REVIEW", "CONFIRMED"}
    assert js_finding["endpoint"] == "/assets/app.js"


def test_javascript_inventory_drops_duplicate_slash_paths() -> None:
    operations, endpoints, routes = api_recon._extract_javascript_inventory(
        'const sep = "//"; const url = "/api/orders";',
        "http://localhost:3000/chunk.js",
    )

    assert "//" not in endpoints
    assert "//" not in routes
    assert all(op["path"] != "//" for op in operations.values())
    assert "/api/orders" in endpoints


async def test_fetch_limited_hands_every_response_to_traffic_recorder() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            content=b"<html>hi</html>",
        )

    pages: list[FetchedPage] = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        status, _, body = await api_recon._fetch_limited(
            client,
            "https://example.com/app.js",
            ["https://example.com"],
            limit=1024,
            on_page=pages.append,
        )

    assert status == 200
    assert body == b"<html>hi</html>"
    assert len(pages) == 1
    assert pages[0].url == "https://example.com/app.js"
    assert pages[0].path == "/app.js"
    assert pages[0].content_type == "text/html"
    assert pages[0].truncated is False
