import json
from types import SimpleNamespace

import pytest

from app import recon_pipeline as pipeline_module
from app.agent.scanner import FetchedPage


async def test_recon_pipeline_merges_authenticated_surface(monkeypatch) -> None:
    async def fake_auth(task, target):
        return (
            [{"id": "profile-1", "name": "operator", "role": "user"}],
            {"profile-1": {"Cookie": "session=abc"}},
        )

    async def fake_recon(target, scopes, *, headers=None):
        return SimpleNamespace(
            base=SimpleNamespace(
                status=200,
                headers={"server": "demo"},
                text="<title>Demo</title>",
            ),
            robots=SimpleNamespace(status=404),
            title="Demo",
            technologies=["Demo"],
            discovered_paths=["/login"],
            summary={"favicon": {"md5": "abc", "mmh3": 1}},
            fingerprint=[],
        )

    async def fake_api(target, scopes, *, max_requests=6, headers=None):
        if headers:
            return {
                "endpoints": ["/admin", "/api"],
                "operations": [
                    {"method": "GET", "path": "/api"},
                    {"method": "POST", "path": "/admin"},
                ],
                "requests_made": 2,
                "scripts_fetched": 0,
                "openapi_documents": [],
            }
        return {
            "endpoints": ["/login"],
            "operations": [{"method": "GET", "path": "/login"}],
            "requests_made": 1,
            "scripts_fetched": 0,
            "openapi_documents": [],
        }

    async def fake_domain(**kwargs):
        return {"status": "completed", "observations": []}

    async def fake_paths(**kwargs):
        return {
            "status": "completed",
            "pages": [
                FetchedPage(
                    path="/admin",
                    url="https://example.com/admin",
                    status=403,
                    headers={"content-type": "text/html"},
                    set_cookies=[],
                    content_type="text/html",
                    body=b"Forbidden",
                )
            ],
            "discovered_paths": ["/admin"],
            "requests_made": 2,
        }

    captured_coverage: dict = {}

    def fake_update_task(task_id, **fields):
        captured_coverage.update(fields.get("coverage") or {})
        if "coverage" in fields:
            json.dumps(fields["coverage"], ensure_ascii=False)

    monkeypatch.setattr(pipeline_module, "_auth_context", fake_auth)
    monkeypatch.setattr(pipeline_module, "run_recon", fake_recon)
    monkeypatch.setattr(pipeline_module, "run_static_api_recon", fake_api)
    monkeypatch.setattr(pipeline_module, "discover_domain_surface", fake_domain)
    monkeypatch.setattr(pipeline_module, "discover_paths", fake_paths)
    monkeypatch.setattr(pipeline_module, "add_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(pipeline_module, "update_task", fake_update_task)
    monkeypatch.setattr(
        pipeline_module,
        "sync_task_fingerprints_state",
        lambda task_id: {
            "observations": [],
            "status": "complete",
            "matcher": {"status": "complete"},
        },
    )
    monkeypatch.setattr(
        pipeline_module, "build_task_graph",
        lambda task_id: {"nodes": []},
    )
    monkeypatch.setattr(
        pipeline_module, "sync_agent_surface_graph",
        lambda task, endpoints: None,
    )

    result = await pipeline_module.run_recon_pipeline(
        {
            "id": "task-test",
            "organization_id": "org-test",
            "scope_snapshot": ["https://example.com"],
            "task_config": {"auth_profile_ids": ["profile-1"]},
        },
        "https://example.com",
        max_requests=24,
    )

    assert result["endpoints"] == ["/admin", "/api", "/login"]
    assert result["api"]["auth_surface"]["new_endpoints"] == ["/admin", "/api"]
    assert result["paths"] == ["/admin"]
    assert "pages" not in captured_coverage["path_recon"]


async def test_recon_pipeline_stops_after_empty_403(monkeypatch) -> None:
    async def fake_auth(task, target):
        return [], {}

    async def fake_recon(target, scopes, *, headers=None):
        return SimpleNamespace(
            base=SimpleNamespace(
                status=403,
                headers={"server": "cloudflare"},
                text="<title>403 Forbidden</title>",
            ),
            robots=SimpleNamespace(status=403),
            title="403 Forbidden",
            technologies=["Cloudflare"],
            discovered_paths=[],
            summary={"favicon": {}},
            fingerprint=[],
        )

    async def fake_api(target, scopes, *, max_requests=6, headers=None):
        return {"endpoints": [], "operations": []}

    async def fake_domain(**kwargs):
        return {"status": "completed", "observations": []}

    async def fake_paths(**kwargs):
        return {
            "status": "completed",
            "pages": [],
            "discovered_paths": [],
            "requests_made": 1,
        }

    captured: dict = {}

    def fake_update_task(task_id, **fields):
        captured.update(fields)

    monkeypatch.setattr(pipeline_module, "_auth_context", fake_auth)
    monkeypatch.setattr(pipeline_module, "run_recon", fake_recon)
    monkeypatch.setattr(pipeline_module, "run_static_api_recon", fake_api)
    monkeypatch.setattr(pipeline_module, "discover_domain_surface", fake_domain)
    monkeypatch.setattr(pipeline_module, "discover_paths", fake_paths)
    monkeypatch.setattr(pipeline_module, "add_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(pipeline_module, "update_task", fake_update_task)
    monkeypatch.setattr(
        pipeline_module,
        "sync_task_fingerprints_state",
        lambda task_id: {
            "observations": [],
            "status": "complete",
            "matcher": {"status": "complete"},
        },
    )
    monkeypatch.setattr(
        pipeline_module, "build_task_graph",
        lambda task_id: {"nodes": []},
    )
    monkeypatch.setattr(
        pipeline_module, "build_task_learning",
        lambda task_id: None,
    )
    monkeypatch.setattr(
        pipeline_module, "sync_agent_surface_graph",
        lambda task, endpoints: None,
    )

    with pytest.raises(RuntimeError, match="HTTP 403"):
        await pipeline_module.run_recon_pipeline(
            {
                "id": "task-blocked",
                "organization_id": "org-test",
                "scope_snapshot": ["https://example.com"],
                "task_config": {},
            },
            "https://example.com",
            max_requests=24,
        )

    limitations = captured["coverage"]["limitations"]
    assert any("HTTP 403" in item for item in limitations)
    json.dumps(captured["coverage"], ensure_ascii=False)


def test_pipeline_model_endpoints_include_all_discovered_surfaces() -> None:
    endpoints = pipeline_module.pipeline_model_endpoints(
        {
            "operations": [
                {"method": "POST", "path": "/api/login", "body_fields": ["username"]}
            ],
            "endpoints": ["/api/login", "/api/users"],
            "paths": ["/backup"],
            "discovered_paths": ["/app.js"],
            "domain": {
                "observations": [
                    {"host": "api.example.com", "in_scope": True},
                    {"host": "outside.example.com", "in_scope": False},
                ]
            },
        }
    )
    assert endpoints == [
        {"method": "POST", "path": "/api/login", "body_fields": ["username"]},
        {"method": "GET", "path": "/api/login", "body_fields": []},
        {"method": "GET", "path": "/api/users", "body_fields": []},
        {"method": "GET", "path": "/backup", "body_fields": []},
        {"method": "GET", "path": "/app.js", "body_fields": []},
        {"method": "GET", "path": "https://api.example.com/", "body_fields": []},
    ]
