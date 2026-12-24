from types import SimpleNamespace

from app import recon_pipeline as pipeline_module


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
            "discovered_paths": ["/admin"],
            "requests_made": 2,
        }

    monkeypatch.setattr(pipeline_module, "_auth_context", fake_auth)
    monkeypatch.setattr(pipeline_module, "run_recon", fake_recon)
    monkeypatch.setattr(pipeline_module, "run_static_api_recon", fake_api)
    monkeypatch.setattr(pipeline_module, "discover_domain_surface", fake_domain)
    monkeypatch.setattr(pipeline_module, "discover_paths", fake_paths)
    monkeypatch.setattr(pipeline_module, "add_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(pipeline_module, "update_task", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        pipeline_module, "sync_task_fingerprints", lambda task_id: []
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
