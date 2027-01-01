import json
from dataclasses import replace
from types import SimpleNamespace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_store_module
from app import recon_pipeline as pipeline_module
from app.agent.scanner import FetchedPage
from app.traffic_store import list_traffic_page


async def test_recon_pipeline_merges_authenticated_surface(monkeypatch) -> None:
    async def fake_auth(task, target):
        return (
            [{"id": "profile-1", "name": "operator", "role": "user"}],
            {"profile-1": {"Cookie": "session=abc"}},
        )

    async def fake_recon(target, scopes, *, headers=None, on_page=None):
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

    async def fake_api(target, scopes, *, max_requests=6, headers=None, on_page=None):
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


async def test_recon_pipeline_records_waf_after_empty_403(monkeypatch) -> None:
    async def fake_auth(task, target):
        return [], {}

    async def fake_recon(target, scopes, *, headers=None, on_page=None):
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

    async def fake_api(target, scopes, *, max_requests=6, headers=None, on_page=None):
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

    result = await pipeline_module.run_recon_pipeline(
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
    assert captured["coverage"]["waf"]["vendor"] == "cloudflare"
    assert captured["coverage"]["waf"]["blocked"] is True
    assert captured["coverage"]["waf"]["detected"] is True
    assert captured["coverage"]["waf"]["probe_tool"] == "waf_probe"
    assert result["coverage"]["waf"]["blocked"] is True
    json.dumps(captured["coverage"], ensure_ascii=False)


async def test_recon_pipeline_marks_suspected_honeypot(monkeypatch) -> None:
    async def fake_auth(task, target):
        return [], {}

    async def fake_recon(target, scopes, *, headers=None, on_page=None):
        return SimpleNamespace(
            base=SimpleNamespace(
                status=200,
                headers={"server": "nginx"},
                text="<title>Demo</title>",
                body=b"<title>Demo</title>",
                duration_ms=10,
            ),
            robots=SimpleNamespace(status=404),
            title="Demo",
            technologies=["Demo"],
            discovered_paths=[],
            summary={"favicon": {}},
            fingerprint=[],
        )

    async def fake_api(target, scopes, *, max_requests=6, headers=None, on_page=None):
        return {"endpoints": [], "operations": []}

    async def fake_domain(**kwargs):
        return {"status": "completed", "observations": []}

    async def fake_paths(**kwargs):
        pages = [
            FetchedPage(
                path=f"/fake-{index}",
                url=f"https://example.com/fake-{index}",
                status=200,
                headers={"content-type": "text/html"},
                set_cookies=[],
                content_type="text/html",
                body=b"<html>identical</html>",
                duration_ms=9000,
            )
            for index in range(4)
        ]
        return {
            "status": "completed",
            "pages": pages,
            "discovered_paths": [page.path for page in pages],
            "requests_made": 5,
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
        pipeline_module,
        "build_task_graph",
        lambda task_id: {"nodes": []},
    )
    monkeypatch.setattr(
        pipeline_module,
        "build_task_learning",
        lambda task_id: None,
    )
    monkeypatch.setattr(
        pipeline_module,
        "sync_agent_surface_graph",
        lambda task, endpoints: None,
    )

    task = {
        "id": "task-honeypot",
        "organization_id": "org-test",
        "scope_snapshot": ["https://example.com"],
        "task_config": {},
    }
    result = await pipeline_module.run_recon_pipeline(
        task,
        "https://example.com",
        max_requests=24,
    )

    assessment = captured["coverage"]["honeypot"]
    assert assessment["suspected"] is True
    assert assessment["action"] == "quarantine"
    assert assessment["quarantined_assets"] == ["https://example.com"]
    assert assessment["policy"]["quarantined"] is True
    assert assessment["policy"]["download_mode"] == "sandbox_only"
    assert any("蜜罐" in item for item in captured["coverage"]["limitations"])
    assert result["coverage"]["honeypot"]["suspected"] is True
    assert task["coverage"]["honeypot"]["suspected"] is True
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


async def test_recon_pipeline_records_every_fetch_as_recon_traffic(
    monkeypatch, tmp_path
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, traffic_store_module):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="侦察入账测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="autonomous",
    )

    def page(path: str, status: int = 200) -> FetchedPage:
        return FetchedPage(
            path=path,
            url=f"https://example.com{path}",
            status=status,
            headers={"content-type": "text/html"},
            set_cookies=[],
            content_type="text/html",
            body=b"<html>ok</html>",
            duration_ms=12,
        )

    async def fake_auth(task, target):
        return [], {}

    async def fake_recon(target, scopes, *, headers=None, on_page=None):
        verbose, robots = page("/"), page("/robots.txt", 404)
        for item in (verbose, robots):
            if on_page is not None:
                on_page(item)
        return SimpleNamespace(
            base=verbose,
            robots=robots,
            title="Demo",
            technologies=[],
            discovered_paths=[],
            summary={"favicon": {}},
            fingerprint=[],
        )

    async def fake_api(target, scopes, *, max_requests=6, headers=None, on_page=None):
        for path in ("/", "/main.js"):
            if on_page is not None:
                on_page(page(path))
        return {
            "endpoints": ["/api"],
            "operations": [],
            "requests_made": 2,
            "scripts_fetched": 1,
            "openapi_documents": [],
        }

    async def fake_domain(**kwargs):
        return {"status": "completed", "observations": []}

    async def fake_paths(**kwargs):
        on_page = kwargs.get("on_page")
        for path in ("/admin", "/login"):
            if on_page is not None:
                on_page(page(path, 403))
        return {
            "status": "completed",
            "pages": [],
            "discovered_paths": [],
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
        pipeline_module,
        "sync_task_fingerprints_state",
        lambda task_id: {
            "observations": [],
            "status": "complete",
            "matcher": {"status": "complete"},
        },
    )
    monkeypatch.setattr(pipeline_module, "build_task_graph", lambda task_id: {"nodes": []})
    monkeypatch.setattr(pipeline_module, "build_task_learning", lambda task_id: None)
    monkeypatch.setattr(
        pipeline_module, "sync_agent_surface_graph", lambda task, endpoints: None
    )

    result = await pipeline_module.run_recon_pipeline(
        task,
        "https://example.com",
    )

    rows, total = list_traffic_page(task_id=task["id"], limit=50)
    assert total == 6
    assert {row["tool_id"] for row in rows} == {"recon"}
    assert rows[0]["organization_id"] == "org_lab"
    assert result["coverage"]["recon_traffic"] == {"tool_id": "recon", "recorded": 6}
