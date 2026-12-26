from app import path_recon as path_recon_module
from app.agent.scanner import FetchedPage
from app.models import TaskCreate


def _page(path: str, status: int, body: str) -> FetchedPage:
    return FetchedPage(
        path=path,
        url=f"https://example.com{path}",
        status=status,
        headers={"content-type": "text/html"},
        set_cookies=[],
        content_type="text/html",
        body=body.encode(),
        display_key=path,
        request_key=f"GET|{path}",
    )


async def test_path_discovery_excludes_soft_404_and_records_errors(
    monkeypatch,
) -> None:
    async def fake_run_probes(target, scopes, paths):
        responses = {
            path_recon_module.SOFT_404_BASELINE: _page(
                path_recon_module.SOFT_404_BASELINE,
                404,
                "not found page",
            ),
            "/admin": _page("/admin", 200, "admin dashboard"),
            "/login": _page("/login", 404, "not found page"),
            "/api": _page("/api", 401, "authentication required"),
            "/api/v1": _page("/api/v1", 500, "internal error"),
        }
        return [
            responses.get(path, _page(path, 404, "not found page"))
            for path in paths
        ]

    monkeypatch.setattr(
        path_recon_module,
        "run_probes",
        fake_run_probes,
    )

    result = await path_recon_module.discover_paths(
        target="https://example.com",
        scopes=["https://example.com"],
        max_requests=6,
    )

    assert result["discovered_paths"] == ["/admin", "/api"]
    assert result["requests_made"] == 6
    login = next(
        item
        for item in result["observations"]
        if item["path"] == "/login"
    )
    assert login["soft_404"] is True
    assert login["interesting"] is False
    assert any("/api/v1" in item for item in result["limitations"])


async def test_path_discovery_never_exceeds_request_budget(monkeypatch) -> None:
    captured: list[list[str]] = []

    async def fake_run_probes(target, scopes, paths):
        captured.append(list(paths))
        return [_page(path, 404, "not found") for path in paths]

    monkeypatch.setattr(
        path_recon_module,
        "run_probes",
        fake_run_probes,
    )

    result = await path_recon_module.discover_paths(
        target="https://example.com",
        scopes=["https://example.com"],
        max_requests=2,
    )

    assert result["requests_made"] == 2
    assert len(captured[0]) == 2


def test_web_tasks_enable_active_path_discovery_by_default() -> None:
    task = TaskCreate(
        organization_id="org_lab",
        prompt="检查 https://example.com 的隐藏入口",
    )

    assert task.path_recon_enabled is True


async def test_path_discovery_defers_state_changing_gets(monkeypatch) -> None:
    captured: list[list[str]] = []

    async def fake_run_probes(target, scopes, paths):
        captured.append(list(paths))
        return [_page(path, 404, "not found") for path in paths]

    monkeypatch.setattr(
        path_recon_module,
        "run_probes",
        fake_run_probes,
    )

    result = await path_recon_module.discover_paths(
        target="https://example.com",
        scopes=["https://example.com"],
        max_requests=8,
        seed_paths=["/createdb", "/api/health"],
    )

    probed = captured[0]
    assert "/createdb" not in probed
    assert "/api/health" in probed
    assert result["deferred_state_changing_gets"] == ["/createdb"]


async def test_path_discovery_ignores_invalid_seed_paths(monkeypatch) -> None:
    seen: list[str] = []

    async def fake_run_probes(target, scopes, paths):
        seen.extend(paths)
        return [_page(path, 404, "not found page") for path in paths]

    monkeypatch.setattr(path_recon_module, "run_probes", fake_run_probes)

    result = await path_recon_module.discover_paths(
        target="https://example.com",
        scopes=["https://example.com"],
        max_requests=4,
        seed_paths=["//", "/admin"],
    )

    assert "//" not in seen
    assert "/admin" in seen
    assert result["requests_made"] == 4
