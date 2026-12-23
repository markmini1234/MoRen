from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent import orchestrator as orchestrator_module
from app.agent.orchestrator import NativeOrchestrator
from app.agent.request_spec import PlannedProbe
from app.models import AuthProfileCreate
from app.session_auth import login_auth_profile


def test_auth_headers_reject_host_and_newline_injection() -> None:
    with pytest.raises(ValidationError, match="不支持的认证头"):
        AuthProfileCreate(
            organization_id="org_lab",
            name="bad",
            role="user",
            headers={"Host": "evil.example.com"},
        )
    with pytest.raises(ValidationError, match="值无效"):
        AuthProfileCreate(
            organization_id="org_lab",
            name="bad",
            role="user",
            headers={"Authorization": "Bearer token\r\nX-Evil: 1"},
        )


def test_auth_profile_api_shape_never_returns_secret() -> None:
    profile = AuthProfileCreate(
        organization_id="org_lab",
        name="Admin",
        role="admin",
        headers={"Authorization": "Bearer super-secret-token"},
    )
    assert profile.headers["authorization"] == "Bearer super-secret-token"


async def test_login_profile_extracts_session_cookie(monkeypatch) -> None:
    captured: dict = {}
    original_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["method"] = request.method
        captured["body"] = request.content
        return httpx.Response(
            200,
            headers={
                "set-cookie": "session=abc; Path=/; HttpOnly",
                "authorization": "Bearer issued",
            },
            json={"ok": True},
        )

    transport = httpx.MockTransport(handler)

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client(*args, **kwargs)

    monkeypatch.setattr(
        "app.session_auth.httpx.AsyncClient",
        fake_client,
    )

    session = await login_auth_profile(
        target="https://example.com",
        scopes=["https://example.com"],
        profile={
            "id": "auth_1",
            "name": "Admin",
            "secret_headers": {"x-static": "value"},
            "login_path": "/login",
            "login_method": "POST",
            "login_body_json": {"username": "demo", "password": "demo"},
            "login_content_type": "application/json",
        },
    )

    assert session["logged_in"] is True
    assert session["cookie_count"] == 1
    assert session["headers"]["cookie"] == "session=abc"
    assert session["headers"]["authorization"] == "Bearer issued"
    assert captured["method"] == "POST"
    assert captured["url"].endswith("/login")


async def test_login_profile_extracts_json_bearer_token(monkeypatch) -> None:
    original_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"auth_token": "abc.def.ghi"},
        )

    transport = httpx.MockTransport(handler)

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client(*args, **kwargs)

    monkeypatch.setattr(
        "app.session_auth.httpx.AsyncClient",
        fake_client,
    )

    session = await login_auth_profile(
        target="http://example.com",
        scopes=["http://example.com"],
        profile={
            "id": "auth_json",
            "name": "JSON user",
            "secret_headers": {},
            "login_path": "/users/v1/login",
            "login_method": "POST",
            "login_body_json": {"username": "u", "password": "p"},
            "login_content_type": "application/json",
        },
    )

    assert session["logged_in"] is True
    assert session["headers"]["authorization"] == "Bearer abc.def.ghi"


def _configure_database(tmp_path: Path, monkeypatch) -> tuple[dict, dict, dict]:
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
    high = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=organization["id"],
        name="Admin",
        role="admin",
        headers={"authorization": "Bearer high-secret"},
    )
    low = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=organization["id"],
        name="Viewer",
        role="viewer",
        headers={"authorization": "Bearer low-secret"},
    )
    return organization, high, low


def test_public_auth_profile_is_masked(tmp_path: Path, monkeypatch) -> None:
    _, high, _ = _configure_database(tmp_path, monkeypatch)
    serialized = str(high)
    assert "high-secret" not in serialized
    assert high["masked_headers"]["authorization"].startswith("••")
    secret = store_module.get_auth_profile_secret(high["id"])
    assert secret is not None
    assert secret["secret_headers"]["authorization"] == "Bearer high-secret"


def test_auth_profile_persists_login_config_without_public_body(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _, high, _ = _configure_database(tmp_path, monkeypatch)
    profile = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=high["organization_id"],
        name="Login user",
        role="user",
        headers={"cookie": "session=existing"},
        login_path="/users/v1/login",
        login_method="POST",
        login_body={"username": "demo", "password": "demo"},
        login_content_type="application/json",
    )

    assert profile["login_path"] == "/users/v1/login"
    assert "login_body_json" not in profile
    secret = store_module.get_auth_profile_secret(profile["id"])
    assert secret is not None
    assert secret["login_body_json"] == {
        "username": "demo",
        "password": "demo",
    }


async def test_l2_access_task_creates_review_candidate(
    tmp_path: Path, monkeypatch
) -> None:
    organization, high, low = _configure_database(tmp_path, monkeypatch)
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get("authorization") == "Bearer high-secret":
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    content=b'{"role":"admin","items":[1,2]}',
                )
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"role":"admin","items":[1,2]}',
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.agent.access.httpx.AsyncClient", client_factory)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="L2 access comparison",
        target="http://example.com/app",
        scope_snapshot=["http://example.com/app"],
        mode="access",
        task_config={
            "path": "/admin",
            "high_profile_id": high["id"],
            "low_profile_id": low["id"],
            "expect_low_denied": True,
        },
    )

    await NativeOrchestrator()._run(task["id"])

    completed = store_module.get_task(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    findings = store_module.list_findings(task_id=task["id"])
    assert len(findings) == 1
    assert findings[0]["status"] == "NEEDS_REVIEW"
    assert findings[0]["category"] == "broken-access-control"
    assert "secret" not in str(findings[0]["evidence"])
    executions = store_module.list_tool_executions(task["id"])
    assert executions[0]["tool_id"] == "access-compare"
    assert executions[0]["action_level"] == 2


async def test_task_auth_context_logs_in_then_injects_both_sides(
    tmp_path: Path, monkeypatch
) -> None:
    organization, _, _ = _configure_database(tmp_path, monkeypatch)
    admin = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=organization["id"],
        name="Admin",
        role="admin",
        headers={"x-static": "admin"},
        login_path="/users/v1/login",
        login_method="POST",
        login_body={"username": "admin", "password": "admin-pass"},
        login_content_type="application/json",
    )
    viewer = store_module.create_auth_profile(
        project_id="proj_default",
        organization_id=organization["id"],
        name="Viewer",
        role="user",
        headers={"x-static": "viewer"},
        login_path="/users/v1/login",
        login_method="POST",
        login_body={"username": "viewer", "password": "viewer-pass"},
        login_content_type="application/json",
    )

    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            import json

            body = json.loads(request.content or b"{}")
            username = body.get("username", "anon")
            return httpx.Response(
                200,
                headers={
                    "set-cookie": f"session={username}; Path=/; HttpOnly",
                },
                json={"ok": True},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(
        "app.session_auth.httpx.AsyncClient", client_factory
    )

    task = {
        "organization_id": organization["id"],
        "scope_snapshot": ["http://example.com"],
        "task_config": {"auth_profile_ids": [admin["id"], viewer["id"]]},
    }
    profiles, headers_by_profile = await orchestrator_module._task_auth_context(
        task, "http://example.com"
    )

    assert {profile["id"] for profile in profiles} == {
        admin["id"],
        viewer["id"],
    }
    assert all(profile["logged_in"] for profile in profiles)
    assert headers_by_profile[admin["id"]]["cookie"] == "session=admin"
    assert headers_by_profile[viewer["id"]]["cookie"] == "session=viewer"

    probe = PlannedProbe(
        path="/users/v1/admin",
        purpose="比较管理员与普通用户的对象授权",
        auth_profile_id=viewer["id"],
        headers={"X-Test": "same"},
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/users/v1/admin",
                "headers": {"X-Test": "same"},
                "auth_profile_id": admin["id"],
            },
        },
    )
    hydrated = orchestrator_module._hydrate_probe_auth(
        [probe], headers_by_profile
    )

    assert hydrated[0].headers["cookie"] == "session=viewer"
    assert hydrated[0].headers["x-static"] == "viewer"
    assert hydrated[0].validation.control.headers["cookie"] == "session=admin"
    assert hydrated[0].validation.control.headers["x-static"] == "admin"
