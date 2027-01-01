from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_module
from app.agent import orchestrator
from app.agent.request_spec import PlannedProbe
from app.http_validation import _replay_contract


def _setup(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "session-replay.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, traffic_module):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()
    org = store_module.get_organization("org_lab")
    task = store_module.create_task_record(
        "proj_default",
        org["id"],
        "session replay",
        "https://target.test",
        ["https://target.test"],
    )
    session_id = store_module.create_agent_session(
        task["id"],
        headers={"Authorization": "Bearer token-1"},
        cookies={"token": "token-1", "sid": "cookie-1"},
    )
    return task, session_id


def test_hydrate_session_auth_injects_bearer_and_cookie(
    tmp_path, monkeypatch
) -> None:
    task, session_id = _setup(tmp_path, monkeypatch)
    probe = PlannedProbe(
        method="GET",
        path="/rest/user/whoami",
        purpose="验证登录会话",
        session_id=session_id,
    )

    hydrated = orchestrator._hydrate_session_auth(task["id"], [probe])[0]

    assert hydrated.headers["Authorization"] == "Bearer token-1"
    assert "token=token-1" in hydrated.headers["Cookie"]
    assert "sid=cookie-1" in hydrated.headers["Cookie"]


def test_hydrate_session_auth_rejects_missing_session(
    tmp_path, monkeypatch
) -> None:
    task, _session_id = _setup(tmp_path, monkeypatch)
    probe = PlannedProbe(
        method="GET",
        path="/rest/user/whoami",
        purpose="验证登录会话",
        session_id="s999",
    )

    with pytest.raises(ValueError, match="不存在"):
        orchestrator._hydrate_session_auth(task["id"], [probe])


def test_replay_contract_allows_session_without_raw_tokens() -> None:
    probe = PlannedProbe(
        method="GET",
        path="/rest/user/whoami",
        purpose="验证登录会话",
        session_id="s3",
    )

    contract = _replay_contract(probe)

    assert contract["safe"] is True
    assert contract["spec"]["session_id"] == "s3"
    assert "Authorization" not in (contract["spec"].get("headers") or {})


def test_replay_contract_still_blocks_explicit_identity_header() -> None:
    probe = PlannedProbe(
        method="GET",
        path="/rest/user/whoami",
        purpose="验证登录会话",
        headers={"Authorization": "Bearer explicit-token"},
        session_id="s3",
    )

    contract = _replay_contract(probe)

    assert contract["safe"] is False
    assert contract["spec"] is None
