from __future__ import annotations

from dataclasses import replace

from fastapi.testclient import TestClient

from app import config as config_module
from app import db as db_module
from app import main as main_module
from app import report as report_module
from app import security as security_module
from app import store as store_module
from app.agent.http_guard import evaluate_http_probe_guard
from app.agent.request_spec import PlannedProbe
from app.honeypot import honeypot_is_active, quarantine_block, quarantine_policy
from app.main import app
from app.netguard import (
    clear_quarantine_list,
    is_quarantined,
    quarantine_endpoint,
)
from app.report import render_markdown_report
from app.store import (
    create_organization,
    create_task_record,
    fetch_one,
    get_task,
    release_task_honeypot_quarantine,
    update_asset_risk,
    update_task,
)


def _configure(tmp_path, monkeypatch) -> TestClient:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
        frontend_dist=tmp_path / "no-frontend-dist",
    )
    for module in (
        config_module,
        db_module,
        store_module,
        main_module,
        security_module,
        report_module,
    ):
        if hasattr(module, "config"):
            monkeypatch.setattr(module, "config", test_config)
    clear_quarantine_list()
    db_module.initialize_database(test_config.db_path)
    return TestClient(app, base_url="http://127.0.0.1:8000")


def _create_quarantined_task() -> dict:
    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(
        project["id"],
        "Honeypot Test Org",
        "AUTH-HP",
        ["http://127.0.0.1:3000"],
    )
    task = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="对 http://127.0.0.1:3000 进行授权渗透测试",
        target="http://127.0.0.1:3000",
        scope_snapshot=["http://127.0.0.1:3000"],
        mode="web",
    )
    quarantine_hp = {
        "score": 75,
        "suspected": True,
        "action": "quarantine",
        "signals": ["tarpit:11159ms", "catch_all:identical_body_paths=13"],
        "threshold": 50,
        "quarantined_assets": [task["target"]],
        "policy": {"quarantined": True, "timeout_seconds": 5.0},
    }
    update_task(
        task["id"],
        coverage={"mode": "recon_pipeline", "honeypot": quarantine_hp, "marker": "keep-me"},
    )
    from app.db import execute, now_iso

    execute(
        """
        INSERT INTO asset_nodes (id, project_id, organization_id, kind, natural_key, label, first_seen_at, last_seen_at)
        VALUES (?, ?, ?, 'web_asset', ?, ?, ?, ?)
        ON CONFLICT DO NOTHING
        """,
        (
            f"asset_{task['id']}",
            project["id"],
            org["id"],
            task["target"],
            task["target"],
            now_iso(),
            now_iso(),
        ),
    )
    updated = update_asset_risk(
        org["id"], task["target"], {"type": "honeypot", **quarantine_hp}
    )
    assert updated >= 1
    quarantine_endpoint(task["target"])
    task = get_task(task["id"])
    assert task is not None
    task["_org"] = org
    return task


def _post_probe() -> PlannedProbe:
    return PlannedProbe(
        method="POST",
        path="/rest/user/login",
        body={"email": "a@b.c", "password": "' OR 1=1--"},
        purpose="test login",
    )


def test_quarantine_block_and_guard_block_mutation_then_release(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_quarantined_task()
    assert honeypot_is_active(task)
    assert quarantine_policy(task)["quarantined"] is True
    assert quarantine_block(task, _post_probe()) is not None
    allowed, blocked = evaluate_http_probe_guard(task, _post_probe())
    assert allowed is False
    assert blocked is not None and blocked.get("rule") == "honeypot_quarantine"

    cleared = release_task_honeypot_quarantine(task["id"], note="Juice Shop lab")
    assert cleared is not None and cleared["was_suspected"] is True

    updated = get_task(task["id"])
    assert updated is not None
    hp = updated["coverage"]["honeypot"]
    assert hp["manual_override"] == "released"
    assert hp["suspected"] is False
    assert hp["score"] == 75
    assert hp["manual_override_note"] == "Juice Shop lab"
    assert updated["coverage"]["marker"] == "keep-me"
    assert honeypot_is_active(updated) is False
    assert quarantine_policy(updated)["quarantined"] is False
    assert quarantine_block(updated, _post_probe()) is None

    allowed, blocked = evaluate_http_probe_guard(updated, _post_probe())
    assert allowed is True, blocked

    asset_row = fetch_one(
        "SELECT asset_risk FROM asset_nodes WHERE organization_id = ? AND natural_key = ?",
        (task["organization_id"], task["target"]),
    )
    assert asset_row is not None and asset_row["asset_risk"] == "{}"
    clear_quarantine_list()


def test_stale_runtime_coverage_writeback_does_not_reenable_quarantine(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_quarantined_task()
    stale_snapshot = dict(task["coverage"])

    release_task_honeypot_quarantine(task["id"])

    stale_snapshot["some_other_loop_field"] = 42
    update_task(task["id"], progress=45, coverage=stale_snapshot)

    reloaded = get_task(task["id"])
    assert reloaded is not None
    hp = reloaded["coverage"]["honeypot"]
    assert hp["manual_override"] == "released"
    assert hp["suspected"] is False
    assert hp["action"] == "allow"
    assert hp["quarantined_assets"] == []
    assert reloaded["coverage"]["some_other_loop_field"] == 42
    assert reloaded["progress"] == 45

    report_md = render_markdown_report(reloaded, task["_org"], [])
    assert "蜜罐隔离：评分" not in report_md


def test_release_api_endpoint_and_audit_log(tmp_path, monkeypatch) -> None:
    client = _configure(tmp_path, monkeypatch)
    task = _create_quarantined_task()
    assert is_quarantined(task["target"])
    from app.security import get_api_token

    headers = {"x-aipentest-token": get_api_token()}
    resp = client.post(
        f"/api/tasks/{task['id']}/honeypot/release",
        json={"note": "确认为 Juice Shop"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == task["id"]
    assert body["coverage"]["honeypot"]["manual_override"] == "released"
    assert body["coverage"]["honeypot"]["suspected"] is False
    assert not is_quarantined(task["target"])

    again = client.post(f"/api/tasks/{task['id']}/honeypot/release", headers=headers)
    assert again.status_code == 200

    missing = client.post(
        "/api/tasks/nonexistent-task/honeypot/release",
        json={},
        headers=headers,
    )
    assert missing.status_code == 404

    audit_row = fetch_one(
        "SELECT actor, detail FROM audit_logs WHERE action = 'task.honeypot_quarantine_released' ORDER BY rowid DESC LIMIT 1"
    )
    assert audit_row is not None and audit_row["actor"] == "本地操作员"
    event = fetch_one(
        "SELECT title, detail FROM task_events WHERE task_id = ? AND title = '人工解除蜜罐隔离' ORDER BY id DESC LIMIT 1",
        (task["id"],),
    )
    assert event is not None and "非蜜罐" in event["detail"]
    clear_quarantine_list()


def test_is_quarantined_alone_does_not_block_after_release_marker(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_quarantined_task()
    release_task_honeypot_quarantine(task["id"])
    quarantine_endpoint(task["target"])
    released_task = get_task(task["id"])
    assert released_task is not None
    allowed, reason = evaluate_http_probe_guard(released_task, _post_probe())
    assert allowed is True, reason
    clear_quarantine_list()
