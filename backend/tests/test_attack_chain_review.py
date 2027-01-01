from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.create_organization(
        "proj_default",
        "攻击链复核测试单位",
        "AUTH-CHAIN-1",
        ["https://example.test"],
    )
    return organization


def _task(organization, *, status: str, name: str) -> dict:
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt=name,
        target="https://example.test",
        scope_snapshot=["https://example.test"],
        mode="autonomous",
    )
    store_module.update_task(task["id"], status=status, finished_at=None)
    return task


def _seed_chain_pair(task: dict) -> None:
    web_evidence = {
        "evidence_kind": "web",
        "method": "GET",
        "url": "https://example.test/debug",
        "status": 200,
        "headers": {},
        "verification": "响应直接返回明文凭据",
    }
    store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="接口响应直接返回明文凭据",
        severity="HIGH",
        status="CONFIRMED",
        category="credential",
        cwe="CWE-798",
        cve="",
        asset=task["target"],
        endpoint="/users/v1/_debug",
        evidence=web_evidence,
        impact="",
        remediation="",
        source="test",
        fingerprint="chain-secret",
    )
    store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="可跨用户写入他人对象",
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="access-control",
        cwe="CWE-862",
        cve="",
        asset=task["target"],
        endpoint="/users/v1/admin/email",
        evidence={"evidence_kind": "web", "verification": "越权写入成功"},
        impact="",
        remediation="",
        source="test",
        fingerprint="chain-consumer",
    )


def _chain_edges(task_id: str) -> list[dict]:
    return [
        edge
        for edge in store_module.get_task_graph(task_id)["edges"]
        if edge["relation"] == "credential_context_for"
    ]


def test_bulk_dismiss_only_touches_terminal_tasks(tmp_path, monkeypatch) -> None:
    organization = _configure(tmp_path, monkeypatch)
    finished = _task(organization, status="COMPLETED", name="已完成任务")
    running = _task(organization, status="RUNNING", name="进行中任务")
    for task in (finished, running):
        _seed_chain_pair(task)
        store_module.build_task_graph(task["id"])
    assert len(_chain_edges(finished["id"])) == 1
    assert len(_chain_edges(running["id"])) == 1

    preview = store_module.dismiss_historical_chain_reviews(dry_run=True)
    assert preview == {
        "dismissed": 0,
        "would_dismiss": 1,
        "tasks": 1,
        "dry_run": True,
    }
    assert _chain_edges(finished["id"])[0]["status"] == "NEEDS_REVIEW"

    result = store_module.dismiss_historical_chain_reviews(reviewer="本地操作员")
    assert result["dismissed"] == 1
    assert result["tasks"] == 1
    assert _chain_edges(finished["id"])[0]["status"] == "REJECTED"
    assert _chain_edges(finished["id"])[0]["reviewer"] == "本地操作员"
    assert _chain_edges(running["id"])[0]["status"] == "NEEDS_REVIEW"


def test_rebuild_keeps_review_decisions(tmp_path, monkeypatch) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = _task(organization, status="COMPLETED", name="复核保留任务")
    _seed_chain_pair(task)
    store_module.build_task_graph(task["id"])
    edge_id = _chain_edges(task["id"])[0]["id"]
    store_module.review_attack_edge(
        edge_id, decision="REJECTED", reviewer="本地操作员"
    )

    store_module.build_task_graph(task["id"])

    rebuilt = _chain_edges(task["id"])[0]
    assert rebuilt["status"] == "REJECTED"
    assert rebuilt["reviewer"] == "本地操作员"
