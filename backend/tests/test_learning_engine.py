from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import knowledge_store as knowledge_module
from app import learning_engine as learning_module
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
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    return organization


def test_learning_record_generates_reviewable_drafts_idempotently(
    tmp_path, monkeypatch
) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查目标并沉淀经验",
        "https://example.com/app",
        organization["scopes"],
    )
    store_module.update_task(
        task["id"],
        status="COMPLETED",
        phase="completed",
        coverage={
            "limitations": ["Nuclei 未安装，未执行本地受限模板。"],
            "tools": [],
        },
    )
    store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="被人工标记为误报的候选",
        severity="LOW",
        status="FALSE_POSITIVE",
        category="config",
        cwe="CWE-693",
        cve="",
        asset="https://example.com/app",
        endpoint="/",
        evidence={"verification": "人工复核后判定误报"},
        impact="impact",
        remediation="remediation",
        source="Native Agent",
        fingerprint="learning-fp",
    )
    before = knowledge_module.knowledge_overview()["items"]

    record = learning_module.build_task_learning(task["id"])

    assert record is not None
    assert record["record_type"] == "task_learning"
    assert record["payload"]["findings"]["by_status"]["FALSE_POSITIVE"] == 1
    assert record["payload"]["coverage_gaps"]
    suggestions = record["payload"]["suggestions"]
    assert len(suggestions) >= 2
    assert all(item["status"] == "draft" for item in suggestions)
    assert any(item["suggestion_type"] == "coverage_gap" for item in suggestions)
    assert any(
        item["suggestion_type"] == "false_positive_refinement"
        for item in suggestions
    )
    after = knowledge_module.knowledge_overview()["items"]
    assert after == before + len(suggestions)

    second = learning_module.build_task_learning(task["id"])
    assert second is not None
    assert second["id"] == record["id"]
    assert knowledge_module.knowledge_overview()["items"] == after
    assert len(learning_module.list_learning_records(task_id=task["id"])) == 1

    drafts = [
        item
        for item in knowledge_module.list_knowledge_page(status="draft", limit=50)[0]
        if item["external_id"].startswith(f"LEARN-{task['id']}-")
    ]
    assert len(drafts) == len(suggestions)
    assert all(item["source_name"] == "自进化学习引擎" for item in drafts)
