from dataclasses import replace
from time import sleep

from app import config as config_module
from app import db as db_module
from app import store as store_module


def finding_payload(task_id: str, title: str) -> dict[str, object]:
    return {
        "task_id": task_id,
        "project_id": "proj_default",
        "organization_id": "org_lab",
        "title": title,
        "severity": "high",
        "status": "confirmed",
        "category": "sensitive-exposure",
        "cwe": "CWE-538",
        "cve": "",
        "asset": "http://127.0.0.1:8000/lab/demo",
        "endpoint": "/.env",
        "evidence": {
            "method": "GET",
            "url": "http://127.0.0.1:8000/lab/demo/.env",
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "verification": "verification",
        },
        "impact": "impact",
        "remediation": "remediation",
        "source": "Native Agent",
        "fingerprint": "same-fingerprint",
    }


def test_global_findings_dedupe_while_task_history_is_preserved(tmp_path, monkeypatch) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()

    first_task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "first task",
        "http://127.0.0.1:8000/lab/demo",
        ["http://127.0.0.1:8000/lab/demo"],
    )
    store_module.upsert_finding(**finding_payload(first_task["id"], "older result"))
    sleep(0.01)
    second_task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "second task",
        "http://127.0.0.1:8000/lab/demo",
        ["http://127.0.0.1:8000/lab/demo"],
    )
    store_module.upsert_finding(**finding_payload(second_task["id"], "newer result"))

    deduplicated = store_module.list_findings(deduplicate=True)
    first_history = store_module.list_findings(task_id=first_task["id"])
    second_history = store_module.list_findings(task_id=second_task["id"])

    assert len(deduplicated) == 1
    assert deduplicated[0]["task_id"] == second_task["id"]
    assert deduplicated[0]["title"] == "newer result"
    assert len(first_history) == 1
    assert len(second_history) == 1
    assert store_module.overview()["findings_total"] == 1
