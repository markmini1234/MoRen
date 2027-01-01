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


def _finding(
    task_id: str,
    title: str,
    fingerprint: str,
    severity: str,
    organization_id: str = "org_lab",
) -> dict[str, object]:
    return {
        "task_id": task_id,
        "project_id": "proj_default",
        "organization_id": organization_id,
        "title": title,
        "severity": severity,
        "status": "NEEDS_REVIEW",
        "category": "test",
        "cwe": "CWE-200",
        "cve": "",
        "asset": "https://example.com",
        "endpoint": f"/{fingerprint}",
        "evidence": {"verification": "test"},
        "impact": "impact",
        "remediation": "remediation",
        "source": "Native Agent",
        "fingerprint": fingerprint,
    }


def test_task_page_filters_and_paginates_without_duplicates(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    for index in range(5):
        store_module.create_task_record(
            "proj_default",
            "org_lab",
            f"alpha coverage task {index}",
            f"https://example.com/app/{index}",
            ["https://example.com"],
        )
    store_module.create_task_record(
        "proj_default",
        "org_lab",
        "literal 100% coverage task",
        "https://example.com/percent",
        ["https://example.com"],
    )

    first, total = store_module.list_tasks_page(limit=2, offset=0)
    second, second_total = store_module.list_tasks_page(limit=2, offset=2)
    filtered, filtered_total = store_module.list_tasks_page(
        limit=10,
        query="alpha",
        status="QUEUED",
    )
    literal, literal_total = store_module.list_tasks_page(limit=10, query="%")

    assert total == second_total == 6
    assert len(first) == len(second) == 2
    assert {item["id"] for item in first}.isdisjoint({item["id"] for item in second})
    assert filtered_total == 5
    assert all("alpha" in item["prompt"] for item in filtered)
    assert literal_total == 1
    assert literal[0]["prompt"].startswith("literal 100%")


def test_finding_page_uses_global_dedupe_and_server_filters(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task_ids = [
        store_module.create_task_record(
            "proj_default",
            "org_lab",
            f"finding task {index}",
            f"https://example.com/{index}",
            ["https://example.com"],
        )["id"]
        for index in range(2)
    ]
    for index, severity in enumerate(["LOW", "HIGH", "HIGH", "MEDIUM"]):
        store_module.upsert_finding(
            **_finding(task_ids[0], f"title {index}", f"fp-{index}", severity)
        )
    store_module.upsert_finding(
        **_finding(task_ids[1], "newer duplicate", "fp-0", "LOW")
    )

    first, total = store_module.list_findings_page(limit=2, offset=0, deduplicate=True)
    second, second_total = store_module.list_findings_page(
        limit=2,
        offset=2,
        deduplicate=True,
    )
    high, high_total = store_module.list_findings_page(
        limit=10,
        severity="HIGH",
        deduplicate=True,
    )
    queried, queried_total = store_module.list_findings_page(
        limit=10,
        query="newer duplicate",
        deduplicate=True,
    )

    assert total == second_total == 4
    assert len(first) == len(second) == 2
    assert {item["id"] for item in first}.isdisjoint({item["id"] for item in second})
    assert high_total == 2
    assert {item["severity"] for item in high} == {"HIGH"}
    assert queried_total == 1
    assert queried[0]["title"] == "newer duplicate"
    summary = store_module.overview()
    assert summary["findings_total"] == 4
    assert summary["assets_total"] == 1
    assert summary["task_status_counts"]["QUEUED"] == 2


def test_task_findings_and_overview_are_scoped_by_organization(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    second_org = store_module.create_organization(
        "proj_default",
        "第二授权单位",
        "AUTH-2",
        ["https://second.example"],
    )
    first_task = store_module.create_task_record(
        "proj_default",
        "org_lab",
        "first organization task",
        "https://example.com/first",
        ["https://example.com"],
    )
    second_task = store_module.create_task_record(
        "proj_default",
        second_org["id"],
        "second organization task",
        "https://second.example/app",
        ["https://second.example"],
    )
    store_module.upsert_finding(
        **_finding(
            first_task["id"],
            "first organization finding",
            "shared-fingerprint",
            "HIGH",
        )
    )
    store_module.upsert_finding(
        **_finding(
            second_task["id"],
            "second organization finding",
            "shared-fingerprint",
            "LOW",
            second_org["id"],
        )
    )

    first_tasks, first_task_total = store_module.list_tasks_page(
        organization_id="org_lab"
    )
    second_tasks, second_task_total = store_module.list_tasks_page(
        organization_id=second_org["id"]
    )
    assert first_task_total == 1
    assert second_task_total == 1
    assert first_tasks[0]["id"] == first_task["id"]
    assert second_tasks[0]["id"] == second_task["id"]

    first_findings, first_finding_total = store_module.list_findings_page(
        organization_id="org_lab",
        deduplicate=True,
    )
    second_findings, second_finding_total = store_module.list_findings_page(
        organization_id=second_org["id"],
        deduplicate=True,
    )
    assert first_finding_total == 1
    assert second_finding_total == 1
    assert first_findings[0]["title"] == "first organization finding"
    assert second_findings[0]["title"] == "second organization finding"

    first_overview = store_module.overview("org_lab")
    second_overview = store_module.overview(second_org["id"])
    assert first_overview["tasks_total"] == 1
    assert first_overview["findings_total"] == 1
    assert first_overview["severity_counts"]["HIGH"] == 1
    assert second_overview["tasks_total"] == 1
    assert second_overview["findings_total"] == 1
    assert second_overview["severity_counts"]["LOW"] == 1


def test_schedules_can_be_scoped_by_organization(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    second_org = store_module.create_organization(
        "proj_default",
        "第二授权单位",
        "AUTH-2",
        ["https://second.example"],
    )
    store_module.create_schedule(
        project_id="proj_default",
        organization_id="org_lab",
        name="first schedule",
        mode="web",
        prompt="check first",
        target="https://example.com",
        source_id=None,
        task_config={},
        interval_minutes=60,
        next_run_at=None,
    )
    store_module.create_schedule(
        project_id="proj_default",
        organization_id=second_org["id"],
        name="second schedule",
        mode="web",
        prompt="check second",
        target="https://second.example",
        source_id=None,
        task_config={},
        interval_minutes=60,
        next_run_at=None,
    )

    first = store_module.list_schedules(organization_id="org_lab")
    second = store_module.list_schedules(organization_id=second_org["id"])
    assert [item["name"] for item in first] == ["first schedule"]
    assert [item["name"] for item in second] == ["second schedule"]
    assert len(store_module.list_schedules()) == 2
