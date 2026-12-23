from dataclasses import replace
from types import SimpleNamespace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.orchestrator import (
    NativeOrchestrator,
    _filter_candidates_by_severity,
    _minimum_severity_from_prompt,
    _normalize_planned_paths,
    _normalize_planned_requests,
)
from app.agent.provider import PlannedProbe
from app.agent.tooling import ToolFinding
from app.models import TaskCreate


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


def test_prompt_severity_threshold_filters_lower_candidates() -> None:
    assert _minimum_severity_from_prompt("挖漏洞，只要中危及以上漏洞") == "MEDIUM"
    assert _minimum_severity_from_prompt("only high and above findings") == "HIGH"
    candidates = [
        SimpleNamespace(severity="LOW", title="low"),
        SimpleNamespace(severity="MEDIUM", title="medium"),
        SimpleNamespace(severity="HIGH", title="high"),
    ]
    kept, suppressed, minimum = _filter_candidates_by_severity(
        candidates,
        "只要中危及以上漏洞",
    )
    assert minimum == "MEDIUM"
    assert suppressed == 1
    assert [item.title for item in kept] == ["medium", "high"]


def test_invalid_model_paths_are_skipped_without_failing_the_task() -> None:
    paths, rejected = _normalize_planned_paths(
        [
            SimpleNamespace(path="//www.tetegu.com/vip/vip.php"),
            SimpleNamespace(path="/php/getjson.php"),
            SimpleNamespace(path="/safe/path"),
        ]
    )

    assert paths == ["/php/getjson.php", "/safe/path"]
    assert len(rejected) == 1
    assert "//www.tetegu.com" in rejected[0]


def test_structured_requests_are_kept_and_deduplicated_by_request_identity() -> None:
    requests, rejected = _normalize_planned_requests(
        [
            {
                "method": "POST",
                "path": "/api/orders",
                "body": {"quantity": 1},
                "purpose": "验证订单数量下限",
            },
            {
                "method": "POST",
                "path": "/api/orders",
                "body": {"quantity": 1},
                "purpose": "重复请求",
            },
            PlannedProbe(
                method="POST",
                path="/api/orders",
                body={"quantity": 0},
                purpose="验证零数量业务规则",
            ),
            {
                "method": "POST",
                "path": "/api/orders",
                "headers": {"Host": "outside.example"},
                "purpose": "伪造 Host",
            },
        ]
    )

    assert [request.body for request in requests] == [
        {"quantity": 1},
        {"quantity": 0},
    ]
    assert len(rejected) == 1
    assert "由执行器控制" in rejected[0]


def test_persisted_findings_respect_prompt_severity_threshold(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="检查目标，只要中危及以上漏洞",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    findings = [
        ToolFinding(
            rule_id="low-rule",
            title="低危项",
            severity="LOW",
            status="NEEDS_REVIEW",
            category="information-disclosure",
            cwe="CWE-200",
            asset="https://example.com",
            endpoint="/",
            evidence={"verification": "test"},
            impact="low",
            remediation="fix",
            source="test",
            fingerprint="low-fingerprint",
        ),
        ToolFinding(
            rule_id="medium-rule",
            title="中危项",
            severity="MEDIUM",
            status="NEEDS_REVIEW",
            category="security-misconfiguration",
            cwe="CWE-693",
            asset="https://example.com",
            endpoint="/debug",
            evidence={"verification": "test"},
            impact="medium",
            remediation="fix",
            source="test",
            fingerprint="medium-fingerprint",
        ),
    ]

    persisted = NativeOrchestrator()._persist_finding_candidates(
        task,
        findings,
        asset="https://example.com",
        tool_id="test-tool",
    )

    assert [item["title"] for item in persisted] == ["中危项"]
    events = store_module.get_events(task["id"])
    assert any(event["title"] == "已按严重度要求过滤" for event in events)


def test_web_tasks_default_to_api_recon_while_source_tasks_stay_disabled() -> None:
    web = TaskCreate(
        organization_id="org_lab",
        prompt="检查授权目标并寻找中危及以上漏洞",
        mode="web",
    )
    source = TaskCreate(
        organization_id="org_lab",
        prompt="审计授权源码快照中的安全问题",
        mode="source",
        source_id="source-1",
    )

    assert web.api_recon_enabled is True
    assert source.api_recon_enabled is False
