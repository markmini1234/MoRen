from dataclasses import replace

from app import config as config_module
from app import coverage_matrix as coverage_module
from app import db as db_module
from app import store as store_module
from app.agent.orchestrator import (
    NativeOrchestrator,
    _record_auth_boundary_coverage,
)
from app.agent.scanner import FetchedPage
from app.coverage_matrix import task_coverage_matrix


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


def test_task_todos_and_steering_persist_in_task_detail(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="运行状态持久化测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    todo = store_module.create_task_todo(
        task["id"],
        content="检查调试接口",
        target="https://example.com",
        source="planner",
        metadata={"path": "/debug"},
    )
    steering = store_module.add_task_steering(
        task["id"],
        "优先检查 JWT 作用域，不要继续目录枚举",
    )

    detail = store_module.task_detail(task["id"])

    assert detail is not None
    assert detail["todos"][0]["id"] == todo["id"]
    assert detail["todos"][0]["metadata"]["path"] == "/debug"
    assert detail["steering"][0]["id"] == steering["id"]
    assert detail["steering"][0]["status"] == "pending"

    store_module.update_task_todo(
        todo["id"],
        status="completed",
        metadata={"path": "/debug", "http_status": 404},
    )
    store_module.apply_task_steering([steering["id"]])
    refreshed = store_module.task_detail(task["id"])
    assert refreshed is not None
    assert refreshed["todos"][0]["status"] == "COMPLETED"
    assert refreshed["todos"][0]["metadata"]["http_status"] == 404
    assert refreshed["steering"][0]["status"] == "applied"


def test_task_detail_does_not_recompute_fingerprints_or_learning(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="读取已完成任务",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.update_task(task["id"], status="COMPLETED", phase="completed")

    def fail_if_called(task_id):
        raise AssertionError(f"详情读取不应重算 {task_id}")

    monkeypatch.setattr(
        "app.fingerprint_engine.sync_task_fingerprints", fail_if_called
    )
    monkeypatch.setattr("app.learning_engine.build_task_learning", fail_if_called)

    assert store_module.task_detail(task["id"])["status"] == "COMPLETED"


def test_operator_question_lifecycle_is_persisted(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="检查目标认证边界",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )

    question = store_module.create_operator_question(
        task["id"],
        "是否需要使用已授权的测试账号验证越权？",
        ["使用测试账号", "仅做未认证探测"],
    )
    assert question["status"] == "PENDING"
    assert question["options"] == ["使用测试账号", "仅做未认证探测"]

    detail = store_module.task_detail(task["id"])
    assert detail is not None
    assert detail["questions"][0]["id"] == question["id"]
    assert detail["questions"][0]["status"] == "PENDING"

    answered = store_module.answer_operator_question(
        question["id"],
        answer="使用测试账号，账号已在授权范围内",
        answered_by="本地操作员",
    )
    assert answered is not None
    assert answered["status"] == "ANSWERED"
    assert answered["answered_by"] == "本地操作员"

    pending = store_module.list_operator_questions(
        task["id"], status="PENDING"
    )
    assert pending == []


def test_cancelled_task_closes_pending_questions(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="检查目标认证边界",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.create_operator_question(task["id"], "需要确认测试账号吗？")

    store_module.close_pending_operator_questions(
        task["id"], reason="任务已取消"
    )

    questions = store_module.list_operator_questions(task["id"])
    assert questions[0]["status"] == "CANCELLED"


def test_steering_is_consumed_even_when_planner_falls_back(
    tmp_path, monkeypatch
) -> None:
    """模型规划失败时，纠偏提示也必须被消费，不能永远挂在 pending。"""

    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="检查注入与越权",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    steering = store_module.add_task_steering(
        task["id"], "优先验证认证边界，不要继续目录枚举"
    )

    pending = store_module.list_task_steering(task["id"], status="pending")
    assert [item["id"] for item in pending] == [steering["id"]]

    store_module.apply_task_steering([item["id"] for item in pending])

    remaining = store_module.list_task_steering(task["id"], status="pending")
    assert remaining == []
    applied = store_module.list_task_steering(task["id"], status="applied")
    assert [item["id"] for item in applied] == [steering["id"]]


async def test_cancelling_task_closes_pending_todos_explicitly(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="取消任务时关闭待办",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    todo = store_module.create_task_todo(
        task["id"],
        content="检查尚未执行的路径",
        target="https://example.com",
        source="planner",
        metadata={"path": "/pending"},
    )
    steering = store_module.add_task_steering(
        task["id"],
        "优先检查认证边界",
    )

    cancelled = await NativeOrchestrator().cancel(task["id"])

    assert cancelled is not None
    assert cancelled["status"] == "CANCELLED"
    detail = store_module.task_detail(task["id"])
    assert detail is not None
    assert detail["todos"][0]["id"] == todo["id"]
    assert detail["todos"][0]["status"] == "CANCELLED"
    assert "操作员取消" in detail["todos"][0]["metadata"]["terminal_reason"]
    assert detail["steering"][0]["id"] == steering["id"]
    assert detail["steering"][0]["status"] == "unapplied"


def test_coverage_matrix_separates_findings_tested_and_untested_domains(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="覆盖矩阵测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id="org_lab",
        title="SQL 注入",
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="INJECTION",
        cwe="CWE-89",
        cve="",
        asset="https://example.com",
        endpoint="/search",
        evidence={"verification": "test"},
        impact="impact",
        remediation="fix",
        source="test",
        fingerprint="sql-fingerprint",
    )
    store_module.add_coverage_entry(
        task["id"],
        category="service_surface",
        target="https://example.com",
        outcome="completed",
        evidence_ref="http-recon",
    )

    matrix = task_coverage_matrix(task["id"])
    cells = matrix["assets"][0]["cells"]

    assert cells["injection"]["status"] == "finding"
    assert cells["service_surface"]["status"] == "tested"
    assert cells["access_control"]["status"] == "untested"
    assert matrix["summary"]["tested"] == 2
    assert matrix["summary"]["untested"] >= 6
    assert len(matrix["domains"]) == 14


def test_matrix_uses_asset_graph_and_explicit_domains(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="资产图覆盖矩阵测试",
        target="https://example.com",
        scope_snapshot=["*.example.com"],
        mode="web",
    )
    store_module.update_task(
        task["id"],
        coverage={
            "domain_recon": {
                "enabled": True,
                "status": "completed",
                "observations": [
                    {
                        "host": "api.example.com",
                        "source": "certificate_transparency",
                        "detail": "证书透明日志",
                        "addresses": ["203.0.113.10"],
                        "in_scope": True,
                    }
                ],
                "limitations": [],
            }
        },
    )
    store_module.build_task_graph(task["id"])
    store_module.add_coverage_entry(
        task["id"],
        category="api-security",
        target="api.example.com",
        outcome="no_finding",
        domains=["api_security"],
        confidence="high",
        requests=[
            {
                "path": "/api/users",
                "method": "GET",
                "assertion": "status_delta",
            }
        ],
    )

    matrix = task_coverage_matrix(task["id"])
    asset_rows = {
        row["asset"]: row
        for row in matrix["assets"]
    }

    assert "api.example.com" in asset_rows
    assert asset_rows["api.example.com"]["asset_type"] == "host"
    assert (
        asset_rows["api.example.com"]["cells"]["api_security"]["status"]
        == "tested"
    )
    assert (
        asset_rows["api.example.com"]["cells"]["api_security"]["confidence"]
        == "high"
    )


def test_partial_coverage_is_not_counted_as_tested(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="覆盖记账诚实性测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.add_coverage_entry(
        task["id"],
        category="injection",
        target="https://example.com",
        outcome="partial",
        domains=["injection"],
        confidence="low",
        requests=[{"path": "/", "method": "GET", "status": 200}],
    )
    store_module.add_coverage_entry(
        task["id"],
        category="xss",
        target="https://example.com",
        outcome="no_finding",
        domains=["xss"],
        confidence="high",
        requests=[{"assertion": "response_marker", "path": "/search"}],
    )

    matrix = task_coverage_matrix(task["id"])
    cells = matrix["assets"][0]["cells"]

    assert cells["injection"]["status"] == "needs_review"
    assert cells["xss"]["status"] == "tested"
    assert matrix["summary"]["needs_review"] >= 1


def test_organization_matrix_aggregates_history_across_tasks(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    first = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="第一次测试 API",
        target="https://api.example.com",
        scope_snapshot=["https://api.example.com"],
    )
    second = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="第二次测试 API",
        target="https://api.example.com",
        scope_snapshot=["https://api.example.com"],
    )
    store_module.add_coverage_entry(
        first["id"],
        category="api_security",
        target="https://api.example.com",
        outcome="completed",
        domains=["api_security"],
        confidence="medium",
    )
    store_module.add_coverage_entry(
        second["id"],
        category="api_security",
        target="https://api.example.com",
        outcome="no_finding",
        domains=["api_security"],
        confidence="high",
    )

    matrix = coverage_module.organization_coverage_matrix("org_lab")
    asset = next(
        row
        for row in matrix["assets"]
        if row["asset"] == "https://api.example.com"
    )
    cell = asset["cells"]["api_security"]

    assert matrix["scope"] == "organization"
    assert cell["status"] == "tested"
    assert cell["task_count"] == 2
    assert cell["confidence"] == "high"
    assert cell["last_tested_at"]


def test_coverage_cell_detail_exposes_requests_evidence_and_findings(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="覆盖单元格详情测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )
    store_module.add_coverage_entry(
        task["id"],
        category="injection",
        target="https://example.com",
        outcome="no_finding",
        limitation="已执行参数化探针，未发现 SQL 注入。",
        evidence_ref="http-probe:injection",
        domains=["injection"],
        confidence="high",
        requests=[
            {
                "path": "/search",
                "method": "GET",
                "status": 200,
                "assertion": "response_marker",
            }
        ],
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id="org_lab",
        title="SQL 注入候选",
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="INJECTION",
        cwe="CWE-89",
        cve="",
        asset="https://example.com",
        endpoint="/search",
        evidence={"verification": "response-diff"},
        impact="impact",
        remediation="fix",
        source="test",
        fingerprint="coverage-detail-finding",
    )

    detail = coverage_module.coverage_cell_detail(
        task_id=task["id"],
        asset="https://example.com",
        domain_id="injection",
    )

    assert detail is not None
    assert detail["scope"] == "task"
    assert detail["status"] == "finding"
    assert detail["coverage_entries"][0]["requests"][0]["path"] == "/search"
    assert detail["request_count"] == 1
    assert detail["findings"][0]["id"] == finding["id"]
    assert detail["findings"][0]["evidence"]["verification"] == "response-diff"
    assert detail["evidence_refs"] == ["http-probe:injection"]


def test_auth_boundary_responses_update_coverage_matrix(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    target = "https://example.com"
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="认证边界覆盖测试",
        target=target,
        scope_snapshot=[target],
    )
    pages = [
        FetchedPage(
            path="/api/private",
            url=f"{target}/api/private",
            status=401,
            headers={},
            set_cookies=[],
            content_type="application/json",
            body=b"{}",
        ),
        FetchedPage(
            path="/api/limited",
            url=f"{target}/api/limited",
            status=403,
            headers={},
            set_cookies=[],
            content_type="application/json",
            body=b"{}",
        ),
    ]

    _record_auth_boundary_coverage(
        task["id"],
        target=target,
        pages=pages,
    )

    matrix = task_coverage_matrix(task["id"])
    cells = matrix["assets"][0]["cells"]
    assert cells["authentication"]["status"] == "tested"
    assert cells["access_control"]["status"] == "tested"

    detail = store_module.task_detail(task["id"])
    assert detail is not None
    event_titles = {event["title"] for event in detail["events"]}
    assert "认证边界抽样已覆盖" in event_titles
    assert "功能授权边界抽样已覆盖" in event_titles
