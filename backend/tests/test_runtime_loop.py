import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from app import config as config_module
from app import db as db_module
from app import main as main_module
from app import store as store_module
from app import traffic_store as traffic_store_module
from app.agent import orchestrator as orchestrator_module
from app.agent.orchestrator import (
    NativeOrchestrator,
    ToolApprovalRejected,
    ToolApprovalRequired,
    _apply_evidence_verification,
    _build_runtime_intent_specs,
    _request_action_level,
    _request_guard_payload,
    _run_worker_paths,
    _run_worker_requests,
    _stage_candidates_for_verification,
)
from app.agent.provider import (
    AgentPlan,
    AutonomousRefinementPlan,
    ExecutiveSummary,
    PlannedProbe,
    RefinedSubtask,
)
from app.agent.scanner import FetchedPage, FindingCandidate, ReconResult
from app.agent.tooling import ToolFinding, ToolRunResult
from app.models import ApprovalDecision, ApprovalGrantRevoke
from app.tool_guard import ToolGuardError


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(traffic_store_module, "config", test_config)
    db_module.initialize_database()
    store_module.set_auto_approve_session(False)


def _create_task():
    return store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="运行时循环测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="autonomous",
    )


def test_runtime_intents_persist_claim_and_feed_worker_view(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    subtask = store_module.create_subtask(
        task["id"],
        agent="Web Agent",
        objective="验证认证边界",
        status="RUNNING",
    )
    worker_id = store_module.create_agent_run(
        task["id"],
        agent="Web Agent",
        subtask_id=subtask["id"],
        model="demo",
    )
    running_intent = store_module.create_runtime_intent(
        task["id"],
        agent="Web Agent",
        objective="验证认证边界",
        paths=["/api/private"],
        coverage_domains=["authentication"],
        idempotency_key="running",
        priority=70,
        status="RUNNING",
        worker_id=worker_id,
    )
    duplicate = store_module.create_runtime_intent(
        task["id"],
        agent="Web Agent",
        objective="验证认证边界",
        paths=["/api/private"],
        coverage_domains=["authentication"],
        idempotency_key="running",
        priority=70,
    )
    assert duplicate["id"] == running_intent["id"]

    store_module.create_runtime_intent(
        task["id"],
        agent="Config Agent",
        objective="低优先级配置检查",
        paths=["/robots.txt"],
        idempotency_key="low",
        priority=10,
    )
    high = store_module.create_runtime_intent(
        task["id"],
        agent="Follow-up Agent",
        objective="补齐认证覆盖缺口",
        paths=["/api/auth/check"],
        coverage_domains=["authentication"],
        source="coverage_gap",
        idempotency_key="high",
        priority=90,
    )

    claimed = store_module.claim_runtime_intent(task["id"])
    assert claimed is not None
    assert claimed["id"] == high["id"]
    assert claimed["status"] == "RUNNING"

    control = store_module.add_worker_control(
        task["id"],
        worker_id,
        kind="steer",
        message="只检查认证边界",
    )
    workers = store_module.list_runtime_workers(task["id"])
    worker = next(item for item in workers if item["id"] == worker_id)

    assert worker["objective"] == "验证认证边界"
    assert worker["paths"] == ["/api/private"]
    assert worker["intent"]["id"] == running_intent["id"]
    assert worker["controls"][0]["id"] == control["id"]


def test_coverage_gap_refinement_builds_persistent_intent_specs() -> None:
    plan = AutonomousRefinementPlan(
        summary="认证域仍存在覆盖缺口，补充认证边界检查。",
        subtasks=[
            RefinedSubtask(
                agent="Vulnerability Research Agent",
                objective="检查未认证访问认证接口时的拒绝行为",
                coverage_domains=["authentication", "not-a-domain"],
                probes=[
                    PlannedProbe(path="/login", purpose="避免重复已有路径"),
                    PlannedProbe(path="/api/auth/check", purpose="负向认证覆盖"),
                ],
            )
        ],
    )

    specs = _build_runtime_intent_specs(
        plan,
        already_probed={"/login"},
        open_gaps=[{"domain": "authentication", "label": "认证与会话"}],
        max_paths=3,
        round_index=1,
    )

    assert len(specs) == 1
    assert specs[0]["paths"] == ["/api/auth/check"]
    assert specs[0]["metadata"]["requests"][0]["path"] == "/api/auth/check"
    assert specs[0]["coverage_domains"] == ["authentication"]
    assert specs[0]["source"] == "coverage_gap"
    assert specs[0]["idempotency_key"] == _build_runtime_intent_specs(
        plan,
        already_probed={"/login"},
        open_gaps=[{"domain": "authentication", "label": "认证与会话"}],
        max_paths=3,
        round_index=1,
    )[0]["idempotency_key"]


def test_runtime_intent_specs_preserve_structured_requests_and_body_variants() -> None:
    plan = AutonomousRefinementPlan(
        summary="业务逻辑缺口需要参数差分和受控状态变更验证。",
        subtasks=[
            RefinedSubtask(
                agent="Vulnerability Research Agent",
                objective="验证订单数量参数与状态更新规则",
                coverage_domains=["business_logic"],
                probes=[
                    PlannedProbe(
                        method="POST",
                        path="/api/orders",
                        body={"quantity": 1},
                        purpose="验证正数订单创建流程",
                    ),
                    PlannedProbe(
                        method="POST",
                        path="/api/orders",
                        body={"quantity": 1},
                        purpose="重复的订单创建请求",
                    ),
                    PlannedProbe(
                        method="PATCH",
                        path="/api/orders",
                        query={"dry_run": "true"},
                        body={"quantity": 0},
                        purpose="验证零数量更新被规则拒绝",
                    ),
                ],
            )
        ],
    )

    specs = _build_runtime_intent_specs(
        plan,
        already_probed=set(),
        open_gaps=[{"domain": "business_logic", "label": "业务逻辑"}],
        max_paths=3,
        round_index=2,
    )

    assert len(specs) == 1
    assert specs[0]["agent"] == "Exploit Validation Agent"
    assert specs[0]["metadata"]["role_enforced"] is True
    assert specs[0]["paths"] == [
        "POST /api/orders",
        "PATCH /api/orders?dry_run=true",
    ]
    requests = specs[0]["metadata"]["requests"]
    assert [request["method"] for request in requests] == ["POST", "PATCH"]
    assert requests[0]["body"] == {"quantity": 1}
    assert requests[1]["body"] == {"quantity": 0}
    assert specs[0]["request_keys"] == [
        PlannedProbe(
            method="POST",
            path="/api/orders",
            body={"quantity": 1},
            purpose="验证正数订单创建流程",
        ).canonical_key,
        PlannedProbe(
            method="PATCH",
            path="/api/orders",
            query={"dry_run": "true"},
            body={"quantity": 0},
            purpose="验证零数量更新被规则拒绝",
        ).canonical_key,
    ]


async def test_worker_control_stops_and_steers_before_next_path(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    stop_worker = store_module.create_agent_run(task["id"], agent="Web Agent")
    stop_control = store_module.add_worker_control(
        task["id"],
        stop_worker,
        kind="stop",
    )
    called: list[str] = []

    async def fake_run_probes(target, scopes, paths):
        called.append(paths[0])
        return []

    monkeypatch.setattr(orchestrator_module, "run_probes", fake_run_probes)
    stopped = await _run_worker_paths(
        worker_id=stop_worker,
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        paths=["/a", "/b"],
    )

    assert stopped.status == "STOPPED"
    assert stopped.remaining_paths == ["/a", "/b"]
    assert called == []
    assert store_module.list_worker_controls(worker_id=stop_worker)[0]["status"] == "executed"
    assert stop_control["id"]

    steer_worker = store_module.create_agent_run(task["id"], agent="Web Agent")
    steer_control = store_module.add_worker_control(
        task["id"],
        steer_worker,
        kind="steer",
        message="停止目录枚举，优先检查认证接口",
    )
    steered = await _run_worker_paths(
        worker_id=steer_worker,
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        paths=["/a", "/b"],
    )

    assert steered.status == "STEERED"
    assert steered.remaining_paths == ["/a", "/b"]
    assert steered.pending_control_ids == [steer_control["id"]]
    assert called == []

    normal_worker = store_module.create_agent_run(task["id"], agent="Web Agent")
    guarded_paths: list[str] = []

    async def returning_probe(target, scopes, paths):
        return [
            FetchedPage(
                path=paths[0],
                url=f"{target}{paths[0]}",
                status=200,
                headers={},
                set_cookies=[],
                content_type="text/plain",
                body=b"ok",
            )
        ]

    monkeypatch.setattr(orchestrator_module, "run_probes", returning_probe)
    completed = await _run_worker_paths(
        worker_id=normal_worker,
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        paths=["/ok"],
        guard_path=guarded_paths.append,
    )

    assert completed.status == "COMPLETED"
    assert completed.completed_paths == ["/ok"]
    assert len(completed.pages) == 1
    assert guarded_paths == ["/ok"]


async def test_worker_executes_structured_write_request_with_real_guard_order(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    worker_id = store_module.create_agent_run(
        task["id"],
        agent="Web Agent",
    )
    request = PlannedProbe(
        method="POST",
        path="/api/orders",
        query={"dry_run": "true"},
        headers={"X-Trace": "worker"},
        body={"quantity": 0},
        content_type="application/json",
        purpose="验证订单数量业务规则",
    )
    executed: list[PlannedProbe] = []
    guarded: list[PlannedProbe] = []

    async def fake_run_requests(target, scopes, requests):
        executed.extend(requests)
        return [
            FetchedPage(
                path=requests[0].path,
                url="https://example.com/api/orders?dry_run=true",
                status=200,
                headers={"content-type": "application/json"},
                set_cookies=[],
                content_type="application/json",
                body=b'{"accepted":false}',
                method=requests[0].method,
                display_key=requests[0].display_key,
                request_headers={"x-trace": "worker"},
                request_query_keys=["dry_run"],
                request_body_sha256="body-hash",
                request_content_type="application/json",
                request_key=requests[0].canonical_key,
            )
        ]

    monkeypatch.setattr(orchestrator_module, "run_requests", fake_run_requests)

    completed = await _run_worker_requests(
        worker_id=worker_id,
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        requests=[request],
        guard_request=guarded.append,
    )

    assert guarded == [request]
    assert executed == [request]
    assert completed.status == "COMPLETED"
    assert completed.attempted_paths == ["POST /api/orders?dry_run=true"]
    assert completed.pages[0].method == "POST"


def test_traffic_binding_uses_request_identity_when_url_is_shared(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    orchestrator = NativeOrchestrator()
    post_request = PlannedProbe(
        method="POST",
        path="/api/items",
        body={"mode": "create"},
        purpose="创建测试对象",
    )
    patch_request = PlannedProbe(
        method="PATCH",
        path="/api/items",
        body={"mode": "update"},
        purpose="更新测试对象",
    )
    post_page = FetchedPage(
        path="/api/items",
        url="https://example.com/api/items",
        status=201,
        headers={"content-type": "application/json"},
        set_cookies=[],
        content_type="application/json",
        body=b'{"id":1}',
        method="POST",
        display_key=post_request.display_key,
        request_headers={"authorization": "<redacted>"},
        request_body_sha256="post-body",
        request_content_type="application/json",
        request_key=post_request.canonical_key,
    )
    patch_page = FetchedPage(
        path="/api/items",
        url="https://example.com/api/items",
        status=200,
        headers={"content-type": "application/json"},
        set_cookies=[],
        content_type="application/json",
        body=b'{"updated":true}',
        method="PATCH",
        display_key=patch_request.display_key,
        request_headers={"authorization": "<redacted>"},
        request_body_sha256="patch-body",
        request_content_type="application/json",
        request_key=patch_request.canonical_key,
    )
    post_exchange = orchestrator._record_page_traffic(
        task,
        tool_id="http-probe",
        page=post_page,
    )
    patch_exchange = orchestrator._record_page_traffic(
        task,
        tool_id="http-probe",
        page=patch_page,
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="测试请求身份绑定",
        severity="MEDIUM",
        status="NEEDS_REVIEW",
        category="business-logic",
        cwe="CWE-840",
        cve="",
        asset="https://example.com",
        endpoint="/api/items",
        evidence={
            "url": "https://example.com/api/items",
            "request": patch_request.display_key,
            "request_key": patch_request.canonical_key,
            "verification": "测试证据",
        },
        impact="测试",
        remediation="测试",
        source="test",
        fingerprint="shared-url-request-identity",
    )

    orchestrator._bind_traffic_for_findings(
        [finding],
        [
            (post_page, post_exchange),
            (patch_page, patch_exchange),
        ],
    )

    linked = traffic_store_module.list_finding_traffic(finding["id"])
    assert [item["id"] for item in linked] == [patch_exchange["id"]]
    assert linked[0]["method"] == "PATCH"
    assert patch_exchange["request_headers"]["authorization"] == "<redacted>"


def test_unified_guard_persists_allow_ask_and_deny(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    orchestrator = NativeOrchestrator()

    with pytest.raises(ToolApprovalRequired) as approval_required:
        orchestrator._guard_tool_use(
            task,
            tool_id="demo-l3",
            action_level=3,
            target="https://example.com",
            arguments_text="安全参数",
        )

    assert approval_required.value.approval_id
    assert store_module.get_approval(approval_required.value.approval_id) is not None

    with pytest.raises(ToolGuardError, match="硬规则拒绝"):
        orchestrator._guard_tool_use(
            task,
            tool_id="demo-l3",
            action_level=3,
            target="https://example.com",
            arguments_text="rm -rf /tmp/example",
            approval_granted=True,
        )

    allowed = orchestrator._guard_tool_use(
        task,
        tool_id="demo-l3",
        action_level=3,
        target="https://example.com",
        arguments_text="安全参数",
        approval_granted=True,
    )
    decisions = store_module.list_tool_guard_decisions(task["id"])

    assert allowed.decision == "allow"
    assert {item["decision"] for item in decisions} == {"allow", "ask", "deny"}
    assert any(
        item["decision"] == "ask" and item["approval_id"]
        for item in decisions
    )


def test_l3_approval_is_scoped_to_the_exact_request(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    orchestrator = NativeOrchestrator()

    with pytest.raises(ToolApprovalRequired) as first_approval:
        orchestrator._guard_tool_use(
            task,
            tool_id="http-probe",
            action_level=3,
            target="https://example.com/api/items/1",
            arguments_text='{"method":"DELETE","path":"/api/items/1"}',
            approval_action="DELETE /api/items/1",
        )
    first_record = store_module.get_approval(first_approval.value.approval_id)
    assert first_record is not None
    assert first_record["action"] == "DELETE /api/items/1"
    store_module.decide_approval_record(
        first_approval.value.approval_id,
        approved=True,
        reviewer="本地操作员",
    )
    allowed = orchestrator._guard_tool_use(
        task,
        tool_id="http-probe",
        action_level=3,
        target="https://example.com/api/items/1",
        arguments_text='{"method":"DELETE","path":"/api/items/1"}',
    )

    assert allowed.decision == "allow"
    assert allowed.approval_granted is True

    with pytest.raises(ToolApprovalRequired) as second_approval:
        orchestrator._guard_tool_use(
            task,
            tool_id="http-probe",
            action_level=3,
            target="https://example.com/api/items/2",
            arguments_text='{"method":"DELETE","path":"/api/items/2"}',
        )

    assert second_approval.value.approval_id
    assert second_approval.value.approval_id != first_approval.value.approval_id


async def test_similar_approval_grant_covers_same_tool_and_risk_in_session(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    continuation = store_module.create_task_record(
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        prompt="继续验证同类请求",
        target=task["target"],
        scope_snapshot=task["scope_snapshot"],
        mode=task["mode"],
        parent_task_id=task["id"],
        task_config={"conversation_root_id": task["id"]},
    )
    orchestrator = NativeOrchestrator()

    def guard(
        current_task: dict,
        path: str,
        arguments_text: str,
        risk_class: str,
    ):
        return orchestrator._guard_tool_use(
            current_task,
            tool_id="http-probe",
            action_level=3,
            target=f"https://example.com{path}",
            arguments_text=arguments_text,
            approval_action=f"POST {path}",
            approval_reason="可能修改目标数据，需人工确认",
            approval_class=risk_class,
        )

    with pytest.raises(ToolApprovalRequired) as first_approval:
        guard(task, "/api/orders", '{"quantity":1}', "state_change:post;xss")
    with pytest.raises(ToolApprovalRequired) as second_approval:
        guard(
            continuation,
            "/api/profiles",
            '{"display_name":"<script>x</script>"}',
            "state_change:post;xss",
        )

    started: list[str] = []
    monkeypatch.setattr(
        main_module.orchestrator,
        "start",
        lambda task_id: started.append(task_id),
    )
    decided = await main_module.decide_approval(
        first_approval.value.approval_id,
        ApprovalDecision(
            approved=True,
            reviewer="本地操作员",
            scope="similar",
        ),
    )

    assert decided is not None
    assert decided["status"] == "APPROVED"
    assert decided["decision_scope"] == "similar"
    assert (
        store_module.get_approval(second_approval.value.approval_id)["status"]
        == "APPROVED"
    )
    assert set(started) == {task["id"], continuation["id"]}
    grants = store_module.list_conversation_approval_grants(task["id"])
    assert len(grants) == 1
    assert grants[0]["scope"] == "similar"
    assert grants[0]["risk_class"] == "state_change:post;xss"

    allowed = guard(
        continuation,
        "/api/comments",
        '{"body":"<script>x</script>"}',
        "state_change:post;xss",
    )
    assert allowed.decision == "allow"
    assert allowed.approval_granted is True
    history = store_module.task_detail(continuation["id"])
    assert history is not None
    assert any(
        event["title"] == "已按本会话审批授权自动放行"
        for event in history["events"]
    )

    with pytest.raises(ToolApprovalRequired):
        guard(continuation, "/api/delete", '{"id":1}', "state_change:delete")


async def test_conversation_grant_keeps_hard_denies_and_can_be_revoked(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    continuation = store_module.create_task_record(
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        prompt="继续执行其他高危验证",
        target=task["target"],
        scope_snapshot=task["scope_snapshot"],
        mode=task["mode"],
        parent_task_id=task["id"],
        task_config={"conversation_root_id": task["id"]},
    )
    orchestrator = NativeOrchestrator()
    with pytest.raises(ToolApprovalRequired) as approval_required:
        orchestrator._guard_tool_use(
            task,
            tool_id="http-probe",
            action_level=3,
            target="https://example.com/api/orders",
            arguments_text='{"quantity":1}',
            approval_action="POST /api/orders",
            approval_reason="可能修改目标数据，需人工确认",
            approval_class="state_change:post",
        )
    monkeypatch.setattr(main_module.orchestrator, "start", lambda task_id: None)

    await main_module.decide_approval(
        approval_required.value.approval_id,
        ApprovalDecision(
            approved=True,
            reviewer="本地操作员",
            scope="conversation",
        ),
    )
    grants = store_module.list_conversation_approval_grants(task["id"])
    assert len(grants) == 1
    assert grants[0]["scope"] == "conversation"

    allowed = orchestrator._guard_tool_use(
        continuation,
        tool_id="strix",
        action_level=3,
        target="https://example.com",
        arguments_text="执行授权的自主测试",
        approval_class="tool:strix",
    )
    assert allowed.decision == "allow"
    assert allowed.approval_granted is True

    with pytest.raises(ToolGuardError, match="硬规则拒绝"):
        orchestrator._guard_tool_use(
            continuation,
            tool_id="strix",
            action_level=3,
            target="https://example.com",
            arguments_text="rm -rf /tmp/example",
            approval_class="tool:strix",
        )

    revoked = await main_module.revoke_grant(
        grants[0]["id"],
        ApprovalGrantRevoke(reviewer="本地操作员"),
    )
    assert revoked["revoked_at"] is not None
    assert store_module.list_conversation_approval_grants(task["id"]) == []
    with pytest.raises(ToolApprovalRequired):
        orchestrator._guard_tool_use(
            continuation,
            tool_id="strix",
            action_level=3,
            target="https://example.com",
            arguments_text="执行下一项需要重新审批的测试",
            approval_class="tool:strix",
        )


def test_rejected_risk_request_is_skipped_and_changed_payload_requires_reapproval(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    orchestrator = NativeOrchestrator()
    original = PlannedProbe(
        path="/search",
        query={"q": "' OR 1=1 --"},
        purpose="验证 SQL 查询边界",
    )
    changed = PlannedProbe(
        path="/search",
        query={"q": "' OR 2=2 --"},
        purpose="验证 SQL 查询边界",
    )

    def guard(request: PlannedProbe) -> None:
        orchestrator._guard_tool_use(
            task,
            tool_id="http-probe",
            action_level=_request_action_level(request),
            target="https://example.com/search",
            arguments_text=json.dumps(
                _request_guard_payload(request),
                ensure_ascii=False,
            ),
        )

    with pytest.raises(ToolApprovalRequired) as first_approval:
        guard(original)
    store_module.decide_approval_record(
        first_approval.value.approval_id,
        approved=False,
        reviewer="本地操作员",
    )

    with pytest.raises(ToolApprovalRejected) as rejected:
        guard(original)
    assert rejected.value.approval_id == first_approval.value.approval_id
    detail = store_module.task_detail(task["id"])
    assert detail is not None
    assert any(
        event["title"] == "已跳过人工拒绝的动作"
        for event in detail["events"]
    )

    with pytest.raises(ToolApprovalRequired) as changed_approval:
        guard(changed)
    assert changed_approval.value.approval_id != first_approval.value.approval_id


async def test_rejected_approval_resumes_task_instead_of_cancelling(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    store_module.update_task(
        task["id"],
        status="AWAITING_APPROVAL",
        phase="awaiting-tool-approval",
    )
    approval = store_module.create_approval(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        action="GET /search · 查询参数 q",
        reason="可能污染目标数据，需人工确认：疑似 SQL 注入 payload",
        target="https://example.com/search",
        level=3,
    )
    started: list[str] = []
    monkeypatch.setattr(
        main_module.orchestrator,
        "start",
        lambda task_id: started.append(task_id),
    )

    decided = await main_module.decide_approval(
        approval["id"],
        ApprovalDecision(approved=False, reviewer="本地操作员"),
    )

    resumed = store_module.get_task(task["id"])
    assert decided is not None
    assert decided["status"] == "REJECTED"
    assert resumed is not None
    assert resumed["status"] == "QUEUED"
    assert resumed["phase"] == "approval-rejected"
    assert resumed["finished_at"] is None
    assert started == [task["id"]]


async def test_worker_skips_rejected_request_and_executes_remaining_requests(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    worker_id = store_module.create_agent_run(task["id"], agent="Web Agent")
    rejected_request = PlannedProbe(
        path="/search",
        query={"q": "' OR 1=1 --"},
        purpose="验证 SQL 查询边界",
    )
    allowed_request = PlannedProbe(
        path="/health",
        query={"probe": "true"},
        purpose="确认服务健康状态",
    )
    executed: list[PlannedProbe] = []

    async def fake_run_requests(target, scopes, requests):
        executed.extend(requests)
        return [
            FetchedPage(
                path=request.path,
                url=f"https://example.com{request.path}",
                status=200,
                headers={"content-type": "text/plain"},
                set_cookies=[],
                content_type="text/plain",
                body=b"ok",
            )
            for request in requests
        ]

    monkeypatch.setattr(orchestrator_module, "run_requests", fake_run_requests)
    result = await _run_worker_requests(
        worker_id=worker_id,
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        requests=[rejected_request, allowed_request],
        guard_request=lambda request: request.canonical_key
        != rejected_request.canonical_key,
    )

    assert executed == [allowed_request]
    assert result.status == "COMPLETED"
    assert result.attempted_paths == [allowed_request.display_key]


async def test_autonomous_runtime_runs_planner_worker_coverage_loop(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="自主协作事件循环测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="autonomous",
        task_config={
            "api_recon_enabled": False,
            "budget": {
                "max_http_requests": 24,
                "max_runtime_seconds": 120,
                "max_model_calls": 6,
            },
        },
    )

    def page(path: str, status: int = 200) -> FetchedPage:
        body = b"<html><title>Example</title></html>" if status == 200 else b"{}"
        return FetchedPage(
            path=path,
            url=f"https://example.com{path}",
            status=status,
            headers={"content-type": "text/html"},
            set_cookies=[],
            content_type="text/html" if status == 200 else "application/json",
            body=body,
        )

    async def fake_recon(target, scopes):
        base = page("/")
        robots = page("/robots.txt")
        return ReconResult(
            base=base,
            robots=robots,
            title="Example",
            technologies=["nginx"],
            discovered_paths=["/"],
            summary={"title": "Example", "technologies": ["nginx"]},
        )

    probed_paths: list[str] = []

    async def fake_probes(target, scopes, paths):
        probed_paths.extend(paths)
        return [page(path, 401 if path == "/gap-auth" else 200) for path in paths]

    monkeypatch.setattr(orchestrator_module, "run_recon", fake_recon)
    monkeypatch.setattr(orchestrator_module, "run_probes", fake_probes)
    monkeypatch.setattr(orchestrator_module, "tool_available", lambda _: False)

    provider_calls: list[dict] = []

    class FakeProvider:
        async def plan_checks(self, **kwargs):
            return AgentPlan(
                summary="先检查基础路径，再让运行时补齐覆盖缺口。",
                focus_areas=["基础暴露面"],
                probes=[PlannedProbe(path="/planned", purpose="规划检查")],
            )

        async def refine_followup_subtasks(self, **kwargs):
            provider_calls.append(kwargs)
            if len(provider_calls) == 1:
                return AutonomousRefinementPlan(
                    summary="认证域存在覆盖缺口，新增一个 Worker 验证认证边界。",
                    subtasks=[
                        RefinedSubtask(
                            agent="Vulnerability Research Agent",
                            objective="验证认证接口未认证访问被拒绝",
                            coverage_domains=["authentication"],
                            probes=[
                                PlannedProbe(
                                    path="/gap-auth",
                                    purpose="认证边界负向覆盖",
                                )
                            ],
                        )
                    ],
                )
            return AutonomousRefinementPlan(
                summary="没有新的高价值同源 GET 路径。",
                subtasks=[],
            )

        async def write_summary(self, **kwargs):
            return ExecutiveSummary(
                executive_summary="任务已完成有界运行时循环，未形成需要升级的风险结论。",
                priorities=["复核认证边界覆盖"],
            )

    monkeypatch.setattr(
        orchestrator_module,
        "model_config_from_settings",
        lambda settings: SimpleNamespace(model="fake-model"),
    )
    monkeypatch.setattr(
        orchestrator_module,
        "OpenAICompatibleProvider",
        lambda config, **_kwargs: FakeProvider(),
    )

    await NativeOrchestrator()._run(task["id"])

    completed = store_module.get_task(task["id"])
    detail = store_module.task_detail(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    assert detail is not None
    assert "/gap-auth" in probed_paths
    assert len(provider_calls) >= 2
    assert provider_calls[0]["graph_context"]["open_coverage_gaps"]
    assert provider_calls[1]["graph_context"]["previous_worker_results"]

    intents = detail["runtime"]["intents"]
    gap_intents = [
        intent for intent in intents if intent["source"] == "coverage_gap"
    ]
    assert len(gap_intents) == 1
    assert gap_intents[0]["coverage_domains"] == ["authentication"]
    assert gap_intents[0]["status"] == "COMPLETED"

    workers = detail["runtime"]["workers"]
    assert len(workers) >= 3
    assert all(worker["status"] == "COMPLETED" for worker in workers)
    assert detail["runtime"]["tool_decisions"]
    assert all(
        decision["decision"] == "allow"
        for decision in detail["runtime"]["tool_decisions"]
    )


async def test_autonomous_runtime_executes_planner_write_request(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证订单数量业务规则",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="autonomous",
        task_config={
            "api_recon_enabled": False,
            "budget": {
                "max_http_requests": 24,
                "max_runtime_seconds": 120,
                "max_model_calls": 6,
            },
        },
    )

    def page(
        path: str,
        *,
        request: PlannedProbe | None = None,
    ) -> FetchedPage:
        method = request.method if request else "GET"
        display_key = request.display_key if request else path
        request_key = request.canonical_key if request else ""
        return FetchedPage(
            path=path,
            url=f"https://example.com{path}",
            status=200,
            headers={
                "content-type": "text/html",
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
            },
            set_cookies=[],
            content_type="text/html",
            body=b"<html><title>Example</title></html>",
            method=method,
            display_key=display_key,
            request_headers=request.headers if request else {},
            request_query_keys=sorted(request.query) if request else [],
            request_body_sha256=(
                "request-body"
                if request and request.body is not None
                else ""
            ),
            request_content_type=request.content_type if request else "",
            request_key=request_key,
        )

    async def fake_recon(target, scopes):
        return ReconResult(
            base=page("/"),
            robots=page("/robots.txt"),
            title="Example",
            technologies=["nginx"],
            discovered_paths=["/"],
            summary={"title": "Example", "technologies": ["nginx"]},
        )

    async def fake_probes(target, scopes, paths):
        return [page(path) for path in paths]

    submitted_requests: list[PlannedProbe] = []

    async def fake_requests(target, scopes, requests):
        submitted_requests.extend(requests)
        return [page(request.path, request=request) for request in requests]

    monkeypatch.setattr(orchestrator_module, "run_recon", fake_recon)
    monkeypatch.setattr(orchestrator_module, "run_probes", fake_probes)
    monkeypatch.setattr(orchestrator_module, "run_requests", fake_requests)
    monkeypatch.setattr(orchestrator_module, "tool_available", lambda _: False)

    class FakeProvider:
        async def plan_checks(self, **kwargs):
            return AgentPlan(
                summary="对订单创建接口规划最小化的零数量参数差分验证。",
                focus_areas=["业务逻辑"],
                probes=[
                    PlannedProbe(
                        method="POST",
                        path="/api/orders",
                        query={"dry_run": "true"},
                        headers={"X-Trace": "planner"},
                        body={"quantity": 0},
                        content_type="application/json",
                        purpose="验证零数量订单是否被业务规则拒绝",
                    )
                ],
            )

        async def refine_followup_subtasks(self, **kwargs):
            return AutonomousRefinementPlan(
                summary="当前证据无新增高价值请求。",
                subtasks=[],
            )

        async def write_summary(self, **kwargs):
            return ExecutiveSummary(
                executive_summary="已完成订单接口参数差分验证，并保留请求与响应证据。",
                priorities=["复核订单数量边界"],
            )

    monkeypatch.setattr(
        orchestrator_module,
        "model_config_from_settings",
        lambda settings: SimpleNamespace(model="fake-model"),
    )
    monkeypatch.setattr(
        orchestrator_module,
        "OpenAICompatibleProvider",
        lambda config, **_kwargs: FakeProvider(),
    )

    orchestrator = NativeOrchestrator()
    await orchestrator._run(task["id"])

    awaiting = store_module.get_task(task["id"])
    assert awaiting is not None
    assert awaiting["status"] == "AWAITING_APPROVAL"
    assert submitted_requests == []
    pending = [
        approval
        for approval in store_module.list_approvals()
        if approval["task_id"] == task["id"]
        and approval["status"] == "PENDING"
    ]
    assert len(pending) == 1
    assert pending[0]["action"].startswith("POST /api/orders")
    assert "dry_run" in pending[0]["action"]
    assert "quantity" in pending[0]["action"]
    assert "状态变更" in pending[0]["reason"]

    store_module.decide_approval_record(
        pending[0]["id"],
        approved=True,
        reviewer="本地操作员",
    )
    store_module.update_task(
        task["id"],
        status="QUEUED",
        phase="approved",
        error="",
        finished_at=None,
    )
    await orchestrator._run(task["id"])

    completed = store_module.get_task(task["id"])
    detail = store_module.task_detail(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    assert len(submitted_requests) == 1
    assert submitted_requests[0].method == "POST"
    assert submitted_requests[0].query == {"dry_run": "true"}
    assert submitted_requests[0].headers == {"x-trace": "planner"}
    assert submitted_requests[0].body == {"quantity": 0}

    assert detail is not None
    persisted_requests = [
        request
        for intent in detail["runtime"]["intents"]
        for request in (intent["metadata"].get("requests") or [])
        if request.get("method") == "POST"
    ]
    assert persisted_requests[0]["path"] == "/api/orders"
    assert persisted_requests[0]["body"] == {"quantity": 0}
    decisions = detail["runtime"]["tool_decisions"]
    assert any(
        decision["action_level"] == 3
        and decision["decision"] == "ask"
        and decision["approval_id"] == pending[0]["id"]
        for decision in decisions
    )
    assert any(
        decision["action_level"] == 3 and decision["decision"] == "allow"
        for decision in decisions
    )


def test_independent_verifier_promotes_only_staged_complete_evidence(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    complete = FindingCandidate(
        title="调试接口泄露运行时信息",
        severity="MEDIUM",
        status="CONFIRMED",
        category="information-disclosure",
        cwe="CWE-200",
        endpoint="/debug",
        evidence={
            "method": "GET",
            "url": "https://example.com/debug",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "verification": "响应包含运行时版本和异常堆栈。",
        },
        impact="泄露运行时信息。",
        remediation="关闭调试接口。",
        fingerprint="verify-complete",
    )
    incomplete = FindingCandidate(
        title="待补充证据的候选",
        severity="HIGH",
        status="CONFIRMED",
        category="access-control",
        cwe="CWE-862",
        endpoint="/api/private",
        evidence={"verification": ""},
        impact="可能存在越权访问。",
        remediation="补充授权检查。",
        fingerprint="verify-incomplete",
    )

    staged = _stage_candidates_for_verification([complete, incomplete])
    assert all(candidate.status == "NEEDS_REVIEW" for candidate in staged)
    assert complete.evidence["independent_verification"]["proposed_status"] == (
        "CONFIRMED"
    )
    assert incomplete.evidence["independent_verification"]["proposed_status"] == (
        "NEEDS_REVIEW"
    )

    persisted = [
        store_module.upsert_finding(
            task_id=task["id"],
            project_id=task["project_id"],
            organization_id=task["organization_id"],
            title=candidate.title,
            severity=candidate.severity,
            status=candidate.status,
            category=candidate.category,
            cwe=candidate.cwe,
            cve="",
            asset=task["target"],
            endpoint=candidate.endpoint,
            evidence=candidate.evidence,
            impact=candidate.impact,
            remediation=candidate.remediation,
            source="Exploit Validation Agent",
            fingerprint=candidate.fingerprint,
        )
        for candidate in staged
    ]
    exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-probe",
        method="GET",
        url="https://example.com/debug",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"debug":true,"runtime":"test"}',
        response_truncated=False,
        duration_ms=12,
    )
    traffic_store_module.bind_finding_traffic(
        persisted[0]["id"],
        [
            {
                "exchange_id": exchange["id"],
                "role": "verification",
                "note": "等待独立复核",
            }
        ],
    )

    verified, summary = _apply_evidence_verification(
        task["id"],
        persisted,
    )

    by_fingerprint = {finding["fingerprint"]: finding for finding in verified}
    assert by_fingerprint["verify-complete"]["status"] == "CONFIRMED"
    assert by_fingerprint["verify-incomplete"]["status"] == "NEEDS_REVIEW"
    assert summary == {
        "checked": 2,
        "confirmed": 1,
        "needs_review": 1,
        "downgraded": 0,
    }
    linked = traffic_store_module.list_finding_traffic(persisted[0]["id"])
    assert linked[0]["role"] == "proof"


def test_tool_candidates_stay_pending_until_independent_verification(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    orchestrator = NativeOrchestrator()
    persisted = orchestrator._persist_finding_candidates(
        task,
        [
            ToolFinding(
                rule_id="private-key-material",
                title="源码快照包含私钥材料",
                severity="HIGH",
                status="CONFIRMED",
                category="hardcoded-secret",
                cwe="CWE-321",
                asset="demo-source",
                endpoint="config/private.pem:1",
                evidence={
                    "evidence_kind": "source",
                    "file": "config/private.pem",
                    "line": 1,
                    "snippet": "PRIVATE KEY BLOCK <redacted>",
                    "verification": "源文件中直接存在私钥 PEM 头，内容已脱敏。",
                },
                impact="私钥泄露。",
                remediation="撤销并轮换私钥。",
                source="Native Source Rules",
                fingerprint="tool-stage-verification",
                line=1,
            )
        ],
        asset="demo-source",
        tool_id="native-source",
        producer="Vulnerability Analysis Agent",
    )

    assert persisted[0]["status"] == "NEEDS_REVIEW"
    stage = persisted[0]["evidence"]["independent_verification"]
    assert stage["producer"] == "Vulnerability Analysis Agent"
    assert stage["proposed_status"] == "CONFIRMED"

    verified, summary = _apply_evidence_verification(task["id"], persisted)

    assert verified[0]["status"] == "CONFIRMED"
    assert verified[0]["evidence"]["independent_verification"]["status"] == (
        "verified"
    )
    assert summary["confirmed"] == 1


def test_confirmed_finding_without_verification_submission_is_rejected(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="绕过复核门禁的候选",
        severity="HIGH",
        status="CONFIRMED",
        category="information-disclosure",
        cwe="CWE-200",
        cve="",
        asset=task["target"],
        endpoint="/debug",
        evidence={
            "method": "GET",
            "url": "https://example.com/debug",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "verification": "响应包含运行时信息。",
        },
        impact="信息泄露。",
        remediation="关闭调试接口。",
        source="未登记生产者",
        fingerprint="missing-independent-submission",
    )

    verified, _ = _apply_evidence_verification(task["id"], [finding])

    assert verified[0]["status"] == "NEEDS_REVIEW"
    gate = verified[0]["evidence"]["independent_verification"]
    assert gate["status"] == "needs_review"
    assert "缺少生产者提交的独立复核标记" in gate["reason"]


async def test_recon_port_scan_prompts_install_when_nmap_missing(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    monkeypatch.setattr(
        orchestrator_module, "tool_available", lambda tool_id: False
    )

    summary = await NativeOrchestrator()._run_recon_port_scan(
        task,
        task["target"],
        work_dir=tmp_path / "nmap",
    )

    assert summary["status"] == "not_installed"
    detail = store_module.task_detail(task["id"])
    event = next(
        item
        for item in detail["events"]
        if item["title"] == "Nmap 未安装，端口扫描已跳过"
    )
    assert "brew install nmap" in event["detail"]
    assert event["payload"]["install"]["debian"] == "sudo apt install -y nmap"
    coverage = store_module.get_task(task["id"])["coverage"]
    assert coverage["port_scan"]["status"] == "not_installed"
    assert "brew install nmap" in coverage["limitations"][0]


async def test_recon_port_scan_records_full_scan_services(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = _create_task()
    monkeypatch.setattr(
        orchestrator_module, "tool_available", lambda tool_id: True
    )
    monkeypatch.setattr(
        orchestrator_module, "ensure_tool_rules_active", lambda tool_id: []
    )
    monkeypatch.setattr(
        orchestrator_module, "resolve_rule_bindings", lambda tool_id: []
    )

    async def fake_execute_tool(*args, **kwargs):
        return ToolRunResult(
            tool_id="nmap",
            tool_name="Nmap",
            action_level=1,
            status="COMPLETED",
            exit_code=0,
            output_path="",
            findings=[
                ToolFinding(
                    rule_id="open-tcp-port",
                    title="开放端口 8000/tcp（http）",
                    severity="LOW",
                    status="NEEDS_REVIEW",
                    category="network-exposure",
                    cwe="CWE-200",
                    asset=task["target"],
                    endpoint="example.com:8000/tcp",
                    evidence={
                        "port": 8000,
                        "protocol": "tcp",
                        "service": "http",
                        "product": "nginx",
                        "version": "1.27.0",
                        "web": True,
                        "scheme": "http",
                    },
                    impact="扩大攻击面。",
                    remediation="限制端口暴露。",
                    source="Nmap",
                    fingerprint="nmap-8000",
                )
            ],
            coverage={
                "scan_mode": "full-tcp",
                "open_ports": 1,
                "capped_ports": 0,
                "web_ports": [8000],
            },
            duration_ms=1200,
        )

    monkeypatch.setattr(orchestrator_module, "execute_tool", fake_execute_tool)

    summary = await NativeOrchestrator()._run_recon_port_scan(
        task,
        task["target"],
        work_dir=tmp_path / "nmap",
    )

    assert summary["status"] == "COMPLETED"
    assert summary["scan_mode"] == "full-tcp"
    assert summary["open_ports"] == 1
    assert summary["web_ports"] == [8000]
    assert summary["services"][0]["port"] == 8000
    assert summary["services"][0]["service"] == "http"
    assert summary["services"][0]["web"] is True
    executions = store_module.list_tool_executions(task["id"])
    assert executions[0]["tool_id"] == "nmap"
    assert executions[0]["status"] == "COMPLETED"
    coverage = store_module.get_task(task["id"])["coverage"]
    assert coverage["port_scan"]["scan_mode"] == "full-tcp"
    assert coverage["port_scan"]["open_ports"] == 1
    assert coverage["port_scan"]["web_ports"] == [8000]


async def test_recon_port_scan_full_scan_requires_host_scope(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="IP 端口扫描授权测试",
        target="http://10.0.0.5",
        scope_snapshot=["10.0.0.5"],
        mode="autonomous",
    )
    monkeypatch.setattr(
        orchestrator_module, "tool_available", lambda tool_id: True
    )
    monkeypatch.setattr(
        orchestrator_module, "ensure_tool_rules_active", lambda tool_id: []
    )
    monkeypatch.setattr(
        orchestrator_module, "resolve_rule_bindings", lambda tool_id: []
    )
    captured: list[tuple[bool | None, int | None]] = []

    async def fake_execute_tool(*args, **kwargs):
        captured.append(
            (
                kwargs.get("nmap_full_scan"),
                kwargs.get("nmap_port"),
            )
        )
        return ToolRunResult(
            tool_id="nmap",
            tool_name="Nmap",
            action_level=1,
            status="COMPLETED",
            exit_code=0,
            output_path="",
            findings=[],
            coverage={"scan_mode": "full-tcp", "open_ports": 0},
            duration_ms=1,
        )

    monkeypatch.setattr(orchestrator_module, "execute_tool", fake_execute_tool)

    await NativeOrchestrator()._run_recon_port_scan(
        task,
        task["target"],
        work_dir=tmp_path / "nmap-host",
    )
    origin_task = {
        **task,
        "target": "http://10.0.0.5:8000",
        "scope_snapshot": ["http://10.0.0.5:8000"],
    }
    await NativeOrchestrator()._run_recon_port_scan(
        origin_task,
        origin_task["target"],
        work_dir=tmp_path / "nmap-origin",
    )

    assert captured == [(True, None), (False, 8000)]
