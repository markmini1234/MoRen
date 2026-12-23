import pytest

from app.agent.team import (
    AGENT_ROLES,
    external_workflow_plan,
    get_agent_role,
    mark_plan_step,
    resolve_target_role,
    role_inventory,
    workflow_plan,
)


def test_agent_team_separates_analysis_research_exploitation_and_verification() -> None:
    roles = {role.name: role for role in AGENT_ROLES}

    assert set(roles) == {
        "Orchestrator",
        "Recon Agent",
        "Vulnerability Analysis Agent",
        "Vulnerability Research Agent",
        "Exploit Validation Agent",
        "Evidence Verifier",
        "Finding Reporter",
    }
    assert not any(
        marker in role.name.lower()
        for role in roles.values()
        for marker in ("post-exploit", "persistence", "lateral")
    )
    assert roles["Vulnerability Analysis Agent"].target_requests == "none"
    assert roles["Finding Reporter"].target_requests == "none"
    assert [role.name for role in AGENT_ROLES if role.can_confirm_findings] == [
        "Evidence Verifier"
    ]
    assert "post_exploitation" in roles["Exploit Validation Agent"].forbidden


def test_vulnerability_workflow_blocks_skipping_analysis_and_research() -> None:
    plan = workflow_plan("web")

    with pytest.raises(ValueError, match="前置阶段 authorize 尚未完成"):
        mark_plan_step(plan, "recon", "running")

    mark_plan_step(plan, "authorize", "completed")
    mark_plan_step(plan, "recon", "running")
    mark_plan_step(plan, "recon", "completed")
    mark_plan_step(plan, "analyze", "running")
    mark_plan_step(plan, "analyze", "completed")

    with pytest.raises(ValueError, match="前置阶段 research 尚未完成"):
        mark_plan_step(plan, "validate", "running")

    mark_plan_step(plan, "research", "running")
    mark_plan_step(plan, "research", "completed")
    mark_plan_step(plan, "validate", "running")

    assert next(step for step in plan if step["id"] == "validate")["agent"] == (
        "Exploit Validation Agent"
    )


def test_risky_request_is_forced_to_exploit_validation_role() -> None:
    role = resolve_target_role(
        "Vulnerability Research Agent",
        requires_approval=True,
    )
    assert role.id == "exploit_validation"

    with pytest.raises(ValueError, match="不允许执行目标请求"):
        resolve_target_role(
            "Vulnerability Analysis Agent",
            requires_approval=False,
        )

    assert get_agent_role("evidence_verifier").can_confirm_findings is True
    assert len(role_inventory()) == len(AGENT_ROLES)


def test_external_runner_is_execution_tool_under_professional_role_dag() -> None:
    plan = external_workflow_plan("Strix")
    by_id = {step["id"]: step for step in plan}

    assert by_id["recon"]["agent"] == "Recon Agent"
    assert by_id["web"]["agent"] == "Exploit Validation Agent"
    assert by_id["verify"]["agent"] == "Evidence Verifier"
    assert by_id["web"]["depends_on"] == ["plan"]
    assert by_id["verify"]["depends_on"] == ["web"]

    mark_plan_step(plan, "authorize", "completed")
    with pytest.raises(ValueError, match="前置阶段 recon 尚未完成"):
        mark_plan_step(plan, "plan", "running")


def test_plan_supports_skipped_dependency_and_records_duration() -> None:
    plan = workflow_plan("web")
    mark_plan_step(plan, "authorize", "completed")
    mark_plan_step(plan, "recon", "running")
    mark_plan_step(plan, "recon", "completed")
    mark_plan_step(plan, "analyze", "skipped")

    research = next(step for step in plan if step["id"] == "research")
    mark_plan_step(plan, "research", "running")

    assert research["status"] == "running"
    assert research["started_at"]
    recon = next(step for step in plan if step["id"] == "recon")
    assert recon["finished_at"]
    assert recon["duration_seconds"] >= 0


def test_plan_supports_all_ui_statuses() -> None:
    plan = workflow_plan("web")
    mark_plan_step(plan, "authorize", "queued")
    authorize = next(step for step in plan if step["id"] == "authorize")
    assert authorize["status"] == "queued"

    mark_plan_step(plan, "authorize", "completed")
    mark_plan_step(plan, "recon", "completed")
    mark_plan_step(plan, "analyze", "needs_review")
    analyze = next(step for step in plan if step["id"] == "analyze")
    assert analyze["status"] == "needs_review"

    mark_plan_step(plan, "analyze", "skipped")
    assert analyze["status"] == "skipped"
