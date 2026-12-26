import pytest

from app.agent.stage_runtime import (
    UNLIMITED_BUDGET,
    agent_team_execution_policies,
    budget_coverage,
    get_role_stage_runner,
    get_stage_runner,
    task_budget,
)


def test_stage_runners_bind_roles_to_narrow_tool_whitelists() -> None:
    assert get_stage_runner("recon").role_id == "recon"
    assert "nmap" in get_stage_runner("recon").allowed_tools
    assert "semgrep" in get_stage_runner("analyze").allowed_tools
    assert "knowledge-query" in get_stage_runner("analyze").allowed_tools
    assert "nuclei" in get_stage_runner("research").allowed_tools
    assert "knowledge-query" in get_stage_runner("validate").allowed_tools
    assert "knowledge-query" in get_stage_runner("verify").allowed_tools
    assert "nuclei" not in get_stage_runner("report").allowed_tools

    policies = agent_team_execution_policies()
    assert len(policies) == 7
    assert {
        policy["role_id"]
        for policy in policies
    } == {
        "orchestrator",
        "recon",
        "vulnerability_analysis",
        "vulnerability_research",
        "exploit_validation",
        "evidence_verifier",
        "finding_reporter",
    }


def test_role_stage_runner_blocks_tools_outside_the_whitelist() -> None:
    with pytest.raises(PermissionError, match="不允许调用工具 nuclei"):
        get_role_stage_runner("finding_reporter").require_tool("nuclei")

    assert get_role_stage_runner("recon").stage_id == "recon"


def test_task_budget_zero_and_missing_mean_unlimited() -> None:
    unlimited = task_budget({})
    explicit_zero = task_budget(
        {
            "task_config": {
                "budget": {
                    "max_http_requests": 0,
                    "max_runtime_seconds": 0,
                    "max_model_calls": 0,
                }
            }
        }
    )
    limited = task_budget(
        {
            "task_config": {
                "budget": {
                    "max_http_requests": 30,
                    "max_runtime_seconds": 180,
                    "max_model_calls": 4,
                }
            }
        }
    )

    assert unlimited["max_http_requests"] == UNLIMITED_BUDGET
    assert explicit_zero["max_model_calls"] == UNLIMITED_BUDGET
    assert limited == {
        "max_http_requests": 30,
        "max_runtime_seconds": 180,
        "max_model_calls": 4,
    }


def test_budget_coverage_reports_unlimited_as_zero() -> None:
    coverage = budget_coverage(
        {
            "max_http_requests": UNLIMITED_BUDGET,
            "max_runtime_seconds": UNLIMITED_BUDGET,
            "max_model_calls": UNLIMITED_BUDGET,
        },
        0.0,
        requests_used=12,
        model_calls_used=3,
    )

    assert coverage["unlimited"] is True
    assert coverage["limits"] == {
        "max_http_requests": 0,
        "max_runtime_seconds": 0,
        "max_model_calls": 0,
    }
