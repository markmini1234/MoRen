from __future__ import annotations

import time
from typing import Any

from ..db import now_iso
from ..scope import (
    target_is_authorized,
    validate_safe_path,
    validate_targets,
)
from ..source_store import get_auth_profile_secret
from ..store import add_event, update_task
from .access import compare_identity_access
from .reporting import deterministic_summary
from .scanner import probe_url
from .stage_runtime import (
    agent_team_coverage,
    budget_coverage,
    check_runtime_budget,
    get_stage_runner,
    task_budget,
)
from .team import get_agent_role, mark_plan_step
from .tooling import ToolRunResult
from .verification_stage import apply_evidence_verification


class AccessStageRunner:
    def __init__(
        self,
        host: Any,
        task: dict[str, Any],
        organization: dict[str, Any],
        plan: list[dict[str, Any]],
    ) -> None:
        self.host = host
        self.task = task
        self.organization = organization
        self.plan = plan

    async def run(self) -> None:
        host = self.host
        task = self.task
        organization = self.organization
        plan = self.plan
        task_id = task["id"]
        budget = task_budget(task)
        task_started = time.monotonic()
        if budget["max_http_requests"] < 2:
            raise ValueError("L2 访问对比至少需要 2 次 HTTP 请求预算")
        config = task.get("task_config") or {}
        target = validate_targets(
            [task["target"]],
            task["scope_snapshot"],
        )[0]
        path = validate_safe_path(str(config.get("path") or ""))
        if "?" in path or "#" in path:
            raise ValueError("越权对比路径不能包含查询串或片段")
        url = probe_url(target, path)
        if not target_is_authorized(url, task["scope_snapshot"]):
            raise ValueError("越权对比路径不在授权范围内")
        high_id = str(config.get("high_profile_id") or "")
        low_id = str(config.get("low_profile_id") or "")
        if not high_id or not low_id or high_id == low_id:
            raise ValueError("越权对比需要两个不同的认证身份")
        high_profile = get_auth_profile_secret(high_id)
        low_profile = get_auth_profile_secret(low_id)
        if (
            not high_profile
            or not low_profile
            or high_profile["organization_id"] != organization["id"]
            or low_profile["organization_id"] != organization["id"]
        ):
            raise ValueError("认证身份不存在或不属于当前授权单位")
        expect_low_denied = bool(config.get("expect_low_denied", True))
        coverage: dict[str, Any] = {
            "mode": "access",
            "agent_team": {
                "workflow_id": "access-control-validation",
                **agent_team_coverage(),
            },
            "tools": [],
            "limitations": [],
            "budget": budget_coverage(
                budget,
                task_started,
                requests_used=0,
                model_calls_used=0,
            ),
        }
        update_task(task_id, coverage=coverage)

        plan = mark_plan_step(plan, "authorize", "completed")
        plan = mark_plan_step(plan, "recon", "running")
        update_task(task_id, phase="identity", progress=20, plan=plan)
        add_event(
            task_id,
            "agent",
            "Recon Agent 已加载双身份",
            f"高权限：{high_profile['name']}（{high_profile['role']}） · "
            f"低权限：{low_profile['name']}（{low_profile['role']}）",
            {
                "tool": "auth-profile",
                "high_role": high_profile["role"],
                "low_role": low_profile["role"],
            },
        )
        plan = mark_plan_step(plan, "recon", "completed")
        plan = mark_plan_step(plan, "research", "running")
        update_task(task_id, phase="research", progress=35, plan=plan)
        add_event(
            task_id,
            "agent",
            "L2 受保护路径已锁定",
            f"{url}；预期低权限应被拒绝："
            f"{'是' if expect_low_denied else '否'}。",
            {"path": path},
        )
        plan = mark_plan_step(plan, "research", "completed")
        plan = mark_plan_step(plan, "validate", "running")
        update_task(task_id, phase="access-compare", progress=50, plan=plan)

        get_stage_runner("validate").require_tool("access-compare")
        host._guard_tool_use(
            task,
            tool_id="access-compare",
            action_level=2,
            target=url,
            arguments_text=(
                f"path={path}; high_role={high_profile['role']}; "
                f"low_role={low_profile['role']}"
            ),
        )
        try:
            result = await compare_identity_access(
                target=target,
                path=path,
                scopes=task["scope_snapshot"],
                high_profile=high_profile,
                low_profile=low_profile,
                expect_low_denied=expect_low_denied,
            )
        except Exception as exc:
            failed = ToolRunResult(
                tool_id="access-compare",
                tool_name="L2 Access Compare",
                action_level=2,
                status="FAILED",
                exit_code=None,
                output_path="",
                error=str(exc),
            )
            limitation = f"L2 访问对比未完成：{exc}；已保留现场并继续。"
            coverage.setdefault("limitations", []).append(limitation)
            update_task(task_id, coverage=coverage)
            add_event(task_id, "tool", "访问对比未完成，已继续", limitation)
            result = failed

        coverage["tools"].append(
            host._record_tool_result(task_id, result)
        )
        check_runtime_budget(budget, task_started, "L2 访问对比")
        coverage["budget"] = budget_coverage(
            budget,
            task_started,
            requests_used=2,
            model_calls_used=0,
        )
        update_task(task_id, coverage=coverage)
        persisted_findings = host._persist_tool_findings(
            task,
            result,
            asset=target,
            producer=get_agent_role("exploit_validation").name,
        )
        plan = mark_plan_step(plan, "validate", "completed")
        plan = mark_plan_step(plan, "verify", "running")
        update_task(task_id, phase="verify", progress=75, plan=plan)
        persisted_findings, verification_summary = (
            apply_evidence_verification(
                task_id,
                persisted_findings,
            )
        )
        coverage["verification"] = verification_summary
        plan = mark_plan_step(plan, "verify", "completed")
        plan = mark_plan_step(plan, "report", "running")
        update_task(task_id, phase="report", progress=88, plan=plan)
        result_summary = deterministic_summary(
            persisted_findings,
            "access",
        )
        coverage = host._finalize_retest(
            task,
            persisted_findings,
            coverage,
        )
        plan = mark_plan_step(plan, "report", "completed")
        update_task(
            task_id,
            status="COMPLETED",
            phase="completed",
            progress=100,
            plan=plan,
            result_summary=result_summary,
            coverage=coverage,
            model_used="",
            finished_at=now_iso(),
        )
        host._record_task_learning(task_id)
        add_event(
            task_id,
            "status",
            "L2 访问对比任务完成",
            result_summary,
            {"coverage": coverage},
        )
