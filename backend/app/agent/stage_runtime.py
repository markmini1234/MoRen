from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from ..agent_capabilities import build_agent_capability_context
from ..knowledge_router import (
    STAGE_KNOWLEDGE_POLICIES,
    attach_stage_knowledge,
)
from .team import AGENT_ROLES, AGENT_ROLES_BY_ID


STAGE_ROLE_TOOLS = {
    "authorize": {
        "role_id": "orchestrator",
        "allowed_tools": frozenset(),
    },
    "recon": {
        "role_id": "recon",
        "allowed_tools": frozenset({"nmap"}),
    },
    "analyze": {
        "role_id": "vulnerability_analysis",
        "allowed_tools": frozenset(
            {
                "codeql",
                "native-source",
                "native-source-analysis",
                "knowledge-query",
                "semgrep",
            }
        ),
    },
    "research": {
        "role_id": "vulnerability_research",
        "allowed_tools": frozenset(
            {
                "http-probe",
                "knowledge-query",
                "mcp-readonly",
                "nuclei",
            }
        ),
    },
    "validate": {
        "role_id": "exploit_validation",
        "allowed_tools": frozenset(
            {"access-compare", "http-probe", "knowledge-query", "zap"}
        ),
    },
    "verify": {
        "role_id": "evidence_verifier",
        "allowed_tools": frozenset({"http-replay", "knowledge-query"}),
    },
    "report": {
        "role_id": "finding_reporter",
        "allowed_tools": frozenset(),
    },
}

UNLIMITED_BUDGET = 1_000_000_000


@dataclass(frozen=True, slots=True)
class StageRunner:
    stage_id: str
    role_id: str
    allowed_tools: frozenset[str]

    def require_tool(self, tool_id: str) -> None:
        if tool_id not in self.allowed_tools:
            raise PermissionError(
                f"{self.role_id} 在 {self.stage_id} 阶段不允许调用工具 {tool_id}"
            )

    def capability_context(
        self,
        *,
        mode: str,
        context_text: str,
        max_skills: int = 3,
        max_prompts: int = 2,
        max_chars: int = 8000,
    ) -> dict[str, Any]:
        payload = build_agent_capability_context(
            role_id=self.role_id,
            stage_id=self.stage_id,
            mode=mode,
            context_text=context_text,
            max_skills=max_skills,
            max_prompts=max_prompts,
            max_chars=max_chars,
        )
        if self.stage_id not in STAGE_KNOWLEDGE_POLICIES:
            return payload
        return attach_stage_knowledge(payload, text=context_text)


STAGE_RUNNERS = {
    stage_id: StageRunner(
        stage_id=stage_id,
        role_id=config["role_id"],
        allowed_tools=config["allowed_tools"],
    )
    for stage_id, config in STAGE_ROLE_TOOLS.items()
}


def get_stage_runner(stage_id: str) -> StageRunner:
    runner = STAGE_RUNNERS.get(stage_id)
    if runner is None:
        raise ValueError(f"未知工作流阶段：{stage_id}")
    if runner.role_id not in AGENT_ROLES_BY_ID:
        raise ValueError(f"StageRunner 引用了未知角色：{runner.role_id}")
    return runner


def get_role_stage_runner(role_id: str) -> StageRunner:
    for runner in STAGE_RUNNERS.values():
        if runner.role_id == role_id:
            return runner
    raise ValueError(f"角色没有可执行阶段：{role_id}")


def agent_team_execution_policies() -> list[dict[str, Any]]:
    return [
        {
            "stage_id": runner.stage_id,
            "role_id": runner.role_id,
            "allowed_tools": sorted(runner.allowed_tools),
        }
        for runner in STAGE_RUNNERS.values()
    ]


def task_budget(task: dict[str, Any]) -> dict[str, int]:
    configured = (task.get("task_config") or {}).get("budget") or {}
    def effective_limit(key: str) -> int:
        value = int(configured.get(key, 0) or 0)
        return UNLIMITED_BUDGET if value <= 0 else value

    return {
        "max_http_requests": effective_limit("max_http_requests"),
        "max_runtime_seconds": effective_limit("max_runtime_seconds"),
        "max_model_calls": effective_limit("max_model_calls"),
    }


def agent_team_coverage() -> dict[str, Any]:
    return {
        "workflow_version": "2",
        "roles": [
            {
                "id": role.id,
                "name": role.name,
                "title": role.title,
                "target_requests": role.target_requests,
                "can_confirm_findings": role.can_confirm_findings,
            }
            for role in AGENT_ROLES
        ],
        "stage_runners": agent_team_execution_policies(),
    }


def budget_coverage(
    budget: dict[str, int],
    started: float,
    *,
    requests_used: int,
    model_calls_used: int,
    mcp_calls_used: int = 0,
) -> dict[str, Any]:
    limits = {
        key: (0 if value >= UNLIMITED_BUDGET else value)
        for key, value in budget.items()
    }
    return {
        "limits": limits,
        "unlimited": any(
            value >= UNLIMITED_BUDGET
            for value in budget.values()
        ),
        "requests_used": requests_used,
        "model_calls_used": model_calls_used,
        "mcp_calls_used": mcp_calls_used,
        "runtime_seconds": round(time.monotonic() - started, 3),
    }


def check_runtime_budget(
    budget: dict[str, int],
    started: float,
    stage: str,
) -> None:
    elapsed = time.monotonic() - started
    if elapsed > budget["max_runtime_seconds"]:
        raise TimeoutError(
            f"{stage} 超出任务运行预算"
            f"（{elapsed:.1f}s > {budget['max_runtime_seconds']}s）"
        )
