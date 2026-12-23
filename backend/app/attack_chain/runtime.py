from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..agent.team import get_agent_role, get_agent_role_by_name
from ..store import (
    add_agent_message,
    add_blackboard_entry,
    add_coverage_entry,
    create_agent_run,
    create_subtask,
    finish_agent_run,
    save_task_checkpoint,
    update_subtask,
)


@dataclass(frozen=True, slots=True)
class WaveLaneSpec:
    role_id: str
    objective: str
    paths: tuple[str, ...]
    coverage_domains: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WaveLaneResult:
    status: str
    probes_returned: int


def start_autonomous_wave(
    task_id: str,
    *,
    model: str,
    lanes: list[WaveLaneSpec],
) -> dict[str, Any]:
    if not lanes:
        raise ValueError("自主协作波次至少需要一个专业 Agent")
    role_ids = [lane.role_id for lane in lanes]
    if len(role_ids) != len(set(role_ids)):
        raise ValueError("同一自主协作波次不能重复分派相同角色")

    orchestrator = get_agent_role("orchestrator")
    root = create_subtask(
        task_id,
        agent=orchestrator.name,
        objective="根据授权、侦察和覆盖缺口生成漏洞挖掘协作波次",
        status="COMPLETED",
    )
    stored_lanes: dict[str, dict[str, Any]] = {}
    for spec in lanes:
        role = get_agent_role(spec.role_id)
        subtask = create_subtask(
            task_id,
            agent=role.name,
            objective=spec.objective,
            parent_id=root["id"],
            depends_on=[root["id"]],
            status="RUNNING",
        )
        run_id = create_agent_run(
            task_id,
            agent=role.name,
            subtask_id=subtask["id"],
            model=model,
        )
        add_blackboard_entry(
            task_id,
            kind="observation",
            key=f"autonomous.{role.id}.paths",
            value={
                "role_id": role.id,
                "agent": role.name,
                "paths": list(spec.paths),
                "coverage_domains": list(spec.coverage_domains),
                "metadata": spec.metadata,
            },
            source=orchestrator.name,
        )
        add_agent_message(
            task_id,
            role="assistant",
            subtask_id=subtask["id"],
            content=f"{role.name} 已接收受控 {role.title} 任务。",
            structured={
                "role_id": role.id,
                "paths": list(spec.paths),
                "objective": spec.objective,
            },
        )
        stored_lanes[role.id] = {
            "role_id": role.id,
            "agent": role.name,
            "objective": spec.objective,
            "paths": list(spec.paths),
            "coverage_domains": list(spec.coverage_domains),
            "subtask_id": subtask["id"],
            "run_id": run_id,
        }

    verifier = get_agent_role("evidence_verifier")
    verify = create_subtask(
        task_id,
        agent=verifier.name,
        objective="独立检查逐条候选证据、反证与影响边界，决定确认或保留待复核",
        parent_id=root["id"],
        depends_on=[lane["subtask_id"] for lane in stored_lanes.values()],
        status="PENDING",
    )
    return {
        "root_subtask_id": root["id"],
        "lanes": stored_lanes,
        "verify_subtask_id": verify["id"],
    }


def finish_autonomous_wave(
    task_id: str,
    wave: dict[str, Any],
    *,
    results: dict[str, WaveLaneResult],
) -> None:
    lanes: dict[str, dict[str, Any]] = wave["lanes"]
    missing = set(lanes) - set(results)
    if missing:
        raise ValueError(f"缺少 Agent 波次结果：{', '.join(sorted(missing))}")

    stored_results: dict[str, dict[str, Any]] = {}
    for role_id, lane in lanes.items():
        result = results[role_id]
        update_subtask(
            lane["subtask_id"],
            status=result.status,
            result={
                "probes_returned": result.probes_returned,
                "worker_status": result.status,
                "role_id": role_id,
            },
        )
        finish_agent_run(lane["run_id"], status=result.status)
        stored_results[role_id] = {
            "agent": lane["agent"],
            "probes_returned": result.probes_returned,
            "status": result.status,
        }
        if result.status == "COMPLETED":
            add_coverage_entry(
                task_id,
                category=f"autonomous.{role_id}",
                target="web",
                outcome="completed",
                evidence_ref=lane["subtask_id"],
            )

    add_blackboard_entry(
        task_id,
        kind="observation",
        key="autonomous.wave.results",
        value={"lanes": stored_results},
        source="Barrier",
    )
    save_task_checkpoint(
        task_id,
        stage="autonomous_wave",
        state={"results": stored_results, "subtasks": wave},
    )


def start_verification_stage(
    task_id: str,
    wave: dict[str, Any],
    *,
    model: str,
) -> str:
    verifier = get_agent_role("evidence_verifier")
    subtask_id = wave["verify_subtask_id"]
    update_subtask(subtask_id, status="RUNNING")
    run_id = create_agent_run(
        task_id,
        agent=verifier.name,
        subtask_id=subtask_id,
        model=model,
    )
    add_blackboard_entry(
        task_id,
        kind="hypothesis",
        key="autonomous.verification.start",
        value={
            "role_id": verifier.id,
            "criteria": [
                "生产者与确认者分离",
                "HTTP 或源码证据字段完整",
                "结论不超过已观察影响边界",
            ],
        },
        source=verifier.name,
    )
    return run_id


def finish_verification_stage(
    task_id: str,
    wave: dict[str, Any],
    verification_run_id: str,
    *,
    checked: int,
    confirmed: int,
    needs_review: int,
    downgraded: int,
    status: str = "COMPLETED",
) -> None:
    result = {
        "checked": checked,
        "confirmed": confirmed,
        "needs_review": needs_review,
        "downgraded": downgraded,
    }
    update_subtask(
        wave["verify_subtask_id"],
        status=status,
        result={**result, "worker_status": status},
    )
    finish_agent_run(verification_run_id, status=status)
    add_blackboard_entry(
        task_id,
        kind="conclusion",
        key="autonomous.verification",
        value=result,
        source="Evidence Verifier",
    )
    add_coverage_entry(
        task_id,
        category="independent_verification",
        target="web",
        outcome="completed" if status == "COMPLETED" else status.lower(),
        evidence_ref=wave["verify_subtask_id"],
    )
    save_task_checkpoint(
        task_id,
        stage="evidence_verification",
        state={**result, "verify_subtask_id": wave["verify_subtask_id"]},
    )


def start_followup_wave(
    task_id: str,
    *,
    model: str,
    paths: list[str],
    depends_on: list[str],
    reason: str,
    agent: str,
    objective: str,
) -> dict[str, Any]:
    role = get_agent_role_by_name(agent)
    if role.target_requests == "none":
        raise ValueError(f"{role.name} 不允许执行目标请求")
    subtask = create_subtask(
        task_id,
        agent=role.name,
        objective=objective,
        parent_id=None,
        depends_on=depends_on,
        status="RUNNING",
    )
    run_id = create_agent_run(
        task_id,
        agent=role.name,
        subtask_id=subtask["id"],
        model=model,
    )
    add_blackboard_entry(
        task_id,
        kind="hypothesis",
        key=f"autonomous.followup.{subtask['id']}",
        value={
            "paths": paths,
            "reason": reason,
            "agent": role.name,
            "role_id": role.id,
            "objective": objective,
        },
        source="Orchestrator",
    )
    add_agent_message(
        task_id,
        role="assistant",
        subtask_id=subtask["id"],
        content=reason,
        structured={
            "paths": paths,
            "objective": objective,
            "role_id": role.id,
        },
    )
    return {
        "subtask_id": subtask["id"],
        "agent_run_id": run_id,
        "role_id": role.id,
    }


def finish_followup_wave(
    task_id: str,
    followup: dict[str, Any],
    *,
    probes_returned: int,
    findings: int,
    status: str = "COMPLETED",
) -> None:
    update_subtask(
        followup["subtask_id"],
        status=status,
        result={
            "probes_returned": probes_returned,
            "findings": findings,
            "worker_status": status,
            "role_id": followup.get("role_id", ""),
        },
    )
    finish_agent_run(followup["agent_run_id"], status=status)
    add_blackboard_entry(
        task_id,
        kind="observation",
        key="autonomous.followup.results",
        value={
            "probes_returned": probes_returned,
            "findings": findings,
            "role_id": followup.get("role_id", ""),
        },
        source="Barrier",
    )
    if status == "COMPLETED":
        add_coverage_entry(
            task_id,
            category="autonomous.followup",
            target="web",
            outcome="completed",
            evidence_ref=followup["subtask_id"],
        )
    save_task_checkpoint(
        task_id,
        stage="autonomous_followup",
        state={
            "probes_returned": probes_returned,
            "findings": findings,
            "subtask": followup,
        },
    )
