from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal


TargetRequestMode = Literal["none", "read_only", "approval_gated"]


@dataclass(frozen=True, slots=True)
class AgentRole:
    id: str
    name: str
    title: str
    mission: str
    actions: tuple[str, ...]
    forbidden: tuple[str, ...]
    output_contract: tuple[str, ...]
    target_requests: TargetRequestMode = "none"
    can_confirm_findings: bool = False


@dataclass(frozen=True, slots=True)
class WorkflowStage:
    id: str
    title: str
    role_id: str
    depends_on: tuple[str, ...] = ()
    description: str = ""


AGENT_ROLES: tuple[AgentRole, ...] = (
    AgentRole(
        id="orchestrator",
        name="Orchestrator",
        title="主控编排",
        mission="复核授权、维护任务 DAG、分派专业 Agent 并收敛证据，不直接执行目标请求或确认漏洞。",
        actions=("authorize", "plan", "dispatch", "review_results", "replan"),
        forbidden=("execute_target_request", "confirm_finding", "modify_target"),
        output_contract=("workflow_plan", "dispatch_record", "convergence_summary"),
    ),
    AgentRole(
        id="recon",
        name="Recon Agent",
        title="资产侦察",
        mission="收集同源资产、接口、指纹和认证边界，为分析和研究提供可追溯观察证据。",
        actions=("scope_read", "safe_recon", "api_recon", "build_asset_graph"),
        forbidden=("confirm_finding", "state_change", "access_out_of_scope"),
        output_contract=("observations", "surface_inventory", "coverage_gaps"),
        target_requests="read_only",
    ),
    AgentRole(
        id="vulnerability_analysis",
        name="Vulnerability Analysis Agent",
        title="漏洞分析",
        mission="阅读源码、接口、响应和覆盖缺口，建立 source、sink、guard 与可达性假设，不向目标发送请求。",
        actions=(
            "read_evidence",
            "query_knowledge",
            "source_analysis",
            "build_hypotheses",
            "map_coverage_gaps",
        ),
        forbidden=(
            "send_target_request",
            "execute_payload",
            "confirm_finding",
        ),
        output_contract=(
            "candidate_findings",
            "hypotheses",
            "counter_evidence",
        ),
    ),
    AgentRole(
        id="vulnerability_research",
        name="Vulnerability Research Agent",
        title="漏洞研究",
        mission="结合知识库、版本和已有证据设计最小验证计划；仅执行无需审批的低影响只读检查。",
        actions=(
            "query_knowledge",
            "cve_lookup",
            "safe_http_probe",
            "build_validation_plan",
        ),
        forbidden=(
            "state_change",
            "destructive_payload",
            "confirm_finding",
        ),
        output_contract=(
            "validation_plan",
            "expected_evidence",
            "stop_conditions",
        ),
        target_requests="read_only",
    ),
    AgentRole(
        id="exploit_validation",
        name="Exploit Validation Agent",
        title="受控利用验证",
        mission="只在授权边界内执行获批的最小影响验证，证明到影响边界即停止，不进入后渗透。",
        actions=(
            "query_knowledge",
            "controlled_http_probe",
            "approval_gated_test",
            "minimal_poc",
        ),
        forbidden=(
            "post_exploitation",
            "persistence",
            "lateral_movement",
            "confirm_finding",
            "bulk_data_export",
        ),
        output_contract=(
            "proof_attempt",
            "positive_control",
            "negative_control",
            "impact_boundary",
        ),
        target_requests="approval_gated",
    ),
    AgentRole(
        id="evidence_verifier",
        name="Evidence Verifier",
        title="独立证据复核",
        mission="独立检查生产者提交的证据、反证和影响边界，决定候选确认、降级或保持待复核。",
        actions=(
            "query_knowledge",
            "verify_evidence",
            "adversarial_review",
            "promote_or_downgrade",
        ),
        forbidden=(
            "author_same_proof",
            "modify_evidence_payload",
            "execute_post_exploit",
        ),
        output_contract=(
            "verification_verdict",
            "evidence_gate",
            "limitations",
        ),
        can_confirm_findings=True,
    ),
    AgentRole(
        id="finding_reporter",
        name="Finding Reporter",
        title="报告汇总",
        mission="只根据已验证证据生成摘要、影响、修复和复测建议，不改变验证结论。",
        actions=(
            "read_verified_findings",
            "write_report",
            "generate_remediation",
        ),
        forbidden=(
            "execute_target_request",
            "confirm_finding",
            "change_verdict",
        ),
        output_contract=(
            "technical_report",
            "executive_summary",
            "retest_recommendations",
        ),
    ),
)


AGENT_ROLES_BY_ID = {role.id: role for role in AGENT_ROLES}
AGENT_ROLES_BY_NAME = {role.name: role for role in AGENT_ROLES}

WEB_WORKFLOW: tuple[WorkflowStage, ...] = (
    WorkflowStage(
        id="authorize",
        title="授权边界复核",
        role_id="orchestrator",
        description="确认授权单位、范围快照和预算。",
    ),
    WorkflowStage(
        id="recon",
        title="资产与指纹侦察",
        role_id="recon",
        depends_on=("authorize",),
        description="采集同源入口、API、指纹和认证边界。",
    ),
    WorkflowStage(
        id="analyze",
        title="漏洞分析与假设生成",
        role_id="vulnerability_analysis",
        depends_on=("recon",),
        description="把观察证据转换为有反证条件的漏洞假设。",
    ),
    WorkflowStage(
        id="research",
        title="漏洞研究与验证计划",
        role_id="vulnerability_research",
        depends_on=("analyze",),
        description="结合知识库形成最小、可对照的验证计划。",
    ),
    WorkflowStage(
        id="validate",
        title="受控利用与影响验证",
        role_id="exploit_validation",
        depends_on=("research",),
        description="只执行批准后的最小影响验证并保存原始证据。",
    ),
    WorkflowStage(
        id="verify",
        title="独立证据复核",
        role_id="evidence_verifier",
        depends_on=("validate",),
        description="独立裁决候选状态并记录限制。",
    ),
    WorkflowStage(
        id="report",
        title="成果与报告汇总",
        role_id="finding_reporter",
        depends_on=("verify",),
        description="仅根据已复核证据生成报告。",
    ),
)

SOURCE_WORKFLOW: tuple[WorkflowStage, ...] = (
    WorkflowStage(
        id="authorize",
        title="授权与快照校验",
        role_id="orchestrator",
        description="确认源码快照归属、范围和只读约束。",
    ),
    WorkflowStage(
        id="recon",
        title="源码快照盘点",
        role_id="recon",
        depends_on=("authorize",),
        description="登记源码文件、语言和扫描边界。",
    ),
    WorkflowStage(
        id="analyze",
        title="源码漏洞分析",
        role_id="vulnerability_analysis",
        depends_on=("recon",),
        description="执行规则扫描、跨文件分析并对账候选。",
    ),
    WorkflowStage(
        id="research",
        title="漏洞研究与复核计划",
        role_id="vulnerability_research",
        depends_on=("analyze",),
        description="结合上下文验证攻击路径并补充反证条件。",
    ),
    WorkflowStage(
        id="verify",
        title="独立证据复核",
        role_id="evidence_verifier",
        depends_on=("research",),
        description="检查证据字段、可达性限制和候选状态。",
    ),
    WorkflowStage(
        id="report",
        title="源码审计报告",
        role_id="finding_reporter",
        depends_on=("verify",),
        description="根据复核结果生成源码审计报告。",
    ),
)

ACCESS_WORKFLOW: tuple[WorkflowStage, ...] = (
    WorkflowStage(
        id="authorize",
        title="L2 越权对比授权复核",
        role_id="orchestrator",
        description="确认身份、目标路径和差分授权。",
    ),
    WorkflowStage(
        id="recon",
        title="加载高低权限身份",
        role_id="recon",
        depends_on=("authorize",),
        description="加载高低权限身份并确认各自作用域。",
    ),
    WorkflowStage(
        id="research",
        title="锁定受保护路径与验证计划",
        role_id="vulnerability_research",
        depends_on=("recon",),
        description="明确正常拒绝行为和越权判定条件。",
    ),
    WorkflowStage(
        id="validate",
        title="双身份访问对比",
        role_id="exploit_validation",
        depends_on=("research",),
        description="只执行获批的同源访问差分。",
    ),
    WorkflowStage(
        id="verify",
        title="越权候选独立复核",
        role_id="evidence_verifier",
        depends_on=("validate",),
        description="检查高低权限回执和影响边界。",
    ),
    WorkflowStage(
        id="report",
        title="访问对比报告",
        role_id="finding_reporter",
        depends_on=("verify",),
        description="根据已复核越权证据生成报告。",
    ),
)

WORKFLOWS = {
    "web": WEB_WORKFLOW,
    "autonomous": WEB_WORKFLOW,
    "source": SOURCE_WORKFLOW,
    "access": ACCESS_WORKFLOW,
}


def get_agent_role(role_id: str) -> AgentRole:
    role = AGENT_ROLES_BY_ID.get(role_id)
    if role is None:
        raise ValueError(f"未知 Agent 角色：{role_id}")
    return role


def get_agent_role_by_name(name: str) -> AgentRole:
    role = AGENT_ROLES_BY_NAME.get(name)
    if role is None:
        raise ValueError(f"未知 Agent 角色名称：{name}")
    return role


def resolve_target_role(
    requested_name: str,
    *,
    requires_approval: bool,
) -> AgentRole:
    role = get_agent_role_by_name(requested_name)
    if role.target_requests == "none":
        raise ValueError(f"{role.name} 不允许执行目标请求")
    if requires_approval and role.target_requests != "approval_gated":
        return get_agent_role("exploit_validation")
    return role


def _plan_from_stages(
    stages: tuple[WorkflowStage, ...],
) -> list[dict[str, Any]]:
    return [
        {
            "id": stage.id,
            "title": stage.title,
            "agent": get_agent_role(stage.role_id).name,
            "role_id": stage.role_id,
            "role_title": get_agent_role(stage.role_id).title,
            "depends_on": list(stage.depends_on),
            "description": stage.description,
            "status": "pending",
        }
        for stage in stages
    ]


def workflow_plan(mode: str) -> list[dict[str, Any]]:
    return _plan_from_stages(WORKFLOWS.get(mode, WEB_WORKFLOW))


def external_workflow_plan(tool_name: str) -> list[dict[str, Any]]:
    stages = (
        WorkflowStage(
            id="authorize",
            title="外部 Runner 授权校验",
            role_id="orchestrator",
            description="确认授权目标、源码快照和运行预算。",
        ),
        WorkflowStage(
            id="recon",
            title=f"加载 {tool_name} 配置",
            role_id="recon",
            depends_on=("authorize",),
            description="检查 Runner 依赖和目标上下文，不确认漏洞。",
        ),
        WorkflowStage(
            id="plan",
            title="执行范围与预算锁定",
            role_id="orchestrator",
            depends_on=("recon",),
            description="锁定工具权限、审批要求和最大执行预算。",
        ),
        WorkflowStage(
            id="web",
            title=f"{tool_name} 受控执行",
            role_id="exploit_validation",
            depends_on=("plan",),
            description="External Runner 只作为工具执行，全部结果仍是待独立复核候选。",
        ),
        WorkflowStage(
            id="verify",
            title="外部结果独立复核",
            role_id="evidence_verifier",
            depends_on=("web",),
            description="独立检查外部结果证据，决定确认或保持待复核。",
        ),
        WorkflowStage(
            id="report",
            title="外部 Runner 报告",
            role_id="finding_reporter",
            depends_on=("verify",),
            description="只根据已复核结论生成报告。",
        ),
    )
    return _plan_from_stages(stages)


def mark_plan_step(
    plan: list[dict[str, Any]],
    step_id: str,
    status: str,
) -> list[dict[str, Any]]:
    target = next((step for step in plan if step.get("id") == step_id), None)
    if target is None:
        raise ValueError(f"工作流中不存在阶段：{step_id}")
    normalized = status.strip().lower()
    if normalized not in {
        "pending",
        "queued",
        "running",
        "completed",
        "failed",
        "needs_review",
        "skipped",
    }:
        raise ValueError(f"未知工作流阶段状态：{status}")
    if normalized in {"running", "completed"}:
        by_id = {str(step.get("id")): step for step in plan}
        for dependency in target.get("depends_on") or []:
            dependency_status = str(
                by_id.get(str(dependency), {}).get("status")
            )
            if dependency_status not in {"completed", "skipped"}:
                raise ValueError(
                    f"阶段 {step_id} 的前置阶段 {dependency} 尚未完成"
                )
    timestamp = datetime.now(UTC).isoformat(timespec="milliseconds")
    if normalized == "running" and not target.get("started_at"):
        target["started_at"] = timestamp
    if normalized in {
        "completed",
        "failed",
        "needs_review",
        "skipped",
    }:
        target["finished_at"] = timestamp
        started = target.get("started_at")
        if started:
            duration = (
                datetime.fromisoformat(timestamp)
                - datetime.fromisoformat(str(started))
            ).total_seconds()
            target["duration_seconds"] = round(duration, 3)
    target["status"] = normalized
    return plan


def role_inventory() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for role in AGENT_ROLES:
        tool_id = (
            "native-orchestrator"
            if role.id == "orchestrator"
            else f"agent-{role.id.replace('_', '-')}"
        )
        entries.append(
            {
                "id": tool_id,
                "name": role.name,
                "kind": "agent",
                "description": role.mission,
                "status": "available",
                "detail": (
                    f"{role.title} · 输出：{' / '.join(role.output_contract)}"
                    f" · 禁止：{' / '.join(role.forbidden)}"
                ),
                "role_id": role.id,
                "role_title": role.title,
                "target_requests": role.target_requests,
                "can_confirm_findings": role.can_confirm_findings,
            }
        )
    return entries
