from __future__ import annotations

import json
from typing import Any

from ..db import fetch_all, now_iso
from ..task_control_store import add_blackboard_entry
from .team import AGENT_ROLES_BY_ID


STAGE_CONTRACTS: dict[str, dict[str, Any]] = {
    "recon": {
        "role_id": "recon",
        "inputs": ("authorized_target",),
        "outputs": {
            "observations": list,
            "surface_inventory": dict,
            "coverage_gaps": list,
        },
    },
    "analyze": {
        "role_id": "vulnerability_analysis",
        "inputs": ("surface_inventory",),
        "outputs": {
            "candidate_findings": list,
            "hypotheses": list,
            "counter_evidence": list,
        },
    },
    "research": {
        "role_id": "vulnerability_research",
        "inputs": ("candidate_findings", "hypotheses"),
        "outputs": {
            "validation_plan": list,
            "expected_evidence": list,
            "stop_conditions": list,
        },
    },
    "validate": {
        "role_id": "exploit_validation",
        "inputs": ("validation_plan",),
        "outputs": {
            "proof_attempts": list,
            "positive_control": dict,
            "negative_control": dict,
            "impact_boundary": list,
        },
    },
    "verify": {
        "role_id": "evidence_verifier",
        "inputs": ("proof_attempts", "raw_evidence"),
        "outputs": {
            "verification_verdict": dict,
            "evidence_gate": dict,
            "limitations": list,
        },
    },
    "report": {
        "role_id": "finding_reporter",
        "inputs": ("verified_findings",),
        "outputs": {
            "technical_report": str,
            "executive_summary": str,
            "retest_recommendations": list,
        },
    },
}


def _validate_outputs(
    stage_id: str,
    outputs: dict[str, Any],
) -> None:
    contract = STAGE_CONTRACTS[stage_id]
    for key, expected_type in contract["outputs"].items():
        if key not in outputs:
            raise ValueError(
                f"阶段 {stage_id} 缺少产物字段 {key}"
            )
        if not isinstance(outputs[key], expected_type):
            raise ValueError(
                f"阶段 {stage_id} 的产物 {key} 类型应为 "
                f"{expected_type.__name__}"
            )


def write_stage_artifact(
    task_id: str,
    *,
    stage_id: str,
    input_refs: list[dict[str, Any]],
    outputs: dict[str, Any],
    status: str = "completed",
) -> dict[str, Any]:
    contract = STAGE_CONTRACTS.get(stage_id)
    if contract is None:
        raise ValueError(f"未知阶段契约：{stage_id}")
    role = AGENT_ROLES_BY_ID.get(contract["role_id"])
    if role is None:
        raise ValueError(f"阶段 {stage_id} 引用了未知角色")
    _validate_outputs(stage_id, outputs)
    artifact = {
        "schema_version": "1",
        "stage_id": stage_id,
        "role_id": role.id,
        "role_name": role.name,
        "status": status,
        "input_refs": input_refs,
        "outputs": outputs,
        "created_at": now_iso(),
    }
    entry_id = add_blackboard_entry(
        task_id,
        kind="stage_artifact",
        key=f"stage.{stage_id}.artifact",
        value=artifact,
        source=role.name,
    )
    return {"id": entry_id, **artifact}


def list_stage_artifacts(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM blackboard_entries
        WHERE task_id = ? AND kind = 'stage_artifact'
        ORDER BY created_at ASC, id ASC
        """,
        (task_id,),
    )
    artifacts: list[dict[str, Any]] = []
    for row in rows:
        value = json.loads(row.get("value") or "{}")
        artifacts.append(
            {
                "id": row["id"],
                "source": row["source"],
                "key": row["key"],
                **value,
            }
        )
    return artifacts
