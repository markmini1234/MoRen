from __future__ import annotations

from typing import Any

from ..db import now_iso
from ..evidence import validate_confirmation_evidence
from ..http_validation import verify_http_validation_evidence
from ..knowledge_registry import validate_confirmation_with_registry
from ..store import (
    add_event,
    get_finding,
    merge_finding_evidence,
    update_finding_status,
)
from ..traffic_store import sync_finding_traffic_role
from .scanner import FindingCandidate


def stage_evidence_for_verification(
    status: str,
    evidence: dict[str, Any],
    *,
    producer: str,
) -> tuple[str, dict[str, Any]]:
    proposed_status = str(status).upper()
    declared_status = str(evidence.get("proposed_status") or "").upper()
    if declared_status == "CONFIRMED":
        proposed_status = "CONFIRMED"
    reason = ""
    if proposed_status == "CONFIRMED":
        try:
            validate_confirmation_evidence(evidence)
        except ValueError as exc:
            proposed_status = "NEEDS_REVIEW"
            reason = str(exc)
    staged_evidence = dict(evidence)
    staged_evidence["independent_verification"] = {
        "status": "pending",
        "proposed_status": proposed_status,
        "producer": producer,
        "reason": reason,
    }
    return "NEEDS_REVIEW", staged_evidence


def stage_candidates_for_verification(
    candidates: list[FindingCandidate],
    *,
    producer: str = "Exploit Validation Agent",
) -> list[FindingCandidate]:
    staged: list[FindingCandidate] = []
    for candidate in candidates:
        candidate.status, candidate.evidence = stage_evidence_for_verification(
            candidate.status,
            candidate.evidence,
            producer=producer,
        )
        staged.append(candidate)
    return staged


def apply_evidence_verification(
    task_id: str,
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    verified_findings: list[dict[str, Any]] = []
    confirmed = 0
    needs_review = 0
    downgraded = 0
    for finding in findings:
        current = get_finding(finding["id"]) or finding
        evidence = dict(current.get("evidence") or {})
        gate = evidence.get("independent_verification")
        previous_status = str(current["status"]).upper()
        if previous_status not in {"CONFIRMED", "NEEDS_REVIEW"}:
            verified_findings.append(current)
            continue

        submitted_gate = isinstance(gate, dict)
        submitted = gate if submitted_gate else {}
        proposed_status = str(
            submitted.get("proposed_status") or previous_status
        ).upper()
        validation = validate_confirmation_with_registry(evidence)
        semantic_validation = verify_http_validation_evidence(evidence)
        independent_replay = evidence.get("independent_replay")
        replay_required = isinstance(
            evidence.get("http_validation"),
            dict,
        )
        replay_allowed = (
            not replay_required
            or (
                isinstance(independent_replay, dict)
                and independent_replay.get("status") == "verified"
            )
        )
        semantic_validation["independent_replay"] = (
            independent_replay
            if isinstance(independent_replay, dict)
            else {}
        )
        spec_required = isinstance(evidence.get("verification_spec"), dict)
        spec_results = evidence.get("assertion_results")
        spec_allowed = (
            not spec_required
            or (isinstance(spec_results, dict) and bool(spec_results.get("passed")))
        )
        can_confirm = (
            submitted_gate
            and proposed_status == "CONFIRMED"
            and validation["allowed"]
            and semantic_validation["allowed"]
            and replay_allowed
            and spec_allowed
        )
        target_status = "CONFIRMED" if can_confirm else "NEEDS_REVIEW"
        reason = ""
        if not can_confirm:
            if not submitted_gate:
                reason = "候选缺少生产者提交的独立复核标记，不能确认。"
            elif proposed_status != "CONFIRMED":
                reason = str(
                    submitted.get("reason")
                    or "生产阶段未建议确认该候选。"
                )
            else:
                reason = str(validation["error"] or "独立证据门禁未通过。")
            if (
                proposed_status == "CONFIRMED"
                and validation["allowed"]
                and not semantic_validation["allowed"]
            ):
                reason = str(
                    semantic_validation["error"]
                    or "独立语义复核未通过。"
                )
            elif (
                proposed_status == "CONFIRMED"
                and validation["allowed"]
                and semantic_validation["allowed"]
                and not replay_allowed
            ):
                reason = str(
                    (
                        independent_replay.get("reason")
                        if isinstance(independent_replay, dict)
                        else ""
                    )
                    or "HTTP 差分候选缺少 Verifier 独立重放，不能确认。"
                )
        updated_gate = {
            **submitted,
            "status": "verified" if can_confirm else "needs_review",
            "verdict": "confirmed" if can_confirm else "needs_review",
            "proposed_status": proposed_status,
            "producer": str(
                submitted.get("producer") or "未登记生产者"
            ),
            "reason": reason,
            "validator": validation["validator"],
            "semantic_validation": semantic_validation,
            "verified_at": now_iso(),
        }
        merge_finding_evidence(
            current["id"],
            {"independent_verification": updated_gate},
        )

        if target_status != previous_status:
            update_finding_status(current["id"], target_status)
            if previous_status == "CONFIRMED" and target_status != "CONFIRMED":
                downgraded += 1
            add_event(
                task_id,
                "finding",
                "Evidence Verifier 已更新候选状态",
                (
                    f"{current['title']}：{previous_status} → {target_status}；"
                    "结论由独立证据门禁写入。"
                ),
                {
                    "finding_id": current["id"],
                    "from": previous_status,
                    "to": target_status,
                    "agent": "Evidence Verifier",
                },
            )

        refreshed = get_finding(current["id"]) or current
        sync_finding_traffic_role(
            current["id"],
            confirmed=refreshed["status"] == "CONFIRMED",
        )
        verified_findings.append(refreshed)
        if refreshed["status"] == "CONFIRMED":
            confirmed += 1
        elif refreshed["status"] == "NEEDS_REVIEW":
            needs_review += 1

    return verified_findings, {
        "checked": len(verified_findings),
        "confirmed": confirmed,
        "needs_review": needs_review,
        "downgraded": downgraded,
    }
