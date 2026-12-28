from __future__ import annotations

import json
from typing import Any

from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso
from .fingerprint_engine import list_fingerprint_observations
from .hypothesis_engine import list_task_hypotheses
from .knowledge_store import create_knowledge_item
from .store import get_task, list_findings, list_tool_executions


LEARNING_SOURCE_ID = "source_learning_engine"


def _decode_learning_record(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["payload"] = json.loads(decoded.pop("payload_json") or "{}")
    return decoded


def _ensure_learning_source() -> None:
    timestamp = now_iso()
    execute(
        """
        INSERT OR IGNORE INTO knowledge_sources
          (id, name, kind, url, trust_level, license_note, enabled,
           created_at, updated_at)
        VALUES (?, '自进化学习引擎', 'internal_learning', '', 3,
                '由任务结果生成，必须人工审核', 1, ?, ?)
        """,
        (LEARNING_SOURCE_ID, timestamp, timestamp),
    )


def _suggestion_kind(
    *,
    task_id: str,
    index: int,
    kind: str,
    title: str,
    summary: str,
    suggestion_type: str,
    rationale: str,
    evidence_refs: list[dict[str, Any]],
) -> dict[str, Any]:
    external_id = f"LEARN-{task_id}-{index}"
    existing = fetch_one(
        """
        SELECT id, status, title FROM knowledge_items
        WHERE kind = ? AND external_id = ? AND version = '0.1.0'
        """,
        (kind, external_id),
    )
    if existing:
        return {
            "kind": kind,
            "external_id": external_id,
            "title": existing["title"],
            "status": existing["status"],
            "knowledge_item_id": existing["id"],
            "suggestion_type": suggestion_type,
            "rationale": rationale,
        }
    created = create_knowledge_item(
        {
            "kind": kind,
            "external_id": external_id,
            "title": title,
            "summary": summary,
            "version": "0.1.0",
            "confidence": 0.4,
            "license_note": "内部学习草案，发布前必须审核",
            "source_id": LEARNING_SOURCE_ID,
            "payload": {
                "suggestion_type": suggestion_type,
                "task_id": task_id,
                "rationale": rationale,
                "evidence_refs": evidence_refs,
                "requires_human_review": True,
            },
        }
    )
    return {
        "kind": kind,
        "external_id": external_id,
        "title": created["title"],
        "status": created["status"],
        "knowledge_item_id": created["id"],
        "suggestion_type": suggestion_type,
        "rationale": rationale,
    }


def build_task_learning(task_id: str) -> dict[str, Any] | None:
    task = get_task(task_id)
    if not task:
        return None
    findings = list_findings(task_id=task_id, limit=500)
    hypotheses = list_task_hypotheses(task_id)
    tool_executions = list_tool_executions(task_id)
    fingerprints = list_fingerprint_observations(task_id=task_id)
    coverage = task.get("coverage") or {}

    finding_status_counts: dict[str, int] = {}
    for finding in findings:
        finding_status_counts[finding["status"]] = (
            finding_status_counts.get(finding["status"], 0) + 1
        )
    hypothesis_status_counts: dict[str, int] = {}
    for hypothesis in hypotheses:
        hypothesis_status_counts[hypothesis["status"]] = (
            hypothesis_status_counts.get(hypothesis["status"], 0) + 1
        )
    tool_summary: dict[str, dict[str, Any]] = {}
    for execution in tool_executions:
        item = tool_summary.setdefault(
            execution["tool_id"],
            {
                "tool_name": execution["tool_name"],
                "completed": 0,
                "failed": 0,
                "findings": 0,
                "rules": [],
            },
        )
        if execution["status"] == "COMPLETED":
            item["completed"] += 1
        else:
            item["failed"] += 1
        item["findings"] += int(execution.get("finding_count") or 0)
        item["rules"] = execution.get("coverage", {}).get("rule_registry") or []

    coverage_gaps = [
        str(item) for item in coverage.get("limitations") or [] if str(item).strip()
    ]
    for tool_id, item in tool_summary.items():
        if item["failed"]:
            coverage_gaps.append(f"工具 {tool_id} 存在失败执行，需要复核失败现场。")
    false_positive_count = finding_status_counts.get("FALSE_POSITIVE", 0)
    tested_without_confirmed = (
        hypothesis_status_counts.get("tested", 0) > 0
        and finding_status_counts.get("CONFIRMED", 0) == 0
    )
    rejected_hypotheses = hypothesis_status_counts.get("rejected", 0)

    suggestions: list[dict[str, Any]] = []
    _ensure_learning_source()
    if coverage_gaps:
        suggestions.append(
            _suggestion_kind(
                task_id=task_id,
                index=1,
                kind="playbook",
                title=f"覆盖补齐建议：{coverage_gaps[0][:80]}",
                summary="根据本次任务的覆盖限制生成 Playbook 草案，需补齐环境或检查步骤后审核。",
                suggestion_type="coverage_gap",
                rationale=coverage_gaps[0],
                evidence_refs=[{"type": "coverage_limitation", "value": coverage_gaps}],
            )
        )
    if false_positive_count:
        suggestions.append(
            _suggestion_kind(
                task_id=task_id,
                index=len(suggestions) + 1,
                kind="fingerprint",
                title=f"误报复核建议：补充 {false_positive_count} 条发现的反向特征",
                summary="根据人工误报结论生成指纹/判别规则草案，避免相同特征再次形成高优先级候选。",
                suggestion_type="false_positive_refinement",
                rationale=f"任务中有 {false_positive_count} 条 Finding 被标记为误报。",
                evidence_refs=[
                    {
                        "type": "false_positive_findings",
                        "finding_ids": [
                            item["id"]
                            for item in findings
                            if item["status"] == "FALSE_POSITIVE"
                        ],
                    }
                ],
            )
        )
    if tested_without_confirmed or rejected_hypotheses:
        suggestions.append(
            _suggestion_kind(
                task_id=task_id,
                index=len(suggestions) + 1,
                kind="playbook",
                title="假设排序与验证步骤复核建议",
                summary="已测试假设未形成确认，或部分假设被拒绝；建议复核匹配条件、反向证据和下一步检查。",
                suggestion_type="hypothesis_calibration",
                rationale=(
                    f"已测试假设 {hypothesis_status_counts.get('tested', 0)} 条，"
                    f"已拒绝假设 {rejected_hypotheses} 条，"
                    f"确认 Finding {finding_status_counts.get('CONFIRMED', 0)} 条。"
                ),
                evidence_refs=[
                    {
                        "type": "hypothesis_status",
                        "counts": hypothesis_status_counts,
                    }
                ],
            )
        )

    fingerprint_status_counts: dict[str, int] = {}
    for observation in fingerprints:
        fingerprint_status_counts[observation["status"]] = (
            fingerprint_status_counts.get(observation["status"], 0) + 1
        )
    payload = {
        "task": {
            "id": task_id,
            "mode": task["mode"],
            "status": task["status"],
            "target": task["target"],
        },
        "findings": {
            "total": len(findings),
            "by_status": finding_status_counts,
        },
        "hypotheses": {
            "total": len(hypotheses),
            "by_status": hypothesis_status_counts,
        },
        "fingerprints": {
            "total": len(fingerprints),
            "by_status": fingerprint_status_counts,
        },
        "tools": tool_summary,
        "coverage_gaps": coverage_gaps,
        "suggestions": suggestions,
    }
    summary = (
        f"任务形成 {len(findings)} 条 Finding、{len(hypotheses)} 条假设和 "
        f"{len(fingerprints)} 个指纹观察；记录 {len(coverage_gaps)} 项覆盖限制，"
        f"生成 {len(suggestions)} 条待人工审核的 Draft 建议。"
    )
    timestamp = now_iso()
    payload_json = json.dumps(payload, ensure_ascii=False)
    existing = fetch_one(
        """
        SELECT * FROM learning_records
        WHERE task_id = ? AND record_type = 'task_learning'
        """,
        (task_id,),
    )
    if (
        existing
        and existing["summary"] == summary
        and existing["payload_json"] == payload_json
    ):
        return _decode_learning_record(existing)
    record_id = existing["id"] if existing else new_id("learning")
    execute(
        """
        INSERT INTO learning_records
          (id, task_id, organization_id, record_type, summary, payload_json,
           created_at, updated_at)
        VALUES (?, ?, ?, 'task_learning', ?, ?, ?, ?)
        ON CONFLICT(task_id, record_type) DO UPDATE SET
          summary = excluded.summary,
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at
        """,
        (
            record_id,
            task_id,
            task["organization_id"],
            summary,
            payload_json,
            timestamp,
            timestamp,
        ),
    )
    audit(
        "proj_default",
        "学习引擎",
        "learning.recorded",
        "learning_record",
        record_id,
        {
            "task_id": task_id,
            "findings": len(findings),
            "hypotheses": len(hypotheses),
            "suggestions": len(suggestions),
        },
    )
    record = fetch_one("SELECT * FROM learning_records WHERE id = ?", (record_id,))
    return _decode_learning_record(record) if record else None


def list_learning_records(
    *,
    task_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    params: list[Any] = []
    where = ""
    if task_id:
        where = "WHERE task_id = ?"
        params.append(task_id)
    rows = fetch_all(
        f"""
        SELECT * FROM learning_records
        {where}
        ORDER BY updated_at DESC
        LIMIT ?
        """,
        (*params, limit),
    )
    return [_decode_learning_record(row) for row in rows]



def capability_feedback_weights() -> dict[str, int]:
    """根据历史 CONFIRMED / FALSE_POSITIVE 反馈计算分类加权（范围 [-6, +10]），供技能排序闭环使用。"""
    try:
        from .db import fetch_all

        rows = fetch_all(
            """
            SELECT LOWER(category) AS cat, status, COUNT(*) AS c
            FROM findings
            WHERE status IN ('CONFIRMED', 'FALSE_POSITIVE')
            GROUP BY LOWER(category), status
            """
        )
    except Exception:
        return {}
    stats: dict[str, dict[str, int]] = {}
    for row in rows:
        cat = str(row.get("cat") or "").strip()
        if not cat:
            continue
        bucket = stats.setdefault(cat, {"CONFIRMED": 0, "FALSE_POSITIVE": 0})
        bucket[str(row["status"])] = int(row["c"] or 0)
    weights: dict[str, int] = {}
    for cat, counts in stats.items():
        delta = counts["CONFIRMED"] * 2 - counts["FALSE_POSITIVE"] * 3
        weights[cat] = max(-6, min(10, delta))
    return weights
