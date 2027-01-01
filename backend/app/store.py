from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .agent.stage_contract import list_stage_artifacts
from .agent.team import AGENT_ROLES, role_inventory
from .agent.tooling import TOOL_DESCRIPTORS
from .config import config
from .db import (
    audit,
    decode_json_fields,
    execute,
    fetch_all,
    fetch_one,
    new_id,
    now_iso,
    transaction,
)
from .evidence import validate_confirmation_evidence
from .honeypot import merge_honeypot_override
from .finding_naming import normalize_finding_titles
from .models import validate_model_configuration
from .scope import validate_scopes
from .source_store import (
    create_auth_profile,
    create_source_record,
    delete_auth_profile,
    get_auth_profile,
    get_auth_profile_secret,
    get_source,
    list_auth_profiles,
    list_sources,
)
from .task_control_store import (
    add_blackboard_entry,
    add_payload_repeat_guard,
    add_task_qa_message,
    add_task_steering,
    add_worker_control,
    answer_operator_question,
    apply_task_steering,
    close_pending_operator_questions,
    close_pending_task_steering,
    create_operator_question,
    finish_worker_settling,
    merge_intent_metadata,
    get_operator_question,
    get_worker_settling,
    list_operator_questions,
    list_task_checkpoints,
    list_task_qa_messages,
    list_task_steering,
    list_worker_controls,
    mark_worker_settling,
    payload_repeat_count,
    process_worker_controls,
    reserve_intent_requests,
    reserve_intent_tool_call,
    save_task_checkpoint,
)


__all__ = [
    "add_blackboard_entry",
    "add_payload_repeat_guard",
    "add_task_qa_message",
    "add_task_steering",
    "add_worker_control",
    "answer_operator_question",
    "apply_task_steering",
    "close_pending_operator_questions",
    "close_pending_task_steering",
    "create_auth_profile",
    "create_operator_question",
    "create_source_record",
    "delete_auth_profile",
    "finish_worker_settling",
    "merge_intent_metadata",
    "get_auth_profile",
    "get_auth_profile_secret",
    "get_operator_question",
    "get_source",
    "get_worker_settling",
    "list_auth_profiles",
    "list_operator_questions",
    "list_sources",
    "list_task_checkpoints",
    "list_task_qa_messages",
    "list_task_steering",
    "list_worker_controls",
    "mark_worker_settling",
    "payload_repeat_count",
    "process_worker_controls",
    "reserve_intent_requests",
    "reserve_intent_tool_call",
    "save_task_checkpoint",
]


def _decode_organization(row: dict[str, Any]) -> dict[str, Any]:
    return decode_json_fields(row, ("scopes",))


def _decode_task(row: dict[str, Any]) -> dict[str, Any]:
    return decode_json_fields(row, ("plan", "scope_snapshot", "coverage", "task_config"))


def _decode_event(row: dict[str, Any]) -> dict[str, Any]:
    return decode_json_fields(row, ("payload",))


_TASK_MODE_LABEL = {
    "web": "Web",
    "autonomous": "自主协作",
    "source": "源码审计",
    "access": "越权对比",
    "codex": "Codex",
    "agent_loop": "Agent",
    "zap": "ZAP",
    "strix": "Strix",
    "shannon": "Shannon",
    "pentagi": "PentAGI",
}


def _derive_task_name(mode: str, prompt: str, task_id: str) -> str:
    mode_label = _TASK_MODE_LABEL.get(str(mode or "").lower(), str(mode or "任务"))
    cleaned = re.sub(r"https?://\S+", "", str(prompt or "")).strip()
    cleaned = re.sub(r"^目标[:：]?\s*", "", cleaned).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if cleaned:
        snippet = cleaned[:18] + ("…" if len(cleaned) > 18 else "")
        return f"{mode_label} · {snippet}"
    return f"{mode_label} · #{str(task_id or '')[-6:]}"


def _decode_finding(row: dict[str, Any]) -> dict[str, Any]:
    decoded = decode_json_fields(row, ("evidence", "reproduction"))
    if not isinstance(decoded.get("reproduction"), dict):
        decoded["reproduction"] = {}
    naming = normalize_finding_titles(
        str(decoded.get("title") or ""),
        cwe=str(decoded.get("cwe") or ""),
        category=str(decoded.get("category") or ""),
        endpoint=str(decoded.get("endpoint") or ""),
    )
    decoded["title_zh"] = naming["title_zh"]
    decoded["title_en"] = naming["title_en"]
    decoded["type_zh"] = naming["type_zh"]
    decoded["type_en"] = naming["type_en"]
    task_mode = str(decoded.pop("task_mode", "") or "")
    task_prompt = str(decoded.pop("task_prompt", "") or "")
    decoded.pop("task_target", None)
    if task_mode or task_prompt:
        decoded["task_mode"] = task_mode
        decoded["task_name"] = _derive_task_name(
            task_mode, task_prompt, str(decoded.get("task_id") or "")
        )
    else:
        decoded["task_mode"] = ""
        decoded["task_name"] = f"任务 #{str(decoded.get('task_id') or '')[-6:]}"
    decoded["occurrence_count"] = int(decoded.get("occurrence_count") or 1)
    decoded["first_seen_at"] = str(
        decoded.get("first_seen_at") or decoded.get("created_at") or ""
    )
    return decoded


def list_organizations() -> list[dict[str, Any]]:
    rows = fetch_all("SELECT * FROM organizations ORDER BY created_at ASC")
    return [_decode_organization(row) for row in rows]


def get_organization(organization_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM organizations WHERE id = ?", (organization_id,))
    return _decode_organization(row) if row else None


def _search_pattern(query: str) -> str:
    escaped = (
        query.strip()
        .replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    return f"%{escaped}%"


def _stable_graph_id(prefix: str, *parts: object) -> str:
    payload = "|".join(str(part) for part in parts)
    return f"{prefix}_{hashlib.sha256(payload.encode()).hexdigest()[:16]}"


def create_organization(
    project_id: str, name: str, authorization_ref: str, scopes: list[str]
) -> dict[str, Any]:
    organization_id = new_id("org")
    workspace = config.workspaces_dir / organization_id
    workspace.mkdir(parents=True, exist_ok=True)
    workspace.chmod(0o700)
    timestamp = now_iso()
    valid_scopes = validate_scopes(scopes)
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO organizations
              (id, project_id, name, authorization_ref, scopes, workspace_path,
               created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                organization_id,
                project_id,
                name,
                authorization_ref,
                json.dumps(valid_scopes, ensure_ascii=False),
                str(workspace),
                timestamp,
                timestamp,
            ),
        )
    audit(
        project_id,
        "本地操作员",
        "organization.created",
        "organization",
        organization_id,
        {"name": name, "scopes": valid_scopes, "authorization_ref": authorization_ref},
    )
    created = get_organization(organization_id)
    if created is None:
        raise RuntimeError("组织创建后无法读取")
    return created


def update_organization(
    organization_id: str, name: str, authorization_ref: str, scopes: list[str]
) -> dict[str, Any] | None:
    existing = get_organization(organization_id)
    if not existing:
        return None
    valid_scopes = validate_scopes(scopes)
    execute(
        """
        UPDATE organizations
        SET name = ?, authorization_ref = ?, scopes = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            name,
            authorization_ref,
            json.dumps(valid_scopes, ensure_ascii=False),
            now_iso(),
            organization_id,
        ),
    )
    audit(
        existing["project_id"],
        "本地操作员",
        "organization.updated",
        "organization",
        organization_id,
        {"name": name, "scopes": valid_scopes},
    )
    return get_organization(organization_id)


def list_tasks_page(
    limit: int = 30,
    offset: int = 0,
    *,
    organization_id: str | None = None,
    status: str | None = None,
    query: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if organization_id:
        clauses.append("t.organization_id = ?")
        params.append(organization_id)
    if status:
        clauses.append("t.status = ?")
        params.append(status.upper())
    if query and query.strip():
        pattern = _search_pattern(query)
        clauses.append(
            "(t.prompt LIKE ? ESCAPE '\\' OR t.target LIKE ? ESCAPE '\\' "
            "OR t.id LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern, pattern])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    count_row = fetch_one(
        f"SELECT COUNT(*) AS total FROM tasks t {where}",
        tuple(params),
    )
    total = int(count_row["total"]) if count_row else 0
    rows = fetch_all(
        f"""
        SELECT t.*,
          (SELECT COUNT(*) FROM findings f WHERE f.task_id = t.id) AS finding_count
        FROM tasks t
        {where}
        ORDER BY t.created_at DESC, t.id DESC
        LIMIT ? OFFSET ?
        """,
        (*params, limit, offset),
    )
    return [_decode_task(row) for row in rows], total


def delete_organization(organization_id: str) -> dict[str, Any] | None:
    existing = get_organization(organization_id)
    if not existing:
        return None
    total_row = fetch_one("SELECT COUNT(*) AS c FROM organizations")
    if int(total_row["c"] if total_row else 0) <= 1:
        raise ValueError("至少需要保留一个授权单位，无法移除最后一个单位")
    running_row = fetch_one(
        """
        SELECT COUNT(*) AS c FROM tasks
        WHERE organization_id = ? AND status IN ('QUEUED', 'RUNNING')
        """,
        (organization_id,),
    )
    if int(running_row["c"] if running_row else 0) > 0:
        raise ValueError("该授权单位存在运行中或排队中的任务，请先停止任务后再移除")

    with transaction() as connection:
        existing_tables = {
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        task_ids = [
            str(row["id"])
            for row in connection.execute(
                "SELECT id FROM tasks WHERE organization_id = ?",
                (organization_id,),
            ).fetchall()
        ]
        if "finding_traffic_bindings" in existing_tables:
            connection.execute(
                """
                DELETE FROM finding_traffic_bindings
                WHERE finding_id IN (SELECT id FROM findings WHERE organization_id = ?)
                """,
                (organization_id,),
            )
        if task_ids:
            placeholders = ",".join("?" for _ in task_ids)
            task_child_tables = (
                "finding_attachments",
                "agent_messages",
                "agent_runs",
                "approval_grants",
                "approvals",
                "attack_edges",
                "attack_nodes",
                "attack_subtasks",
                "blackboard_entries",
                "coverage_entries",
                "exploration_anchors",
                "exploration_edges",
                "exploration_nodes",
                "operator_questions",
                "runtime_intents",
                "task_checkpoints",
                "task_events",
                "task_qa_messages",
                "task_steering_messages",
                "task_todos",
                "task_worker_controls",
                "tool_executions",
                "tool_guard_decisions",
            )
            for table in task_child_tables:
                if table in existing_tables:
                    cols = {
                        str(r["name"])
                        for r in connection.execute(f"PRAGMA table_info({table})").fetchall()
                    }
                    if "task_id" in cols:
                        connection.execute(
                            f"DELETE FROM {table} WHERE task_id IN ({placeholders})",
                            tuple(task_ids),
                        )
        org_child_tables = (
            "finding_attachments",
            "hypotheses",
            "learning_records",
            "fingerprint_observations",
            "asset_observations",
            "asset_edges",
            "asset_nodes",
            "approval_grants",
            "approvals",
            "findings",
            "traffic_exchanges",
            "schedules",
            "tasks",
            "auth_profiles",
            "source_snapshots",
        )
        for table in org_child_tables:
            if table in existing_tables:
                connection.execute(
                    f"DELETE FROM {table} WHERE organization_id = ?",
                    (organization_id,),
                )
        connection.execute(
            "DELETE FROM organizations WHERE id = ?",
            (organization_id,),
        )

    workspace_raw = str(existing.get("workspace_path") or "").strip()
    if workspace_raw:
        try:
            workspace_path = Path(workspace_raw).resolve()
            workspaces_root = config.workspaces_dir.resolve()
            if workspaces_root in workspace_path.parents and workspace_path.exists():
                shutil.rmtree(workspace_path, ignore_errors=True)
        except OSError:
            pass

    audit(
        existing["project_id"],
        "本地操作员",
        "organization.deleted",
        "organization",
        organization_id,
        {"name": existing["name"]},
    )
    return existing


def list_tasks(
    limit: int = 30,
    offset: int = 0,
    *,
    organization_id: str | None = None,
    status: str | None = None,
    query: str | None = None,
) -> list[dict[str, Any]]:
    return list_tasks_page(
        limit=limit,
        offset=offset,
        organization_id=organization_id,
        status=status,
        query=query,
    )[0]


def get_task(task_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM tasks WHERE id = ?", (task_id,))
    return _decode_task(row) if row else None


def task_exists(task_id: str) -> bool:
    return (
        fetch_one("SELECT 1 AS present FROM tasks WHERE id = ?", (task_id,))
        is not None
    )


def _task_conversation_root(task: dict[str, Any]) -> str:
    config = task.get("task_config") or {}
    return str(config.get("conversation_root_id") or task["id"])


def list_conversation_tasks(task_id: str) -> list[dict[str, Any]]:
    seed = get_task(task_id)
    if not seed:
        return []
    root_id = _task_conversation_root(seed)
    rows = fetch_all(
        """
        SELECT *
        FROM tasks
        WHERE id = ?
           OR json_extract(task_config, '$.conversation_root_id') = ?
        ORDER BY created_at ASC, rowid ASC
        """,
        (root_id, root_id),
    )
    return [_decode_task(row) for row in rows]


def create_task_record(
    project_id: str,
    organization_id: str,
    prompt: str,
    target: str,
    scope_snapshot: list[str],
    mode: str = "web",
    source_id: str | None = None,
    parent_task_id: str | None = None,
    task_config: dict[str, Any] | None = None,
    schedule_id: str | None = None,
    engine: str = "native",
) -> dict[str, Any]:
    task_id = new_id("task")
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO tasks
              (id, project_id, organization_id, prompt, target, engine, mode, source_id,
               parent_task_id, task_config, schedule_id, status, progress, phase, plan,
               scope_snapshot, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', 2, 'queued', '[]', ?, ?)
            """,
            (
                task_id,
                project_id,
                organization_id,
                prompt,
                target,
                engine,
                mode,
                source_id,
                parent_task_id,
                json.dumps(task_config or {}, ensure_ascii=False),
                schedule_id,
                json.dumps(scope_snapshot, ensure_ascii=False),
                timestamp,
            ),
        )
    add_event(
        task_id,
        "status",
        "任务已进入队列",
        "授权范围快照已保存，等待主控 Agent 接管。",
    )
    created = get_task(task_id)
    if created is None:
        raise RuntimeError("任务创建后无法读取")
    upsert_exploration_node(
        task_id,
        node_id=f"goal:{task_id}",
        kind="goal",
        title=prompt[:500],
        payload={
            "task_id": task_id,
            "target": target,
            "scope_snapshot": scope_snapshot,
            "goal": prompt,
        },
        status="open",
    )
    _sync_decomposed_goals(task_id, prompt)
    return created


def _sync_decomposed_goals(task_id: str, prompt: str) -> None:
    from .goal_engine import decompose_goal_text

    root_id = f"goal:{task_id}"
    for index, text in enumerate(decompose_goal_text(prompt), 1):
        if text.strip() == str(prompt or "").strip():
            continue
        node_id = f"goal:{task_id}:{index}"
        upsert_exploration_node(
            task_id,
            node_id=node_id,
            kind="goal",
            title=text[:500],
            payload={"goal": text, "source": "rule_decomposition"},
            status="open",
        )
        add_exploration_edge(
            task_id,
            source_id=root_id,
            target_id=node_id,
            relation="derived_from",
        )


def update_task(task_id: str, **fields: Any) -> None:
    allowed = {
        "status",
        "progress",
        "phase",
        "plan",
        "result_summary",
        "error",
        "model_used",
        "coverage",
        "started_at",
        "finished_at",
    }
    unknown = set(fields) - allowed
    if unknown:
        raise ValueError(f"不支持更新任务字段：{', '.join(sorted(unknown))}")
    if not fields:
        return
    values: list[Any] = []
    assignments: list[str] = []
    for key, value in fields.items():
        if key in {"plan", "coverage"} and not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False)
        assignments.append(f"{key} = ?")
        values.append(value)
    values.append(task_id)
    sql = f"UPDATE tasks SET {', '.join(assignments)} WHERE id = ?"
    if "coverage" not in fields:
        execute(sql, tuple(values))
        return
    coverage_index = assignments.index("coverage = ?")
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT coverage FROM tasks WHERE id = ?", (task_id,)
        ).fetchone()
        if not row:
            return
        try:
            current_cov = json.loads(row["coverage"] or "{}")
        except ValueError:
            current_cov = {}
        incoming_cov = json.loads(values[assignments.index("coverage = ?")])
        if isinstance(current_cov, dict) and isinstance(incoming_cov, dict):
            merged_hp = merge_honeypot_override(
                current_cov.get("honeypot"), incoming_cov.get("honeypot")
            )
            if merged_hp is not None:
                incoming_cov["honeypot"] = merged_hp
        values[coverage_index] = json.dumps(incoming_cov, ensure_ascii=False)
        connection.execute(sql, tuple(values))


def release_task_honeypot_quarantine(
    task_id: str,
    *,
    released_by: str = "本地操作员",
    note: str = "",
) -> dict[str, Any] | None:
    """原子解除指定任务的蜜罐隔离并清除该目标残留的资产蜜罐风险标记。"""
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return None
        try:
            coverage = json.loads(row["coverage"] or "{}")
        except ValueError:
            coverage = {}
        if not isinstance(coverage, dict):
            coverage = {}
        raw_hp = coverage.get("honeypot")
        hp = dict(raw_hp) if isinstance(raw_hp, dict) else {}
        previous_score = int(hp.get("score") or 0)
        was_suspected = bool(hp.get("suspected")) and hp.get("manual_override") != "released"
        hp["suspected"] = False
        hp["action"] = "allow"
        hp["quarantined_assets"] = []
        hp["manual_override"] = "released"
        hp["manual_override_at"] = timestamp
        hp["manual_override_by"] = released_by
        hp["manual_override_note"] = note.strip()[:500] or "人工确认目标不是蜜罐，解除隔离"
        hp["manual_override_task_id"] = task_id
        coverage["honeypot"] = hp
        connection.execute(
            "UPDATE tasks SET coverage = ? WHERE id = ?",
            (json.dumps(coverage, ensure_ascii=False), task_id),
        )

        target = str(row["target"] or "").strip().rstrip("/")
        org_id = str(row["organization_id"] or "")
        cleared_asset_rows = 0
        if target and org_id:
            asset_rows = connection.execute(
                """
                SELECT id, asset_risk FROM asset_nodes
                WHERE organization_id = ?
                  AND (natural_key = ? OR natural_key LIKE ? OR label = ?)
                """,
                (org_id, target, target + "/%", target),
            ).fetchall()
            for asset_row in asset_rows:
                try:
                    risk = json.loads(asset_row["asset_risk"] or "{}")
                except ValueError:
                    risk = {}
                if isinstance(risk, dict) and (
                    risk.get("type") == "honeypot" or "suspected" in risk
                ):
                    connection.execute(
                        "UPDATE asset_nodes SET asset_risk = '{}', last_seen_at = ? WHERE id = ?",
                        (timestamp, asset_row["id"]),
                    )
                    cleared_asset_rows += 1
        cursor = connection.execute(
            """
            INSERT INTO task_events (task_id, type, title, detail, payload, created_at)
            VALUES (?, 'agent', '人工解除蜜罐隔离', ?, ?, ?)
            """,
            (
                task_id,
                f"操作员确认 {target or task_id} 非蜜罐，已解除只读隔离与请求限速（原评分 {previous_score}/100）。",
                json.dumps(
                    {
                        "manual_override": "released",
                        "previous_score": previous_score,
                        "target": target,
                        "cleared_asset_risk_rows": cleared_asset_rows,
                        "released_by": released_by,
                    },
                    ensure_ascii=False,
                ),
                timestamp,
            ),
        )
        event_id = int(cursor.lastrowid)
    return {
        "task_id": task_id,
        "target": target,
        "organization_id": org_id,
        "coverage": coverage,
        "was_suspected": was_suspected,
        "previous_score": previous_score,
        "cleared_asset_risk_rows": cleared_asset_rows,
        "event_id": event_id,
    }


def add_event(
    task_id: str,
    event_type: str,
    title: str,
    detail: str = "",
    payload: dict[str, Any] | None = None,
) -> int:
    with transaction() as connection:
        cursor = connection.execute(
            """
            INSERT INTO task_events (task_id, type, title, detail, payload, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                event_type,
                title,
                detail,
                json.dumps(payload or {}, ensure_ascii=False),
                now_iso(),
            ),
        )
        return int(cursor.lastrowid)


def get_events(task_id: str, after_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM task_events
        WHERE task_id = ? AND id > ?
        ORDER BY id ASC
        LIMIT ?
        """,
        (task_id, after_id, limit),
    )
    return [_decode_event(row) for row in rows]


def list_findings_page(
    limit: int = 200,
    offset: int = 0,
    task_id: str | None = None,
    organization_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    query: str | None = None,
    deduplicate: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id)
    if organization_id:
        clauses.append("organization_id = ?")
        params.append(organization_id)
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if status:
        clauses.append("status = ?")
        params.append(status.upper())
    if query and query.strip():
        pattern = _search_pattern(query)
        clauses.append(
            "(title LIKE ? ESCAPE '\\' OR endpoint LIKE ? ESCAPE '\\' "
            "OR cwe LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\' "
            "OR asset LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern] * 6)
    if deduplicate:
        ranked_clauses = [
            re.sub(
                r"\b(task_id|organization_id|severity|status|title|endpoint|cwe|category|asset|id)\b",
                r"ranked.\1",
                clause,
            )
            for clause in clauses
        ]
        conditions = [*ranked_clauses, "ranked.dedupe_rank = 1"]
        where = f"WHERE {' AND '.join(conditions)}"
        count_row = fetch_one(
            f"""
            WITH ranked AS (
              SELECT *,
                ROW_NUMBER() OVER (
                  PARTITION BY organization_id, fingerprint
                  ORDER BY
                    CASE status WHEN 'CONFIRMED' THEN 0 ELSE 1 END,
                    updated_at DESC, created_at DESC, id DESC
                ) AS dedupe_rank
              FROM findings
            )
            SELECT COUNT(*) AS total FROM ranked
            {where}
            """,
            tuple(params),
        )
        rows = fetch_all(
            f"""
            WITH ranked AS (
              SELECT *,
                COUNT(*) OVER (PARTITION BY organization_id, fingerprint) AS occurrence_count,
                MIN(created_at) OVER (PARTITION BY organization_id, fingerprint) AS first_seen_at,
                ROW_NUMBER() OVER (
                  PARTITION BY organization_id, fingerprint
                  ORDER BY
                    CASE status WHEN 'CONFIRMED' THEN 0 ELSE 1 END,
                    updated_at DESC, created_at DESC, id DESC
                ) AS dedupe_rank
              FROM findings
            )
            SELECT ranked.*,
                   t.mode AS task_mode,
                   t.prompt AS task_prompt,
                   t.target AS task_target
            FROM ranked
            LEFT JOIN tasks AS t ON t.id = ranked.task_id
            {where}
            ORDER BY
              CASE ranked.status WHEN 'CONFIRMED' THEN 0 WHEN 'NEEDS_REVIEW' THEN 1 ELSE 2 END,
              CASE ranked.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2
                WHEN 'LOW' THEN 3 ELSE 4 END,
              ranked.created_at DESC,
              ranked.id DESC
            LIMIT ? OFFSET ?
            """,
            (*params, limit, offset),
        )
    else:
        f_clauses = [
            re.sub(
                r"\b(task_id|organization_id|severity|status|title|endpoint|cwe|category|asset|id)\b",
                r"f.\1",
                clause,
            )
            for clause in clauses
        ]
        where = f"WHERE {' AND '.join(f_clauses)}" if f_clauses else ""
        count_row = fetch_one(
            f"SELECT COUNT(*) AS total FROM findings AS f {where}",
            tuple(params),
        )
        rows = fetch_all(
            f"""
            SELECT f.*,
                   1 AS occurrence_count,
                   f.created_at AS first_seen_at,
                   t.mode AS task_mode,
                   t.prompt AS task_prompt,
                   t.target AS task_target
            FROM findings AS f
            LEFT JOIN tasks AS t ON t.id = f.task_id
            {where}
            ORDER BY
              CASE f.status WHEN 'CONFIRMED' THEN 0 WHEN 'NEEDS_REVIEW' THEN 1 ELSE 2 END,
              CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2
                WHEN 'LOW' THEN 3 ELSE 4 END,
              f.created_at DESC,
              f.id DESC
            LIMIT ? OFFSET ?
            """,
            (*params, limit, offset),
        )
    total = int(count_row["total"]) if count_row else 0
    results: list[dict[str, Any]] = []
    for row in rows:
        row.pop("dedupe_rank", None)
        results.append(_decode_finding(row))
    return results, total


def list_findings(
    limit: int = 200,
    task_id: str | None = None,
    organization_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    deduplicate: bool = False,
    offset: int = 0,
    query: str | None = None,
) -> list[dict[str, Any]]:
    return list_findings_page(
        limit=limit,
        offset=offset,
        task_id=task_id,
        organization_id=organization_id,
        severity=severity,
        status=status,
        query=query,
        deduplicate=deduplicate,
    )[0]


def get_finding(finding_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
    return _decode_finding(row) if row else None


def upsert_finding(
    *,
    task_id: str,
    project_id: str,
    organization_id: str,
    title: str,
    severity: str,
    status: str,
    category: str,
    cwe: str,
    cve: str,
    asset: str,
    endpoint: str,
    evidence: dict[str, Any],
    reproduction: dict[str, Any] | None = None,
    impact: str,
    remediation: str,
    source: str,
    fingerprint: str,
) -> dict[str, Any]:
    timestamp = now_iso()
    finding_id = new_id("vuln")
    raw_sev = str(severity or "MEDIUM").strip().upper()
    if raw_sev == "MODERATE":
        raw_sev = "MEDIUM"
    severity_value = raw_sev if raw_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "MEDIUM"
    status_value = str(status or "NEEDS_REVIEW").strip().upper()
    if status_value == "CONFIRMED":
        try:
            validate_confirmation_evidence(evidence)
        except ValueError:
            status_value = "NEEDS_REVIEW"
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO findings
              (id, task_id, project_id, organization_id, title, severity, status, category,
               cwe, cve, asset, endpoint, evidence, impact, remediation, source, fingerprint,
               reproduction, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id, fingerprint) DO UPDATE SET
              updated_at = excluded.updated_at,
              title = CASE
                WHEN excluded.status = 'CONFIRMED' THEN excluded.title
                ELSE findings.title
              END,
              endpoint = CASE
                WHEN excluded.status = 'CONFIRMED' THEN excluded.endpoint
                ELSE findings.endpoint
              END,
              status = CASE
                WHEN excluded.status = 'CONFIRMED' THEN 'CONFIRMED'
                WHEN findings.status = 'CONFIRMED' THEN findings.status
                WHEN excluded.status IN ('FALSE_POSITIVE', 'FIXED')
                  THEN excluded.status
                ELSE findings.status
              END,
              severity = CASE
                WHEN (
                  CASE excluded.severity
                    WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 2 WHEN 'INFO' THEN 1 ELSE 0 END
                ) > (
                  CASE findings.severity
                    WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 2 WHEN 'INFO' THEN 1 ELSE 0 END
                ) THEN excluded.severity
                ELSE findings.severity
              END,
              evidence = CASE
                WHEN findings.status = 'CONFIRMED' AND excluded.status != 'CONFIRMED'
                  THEN findings.evidence
                ELSE excluded.evidence
              END,
              reproduction = CASE
                WHEN excluded.reproduction != '{}' THEN excluded.reproduction
                ELSE findings.reproduction
              END
            """,
            (
                finding_id,
                task_id,
                project_id,
                organization_id,
                title,
                severity_value,
                status_value,
                category,
                cwe,
                cve,
                asset,
                endpoint,
                json.dumps(evidence, ensure_ascii=False),
                impact,
                remediation,
                source,
                fingerprint,
                json.dumps(reproduction or {}, ensure_ascii=False),
                timestamp,
                timestamp,
            ),
        )
        row = connection.execute(
            "SELECT * FROM findings WHERE task_id = ? AND fingerprint = ?",
            (task_id, fingerprint),
        ).fetchone()
    finding = _decode_finding(dict(row))
    finding_node_id = f"finding:{finding['id']}"
    upsert_exploration_node(
        task_id,
        node_id=finding_node_id,
        kind="finding",
        title=str(finding.get("title") or ""),
        payload={
            "finding_id": finding["id"],
            "severity": finding.get("severity"),
            "status": finding.get("status"),
            "endpoint": finding.get("endpoint"),
            "asset": finding.get("asset"),
        },
        status=str(finding.get("status") or "NEEDS_REVIEW").lower(),
    )
    intent_id = str((evidence or {}).get("intent_id") or "")
    if intent_id:
        intent_node_id = (
            intent_id if intent_id.startswith("intent:") else f"intent:{intent_id}"
        )
        if fetch_one(
            "SELECT id FROM exploration_nodes WHERE id = ?",
            (intent_node_id,),
        ):
            add_exploration_edge(
                task_id,
                source_id=intent_node_id,
                target_id=finding_node_id,
                relation="yields",
            )
    return finding


def update_finding_reproduction(
    finding_id: str,
    reproduction: dict[str, Any],
) -> dict[str, Any] | None:
    existing = get_finding(finding_id)
    if not existing:
        return None
    execute(
        "UPDATE findings SET reproduction = ?, updated_at = ? WHERE id = ?",
        (
            json.dumps(reproduction or {}, ensure_ascii=False),
            now_iso(),
            finding_id,
        ),
    )
    return get_finding(finding_id)


def update_finding_status(finding_id: str, status: str) -> dict[str, Any] | None:
    existing = get_finding(finding_id)
    if not existing:
        return None
    if status == "CONFIRMED":
        validate_confirmation_evidence(existing["evidence"])
    execute(
        "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
        (status, now_iso(), finding_id),
    )
    audit(
        existing["project_id"],
        "本地操作员",
        "finding.status_changed",
        "finding",
        finding_id,
        {
            "title": existing["title"],
            "asset": existing["asset"],
            "endpoint": existing["endpoint"],
            "from": existing["status"],
            "to": status,
        },
    )
    return get_finding(finding_id)


def list_approvals(organization_id: str | None = None) -> list[dict[str, Any]]:
    if organization_id:
        return fetch_all(
            "SELECT * FROM approvals WHERE organization_id = ? ORDER BY created_at DESC",
            (organization_id,),
        )
    return fetch_all("SELECT * FROM approvals ORDER BY created_at DESC")


def list_task_approvals(task_id: str) -> list[dict[str, Any]]:
    return fetch_all(
        "SELECT * FROM approvals WHERE task_id = ? ORDER BY created_at DESC, rowid DESC",
        (task_id,),
    )


def create_approval(
    *,
    task_id: str,
    project_id: str,
    organization_id: str,
    action: str,
    reason: str,
    target: str,
    level: int,
    tool_id: str = "",
    risk_class: str = "",
    arguments_hash: str = "",
    conversation_root_id: str = "",
) -> dict[str, Any]:
    if not conversation_root_id:
        task = get_task(task_id)
        if task:
            conversation_root_id = _task_conversation_root(task)
    approval_id = new_id("approval")
    execute(
        """
        INSERT INTO approvals
          (id, task_id, project_id, organization_id, action, reason, target,
           level, tool_id, risk_class, arguments_hash, conversation_root_id,
           created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            approval_id,
            task_id,
            project_id,
            organization_id,
            action,
            reason,
            target,
            level,
            tool_id.strip().lower(),
            risk_class.strip().lower()[:200],
            arguments_hash,
            conversation_root_id,
            now_iso(),
        ),
    )
    approval = get_approval(approval_id)
    if approval is None:
        raise RuntimeError("审批记录创建后无法读取")
    return approval


def get_approval(approval_id: str) -> dict[str, Any] | None:
    return fetch_one("SELECT * FROM approvals WHERE id = ?", (approval_id,))


def task_has_tool_approval(task_id: str, tool_id: str) -> bool:
    normalized_tool_id = tool_id.lower()
    row = fetch_one(
        """
        SELECT 1 FROM approvals
        WHERE task_id = ? AND status = 'APPROVED'
          AND lower(substr(action, 1, ?)) = ?
        LIMIT 1
        """,
        (task_id, len(normalized_tool_id), normalized_tool_id),
    )
    return row is not None


def task_has_scoped_tool_approval(
    task_id: str,
    tool_id: str,
    arguments_hash: str,
) -> bool:
    row = fetch_one(
        """
        SELECT 1
        FROM tool_guard_decisions d
        JOIN approvals a ON a.id = d.approval_id
        WHERE d.task_id = ? AND d.tool_id = ? AND d.arguments_hash = ?
          AND a.status = 'APPROVED'
        LIMIT 1
        """,
        (task_id, tool_id.lower(), arguments_hash),
    )
    return row is not None


def find_approval_grant(
    task_id: str,
    tool_id: str,
    risk_class: str,
) -> dict[str, Any] | None:
    task = get_task(task_id)
    if not task:
        return None
    conversation_root_id = _task_conversation_root(task)
    return fetch_one(
        """
        SELECT *
        FROM approval_grants
        WHERE organization_id = ?
          AND conversation_root_id = ?
          AND revoked_at IS NULL
          AND (
            scope = 'conversation'
            OR (
              scope = 'similar'
              AND tool_id = ?
              AND risk_class = ?
            )
          )
        ORDER BY CASE scope WHEN 'conversation' THEN 0 ELSE 1 END,
                 created_at DESC
        LIMIT 1
        """,
        (
            task["organization_id"],
            conversation_root_id,
            tool_id.strip().lower(),
            risk_class.strip().lower()[:200],
        ),
    )


def list_conversation_approval_grants(task_id: str) -> list[dict[str, Any]]:
    task = get_task(task_id)
    if not task:
        return []
    return fetch_all(
        """
        SELECT *
        FROM approval_grants
        WHERE organization_id = ?
          AND conversation_root_id = ?
          AND revoked_at IS NULL
        ORDER BY created_at DESC, rowid DESC
        """,
        (task["organization_id"], _task_conversation_root(task)),
    )


def find_pending_tool_approval(
    task_id: str,
    tool_id: str,
) -> dict[str, Any] | None:
    normalized_tool_id = tool_id.lower()
    return fetch_one(
        """
        SELECT * FROM approvals
        WHERE task_id = ? AND status = 'PENDING'
          AND lower(substr(action, 1, ?)) = ?
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (task_id, len(normalized_tool_id), normalized_tool_id),
    )


def find_pending_scoped_tool_approval(
    task_id: str,
    tool_id: str,
    arguments_hash: str,
) -> dict[str, Any] | None:
    return fetch_one(
        """
        SELECT a.*
        FROM tool_guard_decisions d
        JOIN approvals a ON a.id = d.approval_id
        WHERE d.task_id = ? AND d.tool_id = ? AND d.arguments_hash = ?
          AND a.status = 'PENDING'
        ORDER BY a.created_at DESC
        LIMIT 1
        """,
        (task_id, tool_id.lower(), arguments_hash),
    )


def find_rejected_scoped_tool_approval(
    task_id: str,
    tool_id: str,
    arguments_hash: str,
) -> dict[str, Any] | None:
    return fetch_one(
        """
        SELECT a.*
        FROM tool_guard_decisions d
        JOIN approvals a ON a.id = d.approval_id
        WHERE d.task_id = ? AND d.tool_id = ? AND d.arguments_hash = ?
          AND a.status = 'REJECTED'
        ORDER BY a.decided_at DESC
        LIMIT 1
        """,
        (task_id, tool_id.lower(), arguments_hash),
    )


def decide_approval_record(
    approval_id: str,
    *,
    approved: bool,
    reviewer: str,
    scope: str = "current",
) -> dict[str, Any] | None:
    existing = get_approval(approval_id)
    if not existing or existing["status"] != "PENDING":
        return None
    execute(
        """
        UPDATE approvals
        SET status = ?, reviewer = ?, decided_at = ?, decision_scope = ?
        WHERE id = ?
        """,
        (
            "APPROVED" if approved else "REJECTED",
            reviewer,
            now_iso(),
            scope,
            approval_id,
        ),
    )
    audit(
        existing["project_id"],
        reviewer,
        "approval.approved" if approved else "approval.rejected",
        "approval",
        approval_id,
        {
            "task_id": existing["task_id"],
            "level": existing["level"],
            "scope": scope,
        },
    )
    return get_approval(approval_id)


_RISK_REASON_MARKERS = (
    ("sql_injection", ("sql 注入",)),
    ("xss", ("xss",)),
    ("command_injection", ("命令注入",)),
    ("template_injection", ("模板注入", "表达式注入")),
    ("path_traversal", ("路径遍历",)),
    ("nosql_injection", ("nosql 注入",)),
    ("ssrf_probe", ("ssrf",)),
)


def _infer_approval_risk_class(reason: str) -> str:
    normalized = reason.lower()
    signals = [
        token
        for token, markers in _RISK_REASON_MARKERS
        if any(marker in normalized for marker in markers)
    ]
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        if f"状态变更请求（{method}）".lower() in normalized:
            signals.append(f"state_change:{method.lower()}")
    return ";".join(sorted(set(signals))) or "manual"


def _approval_scope_identity(
    approval: dict[str, Any],
) -> tuple[str, str, str]:
    task = get_task(approval["task_id"])
    conversation_root_id = str(
        approval.get("conversation_root_id")
        or (_task_conversation_root(task) if task else approval["task_id"])
    )
    tool_id = str(approval.get("tool_id") or "").strip().lower()
    risk_class = str(approval.get("risk_class") or "").strip().lower()
    if not tool_id or not risk_class:
        guard = fetch_one(
            """
            SELECT tool_id, reason
            FROM tool_guard_decisions
            WHERE approval_id = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (approval["id"],),
        )
        if guard:
            tool_id = tool_id or str(guard["tool_id"]).strip().lower()
            risk_class = risk_class or _infer_approval_risk_class(
                str(guard["reason"] or "")
            )
    return (
        conversation_root_id,
        tool_id or "unknown",
        risk_class or _infer_approval_risk_class(str(approval.get("reason") or "")),
    )


def decide_approval_with_scope(
    approval_id: str,
    *,
    approved: bool,
    reviewer: str,
    scope: str,
) -> dict[str, Any] | None:
    existing = get_approval(approval_id)
    if not existing or existing["status"] != "PENDING":
        return None
    normalized_scope = scope if scope in {"current", "similar", "conversation"} else "current"
    if not approved or normalized_scope == "current":
        updated = decide_approval_record(
            approval_id,
            approved=approved,
            reviewer=reviewer,
            scope=normalized_scope if approved else "current",
        )
        if not updated:
            return None
        return {"approval": updated, "decided": [updated], "grant": None}

    conversation_root_id, tool_id, risk_class = _approval_scope_identity(existing)
    conversation_tasks = list_conversation_tasks(existing["task_id"])
    task_ids = [task["id"] for task in conversation_tasks] or [existing["task_id"]]
    placeholders = ",".join("?" for _ in task_ids)
    candidates = fetch_all(
        f"""
        SELECT *
        FROM approvals
        WHERE status = 'PENDING'
          AND project_id = ?
          AND organization_id = ?
          AND task_id IN ({placeholders})
        ORDER BY created_at ASC, rowid ASC
        """,
        (existing["project_id"], existing["organization_id"], *task_ids),
    )
    selected: dict[str, dict[str, Any]] = {approval_id: existing}
    for candidate in candidates:
        candidate_root, candidate_tool, candidate_risk = _approval_scope_identity(
            candidate
        )
        if candidate_root != conversation_root_id:
            continue
        if normalized_scope == "similar" and (
            candidate_tool != tool_id or candidate_risk != risk_class
        ):
            continue
        selected[candidate["id"]] = candidate

    grant_tool_id = tool_id if normalized_scope == "similar" else "*"
    grant_risk_class = risk_class if normalized_scope == "similar" else "*"
    timestamp = now_iso()
    grant_id = new_id("approval_grant")
    decided_ids: list[str] = []
    with transaction() as connection:
        existing_grant = connection.execute(
            """
            SELECT *
            FROM approval_grants
            WHERE project_id = ?
              AND organization_id = ?
              AND conversation_root_id = ?
              AND revoked_at IS NULL
              AND (
                scope = 'conversation'
                OR (scope = 'similar' AND tool_id = ? AND risk_class = ?)
              )
            ORDER BY CASE scope WHEN 'conversation' THEN 0 ELSE 1 END,
                     created_at DESC
            LIMIT 1
            """,
            (
                existing["project_id"],
                existing["organization_id"],
                conversation_root_id,
                grant_tool_id,
                grant_risk_class,
            ),
        ).fetchone()
        if existing_grant is None:
            connection.execute(
                """
                INSERT INTO approval_grants
                  (id, project_id, organization_id, conversation_root_id, task_id,
                   source_approval_id, scope, tool_id, risk_class, reviewer,
                   created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    grant_id,
                    existing["project_id"],
                    existing["organization_id"],
                    conversation_root_id,
                    existing["task_id"],
                    approval_id,
                    normalized_scope,
                    grant_tool_id,
                    grant_risk_class,
                    reviewer,
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO audit_logs
                  (project_id, actor, action, object_type, object_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    existing["project_id"],
                    reviewer,
                    "approval.grant_created",
                    "approval_grant",
                    grant_id,
                    json.dumps(
                        {
                            "task_id": existing["task_id"],
                            "conversation_root_id": conversation_root_id,
                            "source_approval_id": approval_id,
                            "scope": normalized_scope,
                            "tool_id": grant_tool_id,
                            "risk_class": grant_risk_class,
                        },
                        ensure_ascii=False,
                    ),
                    timestamp,
                ),
            )
        else:
            grant_id = str(existing_grant["id"])

        for item in selected.values():
            cursor = connection.execute(
                """
                UPDATE approvals
                SET status = 'APPROVED',
                    reviewer = ?,
                    decided_at = ?,
                    decision_scope = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                (reviewer, timestamp, normalized_scope, item["id"]),
            )
            if cursor.rowcount == 0:
                continue
            decided_ids.append(item["id"])
            connection.execute(
                """
                INSERT INTO audit_logs
                  (project_id, actor, action, object_type, object_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["project_id"],
                    reviewer,
                    "approval.approved",
                    "approval",
                    item["id"],
                    json.dumps(
                        {
                            "task_id": item["task_id"],
                            "level": item["level"],
                            "scope": normalized_scope,
                            "grant_id": grant_id,
                        },
                        ensure_ascii=False,
                    ),
                    timestamp,
                ),
            )

    if approval_id not in decided_ids:
        return None
    decided = [
        approval
        for decided_id in decided_ids
        if (approval := get_approval(decided_id)) is not None
    ]
    grant = fetch_one(
        "SELECT * FROM approval_grants WHERE id = ?",
        (grant_id,),
    )
    return {"approval": get_approval(approval_id), "decided": decided, "grant": grant}


def revoke_approval_grant(
    grant_id: str,
    *,
    reviewer: str,
) -> dict[str, Any] | None:
    existing = fetch_one(
        "SELECT * FROM approval_grants WHERE id = ?",
        (grant_id,),
    )
    if not existing:
        return None
    if existing["revoked_at"] is None:
        execute(
            "UPDATE approval_grants SET revoked_at = ? WHERE id = ?",
            (now_iso(), grant_id),
        )
        audit(
            existing["project_id"],
            reviewer,
            "approval.grant_revoked",
            "approval_grant",
            grant_id,
            {
                "task_id": existing["task_id"],
                "conversation_root_id": existing["conversation_root_id"],
                "scope": existing["scope"],
            },
        )
    return fetch_one(
        "SELECT * FROM approval_grants WHERE id = ?",
        (grant_id,),
    )


def list_audit_logs(limit: int = 100) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT ?",
        (limit,),
    )
    return [decode_json_fields(row, ("detail",)) for row in rows]


def _decode_schedule(row: dict[str, Any]) -> dict[str, Any]:
    return decode_json_fields(row, ("task_config",))


def create_schedule(
    *,
    project_id: str,
    organization_id: str,
    name: str,
    mode: str,
    prompt: str,
    target: str,
    source_id: str | None,
    task_config: dict[str, Any],
    interval_minutes: int,
    next_run_at: str,
) -> dict[str, Any]:
    schedule_id = new_id("sch")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO schedules
          (id, project_id, organization_id, name, mode, prompt, target, source_id,
           task_config, interval_minutes, enabled, next_run_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (
            schedule_id,
            project_id,
            organization_id,
            name,
            mode,
            prompt,
            target,
            source_id,
            json.dumps(task_config, ensure_ascii=False),
            interval_minutes,
            next_run_at,
            timestamp,
            timestamp,
        ),
    )
    audit(
        project_id,
        "本地操作员",
        "schedule.created",
        "schedule",
        schedule_id,
        {"name": name, "mode": mode, "interval_minutes": interval_minutes},
    )
    schedule = get_schedule(schedule_id)
    if schedule is None:
        raise RuntimeError("自动化计划创建后无法读取")
    return schedule


def list_schedules(
    limit: int = 100,
    *,
    organization_id: str | None = None,
) -> list[dict[str, Any]]:
    if organization_id:
        rows = fetch_all(
            """
            SELECT * FROM schedules
            WHERE organization_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (organization_id, limit),
        )
    else:
        rows = fetch_all(
            "SELECT * FROM schedules ORDER BY created_at DESC LIMIT ?",
            (limit,),
        )
    return [_decode_schedule(row) for row in rows]


def get_schedule(schedule_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM schedules WHERE id = ?", (schedule_id,))
    return _decode_schedule(row) if row else None


def list_due_schedules(timestamp: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM schedules
        WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?
        ORDER BY next_run_at ASC
        """,
        (timestamp,),
    )
    return [_decode_schedule(row) for row in rows]


def update_schedule_run(
    schedule_id: str,
    *,
    next_run_at: str,
    last_task_id: str | None,
    last_error: str,
) -> None:
    timestamp = now_iso()
    execute(
        """
        UPDATE schedules
        SET next_run_at = ?, last_run_at = ?, last_task_id = ?, last_error = ?, updated_at = ?
        WHERE id = ?
        """,
        (next_run_at, timestamp, last_task_id, last_error, timestamp, schedule_id),
    )


def set_schedule_enabled(schedule_id: str, enabled: bool, next_run_at: str | None) -> dict[str, Any] | None:
    existing = get_schedule(schedule_id)
    if not existing:
        return None
    execute(
        """
        UPDATE schedules
        SET enabled = ?, next_run_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (1 if enabled else 0, next_run_at, now_iso(), schedule_id),
    )
    return get_schedule(schedule_id)


def delete_schedule(schedule_id: str) -> bool:
    existing = get_schedule(schedule_id)
    if not existing:
        return False
    execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    audit(
        existing["project_id"],
        "本地操作员",
        "schedule.deleted",
        "schedule",
        schedule_id,
        {"name": existing["name"]},
    )
    return True


def _decode_mcp_server(row: dict[str, Any], *, mask_headers: bool = True) -> dict[str, Any]:
    decoded = decode_json_fields(
        row,
        (
            "discovered_tools",
            "headers",
            "env_headers",
            "stdio_args",
            "agent_keys_json",
            "skill_keys_json",
        ),
    )
    decoded["agent_keys"] = decoded.pop("agent_keys_json", [])
    decoded["skill_keys"] = decoded.pop("skill_keys_json", [])
    decoded["deferred"] = bool(decoded.get("deferred", 0))
    if mask_headers:
        decoded["header_names"] = sorted(decoded["headers"].keys())
        decoded["headers"] = {
            name: f"••••••••{value[-4:]}" if len(value) >= 4 else "••••••••"
            for name, value in decoded["headers"].items()
        }
    decoded["enabled"] = bool(decoded["enabled"])
    return decoded


def create_mcp_server(
    *,
    name: str,
    transport: str,
    endpoint: str,
    bearer_token_env: str,
    headers: dict[str, str],
    env_headers: dict[str, str],
    stdio_command: str,
    stdio_args: list[str],
    stdio_image: str,
    description: str,
    category: str,
    agent_keys: list[str] | None = None,
    skill_keys: list[str] | None = None,
    deferred: bool = False,
    enabled: bool,
) -> dict[str, Any]:
    server_id = new_id("mcp")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO mcp_servers
          (id, name, transport, endpoint, bearer_token_env, headers, env_headers,
           stdio_command, stdio_args, stdio_image, description, category, enabled,
           agent_keys_json, skill_keys_json, deferred, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            server_id,
            name,
            transport,
            endpoint,
            bearer_token_env,
            json.dumps(headers, ensure_ascii=False),
            json.dumps(env_headers, ensure_ascii=False),
            stdio_command,
            json.dumps(stdio_args, ensure_ascii=False),
            stdio_image,
            description,
            category,
            1 if enabled else 0,
            json.dumps(agent_keys or [], ensure_ascii=False),
            json.dumps(skill_keys or [], ensure_ascii=False),
            1 if deferred else 0,
            timestamp,
            timestamp,
        ),
    )
    audit(
        "proj_default",
        "本地操作员",
        "mcp_server.registered",
        "mcp_server",
        server_id,
        {
            "name": name,
            "transport": transport,
            "endpoint": endpoint,
            "category": category,
            "header_names": sorted(headers),
            "env_headers": env_headers,
            "bearer_token_env": bearer_token_env,
        },
    )
    server = get_mcp_server(server_id)
    if server is None:
        raise RuntimeError("MCP 服务登记后无法读取")
    return server


def list_mcp_servers() -> list[dict[str, Any]]:
    rows = fetch_all("SELECT * FROM mcp_servers ORDER BY created_at DESC")
    return [_decode_mcp_server(row) for row in rows]


def list_mcp_servers_for_agent(
    agent_key: str,
    *,
    unlocked_skills: list[str] | None = None,
) -> list[dict[str, Any]]:
    servers = list_mcp_servers()
    normalized = agent_key.strip().lower()
    unlocked = {
        str(item).strip().lower()
        for item in (unlocked_skills or [])
        if str(item).strip()
    }
    available: list[dict[str, Any]] = []
    for server in servers:
        bindings = [
            str(item).strip().lower()
            for item in (server.get("agent_keys") or [])
            if str(item).strip()
        ]
        skill_keys = {
            str(item).strip().lower()
            for item in (server.get("skill_keys") or [])
            if str(item).strip()
        }
        if server.get("deferred") and not skill_keys:
            continue
        if server.get("deferred") and skill_keys and not (skill_keys & unlocked):
            continue
        if not bindings:
            available.append(server)
            continue
        if "*" in bindings or normalized in bindings:
            available.append(server)
        elif normalized == "worker" and set(bindings) & {role.id for role in AGENT_ROLES}:
            available.append(server)
    return available


def set_mcp_server_agent_binding(
    server_id: str,
    *,
    agent_keys: list[str],
    skill_keys: list[str] | None = None,
    deferred: bool,
) -> dict[str, Any] | None:
    existing = get_mcp_server_secret(server_id)
    if not existing:
        return None
    execute(
        """
        UPDATE mcp_servers
        SET agent_keys_json = ?, skill_keys_json = ?, deferred = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            json.dumps(list(dict.fromkeys(agent_keys)), ensure_ascii=False),
            json.dumps(list(dict.fromkeys(skill_keys or [])), ensure_ascii=False),
            1 if deferred else 0,
            now_iso(),
            server_id,
        ),
    )
    return get_mcp_server(server_id)


def get_mcp_server(server_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM mcp_servers WHERE id = ?", (server_id,))
    return _decode_mcp_server(row) if row else None


def get_mcp_server_secret(server_id: str) -> dict[str, Any] | None:
    row = fetch_one("SELECT * FROM mcp_servers WHERE id = ?", (server_id,))
    return _decode_mcp_server(row, mask_headers=False) if row else None


def set_mcp_server_enabled(server_id: str, enabled: bool) -> dict[str, Any] | None:
    if not get_mcp_server(server_id):
        return None
    execute(
        "UPDATE mcp_servers SET enabled = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, now_iso(), server_id),
    )
    return get_mcp_server(server_id)


def update_mcp_probe(
    server_id: str,
    *,
    status: str,
    tools: list[dict[str, Any]],
    error: str,
) -> dict[str, Any] | None:
    if not get_mcp_server(server_id):
        return None
    timestamp = now_iso()
    execute(
        """
        UPDATE mcp_servers
        SET status = ?, discovered_tools = ?, last_error = ?, last_checked_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            status,
            json.dumps(tools, ensure_ascii=False),
            error,
            timestamp,
            timestamp,
            server_id,
        ),
    )
    return get_mcp_server(server_id)


def delete_mcp_server(server_id: str) -> bool:
    existing = get_mcp_server(server_id)
    if not existing:
        return False
    execute("DELETE FROM mcp_servers WHERE id = ?", (server_id,))
    audit(
        "proj_default",
        "本地操作员",
        "mcp_server.deleted",
        "mcp_server",
        server_id,
        {"name": existing["name"]},
    )
    return True


def get_settings(include_secret: bool = False) -> dict[str, Any]:
    row = fetch_one("SELECT * FROM settings WHERE id = 1")
    if not row:
        raise RuntimeError("设置尚未初始化")
    if include_secret:
        return row
    key = row.pop("model_api_key")
    row["has_api_key"] = bool(key)
    row["api_key_masked"] = f"••••••••{key[-4:]}" if len(key) >= 4 else ""
    row["model_configured"] = bool(row["model_base_url"] and row["model_name"] and key)
    return row


def _decode_model_profile(
    row: dict[str, Any],
    *,
    include_secret: bool = False,
) -> dict[str, Any]:
    decoded = dict(row)
    decoded["is_active"] = bool(decoded["is_active"])
    key = decoded.pop("model_api_key", "")
    decoded["configured"] = bool(
        decoded["model_base_url"] and decoded["model_name"] and key
    )
    if include_secret:
        decoded["model_api_key"] = key
    else:
        decoded["has_api_key"] = bool(key)
        decoded["api_key_masked"] = f"••••••••{key[-4:]}" if len(key) >= 4 else ""
    return decoded


def list_model_profiles(
    *,
    include_secret: bool = False,
) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM model_profiles
        ORDER BY is_active DESC, updated_at DESC, created_at DESC
        """
    )
    return [
        _decode_model_profile(row, include_secret=include_secret)
        for row in rows
    ]


def get_model_profile(
    profile_id: str,
    *,
    include_secret: bool = False,
) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM model_profiles WHERE id = ?",
        (profile_id,),
    )
    return (
        _decode_model_profile(row, include_secret=include_secret)
        if row
        else None
    )


def create_model_profile(
    *,
    name: str,
    model_base_url: str,
    model_name: str,
    model_api_key: str,
    make_active: bool = False,
) -> dict[str, Any]:
    validate_model_configuration(model_base_url, model_name, model_api_key)
    duplicate = fetch_one(
        "SELECT 1 FROM model_profiles WHERE lower(name) = lower(?)",
        (name,),
    )
    if duplicate:
        raise ValueError("模型名称已存在")
    profile_id = new_id("model")
    timestamp = now_iso()
    has_profiles = bool(
        fetch_one("SELECT 1 FROM model_profiles LIMIT 1")
    )
    active = make_active or not has_profiles
    with transaction() as connection:
        if active:
            connection.execute("UPDATE model_profiles SET is_active = 0")
        connection.execute(
            """
            INSERT INTO model_profiles
              (id, name, model_base_url, model_name, model_api_key, is_active,
               last_test_status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'untested', ?, ?)
            """,
            (
                profile_id,
                name,
                model_base_url,
                model_name,
                model_api_key,
                1 if active else 0,
                timestamp,
                timestamp,
            ),
        )
        if active:
            connection.execute(
                """
                UPDATE settings
                SET model_base_url = ?, model_name = ?, model_api_key = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (model_base_url, model_name, model_api_key, timestamp),
            )
    audit(
        "proj_default",
        "本地操作员",
        "model_profile.created",
        "model_profile",
        profile_id,
        {
            "name": name,
            "model_base_url": model_base_url,
            "model_name": model_name,
            "is_active": active,
        },
    )
    profile = get_model_profile(profile_id)
    if profile is None:
        raise RuntimeError("模型档案创建后无法读取")
    return profile


def update_model_profile(
    profile_id: str,
    *,
    name: str,
    model_base_url: str,
    model_name: str,
    model_api_key: str | None,
) -> dict[str, Any] | None:
    existing = get_model_profile(profile_id, include_secret=True)
    if not existing:
        return None
    duplicate = fetch_one(
        """
        SELECT 1 FROM model_profiles
        WHERE lower(name) = lower(?) AND id != ?
        """,
        (name, profile_id),
    )
    if duplicate:
        raise ValueError("模型名称已存在")
    key = existing["model_api_key"] if model_api_key is None else model_api_key
    validate_model_configuration(model_base_url, model_name, key)
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            """
            UPDATE model_profiles
            SET name = ?, model_base_url = ?, model_name = ?, model_api_key = ?,
                last_test_status = 'untested', last_test_error = '',
                last_tested_at = NULL, updated_at = ?
            WHERE id = ?
            """,
            (name, model_base_url, model_name, key, timestamp, profile_id),
        )
        if existing["is_active"]:
            connection.execute(
                """
                UPDATE settings
                SET model_base_url = ?, model_name = ?, model_api_key = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (model_base_url, model_name, key, timestamp),
            )
    audit(
        "proj_default",
        "本地操作员",
        "model_profile.updated",
        "model_profile",
        profile_id,
        {
            "name": name,
            "model_base_url": model_base_url,
            "model_name": model_name,
            "key_changed": model_api_key is not None,
        },
    )
    return get_model_profile(profile_id)


def activate_model_profile(profile_id: str) -> dict[str, Any] | None:
    profile = get_model_profile(profile_id, include_secret=True)
    if not profile:
        return None
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            "UPDATE model_profiles SET is_active = 0, updated_at = updated_at"
        )
        connection.execute(
            "UPDATE model_profiles SET is_active = 1, updated_at = ? WHERE id = ?",
            (timestamp, profile_id),
        )
        connection.execute(
            """
            UPDATE settings
            SET model_base_url = ?, model_name = ?, model_api_key = ?,
                updated_at = ?
            WHERE id = 1
            """,
            (
                profile["model_base_url"],
                profile["model_name"],
                profile["model_api_key"],
                timestamp,
            ),
        )
    audit(
        "proj_default",
        "本地操作员",
        "model_profile.activated",
        "model_profile",
        profile_id,
        {"name": profile["name"], "model_name": profile["model_name"]},
    )
    return get_model_profile(profile_id)


def delete_model_profile(profile_id: str) -> bool:
    existing = get_model_profile(profile_id, include_secret=True)
    if not existing:
        return False
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            "DELETE FROM model_profiles WHERE id = ?",
            (profile_id,),
        )
        if existing["is_active"]:
            replacement = connection.execute(
                """
                SELECT * FROM model_profiles
                ORDER BY updated_at DESC, created_at DESC
                LIMIT 1
                """
            ).fetchone()
            if replacement:
                connection.execute(
                    "UPDATE model_profiles SET is_active = 1, updated_at = ? WHERE id = ?",
                    (timestamp, replacement["id"]),
                )
                connection.execute(
                    """
                    UPDATE settings
                    SET model_base_url = ?, model_name = ?, model_api_key = ?,
                        updated_at = ?
                    WHERE id = 1
                    """,
                    (
                        replacement["model_base_url"],
                        replacement["model_name"],
                        replacement["model_api_key"],
                        timestamp,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE settings
                    SET model_base_url = '', model_name = '', model_api_key = '',
                        updated_at = ?
                    WHERE id = 1
                    """,
                    (timestamp,),
                )
    audit(
        "proj_default",
        "本地操作员",
        "model_profile.deleted",
        "model_profile",
        profile_id,
        {"name": existing["name"], "was_active": existing["is_active"]},
    )
    return True


def _model_health_score(status: str, latency_ms: int) -> float:
    """把可用性与延迟折算成 0-100 的健康分：不可用为 0，越快越接近 100。"""

    if status != "ok":
        return 0.0
    latency = max(0, int(latency_ms))
    if latency <= 0:
        return 50.0
    # 1 秒内满分；30 秒以上按 1 分计。使用双曲衰减，避免长尾直接归零。
    return round(100.0 / (1.0 + latency / 1000.0), 2)


def mark_model_profile_test(
    profile_id: str,
    *,
    status: str,
    error: str = "",
    latency_ms: int = 0,
) -> dict[str, Any] | None:
    if not get_model_profile(profile_id):
        return None
    timestamp = now_iso()
    health_score = _model_health_score(status, latency_ms)
    execute(
        """
        UPDATE model_profiles
        SET last_test_status = ?, last_test_error = ?, last_tested_at = ?,
            last_latency_ms = ?, health_score = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            status,
            error[:1000],
            timestamp,
            max(0, int(latency_ms)),
            health_score,
            timestamp,
            profile_id,
        ),
    )
    return get_model_profile(profile_id)


def set_auto_approve_session(enabled: bool) -> None:
    execute(
        "UPDATE settings SET auto_approve_session = ?, updated_at = ? WHERE id = 1",
        (int(bool(enabled)), now_iso()),
    )


def update_settings(
    model_base_url: str,
    model_name: str,
    model_api_key: str | None,
    max_http_requests: int,
    max_runtime_seconds: int,
    max_model_calls: int,
    worker_count: int = 2,
    auto_approve_session: bool | None = None,
    codex_timeout_seconds: int = 3600,
) -> dict[str, Any]:
    existing = get_settings(include_secret=True)
    key = existing["model_api_key"] if model_api_key is None else model_api_key.strip()
    validate_model_configuration(model_base_url, model_name, key)
    approve_value = (
        int(bool(auto_approve_session))
        if auto_approve_session is not None
        else int(existing.get("auto_approve_session", 1))
    )
    execute(
        """
        UPDATE settings
        SET model_base_url = ?, model_name = ?, model_api_key = ?,
            max_http_requests = ?, max_runtime_seconds = ?, max_model_calls = ?,
            worker_count = ?,
            auto_approve_session = ?,
            codex_timeout_seconds = ?,
            updated_at = ?
        WHERE id = 1
        """,
        (
            model_base_url,
            model_name,
            key,
            max_http_requests,
            max_runtime_seconds,
            max_model_calls,
            max(1, min(4, int(worker_count))),
            approve_value,
            max(60, int(codex_timeout_seconds)),
            now_iso(),
        ),
    )
    active_profile = fetch_one(
        "SELECT * FROM model_profiles WHERE is_active = 1 LIMIT 1"
    )
    if active_profile and (
        active_profile["model_base_url"] != model_base_url
        or active_profile["model_name"] != model_name
        or active_profile["model_api_key"] != key
    ):
        execute(
            """
            UPDATE model_profiles
            SET model_base_url = ?, model_name = ?, model_api_key = ?,
                last_test_status = 'untested', last_test_error = '',
                last_tested_at = NULL, updated_at = ?
            WHERE id = ?
            """,
            (
                model_base_url,
                model_name,
                key,
                now_iso(),
                active_profile["id"],
            ),
        )
    audit(
        "proj_default",
        "本地操作员",
        "settings.updated",
        "settings",
        "1",
        {
            "model_base_url": model_base_url,
            "model_name": model_name,
            "max_http_requests": max_http_requests,
            "max_runtime_seconds": max_runtime_seconds,
            "max_model_calls": max_model_calls,
            "worker_count": max(1, min(4, int(worker_count))),
            "codex_timeout_seconds": max(60, int(codex_timeout_seconds)),
        },
    )
    return get_settings()


def task_detail(task_id: str) -> dict[str, Any] | None:
    task = get_task(task_id)
    if not task:
        return None
    findings = list_findings(task_id=task_id, limit=200)
    tool_executions = list_tool_executions(task_id)
    subtasks = list_subtasks(task_id)
    graph = get_task_graph(task_id)
    if task["status"] in {"COMPLETED", "FAILED", "CANCELLED"}:
        graph_refs = {node["ref_id"] for node in graph["nodes"] if node["ref_id"]}
        expected_refs = {
            *(finding["id"] for finding in findings),
            *(execution["id"] for execution in tool_executions),
            *(subtask["id"] for subtask in subtasks),
        }
        if not graph["nodes"] or not graph["assets"] or not expected_refs.issubset(graph_refs):
            graph = build_task_graph(task_id)
            graph = get_task_graph(task_id)
    return {
        **task,
        "events": get_events(task_id),
        "findings": findings,
        "tool_executions": tool_executions,
        "attack_graph": graph,
        "stage_artifacts": list_stage_artifacts(task_id),
        "checkpoints": list_task_checkpoints(task_id),
        "todos": list_task_todos(task_id),
        "steering": list_task_steering(task_id),
        "questions": list_operator_questions(task_id),
        "approvals": list_task_approvals(task_id),
        "approval_grants": list_conversation_approval_grants(task_id),
        "runtime": {
            "intents": list_runtime_intents(task_id),
            "workers": list_runtime_workers(task_id),
            "tool_decisions": list_tool_guard_decisions(task_id, limit=60),
        },
    }


def create_subtask(
    task_id: str,
    *,
    agent: str,
    objective: str,
    parent_id: str | None = None,
    depends_on: list[str] | None = None,
    status: str = "PENDING",
) -> dict[str, Any]:
    subtask_id = new_id("sub")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO attack_subtasks
          (id, task_id, parent_id, agent, objective, depends_on, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            subtask_id,
            task_id,
            parent_id,
            agent,
            objective,
            json.dumps(depends_on or [], ensure_ascii=False),
            status,
            timestamp,
        ),
    )
    row = fetch_one("SELECT * FROM attack_subtasks WHERE id = ?", (subtask_id,))
    if row is None:
        raise RuntimeError("子任务创建后无法读取")
    return decode_json_fields(row, ("depends_on",))


def update_subtask(
    subtask_id: str,
    *,
    status: str,
    result: dict[str, Any] | None = None,
) -> None:
    timestamp = now_iso()
    started_at = timestamp if status == "RUNNING" else None
    finished_at = (
        timestamp
        if status in {"COMPLETED", "FAILED", "SKIPPED", "STOPPED", "CANCELLED", "STEERED"}
        else None
    )
    existing = fetch_one("SELECT status, started_at FROM attack_subtasks WHERE id = ?", (subtask_id,))
    if not existing:
        return
    execute(
        """
        UPDATE attack_subtasks
        SET status = ?, result = ?, started_at = ?, finished_at = ?
        WHERE id = ?
        """,
        (
            status,
            json.dumps(result or {}, ensure_ascii=False),
            existing["started_at"] or started_at,
            finished_at,
            subtask_id,
        ),
    )


def list_subtasks(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM attack_subtasks WHERE task_id = ? ORDER BY created_at ASC",
        (task_id,),
    )
    return [decode_json_fields(row, ("depends_on", "result")) for row in rows]


def create_task_todo(
    task_id: str,
    *,
    content: str,
    target: str = "",
    source: str = "planner",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    todo_id = new_id("todo")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO task_todos
          (id, task_id, content, status, target, source, metadata_json,
           created_at, updated_at)
        VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?)
        """,
        (
            todo_id,
            task_id,
            content.strip()[:400],
            target.strip()[:500],
            source.strip()[:80] or "planner",
            json.dumps(metadata or {}, ensure_ascii=False),
            timestamp,
            timestamp,
        ),
    )
    row = fetch_one("SELECT * FROM task_todos WHERE id = ?", (todo_id,))
    if row is None:
        raise RuntimeError("任务待办创建后无法读取")
    return decode_json_fields(row, ("metadata_json",))


def list_task_todos(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM task_todos WHERE task_id = ? ORDER BY created_at ASC, id ASC",
        (task_id,),
    )
    decoded: list[dict[str, Any]] = []
    for row in rows:
        item = decode_json_fields(row, ("metadata_json",))
        item["metadata"] = item.pop("metadata_json")
        decoded.append(item)
    return decoded


def update_task_todo(
    todo_id: str,
    *,
    status: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    existing = fetch_one("SELECT * FROM task_todos WHERE id = ?", (todo_id,))
    if not existing:
        return None
    existing_metadata = json.loads(existing["metadata_json"] or "{}")
    execute(
        """
        UPDATE task_todos
        SET status = ?, metadata_json = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            status.upper(),
            json.dumps(
                existing_metadata if metadata is None else {**existing_metadata, **metadata},
                ensure_ascii=False,
            ),
            now_iso(),
            todo_id,
        ),
    )
    updated = fetch_one("SELECT * FROM task_todos WHERE id = ?", (todo_id,))
    if not updated:
        return None
    decoded = decode_json_fields(updated, ("metadata_json",))
    decoded["metadata"] = decoded.pop("metadata_json")
    return decoded


def _decode_runtime_intent(row: dict[str, Any]) -> dict[str, Any]:
    decoded = decode_json_fields(
        row,
        ("coverage_domains_json", "paths_json", "metadata_json", "result_json"),
    )
    decoded["coverage_domains"] = decoded.pop("coverage_domains_json")
    decoded["paths"] = decoded.pop("paths_json")
    decoded["metadata"] = decoded.pop("metadata_json")
    decoded["result"] = decoded.pop("result_json")
    return decoded


def upsert_exploration_node(
    task_id: str,
    *,
    node_id: str,
    kind: str,
    title: str,
    payload: dict[str, Any] | None = None,
    status: str = "open",
) -> dict[str, Any]:
    timestamp = now_iso()
    execute(
        """
        INSERT INTO exploration_nodes
          (id, task_id, kind, title, payload_json, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          title = excluded.title,
          payload_json = excluded.payload_json,
          status = excluded.status,
          updated_at = excluded.updated_at
        """,
        (
            node_id,
            task_id,
            kind,
            title[:500],
            json.dumps(payload or {}, ensure_ascii=False),
            status,
            timestamp,
            timestamp,
        ),
    )
    row = fetch_one("SELECT * FROM exploration_nodes WHERE id = ?", (node_id,))
    return decode_json_fields(row, ("payload_json",)) if row else {}


def add_exploration_edge(
    task_id: str,
    *,
    source_id: str,
    target_id: str,
    relation: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    edge_id = _stable_graph_id("xedge", task_id, source_id, target_id, relation)
    execute(
        """
        INSERT INTO exploration_edges
          (id, task_id, source_id, target_id, relation, evidence_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(task_id, source_id, target_id, relation) DO UPDATE SET
          evidence_json = excluded.evidence_json
        """,
        (
            edge_id,
            task_id,
            source_id,
            target_id,
            relation,
            json.dumps(evidence or {}, ensure_ascii=False),
            now_iso(),
        ),
    )
    row = fetch_one("SELECT * FROM exploration_edges WHERE id = ?", (edge_id,))
    return decode_json_fields(row, ("evidence_json",)) if row else {}


def get_task_exploration_graph(task_id: str) -> dict[str, Any]:
    nodes = fetch_all(
        "SELECT * FROM exploration_nodes WHERE task_id = ? ORDER BY created_at ASC, id ASC",
        (task_id,),
    )
    if not nodes:
        # 历史任务在新表建立前就已存在：首次读取时按现有任务/Intent/发现回填一次，
        # 回填后图中已有节点，不会重复触发。
        _backfill_exploration_graph(task_id)
        nodes = fetch_all(
            "SELECT * FROM exploration_nodes WHERE task_id = ? "
            "ORDER BY created_at ASC, id ASC",
            (task_id,),
        )
    edges = fetch_all(
        "SELECT * FROM exploration_edges WHERE task_id = ? ORDER BY created_at ASC, id ASC",
        (task_id,),
    )
    return {
        "nodes": [decode_json_fields(row, ("payload_json",)) for row in nodes],
        "edges": [decode_json_fields(row, ("evidence_json",)) for row in edges],
    }


def _backfill_exploration_graph(task_id: str) -> None:
    task = get_task(task_id)
    if not task:
        return
    upsert_exploration_node(
        task_id,
        node_id=f"goal:{task_id}",
        kind="goal",
        title=str(task.get("prompt") or task.get("target") or "task")[:500],
        payload={
            "task_id": task_id,
            "target": task.get("target") or "",
            "scope_snapshot": task.get("scope_snapshot") or [],
            "goal": task.get("prompt") or "",
            "backfilled": True,
        },
        status="open",
    )
    _sync_decomposed_goals(
        task_id,
        str(task.get("prompt") or task.get("target") or ""),
    )
    for intent in list_runtime_intents(task_id, limit=200):
        _sync_runtime_intent_graph(task_id, intent)
    for finding in list_findings(task_id=task_id, limit=200):
        finding_node_id = f"finding:{finding['id']}"
        upsert_exploration_node(
            task_id,
            node_id=finding_node_id,
            kind="finding",
            title=str(finding.get("title") or ""),
            payload={
                "finding_id": finding["id"],
                "severity": finding.get("severity"),
                "status": finding.get("status"),
                "endpoint": finding.get("endpoint"),
                "asset": finding.get("asset"),
                "backfilled": True,
            },
            status=str(finding.get("status") or "NEEDS_REVIEW").lower(),
        )
        intent_id = str((finding.get("evidence") or {}).get("intent_id") or "")
        if not intent_id:
            continue
        intent_node_id = (
            intent_id if intent_id.startswith("intent:") else f"intent:{intent_id}"
        )
        if fetch_one(
            "SELECT id FROM exploration_nodes WHERE id = ?",
            (intent_node_id,),
        ):
            add_exploration_edge(
                task_id,
                source_id=intent_node_id,
                target_id=finding_node_id,
                relation="yields",
            )


def _sync_runtime_intent_graph(
    task_id: str,
    intent: dict[str, Any],
) -> None:
    node_id = f"intent:{intent['id']}"
    upsert_exploration_node(
        task_id,
        node_id=node_id,
        kind="intent",
        title=str(intent.get("objective") or ""),
        payload={
            "intent_id": intent["id"],
            "agent": intent.get("agent") or "",
            "source": intent.get("source") or "planner",
            "coverage_domains": intent.get("coverage_domains") or [],
            "paths": intent.get("paths") or [],
            "priority": intent.get("priority"),
            "metadata": intent.get("metadata") or {},
        },
        status=str(intent.get("status") or "PENDING").lower(),
    )
    for parent_id in (intent.get("metadata") or {}).get("parent_ids") or []:
        parent_node_id = str(parent_id)
        if parent_node_id and not parent_node_id.startswith(
            ("intent:", "fact:", "goal:", "finding:", "hint:", "checkpoint:")
        ):
            parent_node_id = f"fact:{parent_node_id}"
        if fetch_one("SELECT id FROM exploration_nodes WHERE id = ?", (parent_node_id,)):
            add_exploration_edge(
                task_id,
                source_id=parent_node_id,
                target_id=node_id,
                relation="derived_from",
            )


def create_runtime_intent(
    task_id: str,
    *,
    agent: str,
    objective: str,
    paths: list[str],
    idempotency_key: str,
    source: str = "planner",
    coverage_domains: list[str] | None = None,
    priority: int = 50,
    metadata: dict[str, Any] | None = None,
    status: str = "PENDING",
    worker_id: str | None = None,
) -> dict[str, Any]:
    intent_id = new_id("intent")
    timestamp = now_iso()
    normalized_status = status.upper()
    execute(
        """
        INSERT INTO runtime_intents
          (id, task_id, agent, objective, source, coverage_domains_json, paths_json,
           status, priority, worker_id, metadata_json, result_json, idempotency_key,
           created_at, started_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?, ?)
        ON CONFLICT(task_id, idempotency_key) DO NOTHING
        """,
        (
            intent_id,
            task_id,
            agent.strip()[:120],
            objective.strip()[:500],
            source.strip()[:80] or "planner",
            json.dumps(list(dict.fromkeys(coverage_domains or [])), ensure_ascii=False),
            json.dumps(list(dict.fromkeys(paths))[:12], ensure_ascii=False),
            normalized_status,
            priority,
            worker_id,
            json.dumps(metadata or {}, ensure_ascii=False),
            idempotency_key[:240],
            timestamp,
            timestamp if normalized_status == "RUNNING" else None,
            timestamp,
        ),
    )
    row = fetch_one(
        """
        SELECT * FROM runtime_intents
        WHERE task_id = ? AND idempotency_key = ?
        """,
        (task_id, idempotency_key[:240]),
    )
    if row is None:
        raise RuntimeError("运行 Intent 创建后无法读取")
    intent = _decode_runtime_intent(row)
    _sync_runtime_intent_graph(task_id, intent)
    return intent


def list_runtime_intents(
    task_id: str,
    *,
    status: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    clauses = ["task_id = ?"]
    params: list[Any] = [task_id]
    if status:
        clauses.append("status = ?")
        params.append(status.upper())
    params.append(limit)
    rows = fetch_all(
        f"""
        SELECT * FROM runtime_intents
        WHERE {' AND '.join(clauses)}
        ORDER BY priority DESC, created_at ASC, id ASC
        LIMIT ?
        """,
        tuple(params),
    )
    return [_decode_runtime_intent(row) for row in rows]


def claim_runtime_intent(
    task_id: str,
    worker_id: str | None = None,
) -> dict[str, Any] | None:
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """
            SELECT * FROM runtime_intents
            WHERE task_id = ? AND status = 'PENDING'
            ORDER BY priority DESC, created_at ASC, id ASC
            LIMIT 1
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            return None
        connection.execute(
            """
            UPDATE runtime_intents
            SET status = 'RUNNING', started_at = COALESCE(started_at, ?), updated_at = ?,
                worker_id = COALESCE(?, worker_id)
            WHERE id = ? AND status = 'PENDING'
            """,
            (timestamp, timestamp, worker_id, row["id"]),
        )
        claimed = dict(row)
        claimed["status"] = "RUNNING"
        claimed["started_at"] = claimed["started_at"] or timestamp
        claimed["updated_at"] = timestamp
        if worker_id:
            claimed["worker_id"] = worker_id
        return _decode_runtime_intent(claimed)


def claim_specific_runtime_intent(
    task_id: str,
    intent_id: str,
    worker_id: str,
) -> dict[str, Any] | None:
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute(
            """
            UPDATE runtime_intents
            SET status = 'RUNNING', started_at = COALESCE(started_at, ?),
                updated_at = ?, worker_id = ?
            WHERE id = ? AND task_id = ? AND status = 'PENDING'
            """,
            (timestamp, timestamp, worker_id, intent_id, task_id),
        )
        if cursor.rowcount == 0:
            return None
        row = connection.execute(
            "SELECT * FROM runtime_intents WHERE id = ?",
            (intent_id,),
        ).fetchone()
        return _decode_runtime_intent(dict(row)) if row else None


def update_runtime_intent(
    intent_id: str,
    *,
    status: str,
    result: dict[str, Any] | None = None,
    worker_id: str | None = None,
) -> dict[str, Any] | None:
    existing = fetch_one("SELECT * FROM runtime_intents WHERE id = ?", (intent_id,))
    if not existing:
        return None
    normalized_status = status.upper()
    timestamp = now_iso()
    terminal = normalized_status in {
        "COMPLETED",
        "FAILED",
        "SKIPPED",
        "STOPPED",
        "CANCELLED",
        "STEERED",
    }
    started_at = (
        None
        if normalized_status == "PENDING"
        else (existing["started_at"] or (timestamp if normalized_status == "RUNNING" else None))
    )
    execute(
        """
        UPDATE runtime_intents
        SET status = ?, worker_id = ?, result_json = ?, updated_at = ?,
            started_at = ?, finished_at = ?
        WHERE id = ?
        """,
        (
            normalized_status,
            worker_id if worker_id is not None else existing["worker_id"],
            json.dumps(
                result if result is not None else json.loads(existing["result_json"] or "{}"),
                ensure_ascii=False,
            ),
            timestamp,
            started_at,
            timestamp if terminal else None,
            intent_id,
        ),
    )
    row = fetch_one("SELECT * FROM runtime_intents WHERE id = ?", (intent_id,))
    if not row:
        return None
    intent = _decode_runtime_intent(row)
    _sync_runtime_intent_graph(intent["task_id"], intent)
    return intent


def create_agent_run(
    task_id: str,
    *,
    agent: str,
    subtask_id: str | None = None,
    model: str = "",
) -> str:
    run_id = new_id("arun")
    execute(
        """
        INSERT INTO agent_runs
          (id, task_id, subtask_id, agent, model, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'RUNNING', ?)
        """,
        (run_id, task_id, subtask_id, agent, model, now_iso()),
    )
    return run_id


def finish_agent_run(run_id: str, *, status: str) -> None:
    execute(
        "UPDATE agent_runs SET status = ?, finished_at = ? WHERE id = ?",
        (status, now_iso(), run_id),
    )


def get_agent_run(run_id: str) -> dict[str, Any] | None:
    return fetch_one("SELECT * FROM agent_runs WHERE id = ?", (run_id,))


def update_agent_run_status(run_id: str, *, status: str) -> dict[str, Any] | None:
    existing = get_agent_run(run_id)
    if not existing:
        return None
    terminal = status.upper() in {
        "COMPLETED",
        "FAILED",
        "STOPPED",
        "CANCELLED",
        "STEERED",
    }
    execute(
        """
        UPDATE agent_runs
        SET status = ?, finished_at = ?
        WHERE id = ?
        """,
        (
            status.upper(),
            now_iso() if terminal else existing["finished_at"],
            run_id,
        ),
    )
    return get_agent_run(run_id)


def list_runtime_workers(task_id: str) -> list[dict[str, Any]]:
    runs = fetch_all(
        """
        SELECT r.*, s.objective AS subtask_objective,
               s.status AS subtask_status, s.result AS subtask_result
        FROM agent_runs r
        LEFT JOIN attack_subtasks s ON s.id = r.subtask_id
        WHERE r.task_id = ?
        ORDER BY r.created_at ASC, r.id ASC
        LIMIT 100
        """,
        (task_id,),
    )
    intents = list_runtime_intents(task_id, limit=200)
    intent_by_worker = {
        intent["worker_id"]: intent
        for intent in intents
        if intent.get("worker_id")
    }
    controls = list_worker_controls(task_id=task_id, limit=300)
    controls_by_worker: dict[str, list[dict[str, Any]]] = {}
    for control in controls:
        controls_by_worker.setdefault(control["worker_id"], []).append(control)
    workers: list[dict[str, Any]] = []
    for run in runs:
        run["subtask_result"] = json.loads(run.get("subtask_result") or "{}")
        intent = intent_by_worker.get(run["id"])
        workers.append(
            {
                **run,
                "objective": run.get("subtask_objective")
                or (intent["objective"] if intent else ""),
                "paths": intent["paths"] if intent else [],
                "coverage_domains": intent["coverage_domains"] if intent else [],
                "intent": intent,
                "controls": controls_by_worker.get(run["id"], []),
            }
        )
    return workers


def add_agent_message(
    task_id: str,
    *,
    role: str,
    content: str,
    subtask_id: str | None = None,
    structured: dict[str, Any] | None = None,
) -> str:
    message_id = new_id("amsg")
    execute(
        """
        INSERT INTO agent_messages
          (id, task_id, subtask_id, role, content, structured_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            message_id,
            task_id,
            subtask_id,
            role,
            content,
            json.dumps(structured or {}, ensure_ascii=False),
            now_iso(),
        ),
    )
    return message_id


def add_coverage_entry(
    task_id: str,
    *,
    category: str,
    target: str,
    outcome: str,
    limitation: str = "",
    evidence_ref: str = "",
    domains: list[str] | None = None,
    confidence: str = "medium",
    requests: list[dict[str, Any]] | None = None,
) -> str:
    entry_id = new_id("cov")
    execute(
        """
        INSERT INTO coverage_entries
          (id, task_id, category, target, outcome, limitation, evidence_ref,
           domains_json, confidence, requests_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            task_id,
            category,
            target,
            outcome,
            limitation,
            evidence_ref,
            json.dumps(domains or [], ensure_ascii=False),
            confidence,
            json.dumps(requests or [], ensure_ascii=False),
            now_iso(),
        ),
    )
    return entry_id


def list_coverage_entries(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM coverage_entries
        WHERE task_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (task_id,),
    )
    entries: list[dict[str, Any]] = []
    for row in rows:
        entry = dict(row)
        entry["domains"] = json.loads(
            entry.pop("domains_json") or "[]"
        )
        entry["requests"] = json.loads(
            entry.pop("requests_json") or "[]"
        )
        entries.append(entry)
    return entries


def list_organization_coverage_entries(
    organization_id: str,
    *,
    limit: int = 2000,
) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT c.*, t.target AS task_target, t.mode AS task_mode,
               t.status AS task_status
        FROM coverage_entries c
        JOIN tasks t ON t.id = c.task_id
        WHERE t.organization_id = ?
        ORDER BY c.created_at DESC, c.id DESC
        LIMIT ?
        """,
        (organization_id, limit),
    )
    entries: list[dict[str, Any]] = []
    for row in rows:
        entry = dict(row)
        entry["domains"] = json.loads(entry.pop("domains_json") or "[]")
        entry["requests"] = json.loads(entry.pop("requests_json") or "[]")
        entries.append(entry)
    return entries


def record_tool_guard_decision(
    *,
    task_id: str,
    worker_id: str | None,
    tool_id: str,
    action_level: int,
    decision: str,
    rule: str,
    reason: str,
    target: str,
    arguments_hash: str,
    approval_id: str | None = None,
) -> dict[str, Any]:
    decision_id = new_id("guard")
    execute(
        """
        INSERT INTO tool_guard_decisions
          (id, task_id, worker_id, tool_id, action_level, decision, rule, reason,
           target, arguments_hash, approval_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            decision_id,
            task_id,
            worker_id,
            tool_id,
            action_level,
            decision.lower(),
            rule,
            reason,
            target[:1000],
            arguments_hash,
            approval_id,
            now_iso(),
        ),
    )
    row = fetch_one("SELECT * FROM tool_guard_decisions WHERE id = ?", (decision_id,))
    if row is None:
        raise RuntimeError("工具门禁决策写入后无法读取")
    return row


def list_tool_guard_decisions(
    task_id: str,
    *,
    limit: int = 100,
) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT * FROM tool_guard_decisions
        WHERE task_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (task_id, limit),
    )


def record_tool_execution(
    *,
    task_id: str,
    tool_id: str,
    tool_name: str,
    action_level: int,
    status: str,
    exit_code: int | None,
    output_path: str,
    finding_count: int,
    duration_ms: int,
    coverage: dict[str, Any],
    error: str = "",
) -> dict[str, Any]:
    execution_id = new_id("tool")
    execute(
        """
        INSERT INTO tool_executions
          (id, task_id, tool_id, tool_name, action_level, status, exit_code, output_path,
           finding_count, duration_ms, coverage, error, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            execution_id,
            task_id,
            tool_id,
            tool_name,
            action_level,
            status,
            exit_code,
            output_path,
            finding_count,
            duration_ms,
            json.dumps(coverage, ensure_ascii=False),
            error,
            now_iso(),
        ),
    )
    row = fetch_one("SELECT * FROM tool_executions WHERE id = ?", (execution_id,))
    if row is None:
        raise RuntimeError("工具执行记录写入后无法读取")
    return decode_json_fields(row, ("coverage",))


def list_tool_executions(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM tool_executions WHERE task_id = ? ORDER BY created_at ASC",
        (task_id,),
    )
    return [decode_json_fields(row, ("coverage",)) for row in rows]


def get_task_graph(task_id: str) -> dict[str, Any]:
    nodes = fetch_all(
        "SELECT * FROM attack_nodes WHERE task_id = ? ORDER BY created_at ASC",
        (task_id,),
    )
    edges = fetch_all(
        "SELECT * FROM attack_edges WHERE task_id = ? ORDER BY created_at ASC",
        (task_id,),
    )
    for edge in edges:
        edge["evidence"] = json.loads(edge["evidence"])
    assets = fetch_all(
        """
        SELECT a.*
        FROM asset_nodes a
        WHERE EXISTS (
          SELECT 1 FROM exploration_anchors x
          WHERE x.asset_id = a.id AND x.task_id = ?
        )
        ORDER BY a.kind ASC, a.label ASC
        """,
        (task_id,),
    )
    for asset in assets:
        asset["attributes"] = json.loads(asset["attributes"])
    asset_edges = fetch_all(
        """
        SELECT e.*
        FROM asset_edges e
        WHERE e.source_asset_id IN (
          SELECT asset_id FROM exploration_anchors WHERE task_id = ?
        )
        AND e.target_asset_id IN (
          SELECT asset_id FROM exploration_anchors WHERE task_id = ?
        )
        ORDER BY e.created_at ASC
        """,
        (task_id, task_id),
    )
    for edge in asset_edges:
        edge["evidence"] = json.loads(edge["evidence"])
    anchors = fetch_all(
        """
        SELECT x.*, n.kind AS node_kind, n.label AS node_label,
          n.ref_id AS node_ref_id
        FROM exploration_anchors x
        JOIN attack_nodes n ON n.id = x.node_id
        WHERE x.task_id = ?
        ORDER BY x.created_at ASC, x.role ASC
        """,
        (task_id,),
    )
    return {
        "nodes": nodes,
        "edges": edges,
        "assets": assets,
        "asset_edges": asset_edges,
        "anchors": anchors,
    }


def list_semantic_edges(
    *, task_id: str | None = None, status: str | None = None
) -> list[dict[str, Any]]:
    clauses = ["e.relation IN ('credential_context_for', 'context_for')"]
    params: list[Any] = []
    if task_id:
        clauses.append("e.task_id = ?")
        params.append(task_id)
    if status:
        clauses.append("e.status = ?")
        params.append(status.upper())
    rows = fetch_all(
        f"""
        SELECT e.*, s.label AS source_label, t.label AS target_label
        FROM attack_edges e
        LEFT JOIN attack_nodes s ON s.id = e.source_node
        LEFT JOIN attack_nodes t ON t.id = e.target_node
        WHERE {' AND '.join(clauses)}
        ORDER BY e.created_at DESC
        LIMIT 100
        """,
        tuple(params),
    )
    for row in rows:
        row["evidence"] = json.loads(row["evidence"])
    return rows


HISTORICAL_TASK_STATUSES = ("COMPLETED", "FAILED", "CANCELLED")


def dismiss_historical_chain_reviews(
    *,
    reviewer: str = "本地操作员",
    dry_run: bool = False,
) -> dict[str, Any]:
    """把已结束任务上仍待人工复核的候选链关系批量标记为不成立。

    只动 attack_edges 的复核状态，不删除台账、不改任何 Finding 的确认状态；
    单个任务里的关系仍可在精确复核接口里改回 CONFIRMED。
    """
    placeholders = ",".join("?" * len(HISTORICAL_TASK_STATUSES))
    rows = fetch_all(
        f"""
        SELECT e.id, e.task_id, t.project_id
        FROM attack_edges e
        JOIN tasks t ON t.id = e.task_id
        WHERE e.relation IN ('credential_context_for', 'context_for')
          AND e.status = 'NEEDS_REVIEW'
          AND t.status IN ({placeholders})
        """,
        HISTORICAL_TASK_STATUSES,
    )
    task_ids = {row["task_id"] for row in rows}
    if dry_run or not rows:
        return {
            "dismissed": 0,
            "would_dismiss": len(rows),
            "tasks": len(task_ids),
            "dry_run": dry_run,
        }
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.executemany(
            """
            UPDATE attack_edges
            SET status = 'REJECTED', reviewer = ?, reviewed_at = ?
            WHERE id = ? AND status = 'NEEDS_REVIEW'
            """,
            [(reviewer, timestamp, row["id"]) for row in rows],
        )
    per_project: Counter[str] = Counter()
    for row in rows:
        per_project[str(row["project_id"] or "proj_default")] += 1
    for project_id, dismissed in per_project.items():
        audit(
            project_id,
            reviewer,
            "attack_edge.bulk_dismissed_historical",
            "attack_edge",
            "bulk",
            {
                "dismissed": dismissed,
                "tasks": len(task_ids),
                "scope": "terminal_tasks_only",
                "task_statuses": list(HISTORICAL_TASK_STATUSES),
            },
        )
    return {
        "dismissed": len(rows),
        "would_dismiss": len(rows),
        "tasks": len(task_ids),
        "dry_run": False,
    }


def review_attack_edge(
    edge_id: str, *, decision: str, reviewer: str
) -> dict[str, Any] | None:
    existing = fetch_one(
        """
        SELECT e.*, s.label AS source_label, t.label AS target_label
        FROM attack_edges e
        LEFT JOIN attack_nodes s ON s.id = e.source_node
        LEFT JOIN attack_nodes t ON t.id = e.target_node
        WHERE e.id = ?
        """,
        (edge_id,),
    )
    if not existing or existing["relation"] not in {"credential_context_for", "context_for"}:
        return None
    evidence = json.loads(existing["evidence"] or "{}")
    execute(
        """
        UPDATE attack_edges
        SET status = ?, reviewer = ?, reviewed_at = ?
        WHERE id = ?
        """,
        (decision, reviewer, now_iso(), edge_id),
    )
    task = get_task(existing["task_id"])
    audit(
        task["project_id"] if task else "proj_default",
        reviewer,
        "attack_edge.reviewed",
        "attack_edge",
        edge_id,
        {
            "task_id": existing["task_id"],
            "decision": decision,
            "relation": existing["relation"],
            "source_label": existing["source_label"],
            "target_label": existing["target_label"],
            "question": evidence.get("question") or "",
        },
    )
    updated = fetch_one(
        """
        SELECT e.*, s.label AS source_label, t.label AS target_label
        FROM attack_edges e
        LEFT JOIN attack_nodes s ON s.id = e.source_node
        LEFT JOIN attack_nodes t ON t.id = e.target_node
        WHERE e.id = ?
        """,
        (edge_id,),
    )
    if updated:
        updated["evidence"] = json.loads(updated["evidence"])
    return updated


def build_task_graph(task_id: str) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        return {"nodes": [], "edges": [], "assets": [], "asset_edges": [], "anchors": []}
    subtasks = list_subtasks(task_id)
    tool_executions = list_tool_executions(task_id)
    findings = list_findings(task_id=task_id, limit=500)
    timestamp = now_iso()
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    asset_specs: dict[str, dict[str, Any]] = {}
    asset_edge_specs: dict[str, dict[str, Any]] = {}
    anchor_specs: dict[str, dict[str, Any]] = {}

    def add_node(node_id: str, kind: str, label: str, ref_id: str = "") -> None:
        nodes.setdefault(
            node_id,
            {
                "id": node_id,
                "task_id": task_id,
                "kind": kind,
                "label": label[:240],
                "ref_id": ref_id,
                "created_at": timestamp,
            },
        )

    def add_edge(
        source: str,
        target: str,
        relation: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        review_required = relation in {"credential_context_for", "context_for"}
        edges.append(
            {
                "id": new_id("edge"),
                "task_id": task_id,
                "source_node": source,
                "target_node": target,
                "relation": relation,
                "evidence": evidence or {},
                "status": "NEEDS_REVIEW" if review_required else "CONFIRMED",
                "reviewer": "",
                "reviewed_at": None,
                "created_at": timestamp,
            }
        )

    def add_asset(
        kind: str,
        natural_key: str,
        label: str,
        attributes: dict[str, Any] | None = None,
    ) -> str:
        normalized_key = natural_key.strip().rstrip("/") or natural_key.strip()
        asset_id = _stable_graph_id(
            "asset",
            task["organization_id"],
            kind,
            normalized_key,
        )
        existing = asset_specs.get(asset_id)
        if existing:
            if attributes:
                existing["attributes"].update(attributes)
        else:
            asset_specs[asset_id] = {
                "id": asset_id,
                "project_id": task["project_id"],
                "organization_id": task["organization_id"],
                "kind": kind,
                "natural_key": normalized_key,
                "label": label[:300],
                "attributes": dict(attributes or {}),
                "first_seen_at": timestamp,
                "last_seen_at": timestamp,
            }
        return asset_id

    def add_asset_edge(
        source_asset_id: str,
        target_asset_id: str,
        relation: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        edge_id = _stable_graph_id(
            "aedge",
            source_asset_id,
            target_asset_id,
            relation,
        )
        asset_edge_specs.setdefault(
            edge_id,
            {
                "id": edge_id,
                "organization_id": task["organization_id"],
                "source_asset_id": source_asset_id,
                "target_asset_id": target_asset_id,
                "relation": relation,
                "evidence": evidence or {},
                "created_at": timestamp,
            },
        )

    def add_anchor(node_id: str, asset_id: str, role: str) -> None:
        anchor_id = _stable_graph_id("anchor", task_id, node_id, asset_id, role)
        anchor_specs.setdefault(
            anchor_id,
            {
                "id": anchor_id,
                "task_id": task_id,
                "node_id": node_id,
                "asset_id": asset_id,
                "role": role,
                "created_at": timestamp,
            },
        )

    def asset_descriptor(raw_value: str) -> tuple[str, str, str]:
        value = raw_value.strip()
        if task.get("mode") == "source":
            cleaned = value.removeprefix("源码：").strip()
            return "source_repository", cleaned, cleaned
        if value.startswith(("http://", "https://")):
            normalized = value.rstrip("/") or value
            return "web_asset", normalized, normalized
        return "asset", value, value

    def add_host_edge(asset_id: str, raw_url: str) -> None:
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").lower()
        if not host:
            return
        host_id = add_asset("host", host, host, {"source": "task_scope"})
        add_asset_edge(host_id, asset_id, "hosts", {"task_id": task_id})

    task_node = f"node_task_{task_id}"
    add_node(task_node, "goal", task["prompt"][:120], task_id)
    target_kind, target_key, target_label = asset_descriptor(task["target"])
    target_asset_id = add_asset(
        target_kind,
        target_key,
        target_label,
        {"mode": task.get("mode", "web"), "source": "task_scope"},
    )
    add_anchor(task_node, target_asset_id, "target")
    if target_kind == "web_asset":
        add_host_edge(target_asset_id, target_key)

    domain_recon = (task.get("coverage") or {}).get("domain_recon") or {}
    if domain_recon.get("status") == "completed":
        domain_fact_node = f"node_fact_domain_recon_{task_id}"
        domain_observations = [
            item
            for item in (domain_recon.get("observations") or [])
            if isinstance(item, dict) and item.get("host")
        ]
        add_node(
            domain_fact_node,
            "fact",
            (
                f"Domain Recon · {len(domain_observations)} 个域名/主机"
                f" · {len(domain_recon.get('limitations') or [])} 项限制"
            ),
            task_id,
        )
        add_edge(
            task_node,
            domain_fact_node,
            "yields",
            {
                "tool": "domain-recon",
                "host_count": len(domain_observations),
                "sources": sorted(
                    {
                        str(item.get("source") or "")
                        for item in domain_observations
                    }
                ),
            },
        )
        add_anchor(domain_fact_node, target_asset_id, "observes")
        for observation in domain_observations[:100]:
            host = str(observation["host"]).lower()
            host_id = add_asset(
                "host",
                host,
                host,
                {
                    "source": "domain_recon",
                    "discovery_source": observation.get("source") or "",
                    "addresses": observation.get("addresses") or [],
                    "in_scope": bool(observation.get("in_scope")),
                },
            )
            add_asset_edge(
                host_id,
                target_asset_id,
                "resolves_to_target",
                {"task_id": task_id, "source": "domain_recon"},
            )
            add_anchor(domain_fact_node, host_id, "observes")
            for address in observation.get("addresses") or []:
                address_id = add_asset(
                    "ip",
                    str(address),
                    str(address),
                    {"source": "domain_recon", "host": host},
                )
                add_asset_edge(
                    host_id,
                    address_id,
                    "resolves_to",
                    {"task_id": task_id, "source": "domain_recon"},
                )

    path_recon = (task.get("coverage") or {}).get("path_recon") or {}
    if path_recon.get("status") == "completed":
        path_fact_node = f"node_fact_path_recon_{task_id}"
        discovered_paths = [
            str(path)
            for path in (path_recon.get("discovered_paths") or [])
            if str(path).startswith("/")
        ]
        add_node(
            path_fact_node,
            "fact",
            f"Path Recon · {len(discovered_paths)} 个有效入口",
            task_id,
        )
        add_edge(
            task_node,
            path_fact_node,
            "yields",
            {
                "tool": "path-recon",
                "requests_made": path_recon.get("requests_made", 0),
            },
        )
        add_anchor(path_fact_node, target_asset_id, "observes")
        for path in discovered_paths[:100]:
            endpoint_id = add_asset(
                "endpoint",
                f"{target_key}|{path}",
                path,
                {"source": "path_recon", "parent_asset": target_label},
            )
            add_asset_edge(
                target_asset_id,
                endpoint_id,
                "exposes",
                {"task_id": task_id, "source": "path_recon"},
            )
            add_anchor(path_fact_node, endpoint_id, "observes")

    api_recon = (task.get("coverage") or {}).get("api_recon") or {}
    if api_recon.get("status") == "completed":
        api_operations = [
            operation
            for operation in (api_recon.get("operations") or [])
            if isinstance(operation, dict) and operation.get("path")
        ]
        operations_by_path: dict[str, list[dict[str, Any]]] = {}
        for operation in api_operations:
            path = str(operation["path"])
            operations_by_path.setdefault(path, []).append(
                {
                    "method": str(operation.get("method") or "GET").upper(),
                    "path": path,
                    "source": operation.get("source") or "api_recon",
                    "confidence": operation.get("confidence") or "low",
                    "call_kind": operation.get("call_kind") or "",
                    "parameters": operation.get("parameters") or [],
                    "body_fields": operation.get("body_fields") or [],
                    "security": operation.get("security") or [],
                    "document_url": operation.get("document_url") or "",
                }
            )
        api_fact_node = f"node_fact_api_recon_{task_id}"
        add_node(
            api_fact_node,
            "fact",
            (
                f"API Recon · {len(api_recon.get('endpoints') or [])} 个候选路径"
                f" · {len(api_operations)} 个接口操作"
                f" · {len(api_recon.get('openapi_documents') or [])} 份规范"
            ),
            task_id,
        )
        add_edge(
            task_node,
            api_fact_node,
            "yields",
            {
                "tool": "api-recon",
                "scripts_fetched": api_recon.get("scripts_fetched", 0),
                "requests_made": api_recon.get("requests_made", 0),
                "operation_count": len(api_operations),
                "write_operation_count": api_recon.get("write_operation_count", 0),
                "openapi_documents": len(
                    api_recon.get("openapi_documents") or []
                ),
            },
        )
        add_anchor(api_fact_node, target_asset_id, "observes")
        if target_kind == "web_asset":
            spec_asset_ids: dict[str, str] = {}
            for document in (api_recon.get("openapi_documents") or [])[:6]:
                if not isinstance(document, dict) or not document.get("url"):
                    continue
                document_url = str(document["url"])
                title = str(document.get("title") or "OpenAPI/Swagger")
                version = str(document.get("version") or "")
                spec_asset_ids[document_url] = add_asset(
                    "api_spec",
                    f"{target_key}|spec|{document_url}",
                    f"{title}{f' {version}' if version else ''}",
                    {
                        "source": "api_recon",
                        "title": title,
                        "format": document.get("format") or "",
                        "version": version,
                        "base_urls": document.get("base_urls") or [],
                        "operation_count": document.get("operation_count") or 0,
                        "included_operation_count": document.get(
                            "included_operation_count"
                        )
                        or 0,
                        "write_operation_count": document.get(
                            "write_operation_count"
                        )
                        or 0,
                        "document_url": document_url,
                        "parent_asset": target_label,
                    },
                )
                add_asset_edge(
                    target_asset_id,
                    spec_asset_ids[document_url],
                    "publishes",
                    {"task_id": task_id, "source": "api_recon"},
                )
                add_anchor(
                    api_fact_node,
                    spec_asset_ids[document_url],
                    "observes",
                )
            endpoint_candidates = list(
                dict.fromkeys(
                    [
                        *(api_recon.get("endpoints") or []),
                        *sorted(operations_by_path),
                    ]
                )
            )
            for endpoint in endpoint_candidates[:200]:
                endpoint_operations = sorted(
                    operations_by_path.get(endpoint, []),
                    key=lambda item: str(item["method"]),
                )
                endpoint_attributes: dict[str, Any] = {
                    "source": "api_recon",
                    "parent_asset": target_label,
                }
                if endpoint_operations:
                    endpoint_attributes.update(
                        {
                            "methods": sorted(
                                {
                                    str(item["method"])
                                    for item in endpoint_operations
                                }
                            ),
                            "operations": endpoint_operations,
                            "parameter_count": sum(
                                len(item.get("parameters") or [])
                                for item in endpoint_operations
                            ),
                        }
                    )
                endpoint_id = add_asset(
                    "endpoint",
                    f"{target_key}|{endpoint}",
                    endpoint,
                    endpoint_attributes,
                )
                add_asset_edge(
                    target_asset_id,
                    endpoint_id,
                    "exposes",
                    {"task_id": task_id, "source": "api_recon"},
                )
                for document_url in sorted(
                    {
                        str(item.get("document_url") or "")
                        for item in endpoint_operations
                        if item.get("document_url")
                    }
                ):
                    spec_asset_id = spec_asset_ids.get(document_url)
                    if spec_asset_id:
                        add_asset_edge(
                            endpoint_id,
                            spec_asset_id,
                            "defined_in",
                            {"task_id": task_id, "source": "api_recon"},
                        )
                add_anchor(api_fact_node, endpoint_id, "observes")

    for subtask in subtasks:
        node_id = f"node_subtask_{subtask['id']}"
        add_node(
            node_id,
            "intent",
            f"{subtask['agent']} · {subtask['objective']}",
            subtask["id"],
        )
        add_edge(task_node, node_id, "spawns", {"status": subtask["status"]})
        for dependency in subtask["depends_on"]:
            add_edge(
                f"node_subtask_{dependency}",
                node_id,
                "depends_on",
                {"status": subtask["status"]},
            )
        add_anchor(node_id, target_asset_id, "tests")

    for tool in tool_executions:
        fact_node = f"node_fact_{tool['id']}"
        add_node(
            fact_node,
            "fact",
            f"{tool['tool_name']} · {tool['status']}",
            tool["id"],
        )
        owner_node = task_node
        for subtask in subtasks:
            started = subtask["started_at"] or subtask["created_at"]
            finished = subtask["finished_at"]
            if started <= tool["created_at"] and (
                not finished or tool["created_at"] <= finished
            ):
                owner_node = f"node_subtask_{subtask['id']}"
        add_edge(
            owner_node,
            fact_node,
            "yields",
            {
                "tool_id": tool["tool_id"],
                "status": tool["status"],
                "finding_count": tool["finding_count"],
            },
        )
        add_anchor(fact_node, target_asset_id, "observes")

    for finding in findings:
        finding_node = f"node_finding_{finding['id']}"
        add_node(
            finding_node,
            "finding",
            f"{finding['severity']} · {finding['title']}",
            finding["id"],
        )
        add_edge(task_node, finding_node, "reports", {"source": finding["source"]})
        finding_kind, finding_key, finding_label = asset_descriptor(finding["asset"])
        finding_asset_id = add_asset(
            finding_kind,
            finding_key,
            finding_label,
            {"last_finding_id": finding["id"]},
        )
        add_anchor(finding_node, finding_asset_id, "affects")
        if finding_kind == "web_asset":
            add_host_edge(finding_asset_id, finding_key)
        endpoint = finding["endpoint"].strip()
        if endpoint and endpoint not in {finding["asset"], finding_key, finding_label}:
            endpoint_kind = (
                "source_file" if task.get("mode") == "source" else "endpoint"
            )
            endpoint_id = add_asset(
                endpoint_kind,
                f"{finding_key}|{endpoint}",
                endpoint,
                {"parent_asset": finding_label},
            )
            add_asset_edge(
                finding_asset_id,
                endpoint_id,
                "contains_file" if endpoint_kind == "source_file" else "exposes",
                {"task_id": task_id, "finding_id": finding["id"]},
            )
            add_anchor(finding_node, endpoint_id, "located_at")

    for index, source_finding in enumerate(findings):
        source_node = f"node_finding_{source_finding['id']}"
        for target_finding in findings[index + 1 :]:
            target_node = f"node_finding_{target_finding['id']}"
            same_asset = source_finding["asset"] == target_finding["asset"]
            if same_asset and source_finding["endpoint"] == target_finding["endpoint"]:
                add_edge(
                    source_node,
                    target_node,
                    "same_endpoint",
                    {
                        "asset": source_finding["asset"],
                        "endpoint": source_finding["endpoint"],
                    },
                )
            if not same_asset:
                continue

    high_risk_findings = [
        finding
        for finding in findings
        if finding["severity"] in {"CRITICAL", "HIGH"}
        and finding["status"] in {"CONFIRMED", "NEEDS_REVIEW"}
    ]
    credential_findings = [
        finding
        for finding in high_risk_findings
        if finding["cwe"] in {"CWE-798", "CWE-522", "CWE-319"}
        or any(
            marker in finding["category"].lower()
            for marker in ("secret", "credential", "hardcoded")
        )
        or any(
            marker in finding["title"].lower()
            for marker in ("私钥", "硬编码", "凭据", "密钥", "credential", "secret")
        )
    ]
    consumer_findings = [
        finding
        for finding in high_risk_findings
        if finding["cwe"] in {"CWE-78", "CWE-89", "CWE-94", "CWE-95", "CWE-285", "CWE-269", "CWE-502", "CWE-862", "CWE-918"}
        or any(
            marker in finding["category"].lower()
            for marker in ("injection", "access-control", "authz", "ssrf", "rce")
        )
    ]
    chain_review_count = 0
    for secret_finding in credential_findings:
        if chain_review_count >= 6:
            break
        for consumer_finding in consumer_findings:
            if chain_review_count >= 6:
                break
            if secret_finding["id"] == consumer_finding["id"]:
                continue
            if secret_finding["asset"] != consumer_finding["asset"]:
                continue
            if (
                secret_finding["status"] != "CONFIRMED"
                and consumer_finding["status"] != "CONFIRMED"
            ):
                continue
            secret_node = f"node_finding_{secret_finding['id']}"
            consumer_node = f"node_finding_{consumer_finding['id']}"
            question = (
                f"“{secret_finding['title']}”暴露的凭据或密钥，"
                f"是否可能被“{consumer_finding['title']}”对应入口读取、使用或复用？"
            )
            add_edge(
                secret_node,
                consumer_node,
                "credential_context_for",
                {
                    "relation_label": "凭据暴露可能放大后续漏洞",
                    "basis": "same_asset_high_risk_pair",
                    "confidence": (
                        "medium"
                        if secret_finding["status"] == "CONFIRMED"
                        and consumer_finding["status"] == "CONFIRMED"
                        else "low"
                    ),
                    "requires_manual_chain_review": True,
                    "question": question,
                    "reason": (
                        "两条发现属于同一资产，且分别涉及凭据暴露和高风险利用入口。"
                        "当前仅证明它们值得一起复核，尚未证明凭据可读、可复用或能放大后续漏洞影响。"
                    ),
                    "verification_steps": [
                        f"确认源发现位置“{secret_finding['endpoint']}”实际存在且攻击者可达。",
                        f"追踪目标入口“{consumer_finding['endpoint']}”是否读取或复用该凭据。",
                        "核对凭据权限、身份和网络边界；不能证明利用关系时应拒绝。",
                    ],
                    "confirmation_effect": (
                        "确认后仅保留为候选攻击链关系并参与优先级排序，"
                        "不会把任一发现改为已确认漏洞，也不代表链路已经可执行。"
                    ),
                    "rejection_effect": "拒绝后该关系不再进入攻击链候选。",
                    "source_finding": {
                        "id": secret_finding["id"],
                        "title": secret_finding["title"],
                        "severity": secret_finding["severity"],
                        "status": secret_finding["status"],
                        "category": secret_finding["category"],
                        "cwe": secret_finding["cwe"],
                        "endpoint": secret_finding["endpoint"],
                    },
                    "target_finding": {
                        "id": consumer_finding["id"],
                        "title": consumer_finding["title"],
                        "severity": consumer_finding["severity"],
                        "status": consumer_finding["status"],
                        "category": consumer_finding["category"],
                        "cwe": consumer_finding["cwe"],
                        "endpoint": consumer_finding["endpoint"],
                    },
                },
            )
            chain_review_count += 1

    # 图重建会整表重写本任务节点/边；已人工复核过的候选链关系必须沿用原结论，
    # 否则每次重跑侦察都会把 CONFIRMED / REJECTED 打回 NEEDS_REVIEW。
    prior_reviews = {
        (row["source_node"], row["target_node"], row["relation"]): row
        for row in fetch_all(
            """
            SELECT source_node, target_node, relation, status, reviewer, reviewed_at
            FROM attack_edges
            WHERE task_id = ?
              AND relation IN ('credential_context_for', 'context_for')
              AND status != 'NEEDS_REVIEW'
            """,
            (task_id,),
        )
    }
    for edge in edges:
        prior = prior_reviews.get(
            (edge["source_node"], edge["target_node"], edge["relation"])
        )
        if prior is None:
            continue
        edge["status"] = prior["status"]
        edge["reviewer"] = prior["reviewer"]
        edge["reviewed_at"] = prior["reviewed_at"]

    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "DELETE FROM exploration_anchors WHERE task_id = ?",
            (task_id,),
        )
        connection.execute("DELETE FROM attack_edges WHERE task_id = ?", (task_id,))
        connection.execute("DELETE FROM attack_nodes WHERE task_id = ?", (task_id,))
        for node in nodes.values():
            connection.execute(
                """
                INSERT INTO attack_nodes (id, task_id, kind, label, ref_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    node["id"],
                    node["task_id"],
                    node["kind"],
                    node["label"],
                    node["ref_id"],
                    node["created_at"],
                ),
            )
        for edge in edges:
            connection.execute(
                """
                INSERT INTO attack_edges
                  (id, task_id, source_node, target_node, relation, evidence, status,
                   reviewer, reviewed_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    edge["id"],
                    edge["task_id"],
                    edge["source_node"],
                    edge["target_node"],
                    edge["relation"],
                    json.dumps(edge["evidence"], ensure_ascii=False),
                    edge["status"],
                    edge["reviewer"],
                    edge["reviewed_at"],
                    edge["created_at"],
                ),
            )
        for asset in asset_specs.values():
            connection.execute(
                """
                INSERT INTO asset_nodes
                  (id, project_id, organization_id, kind, natural_key, label,
                   attributes, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(organization_id, kind, natural_key) DO UPDATE SET
                  label = excluded.label,
                  last_seen_at = excluded.last_seen_at,
                  attributes = CASE
                    WHEN excluded.attributes != '{}' THEN excluded.attributes
                    ELSE asset_nodes.attributes
                  END
                """,
                (
                    asset["id"],
                    asset["project_id"],
                    asset["organization_id"],
                    asset["kind"],
                    asset["natural_key"],
                    asset["label"],
                    json.dumps(asset["attributes"], ensure_ascii=False),
                    asset["first_seen_at"],
                    asset["last_seen_at"],
                ),
            )
        for asset in asset_specs.values():
            source = str(
                (asset.get("attributes") or {}).get("source")
                or "task_graph"
            )
            observation_id = _stable_graph_id(
                "aobs",
                asset["organization_id"],
                asset["id"],
                task_id,
                source,
            )
            connection.execute(
                """
                INSERT INTO asset_observations
                  (id, organization_id, asset_id, task_id, source,
                   attributes_json, observed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_id, task_id, source) DO UPDATE SET
                  attributes_json = excluded.attributes_json,
                  observed_at = excluded.observed_at
                """,
                (
                    observation_id,
                    asset["organization_id"],
                    asset["id"],
                    task_id,
                    source,
                    json.dumps(
                        asset.get("attributes") or {},
                        ensure_ascii=False,
                    ),
                    timestamp,
                ),
            )
        for asset_edge in asset_edge_specs.values():
            connection.execute(
                """
                INSERT OR IGNORE INTO asset_edges
                  (id, organization_id, source_asset_id, target_asset_id,
                   relation, evidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset_edge["id"],
                    asset_edge["organization_id"],
                    asset_edge["source_asset_id"],
                    asset_edge["target_asset_id"],
                    asset_edge["relation"],
                    json.dumps(asset_edge["evidence"], ensure_ascii=False),
                    asset_edge["created_at"],
                ),
            )
        for anchor in anchor_specs.values():
            connection.execute(
                """
                INSERT OR IGNORE INTO exploration_anchors
                  (id, task_id, node_id, asset_id, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    anchor["id"],
                    anchor["task_id"],
                    anchor["node_id"],
                    anchor["asset_id"],
                    anchor["role"],
                    anchor["created_at"],
                ),
            )
    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "assets": list(asset_specs.values()),
        "asset_edges": list(asset_edge_specs.values()),
        "anchors": list(anchor_specs.values()),
    }


def merge_finding_evidence(
    finding_id: str, extra_evidence: dict[str, Any]
) -> dict[str, Any] | None:
    existing = get_finding(finding_id)
    if not existing:
        return None
    merged = {**existing["evidence"], **extra_evidence}
    execute(
        "UPDATE findings SET evidence = ?, updated_at = ? WHERE id = ?",
        (json.dumps(merged, ensure_ascii=False), now_iso(), finding_id),
    )
    return get_finding(finding_id)


def overview(organization_id: str | None = None) -> dict[str, Any]:
    scope_clause = "WHERE organization_id = ?" if organization_id else ""
    scope_params = (organization_id,) if organization_id else ()
    tasks = fetch_all(
        f"SELECT status FROM tasks {scope_clause}",
        scope_params,
    )
    findings = fetch_all(
        f"""
        SELECT severity, status, asset FROM (
          SELECT severity, status, asset,
            ROW_NUMBER() OVER (
              PARTITION BY fingerprint
              ORDER BY updated_at DESC, created_at DESC, id DESC
            ) AS dedupe_rank
          FROM findings
          {scope_clause}
        )
        WHERE dedupe_rank = 1
        """,
        scope_params,
    )
    severity_counts = {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    status_counts = {
        name: 0 for name in ("CONFIRMED", "NEEDS_REVIEW", "FALSE_POSITIVE", "FIXED")
    }
    for finding in findings:
        severity = finding["severity"]
        status = finding["status"]
        if severity in severity_counts:
            severity_counts[severity] += 1
        if status in status_counts:
            status_counts[status] += 1
    task_status_counts = {
        name: 0
        for name in (
            "RUNNING",
            "QUEUED",
            "AWAITING_APPROVAL",
            "AWAITING_INPUT",
            "COMPLETED",
            "FAILED",
            "CANCELLED",
        )
    }
    for task in tasks:
        status = task["status"]
        if status in task_status_counts:
            task_status_counts[status] += 1
    return {
        "tasks_total": len(tasks),
        "tasks_running": sum(1 for task in tasks if task["status"] == "RUNNING"),
        "task_status_counts": task_status_counts,
        "findings_total": len(findings),
        "assets_total": len({finding["asset"] for finding in findings}),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
    }


def tool_inventory() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        *role_inventory(),
        {
            "id": "http-probe",
            "name": "HTTP Evidence Probe",
            "kind": "tool",
            "description": "受控同源 HTTP 检查，按方法分级并通过统一工具门禁",
            "status": "available",
            "detail": "并发上限 4 · 单请求超时 8 秒 · 不跟随跨域重定向",
        },
        {
            "id": "native-source-analysis",
            "name": TOOL_DESCRIPTORS["native-source-analysis"].name,
            "kind": "tool",
            "description": TOOL_DESCRIPTORS["native-source-analysis"].description,
            "status": "available",
            "detail": "路由 / source / sink / guard · 不执行源码",
        },
        {
            "id": "native-source",
            "name": TOOL_DESCRIPTORS["native-source"].name,
            "kind": "tool",
            "description": TOOL_DESCRIPTORS["native-source"].description,
            "status": "available",
            "detail": "只读快照 · 不执行源码 · 不访问网络",
        },
    ]
    for tool_id in (
        "semgrep",
        "nuclei",
        "nmap",
        "codeql",
        "zap",
        "strix",
        "shannon",
        "pentagi",
    ):
        descriptor = TOOL_DESCRIPTORS[tool_id]
        runtime = descriptor.runtime_status()
        entry: dict[str, Any] = {
            "id": tool_id,
            "name": descriptor.name,
            "kind": "external",
            "description": descriptor.description,
            "status": runtime.status,
            "detail": runtime.detail,
        }
        if runtime.binary_path:
            entry["binary_path"] = runtime.binary_path
            entry["binary_source"] = runtime.binary_source
        tools.append(entry)
    return tools


def update_asset_risk(
    organization_id: str,
    target: str,
    risk: dict[str, Any],
) -> int:
    normalized = str(target or "").strip().rstrip("/")
    if not organization_id or not normalized:
        return 0
    with transaction() as connection:
        cursor = connection.execute(
            """
            UPDATE asset_nodes
            SET asset_risk = ?, last_seen_at = ?
            WHERE organization_id = ?
              AND (
                natural_key = ?
                OR natural_key LIKE ?
                OR label = ?
              )
            """,
            (
                json.dumps(risk, ensure_ascii=False),
                now_iso(),
                organization_id,
                normalized,
                normalized + "/%",
                normalized,
            ),
        )
        return max(0, cursor.rowcount)


def create_agent_session(
    task_id: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    name: str = "",
    role: str = "",
) -> str:
    timestamp = now_iso()
    with transaction() as connection:
        cursor = connection.execute(
            "INSERT INTO agent_sessions "
            "(task_id, session_id, headers_json, cookies_json, name, role, source, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'runtime', ?, ?)",
            (
                task_id,
                new_id("pending"),
                json.dumps(dict(headers or {}), ensure_ascii=False),
                json.dumps(dict(cookies or {}), ensure_ascii=False),
                name,
                role,
                timestamp,
                timestamp,
            ),
        )
        row_id = int(cursor.lastrowid or 0)
        session_id = f"s{row_id}"
        connection.execute(
            "UPDATE agent_sessions SET session_id = ? WHERE id = ?",
            (session_id, row_id),
        )
    return session_id


def merge_agent_session_cookies(
    task_id: str, session_id: str, cookies: dict[str, str]
) -> dict[str, str] | None:
    with transaction() as connection:
        row = connection.execute(
            "SELECT cookies_json FROM agent_sessions "
            "WHERE task_id = ? AND session_id = ?",
            (task_id, session_id),
        ).fetchone()
        if row is None:
            return None
        merged = {**json.loads(row["cookies_json"] or "{}"), **cookies}
        connection.execute(
            "UPDATE agent_sessions SET cookies_json = ?, updated_at = ? "
            "WHERE task_id = ? AND session_id = ?",
            (json.dumps(merged, ensure_ascii=False), now_iso(), task_id, session_id),
        )
    return merged


def get_agent_session(task_id: str, session_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT headers_json, cookies_json, name, role FROM agent_sessions "
        "WHERE task_id = ? AND session_id = ?",
        (task_id, session_id),
    )
    if row is None:
        return None
    return {
        "headers": json.loads(row["headers_json"] or "{}"),
        "cookies": json.loads(row["cookies_json"] or "{}"),
        "name": row["name"] or "",
        "role": row["role"] or "",
    }


def list_agent_sessions(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT session_id, headers_json, cookies_json, name, role, updated_at "
        "FROM agent_sessions WHERE task_id = ? ORDER BY id ASC",
        (task_id,),
    )
    return [
        {
            "session_id": row["session_id"],
            "headers": json.loads(row["headers_json"] or "{}"),
            "cookies": json.loads(row["cookies_json"] or "{}"),
            "name": row["name"] or "",
            "role": row["role"] or "",
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


def put_agent_evidence(
    task_id: str, kind: str, cache_key: str, payload: dict[str, Any]
) -> None:
    execute(
        "INSERT INTO agent_evidence_cache "
        "(task_id, kind, cache_key, payload_json, updated_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(task_id, kind, cache_key) DO UPDATE SET "
        "payload_json = excluded.payload_json, updated_at = excluded.updated_at",
        (
            task_id,
            kind,
            cache_key,
            json.dumps(payload, ensure_ascii=False),
            now_iso(),
        ),
    )


def get_agent_evidence(
    task_id: str, kind: str, cache_key: str
) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT payload_json FROM agent_evidence_cache "
        "WHERE task_id = ? AND kind = ? AND cache_key = ?",
        (task_id, kind, cache_key),
    )
    if row is None:
        return None
    return json.loads(row["payload_json"] or "{}")


def list_guard_rules(*, enabled_only: bool = True) -> list[dict[str, Any]]:
    query = (
        "SELECT id, kind, pattern, rule, reason, hint, lab_only, enabled "
        "FROM guard_rules"
    )
    if enabled_only:
        query += " WHERE enabled = 1"
    query += " ORDER BY id"
    return [dict(row) for row in fetch_all(query)]
