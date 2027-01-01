from __future__ import annotations

import json
from typing import Any

from .db import (
    decode_json_fields,
    execute,
    fetch_all,
    fetch_one,
    new_id,
    now_iso,
    transaction,
)


def create_operator_question(
    task_id: str,
    question: str,
    options: list[str] | None = None,
) -> dict[str, Any]:
    """主控 Agent 主动向操作员提问，任务转入等待回答。"""

    question_id = new_id("question")
    execute(
        """
        INSERT INTO operator_questions
          (id, task_id, question, options_json, status, created_at)
        VALUES (?, ?, ?, ?, 'PENDING', ?)
        """,
        (
            question_id,
            task_id,
            question.strip()[:2000],
            json.dumps(options or [], ensure_ascii=False),
            now_iso(),
        ),
    )
    row = fetch_one(
        "SELECT * FROM operator_questions WHERE id = ?",
        (question_id,),
    )
    if row is None:
        raise RuntimeError("操作员提问创建后无法读取")
    return _decode_question(row)


def _decode_question(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    try:
        decoded["options"] = json.loads(decoded.pop("options_json") or "[]")
    except json.JSONDecodeError:
        decoded["options"] = []
    return decoded


def get_operator_question(question_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM operator_questions WHERE id = ?",
        (question_id,),
    )
    return _decode_question(row) if row else None


def list_operator_questions(
    task_id: str,
    *,
    status: str | None = None,
) -> list[dict[str, Any]]:
    clause = "AND status = ?" if status else ""
    params: tuple[Any, ...] = (
        (task_id, status.upper()) if status else (task_id,)
    )
    rows = fetch_all(
        f"""
        SELECT * FROM operator_questions
        WHERE task_id = ? {clause}
        ORDER BY created_at ASC, id ASC
        """,
        params,
    )
    return [_decode_question(row) for row in rows]


def answer_operator_question(
    question_id: str,
    *,
    answer: str,
    answered_by: str,
) -> dict[str, Any] | None:
    if not get_operator_question(question_id):
        return None
    with transaction() as connection:
        cursor = connection.execute(
            """
            UPDATE operator_questions
            SET status = 'ANSWERED', answer = ?, answered_by = ?, answered_at = ?
            WHERE id = ? AND status = 'PENDING'
            """,
            (answer.strip()[:2000], answered_by.strip()[:120], now_iso(), question_id),
        )
        if cursor.rowcount == 0:
            return None
    return get_operator_question(question_id)


def close_pending_operator_questions(task_id: str, *, reason: str = "") -> None:
    execute(
        """
        UPDATE operator_questions
        SET status = 'CANCELLED', answer = ?, answered_at = ?
        WHERE task_id = ? AND status = 'PENDING'
        """,
        (reason[:500], now_iso(), task_id),
    )


def add_task_steering(
    task_id: str,
    message: str,
    mode: str = "immediate",
) -> dict[str, Any]:
    normalized_mode = mode if mode in {"immediate", "queue"} else "immediate"
    message_id = new_id("steer")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO task_steering_messages
          (id, task_id, message, mode, status, created_at)
        VALUES (?, ?, ?, ?, 'pending', ?)
        """,
        (message_id, task_id, message.strip()[:2000], normalized_mode, timestamp),
    )
    row = fetch_one(
        "SELECT * FROM task_steering_messages WHERE id = ?",
        (message_id,),
    )
    if row is None:
        raise RuntimeError("任务纠偏提示创建后无法读取")
    from .store import upsert_exploration_node

    upsert_exploration_node(
        task_id,
        node_id=f"hint:{message_id}",
        kind="hint",
        title=str(message)[:500],
        payload={"steering_id": message_id, "source": "human"},
        status="active",
    )
    return row


def list_task_steering(
    task_id: str,
    *,
    status: str | None = None,
) -> list[dict[str, Any]]:
    clause = "AND status = ?" if status else ""
    params: tuple[Any, ...] = (
        (task_id, status.lower())
        if status
        else (task_id,)
    )
    return fetch_all(
        f"""
        SELECT * FROM task_steering_messages
        WHERE task_id = ? {clause}
        ORDER BY created_at ASC, id ASC
        """,
        params,
    )


def apply_task_steering(message_ids: list[str]) -> None:
    if not message_ids:
        return
    timestamp = now_iso()
    with transaction() as connection:
        for message_id in message_ids:
            connection.execute(
                """
                UPDATE task_steering_messages
                SET status = 'applied', applied_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (timestamp, message_id),
            )


def close_pending_task_steering(task_id: str) -> None:
    execute(
        """
        UPDATE task_steering_messages
        SET status = 'unapplied'
        WHERE task_id = ? AND status = 'pending'
        """,
        (task_id,),
    )


def add_worker_control(
    task_id: str,
    worker_id: str,
    *,
    kind: str,
    message: str = "",
) -> dict[str, Any]:
    normalized_kind = kind.strip().lower()
    if normalized_kind not in {"steer", "stop"}:
        raise ValueError(f"不支持的 Worker 控制类型：{kind}")
    if normalized_kind == "stop":
        existing = fetch_one(
            """
            SELECT * FROM task_worker_controls
            WHERE task_id = ? AND worker_id = ? AND kind = 'stop'
              AND status = 'pending'
            ORDER BY created_at DESC LIMIT 1
            """,
            (task_id, worker_id),
        )
        if existing:
            return existing
    control_id = new_id("wctl")
    execute(
        """
        INSERT INTO task_worker_controls
          (id, task_id, worker_id, kind, message, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'pending', ?)
        """,
        (
            control_id,
            task_id,
            worker_id,
            normalized_kind,
            message.strip()[:2000],
            now_iso(),
        ),
    )
    row = fetch_one(
        "SELECT * FROM task_worker_controls WHERE id = ?",
        (control_id,),
    )
    if row is None:
        raise RuntimeError("Worker 控制命令创建后无法读取")
    return row


def list_worker_controls(
    *,
    task_id: str | None = None,
    worker_id: str | None = None,
    status: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    clauses = ["1 = 1"]
    params: list[Any] = []
    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id)
    if worker_id:
        clauses.append("worker_id = ?")
        params.append(worker_id)
    if status:
        clauses.append("status = ?")
        params.append(status.lower())
    params.append(limit)
    return fetch_all(
        f"""
        SELECT * FROM task_worker_controls
        WHERE {' AND '.join(clauses)}
        ORDER BY created_at ASC, id ASC
        LIMIT ?
        """,
        tuple(params),
    )


def process_worker_controls(
    control_ids: list[str],
    *,
    status: str,
) -> None:
    if not control_ids:
        return
    with transaction() as connection:
        for control_id in control_ids:
            connection.execute(
                """
                UPDATE task_worker_controls
                SET status = ?, processed_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (status.lower(), now_iso(), control_id),
            )


def mark_worker_settling(
    task_id: str,
    worker_id: str,
    *,
    reason: str = "",
) -> dict[str, Any]:
    """把 Worker 在 task_worker_controls 中的状态置为 settling。"""
    timestamp = now_iso()
    run_row = fetch_one(
        "SELECT id FROM agent_runs WHERE id = ? AND task_id = ?",
        (worker_id, task_id),
    )
    if run_row is None:
        return {
            "id": "",
            "task_id": task_id,
            "worker_id": worker_id,
            "kind": "stop",
            "status": "settling",
            "message": reason[:2000],
        }
    existing = fetch_one(
        """
        SELECT * FROM task_worker_controls
        WHERE task_id = ? AND worker_id = ? AND status = 'settling'
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (task_id, worker_id),
    )
    if existing:
        execute(
            "UPDATE task_worker_controls SET message = ? WHERE id = ?",
            (reason[:2000] or existing["message"], existing["id"]),
        )
        return fetch_one(
            "SELECT * FROM task_worker_controls WHERE id = ?",
            (existing["id"],),
        ) or existing

    pending = fetch_one(
        """
        SELECT * FROM task_worker_controls
        WHERE task_id = ? AND worker_id = ? AND status = 'pending'
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (task_id, worker_id),
    )
    if pending:
        execute(
            """
            UPDATE task_worker_controls
            SET status = 'settling', message = ?, processed_at = ?
            WHERE id = ?
            """,
            (reason[:2000] or pending["message"], timestamp, pending["id"]),
        )
        return fetch_one(
            "SELECT * FROM task_worker_controls WHERE id = ?",
            (pending["id"],),
        ) or {**pending, "status": "settling"}

    control_id = new_id("wctl")
    execute(
        """
        INSERT INTO task_worker_controls
          (id, task_id, worker_id, kind, message, status, created_at, processed_at)
        VALUES (?, ?, ?, 'stop', ?, 'settling', ?, ?)
        """,
        (control_id, task_id, worker_id, reason[:2000], timestamp, timestamp),
    )
    row = fetch_one(
        "SELECT * FROM task_worker_controls WHERE id = ?",
        (control_id,),
    )
    if row is None:
        raise RuntimeError("写入 Worker settling 状态失败")
    return row


def get_worker_settling(
    task_id: str,
    worker_id: str,
) -> dict[str, Any] | None:
    if not task_id or not worker_id:
        return None
    return fetch_one(
        """
        SELECT * FROM task_worker_controls
        WHERE task_id = ? AND worker_id = ? AND status = 'settling'
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (task_id, worker_id),
    )


def finish_worker_settling(worker_id: str, *, status: str = "executed") -> None:
    if not worker_id:
        return
    execute(
        """
        UPDATE task_worker_controls
        SET status = ?, processed_at = ?
        WHERE worker_id = ? AND status = 'settling'
        """,
        (status.lower(), now_iso(), worker_id),
    )


def merge_intent_metadata(intent_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    """原子合并 runtime_intents.metadata_json，避免并发覆盖 requests_used。"""
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT metadata_json FROM runtime_intents WHERE id = ?",
            (intent_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"runtime intent 不存在：{intent_id}")
        metadata = json.loads(row["metadata_json"] or "{}")
        metadata.update(patch)
        connection.execute(
            "UPDATE runtime_intents SET metadata_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(metadata, ensure_ascii=False), now_iso(), intent_id),
        )
        return metadata


def reserve_intent_tool_call(intent_id: str, max_turns: int = 25) -> tuple[bool, int, int]:
    """原子预占一次工具动作配额，返回 (是否放行, 已用, 上限)。"""
    cap = max(1, int(max_turns or 25))
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT metadata_json FROM runtime_intents WHERE id = ?",
            (intent_id,),
        ).fetchone()
        if row is None:
            return False, 0, cap
        metadata = json.loads(row["metadata_json"] or "{}")
        used = max(0, int(metadata.get("tool_calls_used") or 0))
        if used >= cap:
            return False, used, cap
        used += 1
        metadata["tool_calls_used"] = used
        connection.execute(
            "UPDATE runtime_intents SET metadata_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(metadata, ensure_ascii=False), now_iso(), intent_id),
        )
        return True, used, cap


def reserve_intent_requests(
    intent_id: str,
    count: int = 1,
) -> tuple[bool, int, int]:
    """原子预占 Intent 的 HTTP 请求预算，返回 (是否放行, 已用, 上限)。"""
    if count < 0:
        return False, 0, 0
    with transaction() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT metadata_json FROM runtime_intents WHERE id = ?",
            (intent_id,),
        ).fetchone()
        if row is None:
            return False, 0, 0
        metadata = json.loads(row["metadata_json"] or "{}")
        max_requests = max(1, min(int(metadata.get("max_requests") or 80), 80))
        used = max(0, int(metadata.get("requests_used") or 0))
        if (count == 0 and used >= max_requests) or (count > 0 and used + count > max_requests):
            return False, used, max_requests
        used += count
        metadata["requests_used"] = used
        connection.execute(
            "UPDATE runtime_intents SET metadata_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(metadata, ensure_ascii=False), now_iso(), intent_id),
        )
        return True, used, max_requests


def add_payload_repeat_guard(
    task_id: str,
    worker_id: str,
    repeat_key: str,
    response_sig: str,
) -> int:
    """记录一次响应并返回该 payload 当前连续相同响应的次数（原子）。"""
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO payload_repeat_guard
              (task_id, worker_id, repeat_key, response_sig, consecutive_count, updated_at)
            VALUES (?, ?, ?, ?, 1, ?)
            ON CONFLICT(task_id, worker_id, repeat_key) DO UPDATE SET
              response_sig = excluded.response_sig,
              consecutive_count = CASE
                WHEN payload_repeat_guard.response_sig = excluded.response_sig
                THEN payload_repeat_guard.consecutive_count + 1
                ELSE 1
              END,
              updated_at = excluded.updated_at
            """,
            (task_id, worker_id, repeat_key, response_sig, timestamp),
        )
        row = connection.execute(
            """
            SELECT consecutive_count FROM payload_repeat_guard
            WHERE task_id = ? AND worker_id = ? AND repeat_key = ?
            """,
            (task_id, worker_id, repeat_key),
        ).fetchone()
        return int(row["consecutive_count"]) if row else 1


def payload_repeat_count(
    task_id: str,
    worker_id: str,
    repeat_key: str,
) -> int:
    row = fetch_one(
        """
        SELECT consecutive_count FROM payload_repeat_guard
        WHERE task_id = ? AND worker_id = ? AND repeat_key = ?
        """,
        (task_id, worker_id, repeat_key),
    )
    return int(row["consecutive_count"]) if row else 0


def save_task_checkpoint(
    task_id: str,
    *,
    stage: str,
    state: dict[str, Any],
) -> str:
    checkpoint_id = new_id("chk")
    execute(
        """
        INSERT INTO task_checkpoints (id, task_id, stage, state, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            checkpoint_id,
            task_id,
            stage,
            json.dumps(state, ensure_ascii=False),
            now_iso(),
        ),
    )
    from .store import upsert_exploration_node

    upsert_exploration_node(
        task_id,
        node_id=f"checkpoint:{checkpoint_id}",
        kind="checkpoint",
        title=stage,
        payload={"checkpoint_id": checkpoint_id, "stage": stage, "state": state},
        status="completed",
    )
    return checkpoint_id


def list_task_checkpoints(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM task_checkpoints WHERE task_id = ? "
        "ORDER BY created_at ASC",
        (task_id,),
    )
    return [decode_json_fields(row, ("state",)) for row in rows]


def add_blackboard_entry(
    task_id: str,
    *,
    kind: str,
    key: str,
    value: dict[str, Any],
    source: str,
) -> str:
    entry_id = new_id("bb")
    execute(
        """
        INSERT INTO blackboard_entries
          (id, task_id, kind, key, value, source, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            task_id,
            kind,
            key,
            json.dumps(value, ensure_ascii=False),
            source,
            now_iso(),
        ),
    )
    from .store import upsert_exploration_node

    upsert_exploration_node(
        task_id,
        node_id=f"fact:{entry_id}",
        kind="fact",
        title=key,
        payload={
            "blackboard_id": entry_id,
            "kind": kind,
            "key": key,
            "value": value,
            "source": source,
        },
        status="confirmed",
    )
    return entry_id


def add_task_qa_message(task_id: str, role: str, content: str) -> dict[str, Any]:
    qa_id = new_id("qa")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO task_qa_messages (id, task_id, role, content, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (qa_id, task_id, role, str(content).strip()[:8000], timestamp),
    )
    row = fetch_one("SELECT * FROM task_qa_messages WHERE id = ?", (qa_id,))
    if row is None:
        raise RuntimeError("问答消息写入后无法读取")
    return row


def list_task_qa_messages(task_id: str, limit: int = 100) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT * FROM task_qa_messages
        WHERE task_id = ?
        ORDER BY created_at ASC, rowid ASC
        LIMIT ?
        """,
        (task_id, limit),
    )
