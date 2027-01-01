from __future__ import annotations

import hashlib
from typing import Any, Iterable

from ..store import (
    add_exploration_edge,
    list_runtime_intents,
    update_runtime_intent,
    upsert_exploration_node,
)


def _normalize_path(value: str) -> str:
    path = str(value or "").strip()
    if not path:
        return ""
    return path if path.startswith("/") else f"/{path}"


def record_surface_anchors(
    task_id: str,
    endpoints: Iterable[str],
    *,
    agent: str,
    source: str,
) -> list[str]:
    """把 Agent Loop / Codex 侦察到的入口写成探索图锚点，而不是可执行 Intent。

    入口本身只是“可探测面”，不是可验证假设；派发成 Intent 最终只会被
    finalize_surface_intents 批量标成 SKIPPED，把 intent 账本和预算都稀释掉。
    真正的测试目标由 Planner 基于这些锚点给出 (path, cwe) 假设。
    """
    goal_id = f"goal:{task_id}"
    upsert_exploration_node(
        task_id,
        node_id=goal_id,
        kind="goal",
        title=f"任务目标 {task_id}",
        payload={"task_id": task_id},
        status="open",
    )
    anchors: list[str] = []
    for raw in endpoints:
        path = _normalize_path(raw)
        if not path or path in anchors:
            continue
        node_id = "fact:" + hashlib.sha256(f"{task_id}|{path}".encode()).hexdigest()[:20]
        upsert_exploration_node(
            task_id,
            node_id=node_id,
            kind="fact",
            title=path[:500],
            payload={
                "endpoint": path,
                "source": source,
                "agent": agent,
                "role": "surface_anchor",
            },
            status="confirmed",
        )
        add_exploration_edge(
            task_id,
            source_id=goal_id,
            target_id=node_id,
            relation="observed",
            evidence={"endpoint": path, "source": source, "agent": agent},
        )
        anchors.append(path)
    return anchors


def mark_path_intent(
    task_id: str,
    *,
    path: str,
    status: str,
    result: dict[str, Any] | None = None,
) -> str:
    normalized = _normalize_path(path)
    if not normalized:
        return ""
    for intent in list_runtime_intents(task_id, limit=200):
        if str(intent.get("status") or "").upper() not in {"PENDING", "RUNNING"}:
            continue
        if normalized in {
            _normalize_path(item) for item in (intent.get("paths") or [])
        }:
            update_runtime_intent(intent["id"], status=status, result=result or {})
            return str(intent["id"])
    return ""


def finalize_surface_intents(
    task_id: str,
    *,
    seen_paths: Iterable[str],
    reason: str,
) -> int:
    """收尾：真正访问过的标 COMPLETED，未访问的标 SKIPPED，避免任务结束后挂着一堆 PENDING。"""
    seen = {_normalize_path(item) for item in seen_paths if _normalize_path(item)}
    closed = 0
    for intent in list_runtime_intents(task_id, limit=200):
        if str(intent.get("status") or "").upper() not in {"PENDING", "RUNNING"}:
            continue
        paths = {
            _normalize_path(item) for item in (intent.get("paths") or [])
        }
        status = "COMPLETED" if paths & seen else "SKIPPED"
        update_runtime_intent(
            intent["id"],
            status=status,
            result={"reason": reason},
        )
        closed += 1
    return closed
