from __future__ import annotations

import hashlib
from typing import Any, Iterable

from ..store import (
    create_runtime_intent,
    list_runtime_intents,
    update_runtime_intent,
)


def _normalize_path(value: str) -> str:
    path = str(value or "").strip()
    if not path:
        return ""
    return path if path.startswith("/") else f"/{path}"


def seed_surface_intents(
    task_id: str,
    endpoints: Iterable[str],
    *,
    agent: str,
    source: str,
) -> list[dict[str, Any]]:
    """把 Agent Loop / Codex 看到的入口写成统一 runtime intent。

    与 Native Planner 使用同一张 runtime_intents 表、同一份探索图，
    因而三种引擎的结果可以互相看见、去重和恢复。
    """
    created: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in endpoints:
        path = _normalize_path(raw)
        if not path or path in seen:
            continue
        seen.add(path)
        digest = hashlib.sha256(
            f"{task_id}|{agent}|{path}".encode()
        ).hexdigest()[:24]
        created.append(
            create_runtime_intent(
                task_id,
                agent=agent,
                objective=f"探测入口 {path}",
                paths=[path],
                source=source,
                priority=50,
                idempotency_key=f"{source}:{digest}",
                metadata={
                    "parent_ids": [f"goal:{task_id}"],
                    "requests": [
                        {
                            "method": "GET",
                            "path": path,
                            "purpose": f"{source} 入口探测",
                        }
                    ],
                },
            )
        )
    return created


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
