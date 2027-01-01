"""Task-detail projections for the workspace tabs."""

from __future__ import annotations

from typing import Any

from .db import decode_json_fields, fetch_all
from .store import get_task


def task_retests(task_id: str) -> dict[str, Any]:
    """Return retest child tasks for a task, newest first."""
    if not get_task(task_id):
        return {"items": []}
    rows = fetch_all(
        "SELECT * FROM tasks WHERE parent_task_id = ? ORDER BY created_at DESC",
        (task_id,),
    )
    decoded = [
        decode_json_fields(row, ("plan", "scope_snapshot", "coverage", "task_config"))
        for row in rows
    ]
    items = [
        task
        for task in decoded
        if (task.get("task_config") or {}).get("relation") == "retest"
    ]
    items.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
    return {"items": items}
