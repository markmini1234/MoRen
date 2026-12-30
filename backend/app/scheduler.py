from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .connector_engine import ConnectorError, list_connectors, run_connector
from .db import audit
from .scope import extract_targets, validate_targets
from .store import (
    create_task_record,
    get_organization,
    get_source,
    get_task,
    list_due_schedules,
    update_schedule_run,
)


def schedule_time(interval_minutes: int, *, immediate: bool = False) -> str:
    base = datetime.now(UTC)
    if not immediate:
        base += timedelta(minutes=interval_minutes)
    return base.isoformat(timespec="seconds")


async def run_due_schedules(orchestrator: Any) -> int:
    now = datetime.now(UTC).isoformat(timespec="seconds")
    started = 0
    for schedule in list_due_schedules(now):
        next_run = schedule_time(int(schedule["interval_minutes"]))
        previous_task_id = schedule.get("last_task_id")
        if previous_task_id:
            previous = get_task(previous_task_id)
            if previous and previous["status"] in {
                "QUEUED",
                "RUNNING",
                "AWAITING_APPROVAL",
                "AWAITING_INPUT",
            }:
                update_schedule_run(
                    schedule["id"],
                    next_run_at=next_run,
                    last_task_id=previous_task_id,
                    last_error="上一轮任务尚未完成，本轮跳过。",
                )
                continue
        try:
            organization = get_organization(schedule["organization_id"])
            if not organization:
                raise ValueError("授权单位不存在")
            mode = schedule["mode"]
            if mode == "source":
                source = get_source(schedule.get("source_id") or "")
                if not source or not Path(source["snapshot_path"]).is_dir():
                    raise ValueError("源码快照不存在，请重新登记")
                target = schedule["target"]
            else:
                targets = validate_targets(
                    extract_targets(schedule["prompt"]) or [schedule["target"]],
                    organization["scopes"],
                )
                target = targets[0]
            task = create_task_record(
                project_id=schedule["project_id"],
                organization_id=organization["id"],
                prompt=schedule["prompt"],
                target=target,
                scope_snapshot=organization["scopes"],
                mode=mode,
                source_id=schedule.get("source_id"),
                task_config=schedule["task_config"],
                schedule_id=schedule["id"],
            )
        except ValueError as exc:
            update_schedule_run(
                schedule["id"],
                next_run_at=next_run,
                last_task_id=None,
                last_error=str(exc),
            )
            audit(
                schedule["project_id"],
                "自动化调度器",
                "schedule.trigger_failed",
                "schedule",
                schedule["id"],
                {"error": str(exc)},
            )
            continue

        orchestrator.start(task["id"])
        update_schedule_run(
            schedule["id"],
            next_run_at=next_run,
            last_task_id=task["id"],
            last_error="",
        )
        audit(
            schedule["project_id"],
            "自动化调度器",
            "schedule.triggered",
            "schedule",
            schedule["id"],
            {"task_id": task["id"], "mode": mode, "target": target},
        )
        started += 1
    return started


def _parse_iso_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


async def run_due_intel_connectors(
    interval_minutes: int | None = None,
) -> int:
    configured = (
        interval_minutes
        if interval_minutes is not None
        else int(
            os.environ.get("AIPENTEST_INTEL_SYNC_INTERVAL_MINUTES", "360")
            or 360
        )
    )
    interval = timedelta(minutes=max(1, configured))
    now = datetime.now(UTC)
    ran = 0
    for connector in list_connectors():
        if not connector.get("enabled"):
            continue
        last_run = _parse_iso_timestamp(connector.get("last_run_at"))
        if last_run is not None and now - last_run < interval:
            continue
        try:
            await run_connector(connector["id"])
            ran += 1
        except ConnectorError:
            continue
    return ran
