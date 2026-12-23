from dataclasses import replace
from pathlib import Path

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.scheduler import run_due_schedules, schedule_time


class FakeOrchestrator:
    def __init__(self) -> None:
        self.started: list[str] = []

    def start(self, task_id: str) -> None:
        self.started.append(task_id)


async def test_due_schedule_creates_task_and_advances_next_run(
    tmp_path: Path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    schedule = store_module.create_schedule(
        project_id="proj_default",
        organization_id=organization["id"],
        name="定时 Web",
        mode="web",
        prompt="审计 http://127.0.0.1:8000/lab/demo",
        target="http://127.0.0.1:8000/lab/demo",
        source_id=None,
        task_config={},
        interval_minutes=60,
        next_run_at=schedule_time(0, immediate=True),
    )
    orchestrator = FakeOrchestrator()

    started = await run_due_schedules(orchestrator)

    assert started == 1
    assert len(orchestrator.started) == 1
    updated = store_module.get_schedule(schedule["id"])
    assert updated is not None
    assert updated["last_task_id"] == orchestrator.started[0]
    task = store_module.get_task(orchestrator.started[0])
    assert task is not None
    assert task["schedule_id"] == schedule["id"]
    assert updated["next_run_at"] != schedule["next_run_at"]
