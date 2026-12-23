from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.orchestrator import NativeOrchestrator


def test_interrupted_task_auto_resumes_once_then_stops(
    tmp_path, monkeypatch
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
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="恢复测试",
        target="http://127.0.0.1:8000/lab/demo",
        scope_snapshot=organization["scopes"],
    )
    orchestrator = NativeOrchestrator()
    started: list[str] = []
    orchestrator.start = lambda task_id: started.append(task_id)  # type: ignore[method-assign]

    orchestrator.recover_interrupted_tasks()

    recovered = store_module.get_task(task["id"])
    assert recovered is not None
    assert recovered["status"] == "QUEUED"
    assert started == [task["id"]]
    checkpoints = store_module.list_task_checkpoints(task["id"])
    assert checkpoints[-1]["stage"] == "auto_resume"

    orchestrator.recover_interrupted_tasks()

    exhausted = store_module.get_task(task["id"])
    assert exhausted is not None
    assert exhausted["status"] == "FAILED"
    assert "自动恢复已经尝试一次" in exhausted["error"]
