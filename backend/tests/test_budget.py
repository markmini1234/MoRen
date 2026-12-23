from dataclasses import replace
from pathlib import Path

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.orchestrator import NativeOrchestrator


async def test_task_fails_before_network_when_http_budget_is_insufficient(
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
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="审计 http://127.0.0.1:8000/lab/demo",
        target="http://127.0.0.1:8000/lab/demo",
        scope_snapshot=organization["scopes"],
        task_config={
            "budget": {
                "max_http_requests": 1,
                "max_runtime_seconds": 60,
                "max_model_calls": 0,
            }
        },
    )

    await NativeOrchestrator()._run(task["id"])

    failed = store_module.get_task(task["id"])
    assert failed is not None
    assert failed["status"] == "FAILED"
    assert "HTTP 请求预算不足" in failed["error"]
    assert failed["coverage"]["budget"]["limits"]["max_http_requests"] == 1
    assert store_module.list_tool_executions(task["id"]) == []


async def test_queued_task_can_be_cancelled_without_marking_success(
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
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="取消任务测试",
        target="http://127.0.0.1:8000/lab/demo",
        scope_snapshot=organization["scopes"],
    )

    cancelled = await NativeOrchestrator().cancel(task["id"])

    assert cancelled is not None
    assert cancelled["status"] == "CANCELLED"
    assert "取消" in cancelled["error"]
