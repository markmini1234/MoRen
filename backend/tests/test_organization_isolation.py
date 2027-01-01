from dataclasses import replace

from fastapi.testclient import TestClient

from app import config as config_module
from app import db as db_module
from app import main as main_module
from app import security as security_module
from app import store as store_module
from app.db import now_iso
from app.main import app
from app.security import get_api_token
from app.store import (
    create_organization,
    create_schedule,
    create_task_record,
    fetch_one,
)


def _configure(tmp_path, monkeypatch) -> tuple[TestClient, dict[str, str]]:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
        frontend_dist=tmp_path / "no-frontend-dist",
    )
    for module in (
        config_module,
        db_module,
        store_module,
        main_module,
        security_module,
    ):
        monkeypatch.setattr(module, "config", test_config)
    db_module.initialize_database(test_config.db_path)
    headers = {"x-aipentest-token": get_api_token()}
    return TestClient(app, base_url="http://127.0.0.1:8000"), headers


def _seed_organizations_and_tasks() -> tuple[dict, dict, dict, dict]:
    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    first = create_organization(
        project["id"],
        "第一隔离单位",
        "AUTH-ISOLATION-1",
        ["https://first.example"],
    )
    second = create_organization(
        project["id"],
        "第二隔离单位",
        "AUTH-ISOLATION-2",
        ["https://second.example"],
    )
    first_task = create_task_record(
        project["id"],
        first["id"],
        "first organization task",
        "https://first.example/app",
        ["https://first.example"],
    )
    second_task = create_task_record(
        project["id"],
        second["id"],
        "second organization task",
        "https://second.example/app",
        ["https://second.example"],
    )
    return first, second, first_task, second_task


def test_bootstrap_scopes_tasks_and_overview_to_one_organization(
    tmp_path, monkeypatch
) -> None:
    client, headers = _configure(tmp_path, monkeypatch)
    first, _, first_task, second_task = _seed_organizations_and_tasks()

    response = client.get(
        f"/api/bootstrap?organization_id={first['id']}",
        headers=headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["organization_id"] == first["id"]
    assert [task["id"] for task in data["tasks"]] == [first_task["id"]]
    assert set(data["organization_overviews"]) == {first["id"]}
    assert all(task["organization_id"] == first["id"] for task in data["tasks"])
    assert second_task["id"] not in {task["id"] for task in data["tasks"]}


def test_default_bootstrap_uses_first_organization_instead_of_global_tasks(
    tmp_path, monkeypatch
) -> None:
    client, headers = _configure(tmp_path, monkeypatch)
    _, _, first_task, second_task = _seed_organizations_and_tasks()

    response = client.get("/api/bootstrap", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert data["organization_id"] == data["organizations"][0]["id"]
    assert all(
        task["organization_id"] == data["organization_id"] for task in data["tasks"]
    )
    returned_ids = {task["id"] for task in data["tasks"]}
    assert first_task["id"] not in returned_ids
    assert second_task["id"] not in returned_ids


def test_task_and_schedule_endpoints_require_and_isolate_organization(
    tmp_path, monkeypatch
) -> None:
    client, headers = _configure(tmp_path, monkeypatch)
    first, second, first_task, second_task = _seed_organizations_and_tasks()
    create_schedule(
        project_id=first_task["project_id"],
        organization_id=first["id"],
        name="first schedule",
        mode="web",
        prompt="check first target",
        target="https://first.example/app",
        source_id=None,
        task_config={},
        interval_minutes=60,
        next_run_at=now_iso(),
    )
    create_schedule(
        project_id=second_task["project_id"],
        organization_id=second["id"],
        name="second schedule",
        mode="web",
        prompt="check second target",
        target="https://second.example/app",
        source_id=None,
        task_config={},
        interval_minutes=60,
        next_run_at=now_iso(),
    )

    assert client.get("/api/tasks", headers=headers).status_code == 422
    assert client.get("/api/schedules", headers=headers).status_code == 422
    assert (
        client.get("/api/tasks?organization_id=missing", headers=headers).status_code
        == 404
    )
    assert (
        client.get(
            "/api/schedules?organization_id=missing", headers=headers
        ).status_code
        == 404
    )

    first_tasks = client.get(
        f"/api/tasks?organization_id={first['id']}", headers=headers
    )
    second_tasks = client.get(
        f"/api/tasks?organization_id={second['id']}", headers=headers
    )
    first_schedules = client.get(
        f"/api/schedules?organization_id={first['id']}", headers=headers
    )
    second_schedules = client.get(
        f"/api/schedules?organization_id={second['id']}", headers=headers
    )

    assert first_tasks.status_code == 200
    assert second_tasks.status_code == 200
    assert [task["id"] for task in first_tasks.json()] == [first_task["id"]]
    assert [task["id"] for task in second_tasks.json()] == [second_task["id"]]
    assert first_schedules.status_code == 200
    assert second_schedules.status_code == 200
    assert [schedule["name"] for schedule in first_schedules.json()] == [
        "first schedule"
    ]
    assert [schedule["name"] for schedule in second_schedules.json()] == [
        "second schedule"
    ]
