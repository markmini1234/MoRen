from dataclasses import replace

from app import asset_store
from app import config as config_module
from app import db as db_module
from app import store as store_module


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()


def test_asset_inventory_merges_the_same_asset_across_tasks(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    first = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="第一次发现 API 主机",
        target="https://example.com",
        scope_snapshot=["*.example.com"],
        mode="web",
    )
    second = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="第二次复核 API 主机",
        target="https://example.com",
        scope_snapshot=["*.example.com"],
        mode="web",
    )
    observation = {
        "enabled": True,
        "status": "completed",
        "observations": [
            {
                "host": "api.example.com",
                "source": "certificate_transparency",
                "detail": "证书透明日志",
                "addresses": ["203.0.113.10"],
                "in_scope": True,
            }
        ],
        "limitations": [],
    }
    for task in (first, second):
        store_module.update_task(
            task["id"],
            coverage={"domain_recon": observation},
        )
        store_module.build_task_graph(task["id"])

    inventory = asset_store.list_asset_inventory("org_lab")

    host = next(
        item
        for item in inventory["items"]
        if item["kind"] == "host"
        and item["natural_key"] == "api.example.com"
    )
    assert host["task_count"] == 2
    assert "domain_recon" in host["sources"]
    assert inventory["total"] >= 3


def test_asset_inventory_filters_by_kind_and_query(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="资产过滤测试",
        target="https://example.com",
        scope_snapshot=["*.example.com"],
        mode="web",
    )
    store_module.update_task(
        task["id"],
        coverage={
            "domain_recon": {
                "enabled": True,
                "status": "completed",
                "observations": [
                    {
                        "host": "api.example.com",
                        "source": "certificate_transparency",
                        "detail": "证书透明日志",
                        "addresses": ["203.0.113.10"],
                        "in_scope": True,
                    }
                ],
                "limitations": [],
            }
        },
    )
    store_module.build_task_graph(task["id"])

    inventory = asset_store.list_asset_inventory(
        "org_lab",
        kind="ip",
        query="203.0.113",
    )

    assert inventory["total"] == 1
    assert inventory["items"][0]["natural_key"] == "203.0.113.10"
