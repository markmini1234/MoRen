import sqlite3
from pathlib import Path

import pytest

from app.migrations import LATEST_SCHEMA_VERSION, Migration, migrate_database, schema_version


def test_fresh_database_reaches_latest_schema_version(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh.db"
    result = migrate_database(db_path)
    assert result["to_version"] == LATEST_SCHEMA_VERSION
    assert schema_version(db_path) == LATEST_SCHEMA_VERSION
    connection = sqlite3.connect(db_path)
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    asset_columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(asset_nodes)"
        ).fetchall()
    }
    connection.close()
    assert {
        "schema_migrations",
        "tasks",
        "findings",
        "mcp_servers",
        "asset_nodes",
        "asset_edges",
        "exploration_anchors",
        "traffic_exchanges",
        "finding_traffic_bindings",
        "model_profiles",
        "knowledge_sources",
        "knowledge_documents",
        "knowledge_items",
        "knowledge_item_versions",
        "knowledge_relations",
        "knowledge_reviews",
        "fingerprint_observations",
        "hypotheses",
        "learning_records",
        "knowledge_connectors",
        "knowledge_eval_runs",
        "approval_grants",
        "agent_capability_scopes",
        "asset_observations",
        "guard_rules",
    } <= tables
    assert "asset_risk" in asset_columns


def test_guard_rules_migration_seeds_defaults(tmp_path: Path) -> None:
    db_path = tmp_path / "guard-rules.db"
    migrate_database(db_path)
    connection = sqlite3.connect(db_path)
    rows = connection.execute(
        "SELECT kind, pattern, lab_only FROM guard_rules"
    ).fetchall()
    connection.close()

    assert ("deny_target", "169.254.169.254", 0) in rows
    assert ("lab_allowed_target", "file://", 1) in rows
    assert ("destructive_read", "state_change:get", 1) in rows


def test_unlimited_budget_migration_zeroes_legacy_settings(tmp_path: Path) -> None:
    db_path = tmp_path / "budget.db"
    migrate_database(db_path)
    connection = sqlite3.connect(db_path)
    connection.execute(
        """
        INSERT INTO settings
          (id, model_base_url, model_name, model_api_key,
           max_http_requests, max_runtime_seconds, max_model_calls, updated_at)
        VALUES (1, '', '', '', 30, 180, 4, '2026-01-01T00:00:00+00:00')
        """
    )
    connection.execute("DELETE FROM schema_migrations WHERE version >= 23")
    connection.commit()
    connection.close()

    migrate_database(db_path)

    connection = sqlite3.connect(db_path)
    settings = connection.execute(
        "SELECT max_http_requests, max_runtime_seconds, max_model_calls "
        "FROM settings WHERE id = 1"
    ).fetchone()
    connection.close()
    assert settings == (0, 0, 0)


def test_failed_migration_restores_pre_migration_backup(tmp_path: Path) -> None:
    db_path = tmp_path / "rollback.db"
    failing = Migration(
        version=3,
        name="failing_migration",
        statements=(
            "CREATE TABLE should_be_rolled_back (id INTEGER PRIMARY KEY)",
            "THIS IS NOT VALID SQL",
        ),
    )

    with pytest.raises(sqlite3.OperationalError):
        migrate_database(db_path, extra_migrations=(failing,))

    assert schema_version(db_path) == 1
    connection = sqlite3.connect(db_path)
    table = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='should_be_rolled_back'"
    ).fetchone()
    connection.close()
    assert table is None
    assert list((tmp_path / "backups").glob("pre-migration-v3-*.db"))


def test_finding_traffic_binding_backfill_migration(
    tmp_path: Path, monkeypatch
) -> None:
    from dataclasses import replace

    from app import config as config_module
    from app import db as db_module
    from app import store as store_module
    from app import traffic_store as traffic_module

    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "backfill.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(traffic_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "回填绑定",
        "https://example.test",
        organization["scopes"],
    )
    exchange = traffic_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=organization["id"],
        tool_id="codex",
        method="GET",
        url="https://example.test/api/users",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b"{}",
        response_truncated=False,
        duration_ms=5,
        content_type="application/json",
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="越权读取用户列表",
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="codex",
        cwe="CWE-639",
        cve="",
        asset="https://example.test",
        endpoint="/api/users",
        evidence={"traffic_exchange_id": exchange["id"], "method": "GET"},
        impact="impact",
        remediation="remediation",
        source="Codex Agent",
        fingerprint="backfill-fp",
    )
    assert traffic_module.list_finding_traffic(finding["id"]) == []

    connection = sqlite3.connect(test_config.db_path)
    connection.execute("DELETE FROM schema_migrations WHERE version >= 40")
    connection.commit()
    connection.close()

    migrate_database(test_config.db_path)

    linked = traffic_module.list_finding_traffic(finding["id"])
    assert [item["id"] for item in linked] == [exchange["id"]]
    assert linked[0]["role"] == "verification"
