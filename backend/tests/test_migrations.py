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
    } <= tables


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
