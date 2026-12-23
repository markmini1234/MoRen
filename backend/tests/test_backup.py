import sqlite3
from dataclasses import replace
from pathlib import Path

from app import backup as backup_module
from app import config as config_module


def test_backup_and_restore_preserve_database_with_safety_copy(
    tmp_path: Path, monkeypatch
) -> None:
    db_path = tmp_path / "data.db"
    connection = sqlite3.connect(db_path)
    connection.execute("CREATE TABLE marker (value TEXT NOT NULL)")
    connection.execute("INSERT INTO marker VALUES ('before')")
    connection.commit()
    connection.close()
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=db_path,
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(backup_module, "config", test_config)

    created = backup_module.create_backup("test")
    connection = sqlite3.connect(db_path)
    connection.execute("UPDATE marker SET value = 'after'")
    connection.commit()
    connection.close()

    restored = backup_module.restore_backup(created["filename"])

    connection = sqlite3.connect(db_path)
    value = connection.execute("SELECT value FROM marker").fetchone()[0]
    connection.close()
    assert value == "before"
    assert restored["restored"] == created["filename"]
    assert any(
        row["filename"] == restored["safety_backup"]
        for row in backup_module.list_backups()
    )
