from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import config


BACKUP_NAME = re.compile(r"^aipentest-[0-9T-]+-[a-z0-9_-]+\.db$")


def backup_dir() -> Path:
    path = config.data_dir / "backups"
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _sqlite_backup(source_path: Path, destination_path: Path) -> None:
    source = sqlite3.connect(source_path)
    destination = sqlite3.connect(destination_path)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    destination_path.chmod(0o600)


def create_backup(label: str = "manual") -> dict[str, Any]:
    safe_label = re.sub(r"[^a-z0-9_-]+", "-", label.lower()).strip("-") or "manual"
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    filename = f"aipentest-{timestamp}-{safe_label}.db"
    destination = backup_dir() / filename
    counter = 1
    while destination.exists():
        filename = f"aipentest-{timestamp}-{safe_label}-{counter}.db"
        destination = backup_dir() / filename
        counter += 1
    if not config.db_path.exists():
        raise FileNotFoundError(f"数据库不存在：{config.db_path}")
    _sqlite_backup(config.db_path, destination)
    size = destination.stat().st_size
    return {
        "filename": filename,
        "path": str(destination),
        "size": size,
        "created_at": datetime.fromtimestamp(
            destination.stat().st_mtime, tz=UTC
        ).isoformat(timespec="seconds"),
    }


def list_backups() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(backup_dir().glob("aipentest-*.db"), reverse=True):
        if not BACKUP_NAME.fullmatch(path.name) or not path.is_file():
            continue
        rows.append(
            {
                "filename": path.name,
                "path": str(path),
                "size": path.stat().st_size,
                "created_at": datetime.fromtimestamp(
                    path.stat().st_mtime, tz=UTC
                ).isoformat(timespec="seconds"),
            }
        )
    return rows


def _resolve_backup(filename: str) -> Path:
    if not BACKUP_NAME.fullmatch(filename):
        raise ValueError("备份文件名无效")
    path = (backup_dir() / filename).resolve()
    if not path.is_file() or path.parent != backup_dir().resolve():
        raise FileNotFoundError(f"备份不存在：{filename}")
    return path


def restore_backup(filename: str) -> dict[str, Any]:
    source = _resolve_backup(filename)
    safety = create_backup("pre-restore")
    _sqlite_backup(source, config.db_path)
    for suffix in ("-wal", "-shm"):
        sidecar = config.db_path.with_name(config.db_path.name + suffix)
        sidecar.unlink(missing_ok=True)
    return {
        "restored": filename,
        "safety_backup": safety["filename"],
    }
