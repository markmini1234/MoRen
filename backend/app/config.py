from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


ROOT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(ROOT_DIR / ".env", override=False)


@dataclass(frozen=True)
class AppConfig:
    root_dir: Path
    data_dir: Path
    db_path: Path
    workspaces_dir: Path
    frontend_dist: Path
    host: str
    port: int
    enable_stdio_mcp: bool


def load_config() -> AppConfig:
    data_dir = Path(os.environ.get("AIPENTEST_DATA_DIR", ROOT_DIR / "data")).expanduser().resolve()
    workspaces_dir = data_dir / "workspaces"
    data_dir.mkdir(parents=True, exist_ok=True)
    workspaces_dir.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        root_dir=ROOT_DIR,
        data_dir=data_dir,
        db_path=data_dir / "aipentest.db",
        workspaces_dir=workspaces_dir,
        frontend_dist=ROOT_DIR / "frontend" / "dist",
        host=os.environ.get("AIPENTEST_HOST", "127.0.0.1"),
        port=int(os.environ.get("AIPENTEST_PORT", "8000")),
        enable_stdio_mcp=os.environ.get("AIPENTEST_ENABLE_STDIO_MCP", "") == "1",
    )


config = load_config()
