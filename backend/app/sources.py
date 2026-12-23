from __future__ import annotations

import os
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from .db import new_id
from .store import create_source_record


MAX_SOURCE_FILES = 3000
MAX_SOURCE_BYTES = 120 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024

SKIPPED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
}


def _copy_directory(source: Path, destination: Path) -> tuple[int, int, int]:
    file_count = 0
    total_bytes = 0
    skipped_count = 0
    for root, directories, filenames in os.walk(source, followlinks=False):
        root_path = Path(root)
        allowed_directories: list[str] = []
        for directory in sorted(directories):
            candidate = root_path / directory
            if directory in SKIPPED_DIRECTORIES or candidate.is_symlink():
                skipped_count += 1
                continue
            allowed_directories.append(directory)
        directories[:] = allowed_directories

        for filename in sorted(filenames):
            candidate = root_path / filename
            if candidate.is_symlink() or not candidate.is_file():
                skipped_count += 1
                continue
            size = candidate.stat().st_size
            if size > MAX_SINGLE_FILE_BYTES:
                skipped_count += 1
                continue
            file_count += 1
            total_bytes += size
            if file_count > MAX_SOURCE_FILES:
                raise ValueError(f"源码文件超过上限 {MAX_SOURCE_FILES} 个，请缩小审计范围")
            if total_bytes > MAX_SOURCE_BYTES:
                raise ValueError("源码快照超过 120 MiB 上限，请缩小审计范围")
            relative = candidate.relative_to(source)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(candidate, target)
    return file_count, total_bytes, skipped_count


def _safe_zip_path(filename: str) -> PurePosixPath:
    if "\\" in filename or "\x00" in filename or filename.startswith("/"):
        raise ValueError(f"压缩包包含不安全路径：{filename}")
    path = PurePosixPath(filename)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"压缩包包含目录回溯：{filename}")
    return path


def _extract_zip(source: Path, destination: Path) -> tuple[int, int, int]:
    file_count = 0
    total_bytes = 0
    skipped_count = 0
    with zipfile.ZipFile(source) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            relative = _safe_zip_path(info.filename)
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f"压缩包包含符号链接：{info.filename}")
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                skipped_count += 1
                continue
            file_count += 1
            if file_count > MAX_SOURCE_FILES:
                raise ValueError(f"源码文件超过上限 {MAX_SOURCE_FILES} 个，请缩小审计范围")
            destination_path = destination.joinpath(*relative.parts)
            destination_path.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info) as source_file, destination_path.open("wb") as output:
                while chunk := source_file.read(64 * 1024):
                    written += len(chunk)
                    if written > MAX_SINGLE_FILE_BYTES:
                        raise ValueError(f"压缩包文件超过 2 MiB 上限：{info.filename}")
                    output.write(chunk)
            total_bytes += written
            if total_bytes > MAX_SOURCE_BYTES:
                raise ValueError("源码快照超过 120 MiB 上限，请缩小审计范围")
    return file_count, total_bytes, skipped_count


def register_source(
    *,
    project_id: str,
    organization: dict[str, Any],
    name: str,
    input_path: str,
) -> dict[str, Any]:
    source = Path(input_path).expanduser().resolve()
    if not source.exists():
        raise ValueError(f"源码路径不存在：{source}")
    source_id = new_id("src")
    snapshot_root = Path(organization["workspace_path"]) / "sources"
    snapshot_root.mkdir(parents=True, exist_ok=True)
    snapshot_root.chmod(0o700)
    destination = snapshot_root / source_id
    destination.mkdir(parents=True, exist_ok=False)
    destination.chmod(0o700)

    try:
        if source.is_dir():
            kind = "directory"
            file_count, total_bytes, skipped_count = _copy_directory(source, destination)
        elif source.is_file() and zipfile.is_zipfile(source):
            kind = "zip"
            file_count, total_bytes, skipped_count = _extract_zip(source, destination)
        else:
            raise ValueError("源码输入仅支持目录或 ZIP 压缩包")
        if file_count == 0:
            raise ValueError("没有发现可审计的普通源码文件")
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise

    return create_source_record(
        source_id=source_id,
        project_id=project_id,
        organization_id=organization["id"],
        name=name,
        original_path=str(source),
        snapshot_path=str(destination),
        kind=kind,
        file_count=file_count,
        total_bytes=total_bytes,
        skipped_count=skipped_count,
    )
