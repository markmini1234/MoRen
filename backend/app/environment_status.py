"""本地运行环境自检：Docker 研究沙箱与工具链可用性。"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from typing import Any

from .agent.sandbox_exec import DEFAULT_SANDBOX_IMAGE, _docker_environment
from .agent.tooling import TOOL_DESCRIPTORS


TOOL_IDS = (
    "semgrep",
    "nuclei",
    "nmap",
    "zap",
    "codeql",
    "strix",
    "shannon",
    "pentagi",
    "playwright-browser",
)
DOCKER_TIMEOUT_SECONDS = 8
_CACHE_TTL_SECONDS = 20.0
_CACHE_LOCK = threading.Lock()
_CACHE: tuple[float, dict[str, Any]] | None = None
_SANDBOX_CACHE: tuple[float, dict[str, Any]] | None = None


def _run_docker(docker: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [docker, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=DOCKER_TIMEOUT_SECONDS,
        env=_docker_environment(),
        check=False,
    )


def sandbox_status(*, refresh: bool = False) -> dict[str, Any]:
    """沙箱可用性检查（20 秒缓存，避免每次工具调用都拉起 docker 子进程）。"""
    global _SANDBOX_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _SANDBOX_CACHE
    if cached is not None and not refresh and now - cached[0] < _CACHE_TTL_SECONDS:
        return cached[1]
    value = _probe_sandbox()
    with _CACHE_LOCK:
        _SANDBOX_CACHE = (time.monotonic(), value)
    return value


def _probe_sandbox() -> dict[str, Any]:
    image = os.environ.get("AIPENTEST_SANDBOX_IMAGE", "").strip() or DEFAULT_SANDBOX_IMAGE
    docker = shutil.which("docker")
    if not docker:
        return {
            "docker_installed": False,
            "docker_running": False,
            "image": image,
            "image_ready": False,
            "status": "docker_missing",
            "detail": "未检测到 Docker；研究沙箱不可用，其余能力不受影响。",
        }
    try:
        info = _run_docker(docker, "info", "--format", "{{.ServerVersion}}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "docker_installed": True,
            "docker_running": False,
            "image": image,
            "image_ready": False,
            "status": "docker_unavailable",
            "detail": f"Docker 检查失败：{exc}",
        }
    if info.returncode != 0:
        message = (info.stderr or info.stdout or "").strip().splitlines()
        return {
            "docker_installed": True,
            "docker_running": False,
            "image": image,
            "image_ready": False,
            "status": "docker_unavailable",
            "detail": f"Docker 守护进程不可用：{message[0] if message else '未启动'}",
        }
    try:
        image_info = _run_docker(docker, "image", "inspect", image, "--format", "{{.Id}}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "docker_installed": True,
            "docker_running": True,
            "image": image,
            "image_ready": False,
            "status": "image_unavailable",
            "detail": f"沙箱镜像检查失败：{exc}",
        }
    if image_info.returncode != 0:
        return {
            "docker_installed": True,
            "docker_running": True,
            "image": image,
            "image_ready": False,
            "status": "image_missing",
            "detail": f"Docker 已运行，但镜像 {image} 尚未构建。",
        }
    return {
        "docker_installed": True,
        "docker_running": True,
        "image": image,
        "image_ready": True,
        "status": "ready",
        "detail": f"Docker 与镜像 {image} 就绪。",
    }


def _tools_status() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for tool_id in TOOL_IDS:
        descriptor = TOOL_DESCRIPTORS.get(tool_id)
        if descriptor is None:
            continue
        runtime = descriptor.runtime_status()
        rows.append(
            {
                "id": tool_id,
                "name": descriptor.name,
                "status": runtime.status,
                "available": runtime.status in {"available", "detected"},
                "detail": runtime.detail,
            }
        )
    return rows


def environment_status() -> dict[str, Any]:
    global _CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        if _CACHE and now - _CACHE[0] < _CACHE_TTL_SECONDS:
            return _CACHE[1]
    value = {
        "sandbox": _probe_sandbox(),
        "tools": _tools_status(),
    }
    with _CACHE_LOCK:
        _CACHE = (time.monotonic(), value)
    return value
