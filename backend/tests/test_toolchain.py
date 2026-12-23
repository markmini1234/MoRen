import os
from dataclasses import replace
from pathlib import Path

import pytest

from app import store
from app.agent import tooling


def _executable(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_tool_binary_resolution_precedence(tmp_path: Path, monkeypatch) -> None:
    override = _executable(tmp_path / "override", "nmap")
    managed = _executable(tmp_path / "managed" / "bin", "nmap")
    system = _executable(tmp_path / "system", "nmap")

    monkeypatch.setattr(
        tooling.shutil,
        "which",
        lambda name: str(system) if name == "nmap" else None,
    )
    monkeypatch.setenv("AIPENTEST_TOOLCHAIN_DIR", str(tmp_path / "managed"))
    monkeypatch.setenv("AIPENTEST_NMAP_BIN", str(override))

    resolution = tooling.resolve_tool_binary("nmap")
    assert resolution.path == str(override)
    assert resolution.source == "env:AIPENTEST_NMAP_BIN"

    monkeypatch.delenv("AIPENTEST_NMAP_BIN")
    resolution = tooling.resolve_tool_binary("nmap")
    assert resolution.path == str(managed)
    assert resolution.source == "managed:AIPENTEST_TOOLCHAIN_DIR"

    monkeypatch.setenv("AIPENTEST_TOOLCHAIN_DIR", str(tmp_path / "empty"))
    resolution = tooling.resolve_tool_binary("nmap")
    assert resolution.path == str(system)
    assert resolution.source == "path"


def test_default_managed_toolchain_is_used_without_path_entry(
    tmp_path: Path, monkeypatch
) -> None:
    test_config = replace(tooling.config_module.config, data_dir=tmp_path)
    monkeypatch.setattr(tooling.config_module, "config", test_config)
    monkeypatch.delenv("AIPENTEST_TOOLCHAIN_DIR")
    monkeypatch.setattr(tooling.shutil, "which", lambda _: None)
    managed = _executable(tmp_path / "toolchain" / "bin", "nmap")

    resolution = tooling.resolve_tool_binary("nmap")

    assert resolution.path == str(managed)
    assert resolution.source == "managed:default"


def test_invalid_explicit_binary_is_not_silently_replaced(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("AIPENTEST_TOOLCHAIN_DIR", str(tmp_path / "toolchain"))
    monkeypatch.setenv("AIPENTEST_NMAP_BIN", str(tmp_path / "missing-nmap"))
    monkeypatch.setattr(tooling.shutil, "which", lambda _: "/usr/bin/nmap")

    runtime = tooling.TOOL_DESCRIPTORS["nmap"].runtime_status()

    assert runtime.status == "unconfigured"
    assert "不存在" in runtime.detail


def test_tool_inventory_uses_shared_runtime_resolution(
    tmp_path: Path, monkeypatch
) -> None:
    managed_root = tmp_path / "toolchain"
    nuclei = _executable(managed_root / "bin", "nuclei")
    monkeypatch.setenv("AIPENTEST_TOOLCHAIN_DIR", str(managed_root))
    monkeypatch.delenv("PENTAGI_API_URL", raising=False)
    monkeypatch.delenv("PENTAGI_API_TOKEN", raising=False)
    monkeypatch.setattr(tooling.shutil, "which", lambda _: None)

    inventory = {item["id"]: item for item in store.tool_inventory()}

    assert inventory["nuclei"]["status"] == "detected"
    assert inventory["nuclei"]["binary_path"] == str(nuclei)
    assert inventory["nuclei"]["binary_source"] == "managed:AIPENTEST_TOOLCHAIN_DIR"
    assert inventory["nmap"]["status"] == "not_installed"
    assert inventory["pentagi"]["status"] == "unconfigured"
    assert inventory["codeql"]["status"] == "not_installed"
    assert "GitHub 许可" in inventory["codeql"]["detail"]


def test_per_tool_environment_override_must_be_executable(
    tmp_path: Path, monkeypatch
) -> None:
    candidate = tmp_path / "nmap"
    candidate.write_text("not executable", encoding="utf-8")
    candidate.chmod(0o644)
    monkeypatch.setenv("AIPENTEST_NMAP_BIN", str(candidate))

    runtime = tooling.TOOL_DESCRIPTORS["nmap"].runtime_status()

    assert runtime.status == "unconfigured"
    assert "不可执行" in runtime.detail


async def test_process_timeout_terminates_entire_process_group(tmp_path: Path) -> None:
    script = tmp_path / "spawn-child.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        "(trap '' TERM; sleep 30) &\n"
        "echo $! > child.pid\n"
        "wait\n",
        encoding="utf-8",
    )
    script.chmod(0o755)

    exit_code, _, _, timed_out = await tooling._run_process(
        [str(script)], cwd=tmp_path, timeout_seconds=5
    )

    assert timed_out is True
    assert exit_code != 0
    child_pid = int((tmp_path / "child.pid").read_text(encoding="utf-8"))
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)
