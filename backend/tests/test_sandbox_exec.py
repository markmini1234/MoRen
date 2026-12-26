import json
import os

from app.agent import sandbox_exec


def test_build_sandbox_command_is_isolated(tmp_path) -> None:
    workspace = tmp_path / "workspace"
    source = tmp_path / "source"
    workspace.mkdir()
    source.mkdir()

    command = sandbox_exec.build_sandbox_docker_command(
        docker="/usr/bin/docker",
        container_name="aipentest-sbx-test",
        image="python:3.12-slim",
        workspace=workspace,
        command="python -V",
        source_snapshot=source,
        uid=1000,
        gid=1001,
    )

    assert command[:2] == ["/usr/bin/docker", "run"]
    assert "--rm" in command
    assert "--network" in command
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert command[command.index("--security-opt") + 1] == "no-new-privileges"
    assert command[command.index("--user") + 1] == "1000:1001"
    assert f"{workspace.resolve()}:/workspace:rw" in command
    assert f"{source.resolve()}:/source:ro" in command
    assert not any(item.startswith("AIPENTEST_") for item in command)
    assert command[-4:] == ["python:3.12-slim", "/bin/sh", "-lc", "python -V"]


def test_run_sandbox_command_records_evidence(tmp_path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"image\" ]; then exit 0; fi\n"
        "if [ \"$1\" = \"run\" ]; then\n"
        "  printf 'sandbox-out'\n"
        "  printf 'sandbox-err' >&2\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    result = sandbox_exec.run_sandbox_command(
        task_id="task_demo",
        command="echo hello",
        timeout_seconds=5,
        runtime_root=tmp_path / "task",
        image="demo:latest",
    )

    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["stdout"] == "sandbox-out"
    assert result["stderr"] == "sandbox-err"
    record_path = tmp_path / "task" / "sandbox" / "runs" / f"{result['run_id']}.json"
    assert str(record_path) == result["output_path"]
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["command"] == "echo hello"
    assert record["workspace"] == "/workspace"
    assert record["network"] == "none"
    assert record["stdout"] == "sandbox-out"


def test_run_sandbox_command_blocks_missing_docker(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(sandbox_exec.shutil, "which", lambda _name: None)

    result = sandbox_exec.run_sandbox_command(
        task_id="task_demo",
        command="echo hello",
        runtime_root=tmp_path / "task",
        image="demo:latest",
    )

    assert result["status"] == "blocked"
    assert "Docker 未安装" in result["error"]
    assert (tmp_path / "task" / "sandbox" / "workspace").is_dir()


def test_run_sandbox_command_blocks_missing_image(tmp_path, monkeypatch) -> None:
    fake_docker = tmp_path / "docker"
    fake_docker.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"image\" ]; then exit 1; fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setattr(sandbox_exec.shutil, "which", lambda _name: str(fake_docker))

    result = sandbox_exec.run_sandbox_command(
        task_id="task_demo",
        command="echo hello",
        runtime_root=tmp_path / "task",
        image="missing:image",
    )

    assert result["status"] == "blocked"
    assert "镜像不存在" in result["error"]
