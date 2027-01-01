from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ..config import config


DEFAULT_SANDBOX_IMAGE = "aipentest/sandbox:payload"
DEFAULT_TIMEOUT_SECONDS = 30
MAX_TIMEOUT_SECONDS = 180
MAX_COMMAND_CHARS = 8000
MAX_CAPTURE_BYTES = 256 * 1024
MAX_RESPONSE_CHARS = 16000
DOCKER_TIMEOUT_SECONDS = 10
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,255}$")
SANDBOX_TOOLS_DIR = Path(__file__).resolve().parent / "sandbox_tools"
MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
MAX_WORKSPACE_READ_BYTES = 2 * 1024 * 1024
ARTIFACT_MODES = {"auto", "binary", "zip", "image", "js", "pdf"}
PROXY_PORT = 18080
PROXY_ALIAS = "aipentest-proxy"
PROXY_SCRIPT = Path(__file__).resolve().with_name("sandbox_proxy.py")
PROXY_LOG_DIR = "proxy"
PROXY_LOG_FILE = "egress.jsonl"
_ENDPOINT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})$")


def _task_workspace(task_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,120}", str(task_id or "")):
        raise ValueError("任务 ID 不符合沙箱目录约束")
    return (
        (config.workspaces_dir / str(task_id)).resolve()
        / "sandbox"
        / "workspace"
    ).resolve()


def _resolve_workspace_relative(relative_path: str) -> Path:
    cleaned = str(relative_path or "").strip()
    if cleaned.startswith("/"):
        if not cleaned.startswith("/workspace/"):
            raise ValueError("workspace 路径必须是 /workspace 下的相对路径")
        cleaned = cleaned[len("/workspace/"):]
    if cleaned.startswith("workspace/"):
        cleaned = cleaned[len("workspace/"):]
    relative = Path(cleaned)
    if not cleaned or relative.is_absolute() or ".." in relative.parts:
        raise ValueError("workspace 路径必须是 /workspace 下的相对路径")
    return relative


def read_sandbox_workspace_file(
    task_id: str, relative_path: str, workspace_subdir: str = ""
) -> bytes:
    workspace = _task_workspace(task_id)
    relative = _resolve_workspace_relative(relative_path)
    if workspace_subdir:
        subdir = re.sub(r"[^A-Za-z0-9_-]", "_", workspace_subdir.strip())[:120]
        if subdir:
            scoped_base = (workspace / "workspaces" / subdir).resolve()
            scoped = (scoped_base / relative).resolve()
            if (
                scoped.is_file()
                and not scoped.is_symlink()
                and scoped_base in scoped.parents
            ):
                if scoped.stat().st_size > MAX_WORKSPACE_READ_BYTES:
                    raise ValueError("沙箱文件超过读取上限")
                return scoped.read_bytes()
    candidate = workspace / relative
    if candidate.is_symlink():
        raise ValueError(f"沙箱路径是符号链接，拒绝读取：{relative_path}")
    target = candidate.resolve()
    if workspace not in target.parents and target != workspace:
        raise ValueError("workspace 路径超出当前任务沙箱目录")
    if not target.exists():
        raise ValueError(f"沙箱文件中不存在：{relative_path}（容器内路径 /workspace/{relative}）")
    if not target.is_file():
        raise ValueError(f"沙箱路径不是普通文件：{relative_path}")
    size = target.stat().st_size
    if size > MAX_WORKSPACE_READ_BYTES:
        raise ValueError(
            f"沙箱文件 {size} 字节，超过 {MAX_WORKSPACE_READ_BYTES} 字节读取上限"
        )
    return target.read_bytes()


def _workspace_snapshot(workspace: Path) -> dict[str, tuple[int, int]]:
    snapshot: dict[str, tuple[int, int]] = {}
    if not workspace.is_dir():
        return snapshot
    for path in workspace.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            snapshot[path.relative_to(workspace).as_posix()] = (
                stat.st_mtime_ns,
                stat.st_size,
            )
        except OSError:
            continue
    return snapshot


def _bounded_reader(
    stream,
    chunks: bytearray,
    state: dict[str, Any],
    *,
    key: str,
    limit: int,
) -> None:
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        state[f"{key}_total_bytes"] = int(state.get(f"{key}_total_bytes") or 0) + len(chunk)
        remaining = limit - len(chunks)
        if remaining > 0:
            chunks.extend(chunk[:remaining])
        if len(chunk) > max(0, remaining):
            state[f"{key}_truncated"] = True


def _docker_environment() -> dict[str, str]:
    keys = (
        "PATH",
        "HOME",
        "TMPDIR",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
    )
    return {key: os.environ[key] for key in keys if key in os.environ}


def _image_exists(docker: str, image: str) -> bool:
    completed = subprocess.run(
        [docker, "image", "inspect", image],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=DOCKER_TIMEOUT_SECONDS,
        env=_docker_environment(),
        check=False,
    )
    return completed.returncode == 0


def _terminate_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=1)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def _remove_container(docker: str, container_name: str) -> None:
    subprocess.run(
        [docker, "rm", "-f", container_name],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=DOCKER_TIMEOUT_SECONDS,
        env=_docker_environment(),
        check=False,
    )


def build_sandbox_docker_command(
    *,
    docker: str,
    container_name: str,
    image: str,
    workspace: Path,
    command: str,
    source_snapshot: Path | None = None,
    uid: int | None = None,
    gid: int | None = None,
    network: str = "none",
    network_name: str = "",
    proxy_url: str = "",
) -> list[str]:
    sandbox_uid = os.getuid() if uid is None else uid
    sandbox_gid = os.getgid() if gid is None else gid
    args = [
        docker,
        "run",
        "--rm",
        "--init",
        "--name",
        container_name,
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--ipc",
        "none",
        "--memory",
        "512m",
        "--cpus",
        "1.0",
        "--pids-limit",
        "128",
        "--ulimit",
        "nofile=256:256",
        "--user",
        f"{sandbox_uid}:{sandbox_gid}",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=128m",
        "--workdir",
        "/workspace",
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--volume",
        f"{workspace.resolve()}:/workspace:rw",
    ]
    if network == "none":
        args.extend(["--network", "none"])
    else:
        if not network_name:
            raise ValueError("受控出网必须指定内部网络名")
        args.extend(["--network", network_name])
        if proxy_url:
            for name in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
            ):
                args.extend(["--env", f"{name}={proxy_url}"])
            args.extend(["--env", "NO_PROXY="])
            args.extend(["--env", "no_proxy="])
    if source_snapshot is not None:
        args.extend([
            "--volume",
            f"{source_snapshot.resolve()}:/source:ro",
        ])
    if SANDBOX_TOOLS_DIR.is_dir():
        args.extend([
            "--volume",
            f"{SANDBOX_TOOLS_DIR.resolve()}:/opt/aipentest:ro",
        ])
    args.extend([image, "/bin/sh", "-lc", command])
    return args


def _write_run_record(path: Path, record: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(record, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _response_text(value: str, limit: int = MAX_RESPONSE_CHARS) -> tuple[str, bool]:
    return value[:limit], len(value) > limit


def _docker_control(
    docker: str,
    args: list[str],
    *,
    timeout: int = DOCKER_TIMEOUT_SECONDS,
) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            [docker, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=_docker_environment(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, f"docker {args[0] if args else ''} 超过 {timeout} 秒未返回"
    return completed.returncode, completed.stderr.decode("utf-8", errors="replace").strip()


def _endpoint_parts(endpoint: str) -> tuple[str, int]:
    matched = _ENDPOINT_RE.fullmatch(str(endpoint or "").strip())
    if not matched:
        raise ValueError(f"沙箱授权目标必须是 host:port：{endpoint}")
    host = matched.group(1).strip("[]")
    port = int(matched.group(2))
    if not 1 <= port <= 65535:
        raise ValueError(f"沙箱授权目标端口无效：{endpoint}")
    return host, port


def _proxy_add_hosts(endpoints: tuple[str, ...]) -> list[str]:
    hosts: list[str] = []
    for endpoint in endpoints:
        host, _ = _endpoint_parts(endpoint)
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if (
            host != "localhost"
            and host != "host.docker.internal"
            and "." in host
            and not host.endswith((".local", ".internal", ".test", ".lab"))
        ):
            continue
        if host not in hosts:
            hosts.append(host)
    return hosts


def _start_lab_egress_proxy(
    *,
    docker: str,
    run_id: str,
    image: str,
    proxy_dir: Path,
    endpoints: tuple[str, ...],
    uid: int,
    gid: int,
    max_requests: int = 0,
    initial_requests_used: int = 0,
) -> tuple[dict[str, Any] | None, str]:
    if not PROXY_SCRIPT.is_file():
        return None, f"沙箱出网代理脚本缺失：{PROXY_SCRIPT}"
    try:
        for endpoint in endpoints:
            _endpoint_parts(endpoint)
    except ValueError as exc:
        return None, str(exc)
    network_name = f"aipentest-egress-{run_id}"
    proxy_name = f"aipentest-proxy-{run_id}"
    proxy_dir.mkdir(parents=True, exist_ok=True)
    proxy_dir.chmod(0o700)
    log_path = proxy_dir / PROXY_LOG_FILE
    log_path.write_text("", encoding="utf-8")
    log_path.chmod(0o600)
    code, error = _docker_control(
        docker, ["network", "create", "--internal", network_name]
    )
    if code != 0:
        return None, f"创建沙箱内部网络失败：{error or code}"
    args = [
        "run",
        "-d",
        "--rm",
        "--init",
        "--name",
        proxy_name,
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "192m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "64",
        "--user",
        f"{uid}:{gid}",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=16m",
        "--add-host",
        "host.docker.internal:host-gateway",
    ]
    for host in _proxy_add_hosts(endpoints):
        args.extend(["--add-host", f"{host}:host-gateway"])
    args.extend([
        "--volume",
        f"{PROXY_SCRIPT}:/opt/aipentest-proxy/sandbox_proxy.py:ro",
        "--tmpfs",
        "/var/log/aipentest-proxy:rw,nosuid,nodev,size=64m",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        image,
        "python",
        "/opt/aipentest-proxy/sandbox_proxy.py",
        "--listen",
        f"0.0.0.0:{PROXY_PORT}",
        "--log",
        f"/var/log/aipentest-proxy/{PROXY_LOG_FILE}",
        "--rewrite-loopback",
    ])
    if max_requests and int(max_requests) > 0:
        args.extend(["--max-requests", str(int(max_requests))])
    if initial_requests_used and int(initial_requests_used) > 0:
        args.extend(["--initial-requests-used", str(int(initial_requests_used))])
    for endpoint in endpoints:
        args.extend(["--allow", endpoint])
    code, error = _docker_control(docker, args, timeout=60)
    if code != 0:
        _docker_control(docker, ["rm", "-f", proxy_name])
        _docker_control(docker, ["network", "rm", network_name])
        return None, f"启动沙箱出网代理失败：{error or code}"
    code, error = _docker_control(
        docker,
        ["network", "connect", "--alias", PROXY_ALIAS, network_name, proxy_name],
    )
    if code != 0:
        _docker_control(docker, ["rm", "-f", proxy_name])
        _docker_control(docker, ["network", "rm", network_name])
        return None, f"接入沙箱内部网络失败：{error or code}"
    probe = [
        "exec",
        proxy_name,
        "python",
        "-c",
        (
            "import socket; "
            f"s=socket.create_connection(('127.0.0.1',{PROXY_PORT}),0.5); "
            "s.close()"
        ),
    ]
    for _ in range(30):
        code, _ = _docker_control(docker, probe, timeout=3)
        if code == 0:
            return (
                {
                    "network": network_name,
                    "proxy_name": proxy_name,
                    "proxy_url": f"http://{PROXY_ALIAS}:{PROXY_PORT}",
                    "log_path": log_path,
                },
                "",
            )
        time.sleep(0.1)
    _docker_control(docker, ["rm", "-f", proxy_name])
    _docker_control(docker, ["network", "rm", network_name])
    return None, "沙箱出网代理启动后未在 3 秒内就绪"


def _stop_lab_egress_proxy(docker: str, info: dict[str, Any]) -> None:
    _docker_control(docker, ["rm", "-f", str(info.get("proxy_name") or "")])
    _docker_control(docker, ["network", "rm", str(info.get("network") or "")])


def _collect_lab_egress_log(docker: str, info: dict[str, Any]) -> None:
    proxy_name = str(info.get("proxy_name") or "")
    log_path = Path(str(info.get("log_path") or ""))
    if not proxy_name or not log_path:
        return
    try:
        with log_path.open("wb") as handle:
            subprocess.run(
                [
                    docker,
                    "exec",
                    proxy_name,
                    "cat",
                    f"/var/log/aipentest-proxy/{PROXY_LOG_FILE}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.DEVNULL,
                timeout=30,
                env=_docker_environment(),
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired):
        return


def _egress_log_summary(path: Path) -> dict[str, int]:
    summary = {"allowed": 0, "denied": 0, "failed": 0}
    if not path.is_file():
        return summary
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not entry.get("allowed"):
            summary["denied"] += 1
        elif int(entry.get("status") or 0) > 0:
            summary["allowed"] += 1
        else:
            summary["failed"] += 1
    return summary


def run_sandbox_command(
    *,
    task_id: str,
    command: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    source_snapshot: Path | None = None,
    runtime_root: Path | None = None,
    image: str | None = None,
    network: str = "none",
    allowed_endpoints: tuple[str, ...] = (),
    workspace_subdir: str = "",
    max_requests: int = 0,
    initial_requests_used: int = 0,
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,120}", task_id):
        raise ValueError("任务 ID 不符合沙箱目录约束")
    if network not in {"none", "lab-egress"}:
        raise ValueError("sandbox 网络模式仅支持 none 或 lab-egress")
    command = command.strip()
    if not command:
        raise ValueError("sandbox 命令不能为空")
    if len(command) > MAX_COMMAND_CHARS:
        raise ValueError(f"sandbox 命令超过 {MAX_COMMAND_CHARS} 字符上限")
    if not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"sandbox 超时必须在 1-{MAX_TIMEOUT_SECONDS} 秒之间")

    resolved_image = (
        image
        or os.environ.get("AIPENTEST_SANDBOX_IMAGE", "").strip()
        or DEFAULT_SANDBOX_IMAGE
    )
    if not _IMAGE_RE.fullmatch(resolved_image):
        raise ValueError("AIPENTEST_SANDBOX_IMAGE 格式无效")

    task_root = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (config.workspaces_dir / task_id).resolve()
    )
    sandbox_root = task_root / "sandbox"
    clean_subdir = re.sub(r"[^A-Za-z0-9_-]", "_", workspace_subdir.strip())[:120]
    workspace = (
        sandbox_root / "workspaces" / clean_subdir
        if clean_subdir
        else sandbox_root / "workspace"
    )
    runs = sandbox_root / "runs"
    workspace.mkdir(parents=True, exist_ok=True)
    runs.mkdir(parents=True, exist_ok=True)
    before_snapshot = _workspace_snapshot(workspace)

    source_path = source_snapshot.expanduser().resolve() if source_snapshot else None
    if source_path is not None and not source_path.is_dir():
        raise ValueError("源码快照目录不存在，无法挂载到研究沙箱")

    run_id = f"sbx-{uuid.uuid4().hex[:12]}"
    container_name = f"aipentest-{run_id}"
    record_path = runs / f"{run_id}.json"
    started = time.monotonic()
    record: dict[str, Any] = {
        "run_id": run_id,
        "task_id": task_id,
        "command": command,
        "image": resolved_image,
        "timeout_seconds": timeout_seconds,
        "network": "none" if network == "none" else "proxy(lab)",
        "workspace": "/workspace",
        "source_snapshot": "/source" if source_path else "",
        "status": "blocked",
        "exit_code": None,
        "duration_ms": 0,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "stdout_total_bytes": 0,
        "stderr_total_bytes": 0,
        "stdout_sha256": "",
        "stderr_sha256": "",
        "output_path": str(record_path),
        "egress_log_path": "",
        "egress": {"allowed": 0, "denied": 0, "failed": 0},
        "error": "",
    }

    docker = shutil.which("docker")
    if not docker:
        record["duration_ms"] = int((time.monotonic() - started) * 1000)
        record["error"] = "Docker 未安装或不在 PATH 中，研究沙箱不可用"
        _write_run_record(record_path, record)
        record["stdout"], response_truncated = _response_text("")
        record["stderr"] = ""
        record["response_truncated"] = response_truncated
        return record

    if not _image_exists(docker, resolved_image):
        record["duration_ms"] = int((time.monotonic() - started) * 1000)
        record["error"] = (
            f"研究沙箱镜像不存在：{resolved_image}；请先手动准备镜像，平台不会自动拉取"
        )
        _write_run_record(record_path, record)
        record["response_truncated"] = False
        return record

    proxy_info: dict[str, Any] | None = None
    network_name = ""
    proxy_url = ""
    if network == "lab-egress":
        if not allowed_endpoints:
            record["duration_ms"] = int((time.monotonic() - started) * 1000)
            record["error"] = "受控出网缺少授权目标，已拒绝启动沙箱"
            _write_run_record(record_path, record)
            record["response_truncated"] = False
            return record
        proxy_info, proxy_error = _start_lab_egress_proxy(
            docker=docker,
            run_id=run_id,
            image=resolved_image,
            proxy_dir=sandbox_root / PROXY_LOG_DIR,
            endpoints=allowed_endpoints,
            uid=os.getuid(),
            gid=os.getgid(),
            max_requests=max_requests,
            initial_requests_used=initial_requests_used,
        )
        if proxy_info is None:
            record["duration_ms"] = int((time.monotonic() - started) * 1000)
            record["error"] = proxy_error
            _write_run_record(record_path, record)
            record["response_truncated"] = False
            return record
        network_name = str(proxy_info["network"])
        proxy_url = str(proxy_info["proxy_url"])
        record["egress_log_path"] = str(proxy_info["log_path"])

    docker_command = build_sandbox_docker_command(
        docker=docker,
        container_name=container_name,
        image=resolved_image,
        workspace=workspace,
        command=command,
        source_snapshot=source_path,
        network=network,
        network_name=network_name,
        proxy_url=proxy_url,
    )
    stdout_bytes = bytearray()
    stderr_bytes = bytearray()
    read_state: dict[str, Any] = {
        "stdout_total_bytes": 0,
        "stderr_total_bytes": 0,
        "stdout_truncated": False,
        "stderr_truncated": False,
    }
    process: subprocess.Popen[bytes] | None = None
    timed_out = False
    try:
        process = subprocess.Popen(
            docker_command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_docker_environment(),
            start_new_session=True,
        )
        assert process.stdout is not None
        assert process.stderr is not None
        readers = [
            threading.Thread(
                target=_bounded_reader,
                args=(process.stdout, stdout_bytes, read_state),
                kwargs={"key": "stdout", "limit": MAX_CAPTURE_BYTES},
                daemon=True,
            ),
            threading.Thread(
                target=_bounded_reader,
                args=(process.stderr, stderr_bytes, read_state),
                kwargs={"key": "stderr", "limit": MAX_CAPTURE_BYTES},
                daemon=True,
            ),
        ]
        for reader in readers:
            reader.start()
        try:
            exit_code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            _remove_container(docker, container_name)
            _terminate_process(process)
            exit_code = process.poll()
        for reader in readers:
            reader.join(timeout=2)
        status = "timed_out" if timed_out else ("completed" if exit_code == 0 else "failed")
        error = (
            f"研究沙箱命令超过 {timeout_seconds} 秒上限，已终止容器"
            if timed_out
            else ""
        )
    except OSError as exc:
        _remove_container(docker, container_name)
        if process is not None:
            _terminate_process(process)
        exit_code = None
        status = "blocked"
        error = f"Docker 沙箱启动失败：{exc}"
    finally:
        if process is not None and process.poll() is None:
            _remove_container(docker, container_name)
            _terminate_process(process)
        if proxy_info is not None:
            _collect_lab_egress_log(docker, proxy_info)
            _stop_lab_egress_proxy(docker, proxy_info)

    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    record.update({
        "status": status,
        "exit_code": exit_code,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "stdout": stdout_text,
        "stderr": stderr_text,
        "stdout_truncated": bool(read_state["stdout_truncated"]),
        "stderr_truncated": bool(read_state["stderr_truncated"]),
        "stdout_total_bytes": int(read_state["stdout_total_bytes"]),
        "stderr_total_bytes": int(read_state["stderr_total_bytes"]),
        "stdout_sha256": hashlib.sha256(stdout_bytes).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr_bytes).hexdigest(),
        "error": error,
    })
    if proxy_info is not None:
        record["egress"] = _egress_log_summary(Path(proxy_info["log_path"]))
    _write_run_record(record_path, record)

    response_stdout, stdout_response_truncated = _response_text(stdout_text)
    response_stderr, stderr_response_truncated = _response_text(stderr_text)
    after_snapshot = _workspace_snapshot(workspace)
    changed_paths = sorted(
        path
        for path, meta in after_snapshot.items()
        if before_snapshot.get(path) != meta
    )[:30]
    workspace_files: list[dict[str, Any]] = []
    import base64 as _base64

    for relative in changed_paths:
        file_path = (workspace / relative).resolve()
        if workspace not in file_path.parents:
            continue
        size = after_snapshot[relative][1]
        item: dict[str, Any] = {
            "workspace_path": relative,
            "sandbox_path": f"/workspace/{relative}",
            "size": size,
        }
        if size <= MAX_WORKSPACE_READ_BYTES:
            data = file_path.read_bytes()
            item["sha256"] = hashlib.sha256(data).hexdigest()
            item["content_base64"] = _base64.b64encode(data).decode("ascii")
        workspace_files.append(item)
    response = {
        **{key: value for key, value in record.items() if key not in {"stdout", "stderr"}},
        "stdout": response_stdout,
        "stderr": response_stderr,
        "response_truncated": stdout_response_truncated or stderr_response_truncated,
        "workspace_files": workspace_files,
        "workspace_hint": (
            "新写入/修改的 /workspace 文件可直接在 probe / probe_batch / verify_spec 的 "
            "workspace_path 中引用（例如 workspace_path=\"payload.bin\"），"
            "也可用其 content_base64 作为 body_base64。"
            if workspace_files
            else ""
        ),
    }
    return response


def run_artifact_analysis(
    *,
    task_id: str,
    artifact_bytes: bytes | None = None,
    relative_path: str = "",
    filename: str = "artifact.bin",
    mode: str = "auto",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    source_snapshot: Path | None = None,
    runtime_root: Path | None = None,
    image: str | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,120}", task_id):
        raise ValueError("任务 ID 不符合沙箱目录约束")
    if mode not in ARTIFACT_MODES:
        raise ValueError("不支持的离线分析模式")
    if not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"sandbox 超时必须在 1-{MAX_TIMEOUT_SECONDS} 秒之间")
    task_root = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (config.workspaces_dir / task_id).resolve()
    )
    workspace = task_root / "sandbox" / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    if artifact_bytes is not None:
        if len(artifact_bytes) > MAX_ARTIFACT_BYTES:
            raise ValueError("待分析文件超过 20 MiB 上限")
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:120]
        safe_name = safe_name or "artifact.bin"
        artifacts = workspace / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / safe_name).write_bytes(artifact_bytes)
        target_arg = f"/workspace/artifacts/{safe_name}"
    elif relative_path:
        cleaned = str(relative_path).strip()
        if cleaned.startswith("/source/"):
            if source_snapshot is None:
                raise ValueError("未关联可用的源码快照")
            rest = cleaned[len("/source/") :]
            snapshot = source_snapshot.expanduser().resolve()
            candidate = (snapshot / rest).resolve()
            if not candidate.is_relative_to(snapshot) or not candidate.is_file():
                raise ValueError("源码快照分析路径不存在或越界")
            target_arg = f"/source/{rest}"
        else:
            cleaned = cleaned.lstrip("/")
            candidate = (workspace / cleaned).resolve()
            if not candidate.is_relative_to(workspace) or not candidate.is_file():
                raise ValueError("沙箱工作区分析路径不存在或越界")
            target_arg = f"/workspace/{cleaned}"
    else:
        raise ValueError("需要 artifact_bytes 或 relative_path")
    command = (
        f"python /opt/aipentest/analyze.py {shlex.quote(target_arg)} "
        f"--mode {shlex.quote(mode)}"
    )
    result = run_sandbox_command(
        task_id=task_id,
        command=command,
        timeout_seconds=timeout_seconds,
        source_snapshot=source_snapshot,
        runtime_root=runtime_root,
        image=image,
    )
    if result.get("status") != "completed":
        return {**result, "analysis": None}
    try:
        analysis = json.loads(str(result.get("stdout") or ""))
    except json.JSONDecodeError as exc:
        return {
            **result,
            "analysis": None,
            "analysis_error": f"分析输出不是合法 JSON：{exc.msg}",
        }
    return {**result, "analysis": analysis, "analysis_error": ""}
