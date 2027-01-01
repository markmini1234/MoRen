from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from ..config import config
from .codex_home import codex_home_env


CODEX_BINARY_ENV = "AIPENTEST_CODEX_BIN"
ALLOWED_SANDBOX_MODES = {"read-only", "workspace-write"}


def resolve_codex_binary() -> str | None:
    """Resolve the codex CLI: explicit env -> managed toolchain -> PATH -> default toolchain."""
    configured = os.environ.get(CODEX_BINARY_ENV, "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    managed_roots: list[Path] = []
    explicit_toolchain = os.environ.get("AIPENTEST_TOOLCHAIN_DIR", "").strip()
    if explicit_toolchain:
        managed_roots.append(Path(explicit_toolchain).expanduser().resolve() / "bin" / "codex")
    managed_roots.append((config.data_dir / "toolchain" / "bin" / "codex").resolve())
    for candidate in managed_roots:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("codex")


def _item_to_step(item: dict[str, Any]) -> dict[str, str] | None:
    kind = item.get("type")
    if kind == "agent_message":
        return {"kind": "message", "text": str(item.get("text") or "")}
    if kind in {"reasoning", "reasoning_summary"}:
        text = item.get("text") or item.get("summary") or ""
        if text:
            return {"kind": "reasoning", "text": str(text)}
        return None
    if kind in {"command_execution", "exec", "shell"}:
        command = item.get("command") or item.get("command_line") or item.get("cmd") or ""
        output = item.get("output") or item.get("stdout") or ""
        text = str(command)
        if output:
            text += "\n" + str(output)[:2000]
        return {"kind": "command", "text": text}
    if kind == "file_change":
        text = json.dumps(item.get("changes") or item, ensure_ascii=False)[:2000]
        return {"kind": "file", "text": text}
    return None


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def resolve_codex_model(configured: str) -> str:
    """把系统设置的模型名映射为 Codex catalog 里的 slug。

    - 已是 catalog slug（如 group/auto-dfmodel）→ 原样返回
    - 是 slug 的短名（如 auto-dfmodel）→ 匹配以 /name 结尾的 slug
    - 找不到 / 未配置 → 原样返回（空则让 Codex 用自己的 config）
    """

    name = (configured or "").strip()
    if not name:
        return ""
    catalog = Path.home() / ".codex" / "magpie-desktop-models.json"
    override = os.environ.get("AIPENTEST_CODEX_CATALOG", "").strip()
    if override:
        catalog = Path(override).expanduser()
    if catalog.is_file():
        try:
            data = json.loads(catalog.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return name
        slugs = [
            str(item.get("slug") or "")
            for item in (data.get("models") or [])
            if isinstance(item, dict)
        ]
        if name in slugs:
            return name
        for slug in slugs:
            if slug.endswith("/" + name):
                return slug
    return name
def _mcp_config_arg(
    *,
    python_bin: str,
    mcp_env: dict[str, str],
) -> str:
    env_pairs = ", ".join(
        f"{key}={_toml_string(value)}" for key, value in mcp_env.items()
    )
    return (
        "mcp_servers.aipentest={"
        f"command={_toml_string(python_bin)}, "
        'args=["-m", "app.agent.codex_mcp_server"], '
        f"env={{{env_pairs}}}, "
        'default_tools_approval_mode="approve"'
        "}"
    )


async def run_codex_agent(
    prompt: str,
    *,
    cwd: str,
    sandbox: str = "read-only",
    model: str | None = None,
    reasoning_effort: str | None = None,
    timeout_seconds: int = 900,
    mcp_env: dict[str, str] | None = None,
    python_bin: str | None = None,
    on_event: Any = None,
    output_schema: dict[str, Any] | None = None,
    resume_thread: str | None = None,
    steering_provider: Any = None,
    steering_poll_seconds: float = 3.0,
    max_turns: int | None = None,
    allow_builtin_shell: bool = False,
    ephemeral: bool = False,
    planner_no_tools: bool = False,
) -> dict[str, Any]:
    """以 Codex 作为主 Agent 运行时，通过 stdio MCP 工具网关出手。"""

    binary = resolve_codex_binary()
    if not binary:
        raise RuntimeError(
            "未找到 codex CLI：请安装 codex，或设置 AIPENTEST_CODEX_BIN，"
            "或把可执行文件放到托管工具链 bin/codex。"
        )
    if sandbox not in ALLOWED_SANDBOX_MODES:
        raise ValueError("仅允许 read-only 或 workspace-write 沙箱")
    workdir = Path(cwd).expanduser().resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    backend_dir = str(Path(__file__).resolve().parents[2])
    interpreter = python_bin or sys.executable
    common_cfg = [
        "-c",
        f'sandbox_mode="{sandbox}"',
        "-c",
        'features.apps=false',
        "-c",
        'features.plugins=false',
        "-c",
        'features.multi_agent=false',
        "-c",
        'include_collaboration_mode_instructions=false',
        "-c",
        'mcp_servers.node_repl={enabled=false, command="/bin/true"}',
        "-c",
        'mcp_servers.blender={enabled=false, command="/bin/true"}',
        "-c",
        'mcp_servers.cua_repl={enabled=false, command="/bin/true"}',
        "-c",
        'mcp_servers."chrome-devtools"={enabled=false, command="/bin/true"}',
    ]
    if planner_no_tools:
        common_cfg += [
            "-c",
            "skills.config=[]",
            "-c",
            "features.mcp_lazy_stdio_startup=false",
        ]
    if not allow_builtin_shell:
        common_cfg += [
            "-c",
            "features.shell_tool=false",
            "-c",
            "features.unified_exec=false",
            "-c",
            "features.code_mode_host=false",
        ]
    if resume_thread:
        args = [
            binary,
            "exec",
            "resume",
            "--json",
            "--skip-git-repo-check",
            *common_cfg,
        ]
    else:
        args = [
            binary,
            "exec",
            "--json",
            "--skip-git-repo-check",
            *common_cfg,
        ]
    if not allow_builtin_shell:
        args += ["-c", 'approval_policy="never"']
    codex_env = codex_home_env()
    sandbox_env = {
        key: codex_env[key]
        for key in ("DOCKER_HOST", "DOCKER_CONFIG", "PLAYWRIGHT_BROWSERS_PATH")
        if key in codex_env
    }
    mcp_arg = _mcp_config_arg(
        python_bin=interpreter,
        mcp_env={
            "PYTHONPATH": backend_dir,
            "PYTHONDONTWRITEBYTECODE": "1",
            **sandbox_env,
            **(mcp_env or {}),
        },
    )
    if not planner_no_tools:
        args += ["-c", mcp_arg]
    if model:
        args += ["-m", model]
    if reasoning_effort:
        args += ["-c", f'model_reasoning_effort="{reasoning_effort}"']
    if ephemeral and not resume_thread:
        args += ["--ephemeral"]
    if output_schema is not None:
        schema_name = (
            f"aipentest_output_schema_{resume_thread[:12]}.json"
            if resume_thread
            else "aipentest_output_schema.json"
        )
        schema_path = workdir / schema_name
        schema_path.write_text(
            json.dumps(output_schema, ensure_ascii=False), encoding="utf-8"
        )
        args += ["--output-schema", str(schema_path)]
    if not resume_thread:
        args += ["-C", str(workdir)]
    else:
        args.append(resume_thread)
    args.append(prompt)
    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL,
        cwd=str(workdir),
        env={**os.environ, **codex_env},
        start_new_session=True,
        limit=4 * 1024 * 1024,
    )
    state: dict[str, Any] = {
        "steps": [],
        "final_messages": [],
        "thread_id": "",
        "usage": {},
        "error_detail": "",
        "turns": 0,
        "tool_calls": 0,
    }
    turn_limit_event = asyncio.Event()
    turn_failed_event = asyncio.Event()

    def _record_error(raw_msg: Any) -> None:
        msg = str(raw_msg or "").strip()
        if not msg or "WARN codex_rollout" in msg or "unrecognized configuration setting" in msg:
            return
        prev = str(state.get("error_detail") or "")
        if not prev or "429" in msg or "Too Many Requests" in msg:
            state["error_detail"] = msg[:600]

    async def _consume_stdout() -> None:
        assert process.stdout is not None
        while True:
            if turn_limit_event.is_set():
                break
            raw = await process.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev_type = str(event.get("type") or "")
            if ev_type == "thread.started":
                state["thread_id"] = str(event.get("thread_id") or "")
            if ev_type == "turn.completed":
                state["usage"] = event.get("usage") or {}
                state["turns"] += 1
            if ev_type in {"error", "turn.failed", "task_complete"}:
                err_obj = event.get("error")
                msg = (
                    str(err_obj.get("message") or "")
                    if isinstance(err_obj, dict)
                    else str(err_obj or event.get("message") or "")
                ).strip()
                _record_error(msg)
            if ev_type == "turn.failed":
                turn_failed_event.set()
            if on_event is not None:
                on_event(event)
            if ev_type != "item.completed":
                continue
            item = event.get("item") or {}
            item_type = str(item.get("type") or "")
            if item_type == "agent_message":
                state["final_messages"].append(str(item.get("text") or ""))
            elif item_type in {"mcp_tool_call", "command_execution", "tool_call", "function_call", "custom_tool_call"}:
                state["tool_calls"] = int(state.get("tool_calls") or 0) + 1
                if max_turns is not None and int(state["tool_calls"]) >= max(1, int(max_turns)):
                    turn_limit_event.set()
            step = _item_to_step(item)
            if step:
                state["steps"].append(step)

    timed_out = False
    turn_limit_reached = False
    steering_messages: list[str] = []
    consume_task = asyncio.create_task(_consume_stdout())
    stderr_buffer = bytearray()

    async def _consume_stderr() -> None:
        assert process.stderr is not None
        while True:
            chunk = await process.stderr.read(65536)
            if not chunk:
                break
            stderr_buffer.extend(chunk)
            if len(stderr_buffer) > 65536:
                del stderr_buffer[:-65536]

    stderr_task = asyncio.create_task(_consume_stderr())
    wait_task = asyncio.create_task(process.wait())

    async def _stop_process_group() -> None:
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(asyncio.shield(wait_task), timeout=2.0)
            except (asyncio.TimeoutError, ProcessLookupError):
                if process.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    await wait_task
        for task in (consume_task, stderr_task, wait_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(consume_task, stderr_task, wait_task, return_exceptions=True)

    try:
        deadline = time.monotonic() + max(1, timeout_seconds)
        while True:
            if max_turns is not None and int(state["tool_calls"]) >= max(1, int(max_turns)):
                turn_limit_reached = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            slice_seconds = (
                min(steering_poll_seconds, remaining)
                if (steering_provider or max_turns)
                else remaining
            )
            if max_turns is not None:
                limit_wait = asyncio.create_task(turn_limit_event.wait())
                fail_wait = asyncio.create_task(turn_failed_event.wait())
                try:
                    _done, _pending = await asyncio.wait(
                        {consume_task, wait_task, limit_wait, fail_wait},
                        timeout=max(0.05, slice_seconds),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not limit_wait.done():
                        limit_wait.cancel()
                    if not fail_wait.done():
                        fail_wait.cancel()
                    await asyncio.gather(limit_wait, fail_wait, return_exceptions=True)
            else:
                fail_wait = asyncio.create_task(turn_failed_event.wait())
                try:
                    _done, _pending = await asyncio.wait(
                        {consume_task, wait_task, fail_wait},
                        timeout=max(0.1, slice_seconds),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not fail_wait.done():
                        fail_wait.cancel()
                    await asyncio.gather(fail_wait, return_exceptions=True)
            if turn_failed_event.is_set():
                break
            if turn_limit_event.is_set() or (
                max_turns is not None
                and int(state["tool_calls"]) >= max(1, int(max_turns))
            ):
                turn_limit_reached = True
                break
            if consume_task.done() and consume_task.exception() is not None:
                raise consume_task.exception()
            if wait_task.done():
                break
            if steering_provider is not None:
                try:
                    pending_messages = steering_provider()
                except Exception:  # noqa: BLE001 - 纠偏读取失败不阻断主流程
                    pending_messages = []
                if pending_messages:
                    steering_messages = [str(message) for message in pending_messages]
                    break
        if timed_out or turn_limit_reached or steering_messages or turn_failed_event.is_set():
            await _stop_process_group()
        else:
            _pipe_done, pipe_pending = await asyncio.wait(
                {consume_task, stderr_task}, timeout=5.0
            )
            if pipe_pending and process.returncode is not None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
    except BaseException:
        await _stop_process_group()
        raise
    if not consume_task.done() or process.returncode is None:
        await _stop_process_group()
    stderr_bytes = bytes(stderr_buffer)
    stderr = stderr_bytes.decode("utf-8", errors="replace")
    final_messages = state["final_messages"]
    reply = final_messages[-1].strip() if final_messages else ""
    stderr_lines = [
        ln for ln in stderr.splitlines()
        if ln.strip() and "codex_rollout::list" not in ln
    ]
    error_detail = str(state["error_detail"] or "").strip()
    if not error_detail and process.returncode not in (0, None) and not reply:
        error_detail = "\n".join(stderr_lines)[-600:]
    return {
        "reply": reply,
        "messages": list(final_messages),
        "steps": state["steps"],
        "thread_id": state["thread_id"],
        "usage": state["usage"],
        "turns": int(state["turns"]),
        "tool_calls": int(state.get("tool_calls") or 0),
        "timed_out": timed_out,
        "turn_limit_reached": turn_limit_reached,
        "steering": steering_messages,
        "exit_code": process.returncode,
        "binary": binary,
        "error_detail": error_detail,
        "stderr_tail": "\n".join(stderr_lines)[-1500:] if process.returncode else "",
    }
