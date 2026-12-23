from __future__ import annotations

import asyncio
import json
import shutil
from typing import Any

from .mcp_client import MCP_PROTOCOL_VERSION, normalize_mcp_tool_result


STDIO_TIMEOUT_SECONDS = 20.0


def default_stdio_image(command: str) -> str:
    name = command.rsplit("/", 1)[-1]
    if name in {"npx", "node"}:
        return "node:22-alpine"
    if name in {"uvx", "python", "python3"}:
        return "python:3.12-alpine"
    if name == "sh":
        return "alpine:3.20"
    raise ValueError(f"不支持自动选择 STDIO 镜像：{command}")


def build_docker_stdio_command(
    *,
    command: str,
    args: list[str],
    image: str,
) -> list[str]:
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "--tmpfs",
        "/tmp:rw,nosuid,size=64m",
        "--workdir",
        "/tmp",
        image,
        command,
        *args,
    ]


async def _docker_image_exists(docker: str, image: str) -> bool:
    process = await asyncio.create_subprocess_exec(
        docker,
        "image",
        "inspect",
        image,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await process.wait()
    return process.returncode == 0


async def _exchange(
    process: asyncio.subprocess.Process,
    payload: dict[str, Any],
    *,
    expect_response: bool = True,
) -> dict[str, Any] | None:
    assert process.stdin is not None
    assert process.stdout is not None
    process.stdin.write((json.dumps(payload, ensure_ascii=False) + "\n").encode())
    await process.stdin.drain()
    if not expect_response:
        return None
    expected_id = payload.get("id")

    async def read_response() -> dict[str, Any]:
        for _ in range(50):
            line = await process.stdout.readline()
            if not line:
                raise ValueError("STDIO MCP 进程未返回 JSON-RPC 响应")
            response = json.loads(line.decode("utf-8", errors="replace"))
            if not isinstance(response, dict):
                raise TypeError("STDIO MCP 响应不是 JSON 对象")
            if "id" not in response and "method" in response:
                continue
            if response.get("id") != expected_id:
                raise TypeError("STDIO MCP 响应编号与请求不匹配")
            if "error" in response:
                raise ValueError(f"STDIO MCP JSON-RPC 错误：{response['error']}")
            result = response.get("result")
            if not isinstance(result, dict):
                raise TypeError("STDIO MCP 响应缺少 result")
            return result
        raise ValueError("STDIO MCP 通知过多，未在 50 条消息内返回响应")

    return await asyncio.wait_for(read_response(), timeout=STDIO_TIMEOUT_SECONDS)


async def _start_stdio_sandbox(
    *,
    command: str,
    args: list[str],
    image: str,
) -> asyncio.subprocess.Process:
    docker = shutil.which("docker")
    if not docker:
        raise ValueError("Docker 未安装，STDIO MCP 沙箱不可用")
    resolved_image = image.strip() or default_stdio_image(command)
    if not await _docker_image_exists(docker, resolved_image):
        raise ValueError(
            f"STDIO 沙箱镜像不存在：{resolved_image}；请先准备无凭据镜像，不会自动拉取"
        )
    docker_command = build_docker_stdio_command(
        command=command,
        args=args,
        image=resolved_image,
    )
    docker_command[0] = docker
    return await asyncio.create_subprocess_exec(
        *docker_command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )


async def _initialize_stdio(process: asyncio.subprocess.Process) -> None:
    await _exchange(
        process,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "AIPentest", "version": "0.1.0"},
            },
        },
    )
    await _exchange(
        process,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        expect_response=False,
    )


async def _stop_stdio(process: asyncio.subprocess.Process) -> None:
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=3)
        except TimeoutError:
            process.kill()
            await process.wait()
    if process.stdin:
        process.stdin.close()


async def probe_stdio_mcp(
    *,
    command: str,
    args: list[str],
    image: str = "",
) -> list[dict[str, Any]]:
    process = await _start_stdio_sandbox(command=command, args=args, image=image)
    try:
        await _initialize_stdio(process)
        discovered: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(20):
            result = await _exchange(
                process,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {"cursor": cursor} if cursor else {},
                },
            )
            assert result is not None
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise TypeError("STDIO MCP tools/list 响应缺少 tools 数组")
            for tool in tools:
                if isinstance(tool, dict):
                    discovered.append(
                        {
                            "name": str(tool.get("name") or "unnamed"),
                            "description": str(tool.get("description") or "")[:500],
                            "annotations": (
                                tool.get("annotations")
                                if isinstance(tool.get("annotations"), dict)
                                else {}
                            ),
                        }
                    )
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            cursor = next_cursor
        return discovered
    finally:
        await _stop_stdio(process)


async def call_stdio_mcp_tool(
    *,
    command: str,
    args: list[str],
    image: str = "",
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    if not tool_name.strip():
        raise ValueError("MCP 工具名称不能为空")
    if not isinstance(arguments, dict):
        raise TypeError("MCP 工具参数必须是 JSON 对象")
    process = await _start_stdio_sandbox(command=command, args=args, image=image)
    try:
        await _initialize_stdio(process)
        result = await _exchange(
            process,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
        )
        assert result is not None
        return normalize_mcp_tool_result(result)
    finally:
        await _stop_stdio(process)
