from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.agent.tooling import execute_tool, tool_available


pytestmark = pytest.mark.skipif(
    os.environ.get("AIPENTEST_RUN_LIVE_RUNNER_TESTS") != "1",
    reason="设置 AIPENTEST_RUN_LIVE_RUNNER_TESTS=1 后才运行真实 Runner 契约测试",
)


@pytest.mark.parametrize("tool_id", ["strix", "shannon", "pentagi"])
def test_live_runner_is_detected(tool_id: str) -> None:
    assert tool_available(tool_id), f"{tool_id} 未安装或未配置"


async def test_live_strix_contract(tmp_path: Path) -> None:
    target = os.environ.get("AIPENTEST_STRIX_LIVE_TARGET", "")
    if not target:
        pytest.skip("缺少 AIPENTEST_STRIX_LIVE_TARGET")
    result = await execute_tool(
        "strix",
        asset=target,
        source_path=None,
        target=target,
        work_dir=tmp_path / "strix",
        prompt="Authorized live runner contract test. Low-impact quick scan only.",
    )
    assert result.status == "COMPLETED"
    assert result.tool_id == "strix"


async def test_live_shannon_contract(tmp_path: Path) -> None:
    target = os.environ.get("AIPENTEST_SHANNON_LIVE_TARGET", "")
    source = os.environ.get("AIPENTEST_SHANNON_LIVE_SOURCE", "")
    if not target or not source:
        pytest.skip("缺少 AIPENTEST_SHANNON_LIVE_TARGET 或 AIPENTEST_SHANNON_LIVE_SOURCE")
    result = await execute_tool(
        "shannon",
        asset="live-source",
        source_path=Path(source),
        target=target,
        work_dir=tmp_path / "shannon",
    )
    assert result.status == "COMPLETED"
    assert result.tool_id == "shannon"


async def test_live_pentagi_contract(tmp_path: Path) -> None:
    target = os.environ.get("AIPENTEST_PENTAGI_LIVE_TARGET", "")
    if not target:
        pytest.skip("缺少 AIPENTEST_PENTAGI_LIVE_TARGET")
    result = await execute_tool(
        "pentagi",
        asset=target,
        source_path=None,
        target=target,
        work_dir=tmp_path / "pentagi",
        prompt="Authorized live PentAGI contract test. Do not expand scope.",
    )
    assert result.status == "COMPLETED"
    assert result.coverage.get("flow_id")
