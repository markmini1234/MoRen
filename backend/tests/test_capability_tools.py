import asyncio
import shutil
from pathlib import Path

from app.agent import tooling


def test_new_tool_descriptors_exist():
    for tool_id in ("trufflehog", "baddns", "wcvs", "supply-chain", "ai-attack-surface"):
        assert tool_id in tooling.TOOL_DESCRIPTORS
        assert tool_id in tooling.TOOL_BINARY_ENV


def test_missing_tool_reports_not_installed_not_fake(tmp_path):
    if shutil.which("baddns"):
        return  # installed here; skip the not-installed assertion
    descriptor = tooling.TOOL_DESCRIPTORS["baddns"]
    assert descriptor.runtime_status().status == "not_installed"
    result = asyncio.run(
        tooling.execute_tool(
            "baddns",
            asset="example.com",
            source_path=None,
            target="http://example.com",
            work_dir=tmp_path,
            approval_granted=True,
        )
    )
    assert result.status == "not_installed"
    assert result.findings == []
    assert "未安装" in (result.coverage.get("limitation") or "")
