from dataclasses import replace
from pathlib import Path

import pytest
from pydantic import ValidationError

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.orchestrator import NativeOrchestrator
from app.models import TaskCreate
from app.sources import register_source


def test_source_tasks_can_enable_readonly_mcp() -> None:
    task = TaskCreate(
        organization_id="org_c658c3e98b88",
        prompt="审计源码并利用知识库方法论复核候选漏洞",
        mode="source",
        source_id="src_demo",
        mcp_enabled=True,
    )
    assert task.mcp_enabled is True

    with pytest.raises(ValidationError, match="API Recon"):
        TaskCreate(
            organization_id="org_c658c3e98b88",
            prompt="审计源码并运行 API Recon",
            mode="source",
            source_id="src_demo",
            api_recon_enabled=True,
        )


async def test_source_task_runs_native_rules_and_records_coverage(
    tmp_path: Path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr("app.agent.tooling.shutil.which", lambda _: None)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None

    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / ".env").write_text(
        "API_KEY=secret-value-123456\nDEBUG=true\n",
        encoding="utf-8",
    )
    (repository / "app.py").write_text(
        "def handler(request):\n    return eval(request.args['x'])\n",
        encoding="utf-8",
    )
    registered = register_source(
        project_id="proj_default",
        organization=organization,
        name="demo-source",
        input_path=str(repository),
    )
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="审计源码快照中的硬编码凭证和危险执行模式",
        target=f"源码：{registered['name']}",
        scope_snapshot=organization["scopes"],
        mode="source",
        source_id=registered["id"],
    )

    await NativeOrchestrator()._run(task["id"])

    completed = store_module.get_task(task["id"])
    assert completed is not None
    assert completed["status"] == "COMPLETED"
    findings = store_module.list_findings(task_id=task["id"])
    assert any(finding["status"] == "CONFIRMED" for finding in findings)
    assert any(finding["category"] == "code-execution" for finding in findings)
    executions = store_module.list_tool_executions(task["id"])
    assert executions[0]["tool_id"] == "native-source"
    assert executions[0]["status"] == "COMPLETED"
    assert executions[0]["coverage"]["rule_registry"][0]["external_id"] == "RULE-NATIVE-SOURCE"
    limitations = completed["coverage"]["limitations"]
    assert any("Semgrep" in item for item in limitations)

    (Path(registered["snapshot_path"]) / ".env").unlink()
    retest = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="复测源码快照中的硬编码凭证和危险执行模式",
        target=f"源码：{registered['name']}",
        scope_snapshot=organization["scopes"],
        mode="source",
        source_id=registered["id"],
        parent_task_id=task["id"],
    )
    await NativeOrchestrator()._run(retest["id"])

    retest_completed = store_module.get_task(retest["id"])
    assert retest_completed is not None
    assert retest_completed["status"] == "COMPLETED"
    retest_summary = retest_completed["coverage"]["retest"]
    assert retest_summary["fixed_count"] == 2
    assert retest_summary["persistent_count"] == 1
    old_env = next(
        finding
        for finding in findings
        if finding["title"] == "源码快照包含明文环境凭证"
    )
    updated_old_env = store_module.get_finding(old_env["id"])
    assert updated_old_env is not None
    assert updated_old_env["status"] == "FIXED"
