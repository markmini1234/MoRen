from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import main as main_module
from app import store as store_module
from app.agent.orchestrator import NativeOrchestrator, _task_requirement


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    return organization


async def test_continuation_keeps_thread_context_without_retest_diff(
    tmp_path, monkeypatch
) -> None:
    organization = _configure(tmp_path, monkeypatch)
    target = organization["scopes"][0]
    root = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="检查调试接口和敏感文件暴露",
        target=target,
        scope_snapshot=organization["scopes"],
        mode="web",
    )
    store_module.update_task(
        root["id"],
        status="COMPLETED",
        progress=100,
        phase="completed",
        result_summary="已发现调试端点，但认证态覆盖仍不完整。",
        coverage={"limitations": ["未验证认证后的业务接口"]},
    )
    store_module.upsert_finding(
        task_id=root["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="调试端点暴露内部状态",
        severity="MEDIUM",
        status="NEEDS_REVIEW",
        category="信息泄露",
        cwe="CWE-200",
        cve="",
        asset=target,
        endpoint="/debug/state",
        evidence={"status_code": 200, "body_excerpt": "build=dev"},
        impact="内部构建信息可能辅助后续攻击。",
        remediation="在非调试环境中关闭端点。",
        source="Native Web Probe",
        fingerprint="conversation-debug-endpoint",
    )

    started: list[str] = []
    monkeypatch.setattr(
        main_module.orchestrator,
        "start",
        lambda task_id: started.append(task_id),
    )

    child = await main_module.continue_task(
        root["id"],
        main_module.TaskContinuationCreate(
            message="优先检查认证上下文下的管理接口与越权边界"
        ),
    )

    members = store_module.list_conversation_tasks(child["id"])
    assert [item["id"] for item in members] == [root["id"], child["id"]]
    assert all(item["organization_id"] == organization["id"] for item in members)
    assert started == [child["id"]]
    assert child["organization_id"] == organization["id"]
    assert child["parent_task_id"] == root["id"]
    assert child["task_config"]["relation"] == "continuation"
    assert child["task_config"]["conversation_root_id"] == root["id"]

    continuation = child["task_config"]["continuation"]
    assert continuation["previous_prompt"] == root["prompt"]
    assert continuation["previous_summary"] == "已发现调试端点，但认证态覆盖仍不完整。"
    assert continuation["previous_findings"][0]["title"] == "调试端点暴露内部状态"
    assert continuation["previous_limitations"] == ["未验证认证后的业务接口"]

    requirement = _task_requirement(child)
    assert "优先检查认证上下文下的管理接口与越权边界" in requirement
    assert "已发现调试端点，但认证态覆盖仍不完整。" in requirement
    assert "调试端点暴露内部状态" in requirement
    assert "未验证认证后的业务接口" in requirement

    coverage = NativeOrchestrator()._finalize_retest(
        child,
        [],
        {"tools": []},
    )
    assert "retest" not in coverage
