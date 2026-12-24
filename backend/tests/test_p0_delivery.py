from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.report import render_ledger_markdown_report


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


def test_reproduction_persists_and_renders_in_report(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default",
        "本地测试单位",
        "AUTH-001",
        ["https://example.com"],
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "复现测试",
        "https://example.com",
        ["https://example.com"],
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="任意文件上传导致 RCE",
        severity="CRITICAL",
        status="CONFIRMED",
        category="file-upload",
        cwe="CWE-434",
        cve="",
        asset="https://example.com",
        endpoint="POST /upload.php",
        evidence={
            "method": "POST",
            "url": "https://example.com/upload.php",
            "status": 200,
            "headers": {},
            "verification": "reproduced",
        },
        reproduction={
            "entry_point": "POST /upload.php",
            "prerequisites": ["无需登录"],
            "steps": [
                {
                    "request": "POST /upload.php HTTP/1.1\\nContent-Type: multipart/form-data",
                    "response": "HTTP/1.1 200 OK\\n/uploads/shell.php",
                    "expected": "上传成功",
                    "proves": "文件可写入",
                    "exchange_id": "traffic_upload_1",
                }
            ],
            "provenance": "intent-1",
        },
        impact="可执行任意代码",
        remediation="校验扩展名和 MIME",
        source="worker",
        fingerprint="p0-repro-test",
    )
    loaded = store_module.get_finding(finding["id"])
    assert loaded["reproduction"]["steps"][0]["exchange_id"] == "traffic_upload_1"

    markdown = render_ledger_markdown_report(
        organization,
        [loaded],
        tasks=[task],
    )
    assert "### 4.5 复现步骤" in markdown
    assert "traffic_upload_1" in markdown
    assert "无需登录" in markdown


def test_persistent_exploration_graph_records_intent_and_finding(
    tmp_path, monkeypatch
):
    _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default",
        "图测试单位",
        "AUTH-002",
        ["https://example.com"],
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "图测试",
        "https://example.com",
        ["https://example.com"],
    )
    intent = store_module.create_runtime_intent(
        task["id"],
        agent="worker",
        objective="检查上传接口",
        paths=["/upload.php"],
        source="planner",
        idempotency_key="p0-graph-intent",
        metadata={"parent_ids": [f"goal:{task['id']}"]},
    )
    store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="上传接口暴露",
        severity="MEDIUM",
        status="NEEDS_REVIEW",
        category="exposure",
        cwe="CWE-200",
        cve="",
        asset="https://example.com",
        endpoint="/upload.php",
        evidence={"intent_id": intent["id"], "verification": "observed"},
        impact="暴露接口",
        remediation="限制访问",
        source="worker",
        fingerprint="p0-graph-finding",
    )
    graph = store_module.get_task_exploration_graph(task["id"])
    node_ids = {node["id"] for node in graph["nodes"]}
    assert f"goal:{task['id']}" in node_ids
    assert f"intent:{intent['id']}" in node_ids
    assert any(node["kind"] == "finding" for node in graph["nodes"])
    assert any(edge["relation"] == "yields" for edge in graph["edges"])


def test_mcp_agent_binding_and_deferred_visibility(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    worker_server = store_module.create_mcp_server(
        name="worker-only",
        transport="streamable_http",
        endpoint="https://mcp.example.test",
        bearer_token_env="",
        headers={},
        env_headers={},
        stdio_command="",
        stdio_args=[],
        stdio_image="",
        description="test",
        category="custom",
        agent_keys=["worker"],
        skill_keys=["sql-injection-testing"],
        deferred=True,
        enabled=True,
    )
    assert worker_server["agent_keys"] == ["worker"]
    assert worker_server["skill_keys"] == ["sql-injection-testing"]
    assert store_module.list_mcp_servers_for_agent("planner") == []
    # deferred + skill 绑定：未解锁技能时不可见
    assert store_module.list_mcp_servers_for_agent("worker") == []
    assert (
        len(
            store_module.list_mcp_servers_for_agent(
                "worker",
                unlocked_skills=["sql-injection-testing"],
            )
        )
        == 1
    )
    # 解锁不相关技能仍然不可见
    assert (
        store_module.list_mcp_servers_for_agent(
            "worker",
            unlocked_skills=["xss-testing"],
        )
        == []
    )


def test_mcp_role_binding_is_visible_to_runtime_consumers(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    server = store_module.create_mcp_server(
        name="recon-knowledge",
        transport="streamable_http",
        endpoint="https://mcp.example.test",
        bearer_token_env="",
        headers={},
        env_headers={},
        stdio_command="",
        stdio_args=[],
        stdio_image="",
        description="test",
        category="custom",
        agent_keys=["recon"],
        skill_keys=[],
        deferred=False,
        enabled=True,
    )
    assert [item["id"] for item in store_module.list_mcp_servers_for_agent("recon")] == [
        server["id"]
    ]
    assert [item["id"] for item in store_module.list_mcp_servers_for_agent("worker")] == [
        server["id"]
    ]


def test_runtime_bridge_seeds_marks_and_finalizes_surface_intents(
    tmp_path, monkeypatch
):
    _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default",
        "桥接测试单位",
        "AUTH-003",
        ["https://example.com"],
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "桥接测试",
        "https://example.com",
        ["https://example.com"],
    )
    from app.agent import runtime_bridge

    intents = runtime_bridge.seed_surface_intents(
        task["id"],
        ["/a", "/b"],
        agent="agent_loop",
        source="agent_loop",
    )
    assert len(intents) == 2
    graph = store_module.get_task_exploration_graph(task["id"])
    intent_nodes = [n for n in graph["nodes"] if n["kind"] == "intent"]
    assert len(intent_nodes) == 2
    assert any(
        e["relation"] == "derived_from"
        and e["source_id"] == f"goal:{task['id']}"
        for e in graph["edges"]
    )

    runtime_bridge.mark_path_intent(
        task["id"], path="/a", status="COMPLETED",
        result={"status": 200},
    )
    runtime_bridge.finalize_surface_intents(
        task["id"], seen_paths=["/a"], reason="test"
    )
    statuses = {
        item["paths"][0]: item["status"]
        for item in store_module.list_runtime_intents(task["id"])
    }
    assert statuses["/a"] == "COMPLETED"
    assert statuses["/b"] == "SKIPPED"


def test_goal_decomposition_creates_child_goals(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default",
        "目标测试单位",
        "AUTH-004",
        ["https://example.com"],
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "验证越权读取；验证文件上传导致命令执行；检查调试接口暴露",
        "https://example.com",
        ["https://example.com"],
    )
    graph = store_module.get_task_exploration_graph(task["id"])
    goals = [n for n in graph["nodes"] if n["kind"] == "goal"]
    assert len(goals) >= 3
    assert any(
        edge["relation"] == "derived_from"
        and edge["source_id"] == f"goal:{task['id']}"
        for edge in graph["edges"]
    )
