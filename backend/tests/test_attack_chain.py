from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.attack_chain.runtime import (
    WaveLaneResult,
    WaveLaneSpec,
    finish_autonomous_wave,
    finish_followup_wave,
    finish_verification_stage,
    start_autonomous_wave,
    start_followup_wave,
    start_verification_stage,
)


def test_autonomous_wave_persists_dag_blackboard_and_coverage(
    tmp_path, monkeypatch
) -> None:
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
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="自主协作测试",
        target="http://127.0.0.1:8000/lab/demo",
        scope_snapshot=organization["scopes"],
        mode="autonomous",
    )

    wave = start_autonomous_wave(
        task["id"],
        model="demo-model",
        lanes=[
            WaveLaneSpec(
                role_id="vulnerability_research",
                objective="执行低影响只读验证",
                paths=("/", "/openapi.json"),
            ),
            WaveLaneSpec(
                role_id="exploit_validation",
                objective="执行受控状态变更验证",
                paths=("/debug",),
            ),
        ],
    )
    finish_autonomous_wave(
        task["id"],
        wave,
        results={
            "vulnerability_research": WaveLaneResult(
                status="COMPLETED",
                probes_returned=2,
            ),
            "exploit_validation": WaveLaneResult(
                status="COMPLETED",
                probes_returned=1,
            ),
        },
    )
    verification_run_id = start_verification_stage(
        task["id"],
        wave,
        model="demo-model",
    )
    finish_verification_stage(
        task["id"],
        wave,
        verification_run_id,
        checked=2,
        confirmed=1,
        needs_review=1,
        downgraded=0,
    )
    followup = start_followup_wave(
        task["id"],
        model="demo-model",
        paths=["/debug/extra"],
        depends_on=[
            lane["subtask_id"]
            for lane in wave["lanes"].values()
        ],
        reason="首轮发现调试接口，追加验证路径。",
        agent="Vulnerability Research Agent",
        objective="验证调试入口是否泄露额外运行时状态",
    )
    finish_followup_wave(
        task["id"],
        followup,
        probes_returned=1,
        findings=1,
    )

    subtasks = store_module.list_subtasks(task["id"])
    assert len(subtasks) == 5
    assert {item["agent"] for item in subtasks} == {
        "Orchestrator",
        "Vulnerability Research Agent",
        "Exploit Validation Agent",
        "Evidence Verifier",
    }
    assert all(item["status"] == "COMPLETED" for item in subtasks)
    blackboard = db_module.fetch_all(
        "SELECT * FROM blackboard_entries WHERE task_id = ?",
        (task["id"],),
    )
    assert any(row["key"] == "autonomous.wave.results" for row in blackboard)
    assert any(row["key"] == "autonomous.followup.results" for row in blackboard)
    followup_subtask = next(
        item for item in subtasks if item["id"] == followup["subtask_id"]
    )
    assert followup_subtask["objective"] == "验证调试入口是否泄露额外运行时状态"
    coverage = db_module.fetch_all(
        "SELECT * FROM coverage_entries WHERE task_id = ?",
        (task["id"],),
    )
    assert len(coverage) == 4
    checkpoints = store_module.list_task_checkpoints(task["id"])
    assert {item["stage"] for item in checkpoints} == {
        "autonomous_wave",
        "evidence_verification",
        "autonomous_followup",
    }
    for title, category, cwe, status, fingerprint in (
        ("Hardcoded secret", "hardcoded-secret", "CWE-798", "CONFIRMED", "fp-secret"),
        ("SQL injection", "INJECTION", "CWE-89", "NEEDS_REVIEW", "fp-sql"),
    ):
        store_module.upsert_finding(
            task_id=task["id"],
            project_id="proj_default",
            organization_id=organization["id"],
            title=title,
            severity="HIGH",
            status=status,
            category=category,
            cwe=cwe,
            cve="",
            asset="http://127.0.0.1:8000/lab/demo",
            endpoint="app.py" if fingerprint == "fp-sql" else ".env",
            evidence={
                "evidence_kind": "source",
                "file": "app.py",
                "line": 1,
                "snippet": "SECRET=demo",
                "verification": "v",
            },
            impact="impact",
            remediation="fix",
            source="Native Source Analysis",
            fingerprint=fingerprint,
        )
    graph = store_module.build_task_graph(task["id"])
    assert len(graph["nodes"]) >= 6
    assert any(edge["relation"] == "depends_on" for edge in graph["edges"])
    assert any(edge["relation"] == "credential_context_for" for edge in graph["edges"])
    assert {node["kind"] for node in graph["nodes"]} >= {"goal", "intent", "finding"}
    assert {asset["kind"] for asset in graph["assets"]} >= {"web_asset"}
    assert any(
        edge["relation"] in {"exposes", "hosts"}
        for edge in graph["asset_edges"]
    )
    assert any(anchor["role"] == "affects" for anchor in graph["anchors"])
    pending_edges = store_module.list_semantic_edges(task_id=task["id"], status="NEEDS_REVIEW")
    assert len(pending_edges) >= 1
    assert pending_edges[0]["evidence"]["question"]
    assert pending_edges[0]["evidence"]["source_finding"]["title"] == "Hardcoded secret"
    assert pending_edges[0]["evidence"]["target_finding"]["title"] == "SQL injection"
    assert pending_edges[0]["evidence"]["verification_steps"]
    reviewed = store_module.review_attack_edge(
        pending_edges[0]["id"],
        decision="CONFIRMED",
        reviewer="本地操作员",
    )
    assert reviewed is not None
    assert reviewed["status"] == "CONFIRMED"
    second_task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="第二个同资产任务",
        target="http://127.0.0.1:8000/lab/demo",
        scope_snapshot=organization["scopes"],
    )
    second_graph = store_module.build_task_graph(second_task["id"])
    assert second_graph["nodes"][0]["task_id"] == second_task["id"]
    first_asset_ids = {asset["id"] for asset in graph["assets"]}
    second_asset_ids = {asset["id"] for asset in second_graph["assets"]}
    assert first_asset_ids & second_asset_ids
    assert all(
        row["count"] == 1
        for row in db_module.fetch_all(
            """
            SELECT COUNT(*) AS count
            FROM asset_nodes
            GROUP BY organization_id, kind, natural_key
            """
        )
    )


def test_semantic_chain_review_only_keeps_meaningful_high_risk_candidates(
    tmp_path, monkeypatch
) -> None:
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
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="语义关系质量门测试",
        target="源码：测试快照",
        scope_snapshot=organization["scopes"],
        mode="source",
    )
    findings = (
        ("硬编码凭据", "hardcoded-secret", "CWE-798", "HIGH", "NEEDS_REVIEW", "fp-a"),
        ("SQL 注入", "INJECTION", "CWE-89", "HIGH", "NEEDS_REVIEW", "fp-b"),
        ("命令注入", "INJECTION", "CWE-78", "HIGH", "NEEDS_REVIEW", "fp-c"),
    )
    for title, category, cwe, severity, status, fingerprint in findings:
        store_module.upsert_finding(
            task_id=task["id"],
            project_id="proj_default",
            organization_id=organization["id"],
            title=title,
            severity=severity,
            status=status,
            category=category,
            cwe=cwe,
            cve="",
            asset="源码：测试快照",
            endpoint=f"{fingerprint}.py",
            evidence={"file": f"{fingerprint}.py", "verification": "test"},
            impact="impact",
            remediation="fix",
            source="Native Source Analysis",
            fingerprint=fingerprint,
        )

    graph = store_module.build_task_graph(task["id"])
    assert not [
        edge for edge in graph["edges"] if edge["relation"] == "credential_context_for"
    ]

    connection = db_module.connect()
    try:
        connection.execute(
            "UPDATE findings SET status = 'CONFIRMED' WHERE title = '硬编码凭据'"
        )
        connection.commit()
    finally:
        connection.close()

    refreshed = store_module.build_task_graph(task["id"])
    semantic_edges = [
        edge
        for edge in refreshed["edges"]
        if edge["relation"] == "credential_context_for"
    ]
    assert len(semantic_edges) == 2
    assert all(
        edge["status"] == "NEEDS_REVIEW"
        and edge["evidence"]["source_finding"]["title"] == "硬编码凭据"
        for edge in semantic_edges
    )


def test_concurrent_graph_rebuild_does_not_collide_on_node_ids(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="并发攻击图重建测试",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
    )

    with ThreadPoolExecutor(max_workers=4) as executor:
        graphs = list(
            executor.map(
                store_module.build_task_graph,
                [task["id"]] * 8,
            )
        )

    assert all(graph["nodes"] for graph in graphs)
    assert len(store_module.get_task_graph(task["id"])["nodes"]) == len(graphs[0]["nodes"])


def test_api_recon_fact_nodes_are_scoped_to_each_task(tmp_path, monkeypatch) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    task_ids = []
    for index in range(2):
        task = store_module.create_task_record(
            project_id="proj_default",
            organization_id="org_lab",
            prompt=f"API Recon 任务 {index}",
            target="https://example.com",
            scope_snapshot=["https://example.com"],
        )
        store_module.update_task(
            task["id"],
            coverage={
                "api_recon": {
                    "status": "completed",
                    "endpoints": ["/api/items"],
                    "scripts_fetched": 1,
                    "requests_made": 1,
                }
            },
        )
        task_ids.append(task["id"])

    first_graph = store_module.build_task_graph(task_ids[0])
    second_graph = store_module.build_task_graph(task_ids[1])

    assert all(
        node["task_id"] == task_ids[0]
        for node in first_graph["nodes"]
        if node["kind"] == "fact"
    )
    assert all(
        node["task_id"] == task_ids[1]
        for node in second_graph["nodes"]
        if node["kind"] == "fact"
    )
