from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import hypothesis_engine as hypothesis_module
from app import knowledge_store as knowledge_module
from app import store as store_module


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


def _active_vulnerability(
    external_id: str,
    product: str,
    version_range: str,
    severity: str = "HIGH",
) -> dict:
    created = knowledge_module.create_knowledge_item(
        {
            "kind": "vulnerability",
            "external_id": external_id,
            "title": f"{product} 测试漏洞",
            "summary": "用于假设评分测试",
            "severity": severity,
            "cwe": "CWE-89",
            "product": product,
            "version_range": version_range,
            "version": "1.0.0",
            "confidence": 0.9,
            "payload": {"check_steps": ["确认版本", "验证入口可达性"]},
        }
    )
    knowledge_module.review_knowledge_item(
        created["id"],
        decision="approve",
        reviewer="测试",
        comment="审核",
    )
    active = knowledge_module.review_knowledge_item(
        created["id"],
        decision="activate",
        reviewer="测试",
        comment="启用",
    )
    assert active is not None
    return active


def test_hypotheses_are_explainable_ranked_and_human_reviewed(
    tmp_path, monkeypatch
) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查目标组件已知漏洞",
        "https://example.com/app",
        organization["scopes"],
    )
    store_module.update_task(task["id"], status="COMPLETED", phase="completed")
    store_module.add_event(
        task["id"],
        "tool",
        "同源侦察完成",
        "组件指纹",
        {
            "tool": "http-recon",
            "fingerprint": [
                {
                    "type": "header",
                    "name": "server",
                    "value": "uvicorn, nginx/1.25.1",
                }
            ],
        },
    )
    nginx = _active_vulnerability(
        "CVE-HYP-NGINX",
        "nginx",
        "< 1.25.2",
    )
    _active_vulnerability(
        "CVE-HYP-UVICORN",
        "uvicorn",
        "< 1.0.0",
        severity="MEDIUM",
    )
    knowledge_module.create_knowledge_relation(
        source_type="knowledge_item",
        source_id=nginx["id"],
        relation="SUGGESTS_TEST",
        target_type="knowledge_item",
        target_id="knowledge_playbook_playbook_web_recon",
        evidence={"basis": "test"},
    )

    hypotheses = hypothesis_module.build_task_hypotheses(task["id"])

    assert len(hypotheses) == 2
    top = hypotheses[0]
    assert "nginx" in top["title"].lower()
    assert top["confidence"] > 0
    assert top["scoring"]["impact"] == 0.85
    assert {"match", "evidence", "reachability", "verifiability", "cost", "risk"} <= set(
        top["scoring"]
    )
    assert any(item["type"] == "fingerprint" for item in top["supporting_evidence"])
    assert any(item["type"] == "knowledge" for item in top["supporting_evidence"])
    assert any(
        item["type"] == "related_knowledge"
        and item["external_id"] == "PLAYBOOK-WEB-RECON"
        for item in top["supporting_evidence"]
    )
    assert any("指纹仍是候选" in item for item in top["counter_evidence"])
    assert any("读取 Playbook" in step for step in top["next_steps"])

    unknown_version = next(item for item in hypotheses if "uvicorn" in item["title"])
    assert any("版本范围尚未确认" in item for item in unknown_version["counter_evidence"])

    tags, hypotheses_by_tag = hypothesis_module.hypothesis_nuclei_tags(hypotheses)
    assert tags == ["sqli"]
    assert top["id"] in hypotheses_by_tag["sqli"]

    recorded = hypothesis_module.record_hypothesis_action(
        top["id"],
        action_kind="sqli",
        outcome="matched",
        action_ref="GET /search",
        finding_ids=["finding-1"],
        detail="受控差分命中",
    )
    assert recorded is not None
    assert recorded["status"] == "tested"
    action = next(
        item
        for item in recorded["supporting_evidence"]
        if item.get("type") == "validation_action"
    )
    assert action["finding_ids"] == ["finding-1"]

    accepted = hypothesis_module.update_hypothesis_status(
        top["id"],
        status="accepted",
        reviewer="本地操作员",
    )
    assert accepted is not None
    assert accepted["status"] == "accepted"
    tested = hypothesis_module.update_hypothesis_status(
        top["id"],
        status="tested",
        reviewer="本地操作员",
    )
    assert tested is not None
    assert tested["status"] == "tested"


def test_openapi_operations_generate_endpoint_hypotheses(
    tmp_path,
    monkeypatch,
) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查 API 输入边界",
        "https://example.com",
        organization["scopes"],
    )
    store_module.update_task(
        task["id"],
        coverage={
            "api_recon": {
                "status": "completed",
                "operations": [
                    {
                        "method": "POST",
                        "path": "/users/v1/register",
                        "parameters": [],
                        "body_fields": ["username", "password"],
                        "source": "openapi",
                    },
                    {
                        "method": "GET",
                        "path": "/users/{username}",
                        "parameters": [
                            {
                                "name": "username",
                                "location": "path",
                            }
                        ],
                        "body_fields": [],
                        "source": "openapi",
                    },
                ],
            }
        },
    )
    store_module.build_task_graph(task["id"])

    hypotheses = hypothesis_module.build_task_hypotheses(task["id"])

    assert any(
        item["hypothesis_type"] == "input_validation"
        and "POST /users/v1/register" in item["title"]
        for item in hypotheses
    )
    assert any(
        any(
            evidence.get("type") == "openapi_operation"
            and evidence.get("path") == "/users/{username}"
            for evidence in item["supporting_evidence"]
        )
        for item in hypotheses
    )
