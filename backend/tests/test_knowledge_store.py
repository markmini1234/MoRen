from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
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


def test_builtin_knowledge_seeds_and_searches(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    overview = knowledge_module.knowledge_overview()
    assert overview["items"] >= 18
    assert overview["by_kind"]["cwe"] >= 8
    assert overview["by_kind"]["playbook"] >= 4
    assert overview["sources"] >= 1
    assert overview["by_kind"].get("payload", 0) >= 1

    items, total = knowledge_module.list_knowledge_page(
        query="SQL",
        kind="cwe",
        status="active",
    )
    assert total == 1
    assert items[0]["external_id"] == "CWE-89"
    assert items[0]["payload"]["check_steps"]


def test_knowledge_source_registry_import_is_idempotent(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    items = [
        {
            "name": "NVD",
            "category": "漏洞情报",
            "url": "https://nvd.nist.gov/developers/vulnerabilities",
            "core_data": "CVE、CPE、CVSS、影响版本",
            "collection_method": "REST API",
            "priority": "P0",
            "agent_value": "漏洞评分与产品匹配",
            "trust_level": 5,
            "license_note": "public government data",
        },
        {
            "name": "Exploit-DB",
            "category": "POC / Exploit",
            "url": "https://www.exploit-db.com/",
            "core_data": "公开 Exploit、POC、研究资料",
            "collection_method": "Git / SearchSploit",
            "priority": "P0",
            "agent_value": "辅助漏洞验证",
            "trust_level": 3,
            "license_note": "需核对使用条款",
        },
    ]

    first = knowledge_module.import_knowledge_sources(items)
    second = knowledge_module.import_knowledge_sources(items)
    sources = knowledge_module.list_knowledge_sources()
    nvd = next(source for source in sources if source["name"] == "NVD")

    assert first == {"inserted": 2, "updated": 0}
    assert second == {"inserted": 0, "updated": 2}
    assert nvd["url"] == "https://nvd.nist.gov/developers/vulnerabilities"
    assert nvd["metadata"]["priority"] == "P0"
    assert nvd["metadata"]["collection_method"] == "REST API"
    assert nvd["metadata"]["agent_value"] == "漏洞评分与产品匹配"


def test_knowledge_review_transitions_are_governed(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    created = knowledge_module.create_knowledge_item(
        {
            "kind": "vulnerability",
            "external_id": "CVE-2026-1000",
            "title": "示例组件漏洞",
            "summary": "仅用于验证知识审核生命周期",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "product": "example-component",
            "version_range": "< 2.0.0",
            "version": "1.0.0",
            "confidence": 0.8,
            "payload": {"source_evidence": "advisory"},
        }
    )
    assert created["status"] == "draft"
    assert len(created["versions"]) == 1

    approved = knowledge_module.review_knowledge_item(
        created["id"],
        decision="approve",
        reviewer="本地操作员",
        comment="来源和内容已核对",
    )
    assert approved is not None
    assert approved["status"] == "approved"

    with pytest.raises(ValueError, match="不能执行 approve"):
        knowledge_module.review_knowledge_item(
            created["id"],
            decision="approve",
            reviewer="本地操作员",
            comment="重复批准",
        )

    active = knowledge_module.review_knowledge_item(
        created["id"],
        decision="activate",
        reviewer="本地操作员",
        comment="进入正式知识库",
    )
    assert active is not None
    assert active["status"] == "active"
    assert active["reviews"][0]["decision"] == "activate"

    deprecated = knowledge_module.review_knowledge_item(
        created["id"],
        decision="deprecate",
        reviewer="本地操作员",
        comment="已被新版本替代",
    )
    assert deprecated is not None
    assert deprecated["status"] == "deprecated"


def test_knowledge_import_is_idempotent_and_relations_are_unique(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    item = {
        "kind": "playbook",
        "external_id": "PLAYBOOK-IMPORT-TEST",
        "title": "导入测试 Playbook",
        "summary": "用于验证幂等导入",
        "version": "1.0.0",
        "confidence": 0.7,
        "payload": {"steps": ["检查", "记录证据"]},
    }

    first = knowledge_module.import_knowledge(
        source_name="测试来源",
        source_kind="test",
        source_url="https://example.com/advisory",
        trust_level=3,
        license_note="test-only",
        items=[item],
    )
    second = knowledge_module.import_knowledge(
        source_name="测试来源",
        source_kind="test",
        source_url="https://example.com/advisory",
        trust_level=3,
        license_note="test-only",
        items=[item],
    )

    assert first["inserted"] == 1
    assert second["skipped"] == 1
    imported, total = knowledge_module.list_knowledge_page(query="PLAYBOOK-IMPORT-TEST")
    assert total == 1
    assert imported[0]["status"] == "draft"

    relation = knowledge_module.create_knowledge_relation(
        source_type="knowledge_item",
        source_id=imported[0]["id"],
        relation="SUGGESTS_TEST",
        target_type="playbook",
        target_id="PLAYBOOK-WEB-RECON",
        evidence={"basis": "test"},
    )
    duplicate = knowledge_module.create_knowledge_relation(
        source_type="knowledge_item",
        source_id=imported[0]["id"],
        relation="SUGGESTS_TEST",
        target_type="playbook",
        target_id="PLAYBOOK-WEB-RECON",
        evidence={"basis": "updated"},
    )
    relations = knowledge_module.list_knowledge_relations(
        source_type="knowledge_item",
        source_id=imported[0]["id"],
    )

    assert len(relations) == 1
    assert duplicate["evidence"] == {"basis": "updated"}
    assert relation["relation"] == "SUGGESTS_TEST"


def test_bulk_review_activates_filtered_drafts_without_item_by_item_clicks(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    for index in range(3):
        knowledge_module.create_knowledge_item(
            {
                "kind": "vulnerability",
                "external_id": f"CVE-2026-BULK-{index}",
                "title": f"Bulk vulnerability {index}",
                "summary": "Bulk review test",
                "version": "1.0.0",
                "confidence": 0.9,
                "payload": {"index": index},
            }
        )

    first = knowledge_module.bulk_review_knowledge_items(
        kind="vulnerability",
        source_id=None,
        status=None,
        query="BULK",
        decision="approve_and_activate",
        reviewer="本地操作员",
        comment="批量审核测试",
        max_items=2,
    )
    second = knowledge_module.bulk_review_knowledge_items(
        kind="vulnerability",
        source_id=None,
        status=None,
        query="BULK",
        decision="approve_and_activate",
        reviewer="本地操作员",
        comment="批量审核测试",
        max_items=2,
    )
    active, total = knowledge_module.list_knowledge_page(
        kind="vulnerability",
        status="active",
        query="BULK",
    )

    assert first["matched"] == 2
    assert first["updated"] == 2
    assert first["remaining"] == 1
    assert second["matched"] == 1
    assert second["updated"] == 1
    assert second["remaining"] == 0
    assert second["target_status"] == "active"
    assert total == 3
    assert all(item["status"] == "active" for item in active)
    assert all(item["reviews"][0]["decision"] == "approve_and_activate" for item in [
        knowledge_module.get_knowledge_item(item["id"]) for item in active
    ])
