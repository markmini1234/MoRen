from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import knowledge_query as knowledge_query_module
from app.knowledge_query import (
    KnowledgeQuerySpec,
    query_knowledge,
    query_research_knowledge,
)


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


def test_research_can_query_active_knowledge_with_evidence_requirements(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(cwe="CWE-89", limit=3),
    )

    item = next(
        entry
        for entry in result["items"]
        if entry["id"] == "knowledge_cwe_cwe_89"
    )
    assert item["status"] == "active"
    assert item["required_evidence"]
    assert item["false_positive_notes"]
    assert result["returned_count"] <= 3


def test_knowledge_query_returns_empty_result_without_fabricating_matches(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(text="完全不存在的唯一知识查询词", limit=3),
    )

    assert result["items"] == []
    assert result["returned_count"] == 0
    assert result["matched_count"] == 0


def test_knowledge_query_rejects_roles_without_readonly_knowledge_access(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    with pytest.raises(ValueError, match="不允许查询知识中枢"):
        query_knowledge(
            "finding_reporter",
            KnowledgeQuerySpec(cwe="CWE-89"),
        )


def test_validation_role_can_query_readonly_knowledge(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)

    result = query_knowledge(
        "exploit_validation",
        KnowledgeQuerySpec(cwe="CWE-89", limit=3),
    )

    assert result["returned_count"] <= 3


async def test_research_can_combine_local_and_live_source_results(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)
    captured: dict[str, str] = {}

    async def fake_live_query(*, query: str, provider_ids=None):
        captured["query"] = query
        return {
            "query": query,
            "normalized_cve": "CVE-2026-12345",
            "status": "ok",
            "results": [
                {
                    "provider_id": "nvd",
                    "external_id": "CVE-2026-12345",
                    "title": "示例漏洞",
                }
            ],
            "runs": [
                {
                    "id": "nvd",
                    "name": "NVD",
                    "status": "ok",
                    "count": 1,
                }
            ],
            "limitations": [],
        }

    monkeypatch.setattr(
        knowledge_query_module,
        "query_live_sources",
        fake_live_query,
    )

    result = await query_research_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(
            cwe="CWE-89",
            text="CVE-2026-12345",
            include_live=True,
            limit=3,
        ),
    )

    assert result["items"]
    assert result["live_sources"]["status"] == "ok"
    assert result["live_sources"]["returned_count"] == 1
    assert result["live_sources"]["results"][0]["external_id"] == "CVE-2026-12345"
    assert captured["query"] == "CWE-89 CVE-2026-12345"
