from app.knowledge_query import (
    KnowledgeQuerySpec,
    KNOWLEDGE_DOMAINS,
    query_knowledge,
    route_domains,
)


def test_route_domains_cve_for_product_or_cwe():
    assert route_domains(KnowledgeQuerySpec(cwe="CWE-89")) == {"cve"}
    assert route_domains(KnowledgeQuerySpec(product="nginx", version="1.18")) == {"cve"}


def test_route_domains_technique_for_method_wording():
    assert "technique" in route_domains(KnowledgeQuerySpec(text="如何测试 SQL 注入"))


def test_route_domains_payload_and_validator():
    assert "payload" in route_domains(KnowledgeQuerySpec(text="xss payload 载荷 绕过"))
    assert route_domains(KnowledgeQuerySpec(text="证据完整性 validator 校验")) == {"validator"}


def test_explicit_domains_are_honored_and_walled():
    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(domains=("validator",), text="证据 校验", limit=5),
    )
    assert result["query"]["domains"] == ["validator"]
    assert result["corrective"] is False
    assert result["items"], "should return validator-domain items"
    assert all(item["kind"] == "validator" for item in result["items"])
    assert all(item["domain"] == "validator" for item in result["items"])


def test_cve_domain_filters_to_vulnerability_kinds():
    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(cwe="CWE-89", limit=5),
    )
    assert result["query"]["domains"] == ["cve"]
    for item in result["items"]:
        assert item["kind"] in {"vulnerability", "cwe"}
        assert "score" in item and "domain" in item


def test_technique_query_returns_scored_items_with_domain():
    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(text="SQL 注入测试方法", limit=5),
    )
    assert result["query"]["domains"] == ["technique"]
    assert result["returned_count"] >= 1
    assert all("score" in item and "domain" in item for item in result["items"])
    assert set(result["query"]["domains"]).issubset(KNOWLEDGE_DOMAINS)


def test_role_without_query_permission_is_rejected():
    import pytest

    with pytest.raises(ValueError):
        query_knowledge("finding_reporter", KnowledgeQuerySpec(cwe="CWE-89"))


def test_payload_corpus_seeded_and_retrievable(tmp_path, monkeypatch):
    from dataclasses import replace

    from app import config as config_module
    from app import db as db_module
    from app import store as store_module

    cfg = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "t.db",
        workspaces_dir=tmp_path / "w",
    )
    monkeypatch.setattr(db_module, "config", cfg)
    monkeypatch.setattr(store_module, "config", cfg)
    db_module.initialize_database()

    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(text="反射型XSS怎么测", limit=3),
    )
    kinds = [item["kind"] for item in result["items"]]
    assert "payload" in kinds
    assert all(item["domain"] in KNOWLEDGE_DOMAINS for item in result["items"])
