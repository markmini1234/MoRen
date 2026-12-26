from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import knowledge_router as router_module
from app.knowledge_query import KnowledgeQuerySpec


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(config_module, "config", test_config)
    monkeypatch.setattr(db_module, "config", test_config)
    db_module.initialize_database()
    router_module._CACHE.clear()
    router_module._REVISION_BY_PATH.clear()


def test_knowledge_packet_cache_is_scoped_and_explicit(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    calls = []

    def fake_query(role_id, spec):
        calls.append((role_id, spec))
        return {
            "items": [
                {
                    "id": "knowledge_1",
                    "kind": "payload",
                    "domain": "payload",
                    "title": "SQL 注入载荷",
                    "score": 20,
                    "confidence": 0.9,
                    "required_evidence": ["错误差分"],
                    "payload_excerpt": "' OR 1=1--",
                }
            ],
            "nuclei_tags": ["sqli"],
            "returned_count": 1,
        }

    monkeypatch.setattr(router_module, "query_knowledge", fake_query)

    first = router_module.resolve_stage_knowledge(
        role_id="vulnerability_research",
        stage_id="research",
        cwe="CWE-89",
        text="SQL 注入",
    )
    second = router_module.resolve_stage_knowledge(
        role_id="vulnerability_research",
        stage_id="research",
        cwe="CWE-89",
        text="SQL 注入",
    )

    assert first["status"] == "complete"
    assert first["items"][0]["required_evidence"] == ["错误差分"]
    assert first["cache_hit"] is False
    assert second["cache_hit"] is True
    assert len(calls) == 1


def test_knowledge_packet_marks_partial_failure(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    calls = 0

    def fake_query(role_id, spec):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("index temporarily unavailable")
        return {
            "items": [{"id": "knowledge_1", "title": "规则"}],
            "returned_count": 1,
            "nuclei_tags": [],
        }

    monkeypatch.setattr(router_module, "query_knowledge", fake_query)
    packet = router_module.resolve_stage_knowledge(
        role_id="exploit_validation",
        stage_id="validate",
        queries=(
            KnowledgeQuerySpec(cwe="CWE-89"),
            KnowledgeQuerySpec(text="IDOR"),
        ),
        use_cache=False,
    )

    assert packet["status"] == "partial"
    assert packet["items"][0]["id"] == "knowledge_1"
    assert packet["errors"] == ["RuntimeError: index temporarily unavailable"]


def test_stage_knowledge_policy_rejects_role_mismatch(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    with pytest.raises(ValueError, match="知识角色应为"):
        router_module.resolve_stage_knowledge(
            role_id="vulnerability_research",
            stage_id="validate",
            text="IDOR",
        )


def test_empty_context_does_not_issue_unbounded_query(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)

    packet = router_module.resolve_stage_knowledge(
        role_id="vulnerability_research",
        stage_id="research",
    )

    assert packet["status"] == "empty_context"
    assert packet["items"] == []
