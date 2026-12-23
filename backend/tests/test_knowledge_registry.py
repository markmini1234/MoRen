from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import knowledge_registry as registry_module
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


def test_tool_rule_bindings_and_deprecation_gate(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    bindings = registry_module.resolve_rule_bindings("semgrep")
    assert len(bindings) == 1
    assert bindings[0]["external_id"] == "RULE-SEMGREP-LOCAL"
    assert bindings[0]["version"] == "1.0.0"
    assert registry_module.ensure_tool_rules_active("nmap")[0]["external_id"] == "RULE-NMAP-LOCAL"

    rule_id = "knowledge_rule_rule_semgrep_local"
    deprecated = knowledge_module.review_knowledge_item(
        rule_id,
        decision="deprecate",
        reviewer="测试",
        comment="停用规则验证执行门禁",
    )
    assert deprecated is not None
    assert deprecated["status"] == "deprecated"
    assert registry_module.resolve_rule_bindings("semgrep") == []
    with pytest.raises(ValueError, match="缺少 Active 规则"):
        registry_module.ensure_tool_rules_active("semgrep")


def test_validator_gate_requires_active_validator_and_valid_evidence(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    valid_http = {
        "method": "GET",
        "url": "https://example.com/.env",
        "status": 200,
        "headers": {"content-type": "text/plain"},
        "verification": "响应包含多组环境变量键值",
    }

    allowed = registry_module.validate_confirmation_with_registry(valid_http)
    assert allowed["allowed"] is True
    assert allowed["validator"]["external_id"] == "VALIDATOR-HTTP-EVIDENCE"

    invalid = {"method": "GET", "url": "https://example.com/.env"}
    denied = registry_module.validate_confirmation_with_registry(invalid)
    assert denied["allowed"] is False
    assert "证据字段不完整" in denied["error"]

    knowledge_module.review_knowledge_item(
        "knowledge_validator_validator_http_evidence",
        decision="deprecate",
        reviewer="测试",
        comment="停用验证器",
    )
    gated = registry_module.validate_confirmation_with_registry(valid_http)
    assert gated["allowed"] is False
    assert "未注册或未启用" in gated["error"]


def test_builtin_playbooks_have_rule_relations(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    relations = knowledge_module.list_knowledge_relations(
        source_type="knowledge_item",
        source_id="knowledge_playbook_playbook_source_dataflow",
    )
    assert {item["target_id"] for item in relations} >= {
        "knowledge_rule_rule_native_source",
        "knowledge_rule_rule_semgrep_local",
    }
