from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import knowledge_store as knowledge_store_module
from app import store as store_module
from app.knowledge_tagging import backfill_knowledge_cwe, infer_cwe


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, knowledge_store_module):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()


def test_infer_cwe_prefers_specific_patterns() -> None:
    assert infer_cwe("Java deserialization RCE via readObject") == "CWE-502"
    assert infer_cwe("登录接口存在弱口令") == "CWE-521"
    assert infer_cwe("SQL 注入：union select 回显") == "CWE-89"
    assert infer_cwe("完全无关的运维手册") == ""


def test_knowledge_item_gets_cwe_at_insert_time(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    created = knowledge_store_module.create_knowledge_item(
        {
            "kind": "payload",
            "external_id": "test-deserialization",
            "title": "Java deserialization gadget chain",
            "summary": "ysoserial CommonsCollections payload",
            "payload": {"payloads": ["java -jar ysoserial.jar CC6 'id'"]},
        }
    )

    assert created["cwe"] == "CWE-502"


def test_backfill_tags_legacy_items_without_cwe(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    created = knowledge_store_module.create_knowledge_item(
        {
            "kind": "payload",
            "external_id": "legacy-path-traversal",
            "title": "目录遍历读取任意文件",
            "summary": "path traversal via ../",
            "payload": {"payloads": ["../../../../etc/passwd"]},
        }
    )
    db_module.execute(
        "UPDATE knowledge_items SET cwe = '', status = 'active' WHERE id = ?",
        (created["id"],),
    )

    first = backfill_knowledge_cwe()
    second = backfill_knowledge_cwe()

    assert first["tagged"] >= 1
    assert first["by_cwe"]["CWE-22"] >= 1
    assert second["tagged"] == 0
    row = db_module.fetch_one(
        "SELECT cwe FROM knowledge_items WHERE id = ?", (created["id"],)
    )
    assert row["cwe"] == "CWE-22"
