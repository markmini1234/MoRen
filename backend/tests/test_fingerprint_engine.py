from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import fingerprint_engine as fingerprint_module
from app import knowledge_store as knowledge_module
from app import store as store_module
from app.sources import register_source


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


def _active_knowledge_item(
    *,
    external_id: str,
    product: str,
    version_range: str,
    kind: str = "vulnerability",
) -> dict:
    created = knowledge_module.create_knowledge_item(
        {
            "kind": kind,
            "external_id": external_id,
            "title": f"{product} 测试漏洞",
            "summary": "用于指纹关联测试",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "product": product,
            "version_range": version_range,
            "version": "1.0.0",
            "confidence": 0.9,
            "payload": {"steps": ["核对版本", "验证可达性"]},
        }
    )
    knowledge_module.review_knowledge_item(
        created["id"],
        decision="approve",
        reviewer="测试",
        comment="审核",
    )
    approved = knowledge_module.review_knowledge_item(
        created["id"],
        decision="activate",
        reviewer="测试",
        comment="启用",
    )
    assert approved is not None
    return approved


def test_version_range_matching_supports_ranges_and_unknowns() -> None:
    assert fingerprint_module.version_in_range("1.25.1", "< 1.25.2") is True
    assert fingerprint_module.version_in_range("1.25.2", "< 1.25.2") is False
    assert (
        fingerprint_module.version_in_range(
            "1.5.0",
            ">= 1.2.0, < 2.0.0",
        )
        is True
    )
    assert (
        fingerprint_module.version_in_range(
            "3.0.0",
            "< 2.0.0 || >= 3.0.0",
        )
        is True
    )
    assert fingerprint_module.version_in_range("", "< 2.0.0") is None
    assert fingerprint_module.version_in_range("1.0.0", "") is None


def test_recon_fingerprint_sync_and_knowledge_match(tmp_path, monkeypatch) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查目标组件版本",
        "https://example.com/app",
        organization["scopes"],
    )
    store_module.update_task(task["id"], status="COMPLETED", phase="completed")
    store_module.add_event(
        task["id"],
        "tool",
        "同源侦察完成",
        "nginx",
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
    vulnerability = _active_knowledge_item(
        external_id="CVE-TEST-NGINX",
        product="nginx",
        version_range="< 1.25.2",
    )
    knowledge_module.create_knowledge_relation(
        source_type="knowledge_item",
        source_id=vulnerability["id"],
        relation="SUGGESTS_TEST",
        target_type="knowledge_item",
        target_id="knowledge_playbook_playbook_web_recon",
        evidence={"basis": "test"},
    )

    observations = fingerprint_module.sync_task_fingerprints(task["id"])
    nginx = next(item for item in observations if item["product"] == "nginx")
    assert nginx["version"] == "1.25.1"
    assert nginx["status"] == "candidate"
    assert nginx["confidence"] < 1
    uvicorn = next(item for item in observations if item["product"] == "uvicorn")
    assert uvicorn["version"] == ""

    matches = fingerprint_module.match_knowledge_for_task(task["id"])
    match = next(
        item
        for item in matches
        if item["knowledge_item"]["external_id"] == "CVE-TEST-NGINX"
    )
    assert match["version_match"] == "matched"
    assert "product_exact" in match["match_basis"]
    assert "version_in_range" in match["match_basis"]
    assert match["related"][0]["item"]["external_id"] == "PLAYBOOK-WEB-RECON"

    reviewed = fingerprint_module.review_fingerprint_observation(
        nginx["id"],
        status="confirmed",
        reviewer="本地操作员",
    )
    assert reviewed is not None
    assert reviewed["status"] == "confirmed"


def test_source_manifest_creates_dependency_fingerprints(tmp_path, monkeypatch) -> None:
    organization = _configure(tmp_path, monkeypatch)
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "package.json").write_text(
        '{"dependencies":{"lodash":"4.17.20","express":"^4.18.2"}}',
        encoding="utf-8",
    )
    registered = register_source(
        project_id="proj_default",
        organization=organization,
        name="dependency-demo",
        input_path=str(repository),
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查依赖组件版本",
        f"源码：{registered['name']}",
        organization["scopes"],
        mode="source",
        source_id=registered["id"],
    )
    store_module.update_task(task["id"], status="COMPLETED", phase="completed")
    _active_knowledge_item(
        external_id="CVE-TEST-LODASH",
        product="lodash",
        version_range="< 4.17.21",
    )

    observations = fingerprint_module.sync_task_fingerprints(task["id"])
    lodash = next(item for item in observations if item["product"] == "lodash")
    assert lodash["version"] == "4.17.20"
    assert lodash["source_tool"] == "source-manifest"
    assert lodash["evidence"]["kind"] == "declared_dependency"

    matches = fingerprint_module.match_knowledge_for_task(task["id"])
    assert any(
        item["knowledge_item"]["external_id"] == "CVE-TEST-LODASH"
        and item["version_match"] == "matched"
        for item in matches
    )


def test_fingerprint_matcher_uses_fts_and_preserves_partial_results(
    tmp_path,
    monkeypatch,
) -> None:
    organization = _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查 Juice Shop 指纹",
        "http://127.0.0.1:3000",
        organization["scopes"],
    )
    store_module.update_task(task["id"], status="COMPLETED", phase="completed")
    store_module.add_event(
        task["id"],
        "tool",
        "同源侦察完成",
        "OWASP Juice Shop",
        {
            "tool": "http-recon",
            "title": "OWASP Juice Shop",
            "body_excerpt": "<title>OWASP Juice Shop</title>",
            "headers": {},
        },
    )
    item = _active_knowledge_item(
        external_id="FP-TEST-JUICE",
        product="OWASP Juice Shop",
        version_range="",
        kind="fingerprint",
    )
    db_module.execute(
        """
        INSERT INTO fingerprint_matchers
          (knowledge_item_id, engine, match_key, matcher_json, product)
        VALUES (?, 'fofa', '', ?, ?)
        """,
        (
            item["id"],
            '{"value":"title==\\"OWASP Juice Shop\\""}',
            "OWASP Juice Shop",
        ),
    )

    state = fingerprint_module.sync_task_fingerprints_state(task["id"])

    assert state["status"] == "complete"
    assert state["matcher"]["matched_rows"] >= 1
    assert any(
        observation["product"] == "OWASP Juice Shop"
        and observation["source_tool"] == "matcher:fofa"
        for observation in state["observations"]
    )
    fts_count = db_module.fetch_one(
        "SELECT COUNT(*) AS count FROM fingerprint_matcher_fts"
    )
    assert fts_count is not None and fts_count["count"] == 1

    monkeypatch.setattr(
        fingerprint_module,
        "_matcher_candidates_with_status",
        lambda task_id: ([], {"status": "partial", "matched_rows": 0}),
    )
    partial = fingerprint_module.sync_task_fingerprints_state(task["id"])

    assert partial["status"] == "partial"
    assert any(
        observation["product"] == "OWASP Juice Shop"
        and observation["source_tool"] == "matcher:fofa"
        for observation in partial["observations"]
    )


def test_fofa_malformed_nested_quote_does_not_match_common_substring() -> None:
    context = {
        "status": 200,
        "headers": {},
        "header_text": "",
        "body": '<form><input content="x"></form>',
        "title": "OWASP Juice Shop",
    }
    malformed = 'body="content="Axous" || body="title="Axous Shareware Shop"'

    assert fingerprint_module._evaluate_matcher(
        "fofa", {"engine": "fofa", "value": malformed}, context
    ) is False
    assert fingerprint_module._evaluate_matcher(
        "tide", {"engine": "tide", "expr": malformed}, context
    ) is False
    assert fingerprint_module._evaluate_matcher(
        "fofa", {"engine": "fofa", "value": 'title="OWASP Juice Shop"'}, context
    ) is True
