from __future__ import annotations

from app.db import fetch_one, initialize_database
from app.finding_naming import normalize_finding_titles
from app.store import (
    create_organization,
    create_task_record,
    list_findings_page,
    upsert_finding,
)


def test_bilingual_finding_naming_strips_endpoint_and_normalizes() -> None:
    jwt = normalize_finding_titles(
        "Forged JWT with alg=none accepted",
        cwe="CWE-347",
        category="codex",
        endpoint="/rest/user/whoami",
    )
    assert jwt["title_zh"].startswith("JWT 认证绕过")
    assert "alg=none" in jwt["title_zh"]
    assert jwt["title_en"].startswith("JWT Authentication Bypass")
    assert "/rest/user/whoami" not in jwt["title_zh"]
    assert "/rest/user/whoami" not in jwt["title_en"]

    leak = normalize_finding_titles(
        "Password Hash Leak via Unauthenticated /rest/admin/application-configuration",
        cwe="CWE-200",
        category="codex",
        endpoint="/rest/admin/application-configuration",
    )
    assert "/rest/admin/application-configuration" not in leak["title_zh"]
    assert "/rest/admin/application-configuration" not in leak["title_en"]
    assert "密码哈希" in leak["title_zh"]
    assert leak["type_en"] == "Sensitive Credential Exposure"

    write_bug = normalize_finding_titles(
        "Arbitrary File Write via Restful-Continue (Path Traversal in filename)",
        cwe="CWE-22",
        category="codex",
        endpoint="/rest/continue-code",
    )
    assert write_bug["title_zh"].startswith("任意文件写入")
    assert "filename" in write_bug["title_zh"]
    assert write_bug["title_en"].startswith("Arbitrary File Write")


def test_list_findings_page_joins_task_metadata_and_occurrence_count(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "naming.db"
    cfg = type(
        "C",
        (),
        {
            "db_path": db_path,
            "data_dir": tmp_path,
            "workspaces_dir": tmp_path / "ws",
            "host": "127.0.0.1",
            "port": 8000,
        },
    )()
    monkeypatch.setattr("app.config.config", cfg, raising=False)
    monkeypatch.setattr("app.db.config", cfg, raising=False)
    initialize_database(db_path)

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(
        project["id"], "Demo Org", "AUTH-1", ["http://localhost:3000"]
    )
    t1 = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="审计 http://localhost:3000 认证与越权",
        target="http://localhost:3000",
        scope_snapshot=["http://localhost:3000"],
        mode="codex",
    )
    t2 = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="复测 http://localhost:3000 认证绕过",
        target="http://localhost:3000",
        scope_snapshot=["http://localhost:3000"],
        mode="codex",
    )
    for task in (t1, t2):
        upsert_finding(
            task_id=task["id"],
            project_id=project["id"],
            organization_id=org["id"],
            title="Forged JWT with alg=none accepted",
            severity="CRITICAL",
            status="NEEDS_REVIEW",
            category="codex",
            cwe="CWE-347",
            cve="",
            asset="http://localhost:3000",
            endpoint="/rest/user/whoami",
            evidence={"method": "GET", "url": "http://localhost:3000/rest/user/whoami"},
            impact="可伪造任意身份",
            remediation="禁用 alg=none",
            source="Codex Agent",
            fingerprint="fp_jwt_alg_none",
        )

    items, total = list_findings_page(
        organization_id=org["id"], deduplicate=True, limit=20, offset=0
    )
    assert total == 1
    item = items[0]
    assert item["occurrence_count"] == 2
    assert item["task_mode"] == "codex"
    assert item["task_name"].startswith("Codex · ")
    assert "http://localhost:3000" not in item["task_name"]
    assert item["title_zh"].startswith("JWT 认证绕过")
    assert item["title_en"].startswith("JWT Authentication Bypass")
    assert item["first_seen_at"]
