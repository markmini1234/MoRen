from __future__ import annotations

import asyncio

from app.agent.browser_probe import (
    analyze_browser_snapshot,
    is_browser_request_allowed,
    run_browser_recon,
)
from app.agent.tooling import TOOL_DESCRIPTORS
from app.agent_capabilities import (
    _builtin_capability_scopes,
    builtin_agent_capabilities,
    is_unsupported_post_exploit_capability,
)
from app.db import fetch_one, initialize_database
from app.detection_engineering import (
    build_finding_detection_guidance,
    build_report_detection_engineering,
)
from app.report import (
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)


def test_post_exploit_skills_disabled_by_default_and_unscoped(tmp_path, monkeypatch) -> None:
    caps = {c["id"]: c for c in builtin_agent_capabilities()}
    ad_skill = caps.get("skill-hack-active-directory-kerberos-attacks")
    if ad_skill is not None:
        assert is_unsupported_post_exploit_capability(ad_skill) is True
        assert ad_skill["default_enabled"] == 0
        assert ad_skill["content"]["execution_support"] == "reference_only"
        assert _builtin_capability_scopes(ad_skill) == ()

    web_skills = [
        c for c in caps.values()
        if c["kind"] == "skill" and c["content"]["execution_support"] == "executable"
    ]
    assert len(web_skills) >= 5
    assert all(c["default_enabled"] == 1 for c in web_skills)

    db_path = tmp_path / "caps.db"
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

    if ad_skill is not None:
        row = fetch_one(
            "SELECT enabled FROM agent_capabilities WHERE id = ?",
            (ad_skill["id"],),
        )
        assert row is not None
        assert row["enabled"] == 0


def test_browser_probe_scope_and_snapshot_analysis() -> None:
    scopes = ["http://127.0.0.1:8000"]
    assert is_browser_request_allowed("http://127.0.0.1:8000/app", "GET", scopes) is True
    assert is_browser_request_allowed("http://127.0.0.1:8000/app", "POST", scopes) is False
    assert is_browser_request_allowed("https://evil.example/a", "GET", scopes) is False
    assert is_browser_request_allowed("http://169.254.169.254/latest", "GET", ["169.254.169.254"]) is False
    assert "playwright-browser" in TOOL_DESCRIPTORS

    findings = analyze_browser_snapshot(
        "http://127.0.0.1:8000",
        {
            "document_status": 200,
            "document_headers": {"Content-Type": "text/html; charset=utf-8"},
            "dom_canary": "aipdom1234",
            "canary_dom_html": "<div><aipdom1234></div>",
        },
    )
    cwes = {f.cwe for f in findings}
    assert "CWE-1021" in cwes
    assert "CWE-79" in cwes
    assert all(f.status == "NEEDS_REVIEW" for f in findings)


def test_browser_recon_honestly_reports_unavailable_when_missing(monkeypatch) -> None:
    monkeypatch.setattr("app.agent.browser_probe.browser_probe_available", lambda: False)
    result = asyncio.run(
        run_browser_recon("http://127.0.0.1:8000", ["http://127.0.0.1:8000"])
    )
    assert result["status"] == "unavailable"
    assert result["endpoints"] == []


def test_detection_engineering_and_report_integration() -> None:
    finding = {
        "id": "vuln_sqli_1",
        "title": "SQL 注入",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "category": "sql-injection",
        "cwe": "CWE-89",
        "asset": "http://127.0.0.1:8000",
        "endpoint": "/api/users/search",
        "impact": "可读取数据库内容",
        "remediation": "使用参数化查询",
        "source": "Native Agent",
        "evidence": {
            "evidence_kind": "web",
            "method": "GET",
            "url": "http://127.0.0.1:8000/api/users/search",
            "status": 500,
            "headers": {"content-type": "application/json"},
            "verification": "触发数据库语法报错",
        },
    }
    guidance = build_finding_detection_guidance(finding)
    assert guidance["attack"]["technique_id"] == "T1190"
    assert "attack.t1190" in guidance["attack"]["tags"]
    assert "cs-uri-stem|contains: \"/api/users/search\"" in guidance["sigma_rule_yaml"]

    summary = build_report_detection_engineering([finding])
    assert len(summary["attack_coverage"]) == 1
    assert len(summary["rules"]) == 1

    task = {
        "id": "task_1",
        "mode": "web",
        "status": "COMPLETED",
        "target": "http://127.0.0.1:8000",
        "prompt": "test",
        "scope_snapshot": ["http://127.0.0.1:8000"],
        "result_summary": "ok",
        "model_used": "none",
        "coverage": {},
        "created_at": "2026-12-26T00:00:00Z",
        "finished_at": "2026-12-26T00:01:00Z",
    }
    org = {
        "id": "org_1",
        "name": "Local",
        "authorization_ref": "AUTH-1",
        "scopes": ["http://127.0.0.1:8000"],
    }

    md = render_markdown_report(task, org, [finding])
    assert "防御与检测工程建议" in md
    assert "T1190" in md
    assert "status: experimental" in md

    js = render_json_report(task, org, [finding])
    assert "detection_engineering" in js
    assert js["findings"][0]["detection_guidance"]["attack"]["technique_id"] == "T1190"

    sarif = render_sarif_report(task, [finding])
    rule_tags = sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert "attack.t1190" in rule_tags
