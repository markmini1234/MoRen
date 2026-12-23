from app.report import (
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    safe_code_fence,
)


def test_report_preserves_statuses_scope_and_evidence() -> None:
    task = {
        "id": "task_demo",
        "target": "http://127.0.0.1:8000/lab/demo",
        "status": "COMPLETED",
        "model_used": "",
        "created_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
        "result_summary": "形成了有证据支持的发现。",
        "scope_snapshot": ["http://127.0.0.1:8000"],
    }
    organization = {
        "name": "本地授权靶场",
        "authorization_ref": "LAB-ONLY",
    }
    findings = [
        {
            "id": "vuln_demo",
            "title": "敏感配置暴露",
            "severity": "HIGH",
            "status": "CONFIRMED",
            "category": "sensitive-exposure",
            "cwe": "CWE-538",
            "cve": "",
            "asset": "http://127.0.0.1:8000/lab/demo",
            "endpoint": "/.env",
            "source": "Native Agent",
            "impact": "直接读取配置。",
            "remediation": "移出 Web 根目录。",
            "evidence": {"status": 200, "redacted_sample": ["JWT_SECRET=<redacted>"]},
        }
    ]

    report = render_markdown_report(task, organization, findings)

    assert "授权范围快照" in report
    assert "`http://127.0.0.1:8000`" in report
    assert "验证状态：CONFIRMED" in report
    assert "JWT_SECRET=<redacted>" in report


def test_evidence_cannot_break_out_of_markdown_code_fence() -> None:
    payload = "header value with ``` embedded"
    fence = safe_code_fence(payload)

    assert fence == "````"


def test_json_and_sarif_reports_preserve_source_locations() -> None:
    task = {
        "id": "task_source",
        "mode": "source",
        "status": "COMPLETED",
        "target": "源码：demo",
        "prompt": "审计源码",
        "scope_snapshot": ["example.com"],
        "result_summary": "发现硬编码凭证",
        "model_used": "",
        "coverage": {"mode": "source"},
        "created_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
    }
    organization = {
        "id": "org_lab",
        "name": "测试单位",
        "authorization_ref": "AUTH-1",
        "scopes": ["example.com"],
    }
    finding = {
        "id": "vuln_1",
        "task_id": "task_source",
        "project_id": "proj_default",
        "organization_id": "org_lab",
        "title": "源码中疑似硬编码凭证",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "category": "hardcoded-secret",
        "cwe": "CWE-798",
        "cve": "",
        "asset": "demo",
        "endpoint": "src/config.py",
        "evidence": {
            "evidence_kind": "source",
            "file": "src/config.py",
            "line": 12,
            "snippet": "api_key = '<redacted>'",
            "verification": "规则命中",
        },
        "impact": "凭证可能泄露",
        "remediation": "轮换凭证",
        "source": "Native Source Rules",
        "fingerprint": "abc",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }

    json_report = render_json_report(task, organization, [finding], [])
    sarif = render_sarif_report(task, [finding])

    assert json_report["findings"][0]["id"] == "vuln_1"
    sarif_result = sarif["runs"][0]["results"][0]
    assert sarif_result["ruleId"] == "CWE-798"
    assert sarif_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/config.py"
    assert sarif_result["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_poc_gate_excludes_unconfirmed_and_dedupes() -> None:
    task = {
        "id": "task_gate", "mode": "web", "status": "COMPLETED", "target": "http://t",
        "prompt": "x", "scope_snapshot": ["http://t"], "result_summary": "", "model_used": "",
        "coverage": {}, "created_at": "2026-01-01T00:00:00+00:00", "finished_at": None,
    }
    organization = {"id": "o", "name": "n", "authorization_ref": "a", "scopes": ["http://t"]}
    base = {
        "id": "v1", "task_id": "t", "project_id": "p", "organization_id": "o",
        "title": "SQL 注入", "severity": "HIGH", "category": "sqli", "cwe": "CWE-89",
        "cve": "", "asset": "http://t", "endpoint": "GET /search", "impact": "", "remediation": "",
        "source": "codex", "evidence": {}, "created_at": "", "updated_at": "",
    }
    unconfirmed = {**base, "id": "v2", "status": "NEEDS_REVIEW"}
    confirmed = {**base, "id": "v3", "status": "CONFIRMED"}
    report = render_json_report(task, organization, [unconfirmed, confirmed], [])
    # 两个同端点同问题桶的条目被合并成 1 条，且确认优先 → 计入 confirmed
    assert len(report["findings"]) == 1
    assert report["findings"][0]["status"] == "CONFIRMED"
    assert report["poc_gate"]["confirmed"] == 1
    assert report["poc_gate"]["duplicates_merged"] == 1

    # 只有待复核 → 不进 confirmed、sarif 无结果
    only_unconfirmed = {**base, "id": "v4", "status": "NEEDS_REVIEW"}
    j = render_json_report(task, organization, [only_unconfirmed], [])
    assert j["findings"] == []
    assert len(j["unconfirmed_findings"]) == 1
    s = render_sarif_report(task, [only_unconfirmed])
    assert s["runs"][0]["results"] == []
    md = render_markdown_report(task, organization, [only_unconfirmed])
    assert "待复核" in md and "未计入确认" in md
