from __future__ import annotations

import pytest

from app.agent.http_guard import evaluate_http_probe_guard
from app.agent.request_spec import PlannedProbe
from app.db import initialize_database
from app.domain_probes import build_domain_probes
from app.fingerprint_engine import match_product_version
from app.knowledge_query import KnowledgeQuerySpec, query_knowledge


def test_domain_probes_includes_non_user_path_parameters() -> None:
    operations = [
        {
            "method": "GET",
            "path": "/api/items/{item_id}",
            "parameters": [{"name": "item_id", "location": "path"}],
            "body_fields": [],
        }
    ]
    probes = build_domain_probes(operations, domains={"injection"}, max_probes=20)
    assert any(
        "/api/items/" in probe.path and probe.validation and probe.validation.kind == "error_signature"
        for probe in probes
    )


def test_fingerprint_short_name_does_not_false_match_unrelated_product() -> None:
    item = {
        "product": "Django",
        "version_range": "<4.0",
        "payload": {},
    }
    assert match_product_version("go", "1.22", item) is None
    assert match_product_version("js", "1.0", item) is None
    assert match_product_version("c", "1.0", item) is None
    assert match_product_version("Apache Log4j", "2.14.1", {
        "product": "Log4j2",
        "version_range": "<2.15.0",
        "payload": {},
    }) is not None


def test_knowledge_query_handles_quotes_only_input(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "kq.db"
    cfg = type("C", (), {"db_path": db_path, "data_dir": tmp_path, "workspaces_dir": tmp_path / "ws", "host": "127.0.0.1", "port": 8000})()
    monkeypatch.setattr("app.config.config", cfg, raising=False)
    monkeypatch.setattr("app.db.config", cfg, raising=False)
    initialize_database(db_path)
    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(text='"""', limit=5),
    )
    assert isinstance(result["items"], list)


def test_http_guard_inspects_headers_and_multipart_files(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "guard.db"
    cfg = type("C", (), {"db_path": db_path, "data_dir": tmp_path, "workspaces_dir": tmp_path / "ws", "host": "127.0.0.1", "port": 8000})()
    monkeypatch.setattr("app.config.config", cfg, raising=False)
    monkeypatch.setattr("app.db.config", cfg, raising=False)
    initialize_database(db_path)

    from app.store import create_organization, create_task_record, fetch_one

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(
        project["id"], "Test Org", "AUTH-1", ["http://127.0.0.1:8000"]
    )
    task = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="test http://127.0.0.1:8000",
        target="http://127.0.0.1:8000",
        scope_snapshot=["http://127.0.0.1:8000"],
        mode="web",
    )
    probe = PlannedProbe(method="GET", path="/api/ping", purpose="test")
    allowed, result = evaluate_http_probe_guard(
        task,
        probe,
        extra_headers={"X-Callback": "http://169.254.169.254/latest/meta-data/"},
    )
    assert not allowed
    assert result and result.get("blocked") is True


def test_fingerprint_evaluators_block_sunlogin_douphp_h5s_noise() -> None:
    from app.fingerprint_engine import _eval_dismap, _eval_ehole, _eval_fingers

    juice_ctx = {
        "body": "<html><head><title>OWASP Juice Shop</title></head><body class='mat-app-background theme-blue'>web shop</body></html>",
        "header_text": "content-type: text/html; charset=utf-8",
        "title": "OWASP Juice Shop",
        "script_src": "",
        "favicon_hashes": set(),
    }
    sunlogin_matcher = {
        "matchers": [
            {"field": "body", "type": "regex", "value": '("msg":"Verification failure")'},
            {"field": "header", "type": "regex", "value": "(application/json|text/html)"},
        ],
        "mode": "and",
    }
    assert _eval_dismap(sunlogin_matcher, juice_ctx) is False

    douphp_matcher = {
        "keywords": ["Powered by DouPHP", "DouPHP", "theme"],
        "location": "body",
        "method": "keyword",
    }
    assert _eval_ehole(douphp_matcher, juice_ctx) is False
    assert _eval_ehole(douphp_matcher, {**juice_ctx, "body": "Powered by DouPHP 1.6"}) is True

    h5s_matcher = {
        "rules": [{"regexps": {"body": ["h5s视频平台|web"]}}],
        "type": "fingers",
    }
    assert _eval_fingers(h5s_matcher, juice_ctx) is False
    assert _eval_fingers(h5s_matcher, {**juice_ctx, "body": "欢迎使用 h5s视频平台"}) is True


def test_finding_dedupe_merges_fullwidth_parens_and_global_jwt_alg_none() -> None:
    from app.finding_dedupe import canonical_finding_fingerprint, dedupe_bucket

    fp1 = canonical_finding_fingerprint(
        "http://localhost:3000",
        "JWT alg=none 未签名令牌被接受导致管理员认证绕过",
        "GET /api/Users",
    )
    fp2 = canonical_finding_fingerprint(
        "http://localhost:3000",
        "JWT alg=none 签名绕过",
        "/api/Users（Authorization: alg=none）",
    )
    fp3 = canonical_finding_fingerprint(
        "http://localhost:3000",
        "Forged JWT with alg=none accepted",
        "GET /rest/basket/1",
    )
    assert fp1 == fp2 == fp3
    assert dedupe_bucket("Admin Registration via POST /api/Users") == "massassign"


def test_delete_organization_cascades_and_enforces_guardrails(tmp_path, monkeypatch) -> None:
    from app.db import fetch_one, initialize_database
    from app.store import (
        create_organization,
        create_task_record,
        delete_organization,
        get_organization,
        update_task,
        upsert_finding,
    )

    db_path = tmp_path / "org_del.db"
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
    monkeypatch.setattr("app.store.config", cfg, raising=False)
    initialize_database(db_path)

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org_default = fetch_one("SELECT * FROM organizations ORDER BY created_at ASC LIMIT 1")
    # 只有一个单位时拒绝删除
    with pytest.raises(ValueError, match="至少需要保留一个授权单位"):
        delete_organization(org_default["id"])

    org2 = create_organization(
        project["id"], "Temp Org", "AUTH-TEMP", ["http://127.0.0.1:9999"]
    )
    task = create_task_record(
        project_id=project["id"],
        organization_id=org2["id"],
        prompt="test http://127.0.0.1:9999",
        target="http://127.0.0.1:9999",
        scope_snapshot=["http://127.0.0.1:9999"],
        mode="web",
    )
    # 存在排队/运行中任务时拒绝删除
    with pytest.raises(ValueError, match="运行中或排队中"):
        delete_organization(org2["id"])

    update_task(task["id"], status="COMPLETED", phase="completed")
    upsert_finding(
        task_id=task["id"],
        project_id=project["id"],
        organization_id=org2["id"],
        title="Test Finding",
        severity="LOW",
        status="NEEDS_REVIEW",
        category="info",
        cwe="CWE-200",
        cve="",
        asset="http://127.0.0.1:9999",
        endpoint="/",
        evidence={"method": "GET", "url": "http://127.0.0.1:9999/"},
        impact="none",
        remediation="none",
        source="Native Agent",
        fingerprint="fp_temp_del",
    )
    deleted = delete_organization(org2["id"])
    assert deleted is not None
    assert deleted["id"] == org2["id"]
    assert get_organization(org2["id"]) is None
    assert fetch_one("SELECT * FROM tasks WHERE organization_id = ?", (org2["id"],)) is None
    assert fetch_one("SELECT * FROM findings WHERE organization_id = ?", (org2["id"],)) is None


def test_codex_report_finding_rejects_zero_evidence_and_matches_dirty_paths(tmp_path, monkeypatch) -> None:
    from app.agent.codex_mcp_server import _exec_tool
    from app.db import fetch_one, initialize_database
    from app.store import create_organization, create_task_record, record_tool_execution
    from app.traffic_store import record_traffic_exchange

    db_path = tmp_path / "codex_gate.db"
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
    monkeypatch.setattr("app.store.config", cfg, raising=False)
    monkeypatch.setattr("app.traffic_store.config", cfg, raising=False)
    initialize_database(db_path)

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(
        project["id"], "Gate Org", "AUTH-G", ["http://localhost:3000"]
    )
    t_empty = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="test http://localhost:3000",
        target="http://localhost:3000",
        scope_snapshot=["http://localhost:3000"],
        mode="codex",
    )
    monkeypatch.setenv("AIPENTEST_TASK_ID", t_empty["id"])

    # 1) 0 流量且无非 Web 工具执行 → 直接拒收
    rejected = _exec_tool(
        "report_finding",
        {
            "title": "Forged JWT with alg=none accepted",
            "endpoint": "/rest/user/whoami",
            "severity": "critical",
            "evidence": "编造的 200 响应",
        },
    )
    assert rejected.get("rejected") is True
    assert fetch_one("SELECT * FROM findings WHERE task_id = ?", (t_empty["id"],)) is None

    # 2) 记录真实流量后，即使 endpoint 带全角括号与 ?query 也能精确匹配并入库
    record_traffic_exchange(
        task_id=t_empty["id"],
        organization_id=org["id"],
        tool_id="recon",
        method="GET",
        url="http://localhost:3000/rest/products/search?q=apple",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"status":"success"}',
        response_truncated=False,
        duration_ms=10,
        content_type="application/json",
    )
    accepted_web = _exec_tool(
        "report_finding",
        {
            "title": "SQL 注入",
            "endpoint": "GET /rest/products/search?q=1（测试备注）",
            "severity": "high",
            "evidence": "真实返回 200",
        },
    )
    assert accepted_web.get("rejected") is not True
    saved_web = fetch_one("SELECT * FROM findings WHERE task_id = ?", (t_empty["id"],))
    assert saved_web is not None

    # 3) 非 Web 工具（dependency-audit）执行后，无 HTTP 流量也允许以 evidence_kind='tool' 上报（不误杀）
    t_sca = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="sca http://localhost:3000",
        target="http://localhost:3000",
        scope_snapshot=["http://localhost:3000"],
        mode="codex",
    )
    monkeypatch.setenv("AIPENTEST_TASK_ID", t_sca["id"])
    record_tool_execution(
        task_id=t_sca["id"],
        tool_id="dependency-audit",
        tool_name="Dependency Audit (SCA)",
        action_level=1,
        status="COMPLETED",
        exit_code=0,
        output_path="",
        finding_count=1,
        duration_ms=5,
        coverage={},
    )
    accepted_sca = _exec_tool(
        "report_finding",
        {
            "title": "前端依赖存在已知漏洞",
            "endpoint": "package.json",
            "severity": "medium",
            "evidence": "dependency_audit 命中 CVE",
        },
    )
    assert accepted_sca.get("rejected") is not True
    saved_sca = fetch_one("SELECT * FROM findings WHERE task_id = ?", (t_sca["id"],))
    assert saved_sca is not None
    assert '"evidence_kind": "tool"' in saved_sca["evidence"]


def test_codex_report_finding_rejects_410_and_status_mismatch_and_sorts_confirmed_first(tmp_path, monkeypatch) -> None:
    from app.agent.codex_mcp_server import _exec_tool
    from app.db import fetch_one, initialize_database
    from app.store import (
        create_organization,
        create_task_record,
        list_findings_page,
        upsert_finding,
    )
    from app.traffic_store import record_traffic_exchange

    db_path = tmp_path / "consistency.db"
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
    monkeypatch.setattr("app.store.config", cfg, raising=False)
    monkeypatch.setattr("app.traffic_store.config", cfg, raising=False)
    initialize_database(db_path)

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(project["id"], "Gate2", "AUTH-2", ["http://localhost:3000"])
    task = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="test http://localhost:3000",
        target="http://localhost:3000",
        scope_snapshot=["http://localhost:3000"],
        mode="codex",
    )
    monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])

    # 1) 410 Gone 端点拒绝作为漏洞上报
    tx410 = record_traffic_exchange(
        task_id=task["id"],
        organization_id=org["id"],
        tool_id="codex",
        method="POST",
        url="http://localhost:3000/file-upload",
        response_status=410,
        response_headers={"content-type": "text/plain"},
        response_body=b"Gone",
        response_truncated=False,
        duration_ms=5,
        content_type="text/plain",
    )
    r410 = _exec_tool(
        "report_finding",
        {
            "title": "XXE 文件泄露",
            "endpoint": "/file-upload",
            "exchange_id": tx410["id"],
            "evidence": "返回 /etc/passwd",
        },
    )
    assert r410.get("rejected") is True
    assert "410" in r410.get("reason", "")

    # 2) 真实返回 401，但描述声称返回 200 → 矛盾拒收
    tx401 = record_traffic_exchange(
        task_id=task["id"],
        organization_id=org["id"],
        tool_id="codex",
        method="GET",
        url="http://localhost:3000/api/Users",
        response_status=401,
        response_headers={"content-type": "application/json"},
        response_body=b'{"error":"Unauthorized"}',
        response_truncated=False,
        duration_ms=5,
        content_type="application/json",
    )
    r_mismatch = _exec_tool(
        "report_finding",
        {
            "title": "未授权列出全部账号",
            "endpoint": "/api/Users",
            "exchange_id": tx401["id"],
            "evidence": "GET /api/Users 返回 200 且列出全部用户",
        },
    )
    assert r_mismatch.get("rejected") is True
    assert "矛盾" in r_mismatch.get("reason", "")

    # 3) list_findings_page 默认把 CONFIRMED 排在 NEEDS_REVIEW 之前（即使后者标 CRITICAL）
    upsert_finding(
        task_id=task["id"],
        project_id=project["id"],
        organization_id=org["id"],
        title="Unconfirmed Critical",
        severity="CRITICAL",
        status="NEEDS_REVIEW",
        category="codex",
        cwe="",
        cve="",
        asset="http://localhost:3000",
        endpoint="/a",
        evidence={"status": 200},
        impact="",
        remediation="",
        source="Codex Agent",
        fingerprint="fp_unconf",
    )
    upsert_finding(
        task_id=task["id"],
        project_id=project["id"],
        organization_id=org["id"],
        title="Confirmed Medium",
        severity="MEDIUM",
        status="CONFIRMED",
        category="codex",
        cwe="",
        cve="",
        asset="http://localhost:3000",
        endpoint="/b",
        evidence={
            "method": "GET",
            "url": "http://localhost:3000/b",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "verification": "已独立复测确认",
        },
        impact="",
        remediation="",
        source="Codex Agent",
        fingerprint="fp_conf",
    )
    items, _ = list_findings_page(organization_id=org["id"], deduplicate=True)
    assert items[0]["status"] == "CONFIRMED"
    assert items[1]["status"] == "NEEDS_REVIEW"
