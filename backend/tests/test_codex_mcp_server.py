import json
import threading
from dataclasses import replace
from typing import Any

import httpx

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_store_module
from app.agent import codex_mcp_server as mcp


def _stub_sandbox_ready(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "sandbox_status",
        lambda **kwargs: {
            "image_ready": True,
            "status": "ready",
            "image": "python:3.12-slim",
            "detail": "stub",
        },
    )


def test_profile_sessions_parse_cookie_header(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "list_auth_profiles",
        lambda organization_id=None: [
            {"id": "profile_1", "name": "普通A", "role": "低权限"}
        ],
    )
    monkeypatch.setattr(
        mcp,
        "get_auth_profile_secret",
        lambda profile_id: {"secret_headers": {"cookie": "sid=abc123; theme=dark"}},
    )
    sessions = mcp._profile_sessions({"organization_id": "org_1"})
    assert sessions["auth:profile_1"]["cookies"] == {
        "sid": "abc123",
        "theme": "dark",
    }
    assert mcp._resolve_session(
        {"organization_id": "org_1"}, "普通A"
    )["cookies"]["sid"] == "abc123"


def test_report_finding_matches_absolute_url_and_strips_method(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "_task",
        lambda: {
            "id": "task_1",
            "target": "https://example.test",
            "scope_snapshot": ["https://example.test"],
            "project_id": "proj",
            "organization_id": "org",
        },
    )
    monkeypatch.setattr(
        mcp,
        "_codex_traffic",
        lambda task_id: [
            {
                "id": "traffic_1",
                "url": "https://example.test/admin/login",
                "method": "GET",
                "response_status": 200,
            }
        ],
    )
    captured: dict[str, object] = {}
    bound: list[tuple[str, list[dict[str, str]]]] = []

    def fake_upsert(**kwargs):
        captured.update(kwargs)
        return {"id": "vuln_1", **kwargs}

    monkeypatch.setattr(mcp, "upsert_finding", fake_upsert)
    monkeypatch.setattr(
        mcp,
        "bind_finding_traffic",
        lambda finding_id, refs: bound.append((finding_id, refs)) or [],
    )
    result = mcp._exec_tool(
        "report_finding",
        {
            "title": "后台入口暴露",
            "severity": "low",
            "endpoint": "GET https://example.test/admin/login",
            "evidence": "GET /admin 307 -> /admin/login 200",
        },
    )
    assert result["has_evidence"] is True
    assert result["matched_exchange"] == "traffic_1"
    assert captured["endpoint"] == "https://example.test/admin/login"
    assert bound and bound[0][0] == "vuln_1"
    assert bound[0][1][0]["exchange_id"] == "traffic_1"


def test_codex_mcp_knowledge_query_uses_stage_router(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "_task",
        lambda: {
            "id": "task_1",
            "target": "https://example.test",
            "scope_snapshot": ["https://example.test"],
            "project_id": "proj",
            "organization_id": "org",
        },
    )
    captured: dict[str, object] = {}

    def fake_resolve(**kwargs):
        captured.update(kwargs)
        return {"status": "complete", "items": []}

    monkeypatch.setattr(mcp, "resolve_stage_knowledge", fake_resolve)

    result = mcp._exec_tool(
        "knowledge_query",
        {"cwe": "CWE-89", "text": "SQL 注入", "domains": ["payload", "rule"]},
    )

    assert result == {"status": "complete", "items": []}
    assert captured["role_id"] == "vulnerability_research"
    assert captured["stage_id"] == "research"
    query = captured["queries"][0]
    assert query.cwe == "CWE-89"
    assert query.domains == ("payload", "rule")


def test_sandbox_exec_requires_approval_when_auto_approve_disabled(
    monkeypatch,
) -> None:
    _stub_sandbox_ready(monkeypatch)
    task = {
        "id": "task_sandbox",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "get_settings",
        lambda include_secret=False: {"auto_approve_session": 0},
    )
    monkeypatch.setattr(mcp, "find_rejected_scoped_tool_approval", lambda *args: None)
    monkeypatch.setattr(mcp, "task_has_scoped_tool_approval", lambda *args: False)
    monkeypatch.setattr(mcp, "find_approval_grant", lambda *args: None)
    monkeypatch.setattr(mcp, "find_pending_scoped_tool_approval", lambda *args: None)
    monkeypatch.setattr(
        mcp,
        "create_approval",
        lambda **kwargs: {"id": "approval_1", **kwargs},
    )
    monkeypatch.setattr(mcp, "record_tool_guard_decision", lambda **kwargs: kwargs)
    called = []
    monkeypatch.setattr(
        mcp,
        "run_sandbox_command",
        lambda **kwargs: called.append(kwargs),
    )

    result = mcp._exec_tool("sandbox_exec", {"command": "echo hello"})

    assert result["blocked"] is True
    assert result["approval_required"] is True
    assert result["approval_id"] == "approval_1"
    assert called == []


def test_sandbox_exec_records_tool_execution(monkeypatch) -> None:
    _stub_sandbox_ready(monkeypatch)
    task = {
        "id": "task_sandbox",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "get_settings",
        lambda include_secret=False: {"auto_approve_session": 1},
    )
    monkeypatch.setattr(mcp, "find_rejected_scoped_tool_approval", lambda *args: None)
    monkeypatch.setattr(mcp, "task_has_scoped_tool_approval", lambda *args: False)
    monkeypatch.setattr(mcp, "find_approval_grant", lambda *args: None)
    monkeypatch.setattr(mcp, "record_tool_guard_decision", lambda **kwargs: kwargs)
    monkeypatch.setattr(mcp, "_source_snapshot_for_task", lambda task: None)
    monkeypatch.setattr(
        mcp,
        "run_sandbox_command",
        lambda **kwargs: {
            "run_id": "sbx-1",
            "status": "completed",
            "exit_code": 0,
            "duration_ms": 12,
            "output_path": "/tmp/sbx-1.json",
            "image": "python:3.12-slim",
            "source_snapshot": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "stdout_total_bytes": 7,
            "stderr_total_bytes": 0,
            "stdout": "hello\\n",
            "stderr": "",
            "error": "",
        },
    )
    recorded = {}

    def fake_record_tool_execution(**kwargs):
        recorded.update(kwargs)
        return {"id": "tool_1", **kwargs}

    monkeypatch.setattr(mcp, "record_tool_execution", fake_record_tool_execution)
    monkeypatch.setattr(mcp, "add_event", lambda *args, **kwargs: None)

    result = mcp._exec_tool("sandbox_exec", {"command": "echo hello"})

    assert result["tool_execution_id"] == "tool_1"
    assert result["stdout"] == "hello\\n"
    assert recorded["tool_id"] == "sandbox-exec"
    assert recorded["action_level"] == 3
    assert recorded["status"] == "COMPLETED"


def test_sandbox_exec_blocked_by_precheck_without_docker(monkeypatch) -> None:
    task = {
        "id": "task_sandbox",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "organization_id": "org",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "sandbox_status",
        lambda **kwargs: {
            "image_ready": False,
            "status": "image_missing",
            "image": "aipentest-sandbox:local",
            "detail": "Docker 已运行，但镜像 aipentest-sandbox:local 尚未构建。",
        },
    )
    touched: list[dict] = []
    monkeypatch.setattr(
        mcp, "run_sandbox_command", lambda **kwargs: touched.append(kwargs)
    )
    monkeypatch.setattr(
        mcp, "record_tool_execution", lambda **kwargs: touched.append(kwargs)
    )
    monkeypatch.setattr(
        mcp, "create_approval", lambda **kwargs: touched.append(kwargs)
    )

    result = mcp._exec_tool("sandbox_exec", {"command": "echo hello"})

    assert result["blocked"] is True
    assert result["sandbox_unavailable"] is True
    assert "尚未构建" in result["reason"]
    assert touched == []


def test_guess_login_success_records_weak_credential_finding(
    monkeypatch, tmp_path
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, traffic_store_module):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="弱口令测试",
        target="http://127.0.0.1:3000",
        scope_snapshot=["http://127.0.0.1:3000"],
        mode="autonomous",
    )
    exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="codex",
        method="POST",
        url="http://127.0.0.1:3000/rest/user/login",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"authentication":{"token":"jwt"}}',
        response_truncated=False,
        duration_ms=5,
        content_type="application/json",
        request_headers={"content-type": "application/json"},
        request_body='{"email": "admin@juice-sh.op", "password": "admin123"}',
    )

    saved = mcp._record_guess_credential_finding(
        task,
        username="admin@juice-sh.op",
        password="admin123",
        login_path="/rest/user/login",
        exchange=exchange,
    )

    findings = store_module.list_findings(task_id=task["id"])
    assert len(findings) == 1
    finding = findings[0]
    assert finding["id"] == saved["id"]
    assert finding["cwe"] == "CWE-521"
    assert finding["status"] == "NEEDS_REVIEW"
    assert finding["endpoint"] == "/rest/user/login"
    evidence = finding["evidence"]
    assert evidence["traffic_exchange_id"] == exchange["id"]
    assert evidence["credential"] == {
        "username": "admin@juice-sh.op",
        "password_masked": "a*******",
        "source": "guess",
    }
    assert "related_cwe" in evidence and "CWE-798" in evidence["related_cwe"]
    assert "admin123" not in json.dumps(finding, ensure_ascii=False)
    bindings = traffic_store_module.list_finding_traffic(finding["id"])
    assert [item["exchange_id"] for item in bindings] == [exchange["id"]]


def test_authorized_sandbox_endpoints_cover_target_and_scope_ports() -> None:
    task = {
        "target": "https://example.test",
        "scope_snapshot": ["http://127.0.0.1:3000/path", "https://api.test"],
    }

    assert mcp._authorized_sandbox_endpoints(task) == (
        "example.test:443",
        "127.0.0.1:3000",
        "api.test:443",
    )


def test_record_sandbox_egress_persists_traffic(tmp_path, monkeypatch) -> None:
    log_path = tmp_path / "egress.jsonl"
    log_path.write_text(
        json.dumps(
            {
                "allowed": True,
                "method": "POST",
                "url": "http://127.0.0.1:3000/login",
                "status": 200,
                "duration_ms": 12,
                "request_headers": {"content-type": "application/json"},
                "response_headers": {"content-type": "application/json"},
                "request_body_base64": "eyJ1IjoiYSJ9",
                "response_body_base64": "b2s=",
                "response_truncated": False,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    captured = []
    monkeypatch.setattr(
        mcp, "record_traffic_exchange", lambda **kwargs: captured.append(kwargs)
    )

    recorded = mcp._record_sandbox_egress(
        {"id": "task_1", "organization_id": "org_1"},
        {"egress_log_path": str(log_path)},
    )

    assert recorded == 1
    assert captured[0]["tool_id"] == "sandbox-egress"
    assert captured[0]["method"] == "POST"
    assert captured[0]["request_body"] == b'{"u":"a"}'
    assert captured[0]["response_body"] == b"ok"


def test_probe_race_fires_concurrent_burst_and_reports_anomaly(monkeypatch) -> None:
    task = {
        "id": "task_race",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "list_traffic_page", lambda **kwargs: ([], 0))
    lock = threading.Lock()
    calls: list[str] = []

    def fake_execute(_task, args):
        with lock:
            calls.append(str(args.get("path")))
            index = len(calls)
        if index <= 2:
            return {
                "status": 200,
                "body": '{"redeemed":true}',
                "exchange_id": f"ex_{index}",
            }
        return {
            "status": 429,
            "body": '{"error":"coupon already used"}',
            "exchange_id": f"ex_{index}",
        }

    monkeypatch.setattr(mcp, "_execute_probe_item", fake_execute)

    result = mcp._exec_tool(
        "probe_race", {"path": "/api/coupons/redeem", "concurrency": 4}
    )

    assert result["concurrency"] == 4
    assert result["executed"] == 4
    assert result["status_counts"] == {"200": 2, "429": 2}
    assert result["multiple_successes"] is True
    assert result["anomaly"] is True
    assert len(result["results"]) == 4
    assert all(item["exchange_id"].startswith("ex_") for item in result["results"])


def test_probe_race_blocks_when_budget_cannot_cover_burst(monkeypatch) -> None:
    task = {
        "id": "task_race",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "task_config": {"budget": {"max_http_requests": 5}},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "list_traffic_page", lambda **kwargs: ([], 3))
    monkeypatch.setattr(
        mcp,
        "_execute_probe_item",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("不应发出请求")),
    )

    result = mcp._exec_tool(
        "probe_race", {"path": "/api/coupons/redeem", "concurrency": 4}
    )

    assert result["blocked"] is True
    assert result["rule"] == "request_budget_exhausted"


class _FakeOracle:
    base_url = "http://127.0.0.1:9999"

    def __init__(self) -> None:
        self.hits: dict[str, list[dict[str, str]]] = {}

    def mint(self):
        self.hits["tok1"] = []
        return "tok1", f"{self.base_url}/oob/tok1"

    def poll(self, token: str):
        return list(self.hits.get(token, []))


def test_oob_mint_and_poll_reports_callback(monkeypatch) -> None:
    task = {
        "id": "task_oob",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "task_config": {},
    }
    oracle = _FakeOracle()
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "get_oob", lambda: oracle)

    minted = mcp._exec_tool("oob_mint", {"note": "blind ssrf"})
    assert minted["token"] == "tok1"
    assert minted["callback_url"] == "http://127.0.0.1:9999/oob/tok1"
    assert minted["listener"] == "http://127.0.0.1:9999"

    pending = mcp._exec_tool("oob_poll", {"token": "tok1"})
    assert pending["callback_received"] is False
    assert pending["hit_count"] == 0

    oracle.hits["tok1"] = [
        {"path": "/oob/tok1", "method": "GET", "remote_addr": "127.0.0.1"}
    ]
    hit = mcp._exec_tool("oob_poll", {"token": "tok1"})
    assert hit["callback_received"] is True
    assert hit["hit_count"] == 1


def test_report_finding_uses_oob_evidence_when_callback_received(monkeypatch) -> None:
    task = {
        "id": "task_oob",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
    }
    oracle = _FakeOracle()
    oracle.hits["tok1"] = [{"path": "/oob/tok1", "method": "GET"}]
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "get_oob", lambda: oracle)
    monkeypatch.setattr(mcp, "_codex_traffic", lambda task_id: [])
    monkeypatch.setattr(mcp, "list_tool_executions", lambda task_id: [])
    monkeypatch.setattr(mcp, "_lookup_evidence", lambda *args: None)
    captured: dict[str, object] = {}

    def fake_upsert(**kwargs):
        captured.update(kwargs)
        return {"id": "vuln_oob", **kwargs}

    monkeypatch.setattr(mcp, "upsert_finding", fake_upsert)
    monkeypatch.setattr(mcp, "bind_finding_traffic", lambda *args, **kwargs: [])

    result = mcp._exec_tool(
        "report_finding",
        {
            "title": "盲 SSRF — 服务端回连 OOB 地址",
            "endpoint": "/api/fetch",
            "evidence": "目标服务端请求了注入的回调地址",
            "oob_token": "tok1",
        },
    )

    assert result["saved"] is True
    evidence = captured["evidence"]
    assert evidence["evidence_kind"] == "oob"
    assert evidence["callback_token"] == "tok1"
    assert evidence["callback_received"] is True


def test_report_finding_rejects_oob_token_without_callback(monkeypatch) -> None:
    task = {
        "id": "task_oob",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
    }
    oracle = _FakeOracle()
    oracle.hits["tok1"] = []
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "get_oob", lambda: oracle)
    monkeypatch.setattr(mcp, "_codex_traffic", lambda task_id: [])
    monkeypatch.setattr(mcp, "list_tool_executions", lambda task_id: [])

    result = mcp._exec_tool(
        "report_finding",
        {
            "title": "盲 SSRF — 尚未收到回连",
            "endpoint": "/api/fetch",
            "evidence": "猜测存在 SSRF",
            "oob_token": "tok1",
        },
    )

    assert result["rejected"] is True
    assert result["oob_received"] is False


def test_dependency_audit_auto_persists_version_matches(monkeypatch) -> None:
    task = {
        "id": "task_sca",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "record_tool_execution",
        lambda **kwargs: {"id": "tool_sca", **kwargs},
    )
    monkeypatch.setattr(
        "app.agent.js_analysis.extract_js_libraries",
        lambda text: [],
    )
    monkeypatch.setattr(
        "app.fingerprint_engine.match_product_version",
        lambda name, version, item, **kwargs: {"version_match": "matched"},
    )
    monkeypatch.setattr(
        "app.knowledge_store.list_knowledge_page",
        lambda **kwargs: (
            [
                {
                    "external_id": "CVE-2021-23337",
                    "title": "lodash command injection",
                    "severity": "high",
                    "cwe": "CWE-1321",
                    "version_range": "<4.17.21",
                }
            ],
            1,
        ),
    )
    saved: list[dict[str, object]] = []

    def fake_upsert(**kwargs):
        saved.append(kwargs)
        return {"id": "vuln_sca", **kwargs}

    monkeypatch.setattr(mcp, "upsert_finding", fake_upsert)

    result = mcp._exec_tool(
        "dependency_audit",
        {"dependencies": [{"name": "lodash", "version": "4.17.15"}]},
    )

    assert result["persisted_count"] == 1
    assert len(saved) == 1
    assert saved[0]["cve"] == "CVE-2021-23337"
    assert saved[0]["category"] == "dependency"
    assert saved[0]["endpoint"] == "dependency/npm/lodash@4.17.15"
    assert saved[0]["evidence"]["evidence_kind"] == "tool"
    assert saved[0]["evidence"]["tool_execution_id"] == "tool_sca"


def test_agent_session_is_shared_via_database(tmp_path, monkeypatch) -> None:
    from app import config as config_module
    from app import db as db_module
    from app import store as store_module
    from app import traffic_store as traffic_module

    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "sessions.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, traffic_module, mcp):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()
    org = store_module.get_organization("org_lab")
    task = store_module.create_task_record(
        "proj_default",
        org["id"],
        "session test",
        "https://target.test",
        ["https://target.test"],
    )
    session_id = mcp._new_session(
        task,
        headers={"Authorization": "Bearer abc"},
        cookies={"sid": "cookie-1"},
    )
    mcp._SESSIONS.clear()

    resolved = mcp._resolve_session(task, session_id)

    assert resolved is not None
    assert resolved["headers"]["Authorization"] == "Bearer abc"
    assert resolved["cookies"]["sid"] == "cookie-1"
    merged = mcp.merge_agent_session_cookies(
        task["id"], session_id, {"theme": "dark"}
    )
    assert merged == {"sid": "cookie-1", "theme": "dark"}


def _port_scan_task(scope: str, target: str) -> dict[str, Any]:
    return {
        "id": "task_port",
        "target": target,
        "scope_snapshot": [scope],
        "organization_id": "org_1",
        "task_config": {},
        "coverage": {
            "port_scan": {
                "status": "COMPLETED",
                "open_ports": 2,
                "web_ports": [3000],
                "services": [
                    {
                        "port": 3000,
                        "service": "http",
                        "product": "Express",
                        "web": True,
                        "scheme": "http",
                    },
                    {
                        "port": 5432,
                        "service": "postgresql",
                        "product": "PostgreSQL",
                        "web": False,
                        "scheme": "http",
                    },
                ],
            }
        },
    }


def test_probe_allows_discovered_web_port_for_bare_ip_scope(monkeypatch) -> None:
    task = _port_scan_task("10.0.0.5", "http://10.0.0.5")
    monkeypatch.setattr(mcp, "_task", lambda: task)
    guard_targets: list[str] = []

    def fake_guard(_task, _probe, **kwargs):
        guard_targets.append(str(kwargs.get("target_base") or ""))
        return True, None

    monkeypatch.setattr(mcp, "evaluate_http_probe_guard", fake_guard)
    captured: dict[str, Any] = {}
    recorded: dict[str, Any] = {}

    class _Client:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, method: str, url: str, **kwargs: Any):
            captured.update(kwargs, method=method, url=url)
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"ok": True},
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(mcp.httpx, "Client", _Client)

    def fake_record(**kwargs):
        recorded.update(kwargs)
        return {"id": "ex_port"}

    monkeypatch.setattr(mcp, "record_traffic_exchange", fake_record)

    result = mcp._execute_probe_item(
        task, {"method": "GET", "path": "/api/health", "port": 3000}
    )

    assert result["status"] == 200
    assert captured["url"] == "http://10.0.0.5:3000/api/health"
    assert guard_targets == ["http://10.0.0.5:3000"]
    assert recorded["url"] == "http://10.0.0.5:3000/api/health"


def test_probe_rejects_non_web_port_before_http(monkeypatch) -> None:
    task = _port_scan_task("10.0.0.5", "http://10.0.0.5")
    monkeypatch.setattr(mcp, "_task", lambda: task)

    def no_http(*args, **kwargs):
        raise AssertionError("非 Web 端口不应发出 HTTP 请求")

    monkeypatch.setattr(mcp.httpx, "Client", no_http)
    monkeypatch.setattr(mcp, "evaluate_http_probe_guard", no_http)

    result = mcp._execute_probe_item(
        task, {"method": "GET", "path": "/", "port": 5432}
    )

    assert result["blocked"] is True
    assert result["rule"] == "probe_non_web_port"
    assert result["web_ports"] == [3000]
    assert "5432" in result["reason"]


def test_probe_cross_port_still_requires_scope(monkeypatch) -> None:
    task = _port_scan_task(
        "http://10.0.0.5:8000", "http://10.0.0.5:8000"
    )
    monkeypatch.setattr(mcp, "_task", lambda: task)

    def no_guard(*args, **kwargs):
        raise AssertionError("跨端口越界请求不应进入门禁")

    monkeypatch.setattr(mcp, "evaluate_http_probe_guard", no_guard)

    result = mcp._execute_probe_item(
        task, {"method": "GET", "path": "/", "port": 3000}
    )

    assert result["blocked"] is True
    assert "超出授权范围" in result["reason"]


def test_verify_spec_rejects_non_web_port(monkeypatch) -> None:
    task = _port_scan_task("10.0.0.5", "http://10.0.0.5")
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "list_traffic_page", lambda **kwargs: ([], 0))
    monkeypatch.setattr(
        mcp, "evaluate_http_probe_guard", lambda *args, **kwargs: (True, None)
    )
    monkeypatch.setattr(
        mcp, "record_traffic_exchange", lambda **kwargs: {"id": "ex_spec"}
    )

    result = mcp._exec_tool(
        "verify_spec",
        {
            "title": "非 Web 端口验证",
            "probe": {"method": "GET", "path": "/", "port": 5432},
            "assertions": [{"op": "status_in", "expected": [200]}],
        },
    )

    assert result["blocked"] is True
    assert result["rule"] == "probe_non_web_port"
    assert result["web_ports"] == [3000]


def test_authorized_sandbox_endpoints_include_only_authorized_web_ports() -> None:
    host_task = _port_scan_task("10.0.0.5", "http://10.0.0.5")
    assert "10.0.0.5:3000" in mcp._authorized_sandbox_endpoints(host_task)

    origin_task = _port_scan_task(
        "http://10.0.0.5:8000", "http://10.0.0.5:8000"
    )
    endpoints = mcp._authorized_sandbox_endpoints(origin_task)
    assert "10.0.0.5:3000" not in endpoints


def test_get_state_exposes_port_scan_web_ports(monkeypatch) -> None:
    task = _port_scan_task("10.0.0.5", "http://10.0.0.5")
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "list_traffic_page", lambda **kwargs: ([], 0))
    monkeypatch.setattr(mcp, "list_findings", lambda **kwargs: [])
    monkeypatch.setattr(mcp, "list_tool_executions", lambda task_id: [])
    monkeypatch.setattr(mcp, "list_auth_profiles", lambda **kwargs: [])
    monkeypatch.setattr(mcp, "list_agent_sessions", lambda task_id: [])

    result = mcp._exec_tool("get_state", {})

    assert result["port_scan"]["web_ports"] == [3000]
    assert result["port_scan"]["services"][0]["port"] == 3000
