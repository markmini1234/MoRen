from app.agent import codex_mcp_server as mcp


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
