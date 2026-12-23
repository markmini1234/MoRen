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

    def fake_upsert(**kwargs):
        captured.update(kwargs)
        return {"id": "vuln_1", **kwargs}

    monkeypatch.setattr(mcp, "upsert_finding", fake_upsert)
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
