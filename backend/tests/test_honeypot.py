from app import honeypot
from app.agent import codex_mcp_server as mcp
from app.agent import http_guard
from app.agent.request_spec import PlannedProbe
from app.agent.scanner import FetchedPage


def _page(path: str, body: bytes, *, duration_ms: int = 0) -> FetchedPage:
    return FetchedPage(
        path=path,
        url=f"https://example.test{path}",
        status=200,
        headers={"content-type": "text/html"},
        set_cookies=[],
        content_type="text/html",
        body=body,
        duration_ms=duration_ms,
    )


def test_assess_response_flags_known_honeypot_fingerprint() -> None:
    assessment = honeypot.assess_response(
        200,
        {"server": "nginx"},
        "<html>Cowrie SSH honeypot</html>",
    )

    assert assessment.suspected is True
    assert assessment.score >= 50
    assert "body:cowrie" in assessment.signals
    assert assessment.action == "quarantine"


def test_assess_response_flags_honeypot_header() -> None:
    assessment = honeypot.assess_response(
        200,
        {"x-honeypot": "true"},
        "<html>ok</html>",
    )

    assert assessment.suspected is True
    assert "header:x-honeypot" in assessment.signals


def test_assess_response_does_not_flag_normal_page() -> None:
    assessment = honeypot.assess_response(
        200,
        {"server": "nginx"},
        "<html><body>Hello</body></html>",
        duration_ms=50,
    )

    assert assessment.suspected is False
    assert assessment.score == 0
    assert assessment.action == "allow"


def test_assess_recon_surface_flags_catch_all_tarpit() -> None:
    pages = [
        _page(f"/path-{index}", b"<html>same</html>", duration_ms=9000)
        for index in range(4)
    ]

    assessment = honeypot.assess_recon_surface(pages=pages)

    assert assessment.suspected is True
    assert assessment.score >= 50
    assert any(
        signal.startswith("catch_all:") for signal in assessment.signals
    )
    assert any(signal.startswith("tarpit:") for signal in assessment.signals)


def test_assess_recon_surface_spa_catch_all_alone_not_suspected() -> None:
    pages = [
        _page(f"/route-{index}", b"<html>spa shell</html>")
        for index in range(6)
    ]

    assessment = honeypot.assess_recon_surface(pages=pages)

    assert assessment.suspected is False
    assert assessment.score == 25
    assert assessment.action == "allow"


def test_quarantine_block_blocks_risky_probe_but_allows_readonly() -> None:
    task = {
        "id": "task_hp",
        "target": "https://example.test",
        "coverage": {
            "honeypot": {
                "suspected": True,
                "score": 60,
                "signals": ["body:cowrie"],
            }
        },
    }
    risky = PlannedProbe(
        path="/search",
        query={"q": "' OR 1=1--"},
        purpose="验证蜜罐隔离",
    )
    readonly = PlannedProbe(
        path="/",
        purpose="只读复核",
    )

    block = honeypot.quarantine_block(task, risky)

    assert block is not None
    assert block["rule"] == "honeypot_quarantine"
    assert block["approval_required"] is False
    assert honeypot.quarantine_block(task, readonly) is None


def test_http_guard_denies_risky_probe_when_honeypot_quarantined(
    monkeypatch,
) -> None:
    recorded: list[dict] = []
    monkeypatch.setattr(
        http_guard,
        "record_tool_guard_decision",
        lambda **kwargs: recorded.append(kwargs),
    )
    task = {
        "id": "task_hp",
        "target": "https://example.test",
        "coverage": {
            "honeypot": {
                "suspected": True,
                "score": 60,
                "signals": ["body:cowrie"],
            }
        },
        "task_config": {},
    }
    probe = PlannedProbe(
        path="/search",
        query={"q": "' OR 1=1--"},
        purpose="验证蜜罐隔离门禁",
    )

    allowed, result = http_guard.evaluate_http_probe_guard(task, probe)

    assert allowed is False
    assert result is not None
    assert result["rule"] == "honeypot_quarantine"
    assert recorded and recorded[0]["rule"] == "honeypot_quarantine"
    assert recorded[0]["decision"] == "deny"


def test_waf_probe_stops_when_honeypot_quarantined(monkeypatch) -> None:
    task = {
        "id": "task_hp",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
        "coverage": {
            "honeypot": {
                "suspected": True,
                "score": 60,
                "signals": ["body:cowrie"],
            }
        },
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "_execute_probe_item",
        lambda task_arg, args: (_ for _ in ()).throw(
            AssertionError("quarantined target must not send probes")
        ),
    )

    result = mcp._exec_tool(
        "waf_probe",
        {"method": "GET", "path": "/search", "query": {"q": "' OR 1=1--"}},
    )

    assert result["blocked"] is True
    assert result["rule"] == "honeypot_quarantine"
