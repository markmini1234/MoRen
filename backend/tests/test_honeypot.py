import pytest

from app import honeypot, netguard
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


def test_recon_surface_flags_port_mismatch_and_canary_file() -> None:
    page = FetchedPage(
        path="/canary.txt",
        url="http://example.test:2222/canary.txt",
        status=200,
        headers={"content-type": "text/plain"},
        set_cookies=[],
        content_type="text/plain",
        body=b"internal canary token",
    )

    assessment = honeypot.assess_recon_surface(base=page, pages=[page])

    assert assessment.suspected is True
    assert any(
        signal.startswith("port_fingerprint_mismatch:")
        for signal in assessment.signals
    )
    assert any(
        signal.startswith("canary_file:")
        for signal in assessment.signals
    )


def test_recon_surface_flags_templated_response_density_and_latency() -> None:
    templated_pages = [
        _page(
            f"/item-{index}",
            f"<html>Welcome /item-{index}</html>".encode(),
        )
        for index in range(3)
    ]
    templated_assessment = honeypot.assess_recon_surface(
        pages=templated_pages
    )
    assert any(
        signal.startswith("templated_response:")
        for signal in templated_assessment.signals
    )

    dense_pages = [
        _page(
            "/dense",
            b"SQL injection XSS CSRF SSRF path traversal",
            duration_ms=100,
        ),
        _page("/fast-1", b"ok", duration_ms=100),
        _page("/fast-2", b"ok", duration_ms=100),
        _page("/slow", b"ok", duration_ms=5000),
    ]
    dense_assessment = honeypot.assess_recon_surface(pages=dense_pages)
    assert any(
        signal.startswith("vuln_density:")
        for signal in dense_assessment.signals
    )
    assert any(
        signal.startswith("latency_anomaly:")
        for signal in dense_assessment.signals
    )


def test_assess_infrastructure_and_credentials_always_valid() -> None:
    infra = honeypot.assess_infrastructure(
        certificate={
            "self_signed": True,
            "issuer": "CN=self",
            "subject": "CN=self",
        },
        asn={"type": "vpn"},
    )
    assert "tls:self_signed" in infra.signals
    assert "asn:anonymizing" in infra.signals

    credentials = honeypot.assess_credential_attempts(
        [
            {"username": "admin", "password": "wrong-1", "success": True},
            {"username": "admin", "password": "wrong-2", "success": True},
        ]
    )
    assert credentials.suspected is True
    assert "credentials:always_valid" in credentials.signals


def test_quarantine_policy_blocks_uploads_and_netguard_list() -> None:
    task = {
        "target": "https://example.test",
        "coverage": {
            "honeypot": {
                "suspected": True,
                "score": 60,
                "signals": ["body:cowrie"],
            }
        },
    }
    policy = honeypot.quarantine_policy(task)
    assert policy["quarantined"] is True
    assert policy["download_mode"] == "sandbox_only"
    assert policy["timeout_seconds"] == 5.0
    assert policy["max_waf_variants"] == 0

    probe = PlannedProbe(path="/upload", method="GET", purpose="上传隔离")
    block = honeypot.quarantine_block(
        task,
        probe,
        extra_files=[{"field": "file", "filename": "a.txt", "content": "x"}],
    )
    assert block is not None
    assert block["rule"] == "honeypot_quarantine"
    assert block["honeypot"]["download_mode"] == "sandbox_only"

    netguard.clear_quarantine_list()
    try:
        netguard.quarantine_endpoint("https://trap.example.test:3000")
        assert netguard.is_quarantined("https://trap.example.test:3000/")
        assert "trap.example.test:3000" in netguard.quarantined_hosts()
        with pytest.raises(ValueError, match="隔离"):
            netguard.assert_safe_endpoint(
                "https://trap.example.test:3000/"
            )
    finally:
        netguard.clear_quarantine_list()
