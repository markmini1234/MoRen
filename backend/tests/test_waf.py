from app import waf
from app.agent import codex_mcp_server as mcp
from app.agent.request_spec import PlannedProbe
from app.agent.scanner import FetchedPage
from app.http_validation import evaluate_probe_case, materialize_probe_case


def test_detect_waf_identifies_cloudflare_challenge() -> None:
    detection = waf.detect_waf(
        403,
        {
            "server": "cloudflare",
            "cf-ray": "abc123",
            "cf-mitigated": "challenge",
        },
        "<title>Just a moment...</title>",
    )

    assert detection.vendor == "cloudflare"
    assert detection.present is True
    assert detection.blocked is True
    assert detection.block_type == "challenge"
    assert detection.confidence >= 0.9
    assert "header:cf-mitigated=challenge" in detection.evidence


def test_detect_waf_identifies_aws_waf_and_modsecurity() -> None:
    aws = waf.detect_waf(
        403,
        {"x-amzn-errortype": "WAFForbiddenException"},
        "Request blocked by AWS WAF",
    )
    modsecurity = waf.detect_waf(
        403,
        {},
        "ModSecurity: Access denied with code 403",
    )

    assert aws.vendor == "aws_waf"
    assert aws.blocked is True
    assert aws.block_type == "block"
    assert modsecurity.vendor == "modsecurity"
    assert modsecurity.blocked is True


def test_detect_waf_normal_cloudflare_page_is_present_but_not_blocked() -> None:
    detection = waf.detect_waf(
        200,
        {"server": "cloudflare", "cf-ray": "abc123"},
        "<html><body>ok</body></html>",
    )

    assert detection.vendor == "cloudflare"
    assert detection.present is True
    assert detection.blocked is False
    assert detection.block_type == "none"


def test_detect_waf_unknown_403_is_conservative() -> None:
    detection = waf.detect_waf(403, {"server": "nginx"}, "Forbidden")

    assert detection.vendor == "unknown"
    assert detection.present is False
    assert detection.blocked is True
    assert detection.confidence < 0.5


def test_build_probe_variants_covers_bounded_encoding_ladder() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/search",
        query={"q": "' OR 1=1--"},
        body={"term": "<script>alert(1)</script>"},
        content_type="application/json",
        purpose="测试 WAF 变异",
    )

    variants = waf.build_probe_variants(probe, max_variants=6)

    assert [item.name for item in variants] == [
        "double_url_encode",
        "case_swap",
        "sql_comment",
        "html_entity",
        "content_type_form",
    ]
    for item in variants:
        assert item.probe.canonical_key != probe.canonical_key
        assert item.probe.path == probe.path
        assert item.probe.validation is None
        assert len(item.probe.purpose) <= 240
    assert variants[0].probe.query["q"] == "%27%20OR%201%3D1--"
    assert variants[-1].probe.content_type == "application/x-www-form-urlencoded"


def test_build_probe_variants_respects_max_variants() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": "a b"},
        purpose="测试变异数量上限",
    )

    variants = waf.build_probe_variants(probe, max_variants=1)

    assert len(variants) == 1
    assert variants[0].name == "double_url_encode"


def test_waf_probe_retries_variants_until_reached_application(
    monkeypatch,
) -> None:
    task = {
        "id": "task_waf",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    updated: list[dict] = []
    monkeypatch.setattr(
        mcp,
        "update_task",
        lambda task_id, **fields: updated.append(
            {"task_id": task_id, **fields}
        ),
    )
    calls: list[dict] = []

    def fake_execute(task_arg, args):
        calls.append(args)
        if len(calls) == 1:
            return {
                "status": 403,
                "headers": {
                    "server": "cloudflare",
                    "cf-mitigated": "block",
                    "content-type": "text/html",
                },
                "body": "<title>Attention Required! | Cloudflare</title>",
                "exchange_id": "ex_base",
                "session": "s1",
            }
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"ok":true}',
            "exchange_id": "ex_variant",
            "session": "s1",
        }

    monkeypatch.setattr(mcp, "_execute_probe_item", fake_execute)

    result = mcp._exec_tool(
        "waf_probe",
        {
            "method": "GET",
            "path": "/search",
            "query": {"q": "' OR 1=1--"},
            "max_variants": 3,
        },
    )

    assert result["blocked"] is True
    assert result["bypassed"] is True
    assert result["waf"]["vendor"] == "cloudflare"
    assert result["successful_variant"]["name"] == "double_url_encode"
    assert result["successful_variant"]["exchange_id"] == "ex_variant"
    assert len(result["attempts"]) == 2
    assert calls[1]["query"]["q"] == "%27%20OR%201%3D1--"
    persisted = task["coverage"]["waf"]
    assert persisted["probe_bypassed"] is True
    assert persisted["probe_attempts"] == 2
    assert persisted["probe_successful_variant"] == "double_url_encode"
    assert updated and updated[-1]["task_id"] == "task_waf"


def test_waf_probe_returns_early_when_baseline_not_blocked(
    monkeypatch,
) -> None:
    task = {
        "id": "task_waf_ok",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(
        mcp,
        "update_task",
        lambda task_id, **fields: None,
    )
    monkeypatch.setattr(
        mcp,
        "_execute_probe_item",
        lambda task_arg, args: {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"ok":true}',
            "exchange_id": "ex_base",
        },
    )

    result = mcp._exec_tool(
        "waf_probe",
        {"method": "GET", "path": "/health"},
    )

    assert result["blocked"] is False
    assert result["bypassed"] is False
    assert result["reached_application"] is True
    assert len(result["attempts"]) == 1


def test_evaluate_waf_attempt_rejects_protocol_and_block_page() -> None:
    base_body = "<html><title>Attention Required! | Cloudflare</title></html>"

    for status in (400, 404, 405, 415):
        detection, info = waf.evaluate_waf_attempt(
            base_body=base_body,
            status=status,
            headers={},
            body='{"ok":true}',
        )
        assert detection.blocked is False
        assert info["reached_origin"] is True
        assert info["protocol_rejected"] is True
        assert info["bypassed"] is False
        assert info["outcome"] == "protocol_rejected"

    _, same_page = waf.evaluate_waf_attempt(
        base_body=base_body,
        status=200,
        headers={"content-type": "text/html"},
        body=base_body,
    )
    assert same_page["block_page_match"] is True
    assert same_page["bypassed"] is False

    _, business = waf.evaluate_waf_attempt(
        base_body=base_body,
        status=200,
        headers={"content-type": "application/json"},
        body='{"ok":true}',
    )
    assert business["bypassed"] is True
    assert business["outcome"] == "reached_application"


def test_waf_probe_does_not_claim_bypass_on_protocol_rejection(
    monkeypatch,
) -> None:
    task = {
        "id": "task_waf_400",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    calls = 0

    def fake_execute(task_arg, args):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "status": 403,
                "headers": {
                    "server": "cloudflare",
                    "cf-mitigated": "block",
                },
                "body": "<title>Attention Required! | Cloudflare</title>",
                "exchange_id": "ex_base",
            }
        return {
            "status": 400,
            "headers": {"content-type": "text/plain"},
            "body": "Bad Request",
            "exchange_id": f"ex_variant_{calls}",
        }

    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "_execute_probe_item", fake_execute)
    monkeypatch.setattr(
        mcp,
        "update_task",
        lambda task_id, **fields: None,
    )

    result = mcp._exec_tool(
        "waf_probe",
        {"path": "/search", "query": {"q": "' OR 1=1--"}, "max_variants": 2},
    )

    assert result["bypassed"] is False
    assert "successful_variant" not in result
    assert all(
        item["bypassed"] is False
        for item in result["attempts"][1:]
    )
    assert all(
        item["outcome"] == "protocol_rejected"
        for item in result["attempts"][1:]
    )
    assert task["coverage"]["waf"]["probe_bypassed"] is False


def test_waf_probe_stops_immediately_on_base_rate_limit(
    monkeypatch,
) -> None:
    task = {
        "id": "task_waf_429",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    calls: list[dict] = []

    def fake_execute(task_arg, args):
        calls.append(args)
        return {
            "status": 429,
            "headers": {"retry-after": "2"},
            "body": "Too Many Requests",
            "exchange_id": "ex_base",
        }

    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "_execute_probe_item", fake_execute)
    monkeypatch.setattr(
        mcp,
        "update_task",
        lambda task_id, **fields: None,
    )

    result = mcp._exec_tool(
        "waf_probe",
        {"path": "/search", "query": {"q": "' OR 1=1--"}},
    )

    assert len(calls) == 1
    assert result["bypassed"] is False
    assert result["stopped_reason"] == "rate_limited"
    assert result["retry_after"] == 2.0
    assert task["coverage"]["waf"]["probe_stopped_reason"] == "rate_limited"


def test_waf_probe_backs_off_and_stops_after_repeated_rate_limit(
    monkeypatch,
) -> None:
    task = {
        "id": "task_waf_429x2",
        "target": "https://example.test",
        "scope_snapshot": ["https://example.test"],
        "project_id": "proj",
        "organization_id": "org",
        "task_config": {},
    }
    calls = 0
    sleeps: list[float] = []

    def fake_execute(task_arg, args):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "status": 403,
                "headers": {"server": "cloudflare"},
                "body": "<title>403 Forbidden</title>",
                "exchange_id": "ex_base",
            }
        return {
            "status": 429,
            "headers": {"retry-after": "1"},
            "body": "Too Many Requests",
            "exchange_id": f"ex_variant_{calls}",
        }

    monkeypatch.setattr(mcp, "_task", lambda: task)
    monkeypatch.setattr(mcp, "_execute_probe_item", fake_execute)
    monkeypatch.setattr(
        mcp,
        "update_task",
        lambda task_id, **fields: None,
    )
    monkeypatch.setattr(
        mcp.time,
        "sleep",
        lambda seconds: sleeps.append(seconds),
    )

    result = mcp._exec_tool(
        "waf_probe",
        {
            "path": "/search",
            "query": {"q": "' OR 1=1--"},
            "max_variants": 3,
        },
    )

    assert calls == 3
    assert sleeps == [1.0]
    assert result["bypassed"] is False
    assert result["stopped_reason"] == "repeated_rate_limit"
    assert task["coverage"]["waf"]["probe_stopped_reason"] == (
        "repeated_rate_limit"
    )


def test_http_validation_marks_waf_blocked_test_as_inconclusive() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": "x"},
        purpose="验证 WAF 拦截下的差分",
        validation={
            "kind": "length_delta",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    case = materialize_probe_case("task_waf", probe)

    def page(request, status, body, headers=None):
        content_type = "text/html"
        return FetchedPage(
            path=request.path,
            url=f"https://example.test{request.path}",
            status=status,
            headers={"content-type": content_type, **(headers or {})},
            set_cookies=[],
            content_type=content_type,
            body=body,
            method=request.method,
            display_key=request.display_key,
            request_key=request.canonical_key,
        )

    control = page(case.control, 200, b"<html>normal result</html>")
    test = page(
        case.test,
        403,
        b"<title>Attention Required! | Cloudflare</title>",
        {"server": "cloudflare", "cf-ray": "abc123"},
    )
    candidates, evaluation = evaluate_probe_case(
        task_id="task_waf",
        target="https://example.test",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert candidates == []
    assert evaluation["verdict"] == "inconclusive"
    assert evaluation["suggested_tool"] == "waf_probe"
    assert evaluation["waf"]["vendor"] == "cloudflare"
    assert "Cloudflare" in evaluation["reason"]
