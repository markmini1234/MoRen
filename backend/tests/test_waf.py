from urllib.parse import urlencode

from app import waf
from app.agent import codex_mcp_server as mcp
from app.agent.request_spec import PlannedProbe
from app.agent.scanner import FetchedPage, request_url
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


def test_build_probe_variants_prioritizes_payload_class() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/search",
        query={"q": "' OR 1=1--"},
        body={"term": "<script>alert(1)</script>"},
        content_type="application/json",
        purpose="测试 WAF 变异",
    )

    variants = waf.build_probe_variants(probe, max_variants=6)

    names = [item.name for item in variants]
    assert names[0] == "double_url_encode"
    assert {"sql_comment", "sql_inline_comment", "sql_whitespace"} <= set(names)
    assert "content_type_form" in [
        item.name for item in waf.build_probe_variants(probe, max_variants=10)
    ]
    for index, item in enumerate(variants, start=1):
        assert item.probe.canonical_key != probe.canonical_key
        assert item.probe.path == probe.path
        assert item.probe.validation is None
        assert len(item.probe.purpose) <= 240
        assert item.variant_id == f"wafv_{index:02d}"
        assert item.original_payload["path"] == "/search"
        assert item.original_payload["content_type"] == "application/json"
    assert variants[0].probe.query["q"] == "%27%20OR%201%3D1--"


def test_build_probe_variants_skips_sql_transforms_for_xss_payload() -> None:
    probe = PlannedProbe(
        method="GET",
        path="/comment",
        query={"text": "<img src=x onerror=alert(1)>"},
        purpose="测试 XSS 载荷变异",
    )

    names = [item.name for item in waf.build_probe_variants(probe, max_variants=10)]

    assert "html_entity" in names
    assert "sql_comment" not in names
    assert "sql_inline_comment" not in names
    assert "sql_whitespace" not in names


def test_build_probe_variants_adds_command_ifs_for_command_payload() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/diag",
        body={"host": "; cat /etc/passwd"},
        content_type="application/json",
        purpose="测试命令注入变异",
    )

    by_name = {
        item.name: item for item in waf.build_probe_variants(probe, max_variants=10)
    }

    assert by_name["cmd_ifs"].probe.body["host"] == ";${IFS}cat${IFS}/etc/passwd"
    assert "sql_comment" not in by_name


def test_build_probe_variants_adds_header_and_path_variants() -> None:
    probe = PlannedProbe(
        method="GET",
        path="/api/Admin",
        query={"id": "7"},
        purpose="测试 Header 与路径变异",
    )

    by_name = {
        item.name: item for item in waf.build_probe_variants(probe, max_variants=10)
    }

    assert by_name["xff_spoof"].probe.headers["x-forwarded-for"] == "127.0.0.1"
    chain = by_name["forwarded_chain"].probe.headers
    assert chain["x-forwarded-for"] == "127.0.0.1, 10.0.0.1"
    assert chain["x-real-ip"] == "127.0.0.1"
    assert "Googlebot" in by_name["ua_crawler"].probe.headers["user-agent"]
    assert "x-forwarded-for" not in probe.headers
    assert by_name["path_case_swap"].probe.path == "/api/aDMIN"
    assert by_name["path_trailing_slash"].probe.path == "/api/Admin/"
    for item in by_name.values():
        assert "//" not in item.probe.path
        assert ".." not in item.probe.path


def test_build_probe_variants_reorders_ladder_by_vendor() -> None:
    probe = PlannedProbe(
        method="GET",
        path="/search",
        query={"q": "' UNION SELECT password FROM users--"},
        purpose="测试厂商优先级",
    )

    modsecurity = [
        item.name
        for item in waf.build_probe_variants(
            probe, max_variants=4, vendor="modsecurity"
        )
    ]
    cloudflare = [
        item.name
        for item in waf.build_probe_variants(
            probe, max_variants=4, vendor="cloudflare"
        )
    ]

    assert modsecurity[0] == "sql_comment"
    assert cloudflare[0] == "double_url_encode"
    assert modsecurity != cloudflare


def test_detect_waf_cookie_signals_and_captcha_block_type() -> None:
    cloudflare = waf.detect_waf(
        403,
        {
            "server": "cloudflare",
            "set-cookie": "__cf_bm=abc; Path=/; HttpOnly",
        },
        "<title>Verify you are human</title><div class='cf-turnstile'></div>",
    )
    assert cloudflare.vendor == "cloudflare"
    assert cloudflare.blocked is True
    assert cloudflare.block_type == "captcha"
    assert "cookie:__cf_bm" in cloudflare.evidence

    imperva = waf.detect_waf(
        200,
        {"set-cookie": "visid_incap_123=abc; path=/"},
        "ok",
    )
    assert imperva.vendor == "imperva"
    assert imperva.present is True
    assert imperva.blocked is False

    akamai = waf.detect_waf(
        200,
        {"set-cookie": "_abck=xyz; path=/"},
        "ok",
    )
    assert akamai.vendor == "akamai"

    aws = waf.detect_waf(
        403,
        {"set-cookie": "aws-waf-token=abc"},
        "Request blocked",
    )
    assert aws.vendor == "aws_waf"
    assert aws.blocked is True

    aliyun = waf.detect_waf(
        403,
        {"x-waf-status": "block"},
        "aliyun_waf block page",
    )
    assert aliyun.vendor == "aliyun_waf"

    safeline = waf.detect_waf(
        403,
        {"x-safeline-request-id": "abc"},
        "blocked",
    )
    assert safeline.vendor == "safeline"


def test_detect_waf_domestic_vendors_require_block_status() -> None:
    nsfocus = waf.detect_waf(403, {}, "<h1>NSFOCUS 绿盟科技 拦截</h1>")
    tencent = waf.detect_waf(403, {}, "腾讯云 Web 应用防火墙拦截")
    normal_page = waf.detect_waf(200, {}, "欢迎使用腾讯云服务")

    assert nsfocus.vendor == "nsfocus"
    assert nsfocus.blocked is True
    assert tencent.vendor == "tencent_waf"
    assert normal_page.vendor == "none"


def test_normal_page_with_recaptcha_widget_is_not_blocked() -> None:
    detection = waf.detect_waf(
        200,
        {"server": "nginx"},
        "<html><form>Login<textarea class='g-recaptcha'></textarea></form></html>",
    )
    assert detection.vendor == "none"
    assert detection.blocked is False


def test_build_probe_variants_adds_pollution_path_and_metadata() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/api/login",
        body={"user": "admin user", "pass": "x"},
        content_type="application/x-www-form-urlencoded",
        purpose="测试表单变异",
    )

    variants = waf.build_probe_variants(probe, max_variants=10)
    by_name = {item.name: item for item in variants}

    assert "whitespace_swap" in by_name
    assert "param_pollution" in by_name
    assert "path_normalization" in by_name
    polluted = by_name["param_pollution"].probe
    assert isinstance(polluted.body["user"], list)
    assert len(polluted.body["user"]) == 2
    assert "user=1&user=admin+user" in polluted.encoded_body().decode()
    normalized = by_name["path_normalization"]
    assert normalized.probe.path == "/api/%6Cogin"
    assert normalized.original_payload["path"] == "/api/login"


def test_build_probe_variants_respects_max_variants() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": "a b"},
        purpose="测试变异数量上限",
    )

    variants = waf.build_probe_variants(probe, max_variants=1)

    assert len(variants) == 1
    assert variants[0].name == "double_url_encode"


def test_build_probe_variants_adds_semicolon_traversal_payload() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/download",
        query={"file": "../../etc/passwd"},
        body={"path": "../../etc/hostname"},
        content_type="application/json",
        purpose="测试目录回溯分号变异",
    )

    variants = waf.build_probe_variants(probe, max_variants=10)
    by_name = {item.name: item for item in variants}

    assert "semicolon_traversal" in by_name
    variant = by_name["semicolon_traversal"]
    assert variant.probe.query["file"] == "..;/..;/etc/passwd"
    assert variant.probe.body["path"] == "..;/..;/etc/hostname"
    assert variant.original_payload["query"] == {"file": "../../etc/passwd"}
    assert variant.original_payload["body"] == {"path": "../../etc/hostname"}

    plain = PlannedProbe(
        method="GET",
        path="/search",
        query={"q": "hello"},
        purpose="测试无回溯载荷不生成分号变异",
    )
    plain_names = [
        item.name
        for item in waf.build_probe_variants(plain, max_variants=10)
    ]
    assert "semicolon_traversal" not in plain_names


def test_build_probe_variants_adds_null_byte_traversal_payload() -> None:
    probe = PlannedProbe(
        method="POST",
        path="/download",
        query={"file": "../../etc/passwd"},
        body={"path": "../../etc/hostname"},
        content_type="application/json",
        purpose="测试目录回溯空字节变异",
    )

    variants = waf.build_probe_variants(probe, max_variants=10)
    by_name = {item.name: item for item in variants}

    assert "null_byte_traversal" in by_name
    variant = by_name["null_byte_traversal"]
    assert variant.probe.query["file"] == ".\x00./.\x00./etc/passwd"
    assert variant.probe.body["path"] == ".\x00./.\x00./etc/hostname"
    assert variant.original_payload["query"] == {"file": "../../etc/passwd"}
    # 原始请求线上应出现 %00 而不是被二次编码成 %2500
    wire_url = request_url("https://example.test", variant.probe)
    assert urlencode({"file": ".\x00./.\x00./etc/passwd"}) in wire_url
    assert "%00" in wire_url
    assert "%2500" not in wire_url

    plain = PlannedProbe(
        method="GET",
        path="/search",
        query={"q": "hello"},
        purpose="测试无回溯载荷不生成空字节变异",
    )
    plain_names = [
        item.name
        for item in waf.build_probe_variants(plain, max_variants=10)
    ]
    assert "null_byte_traversal" not in plain_names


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
    assert result["successful_variant"]["variant_id"] == "wafv_01"
    assert result["successful_variant"]["original_payload"]["query"]["q"] == "' OR 1=1--"
    assert result["successful_variant"]["exchange_id"] == "ex_variant"
    assert result["variant_plan"]["vendor"] == "cloudflare"
    assert result["variant_plan"]["names"][0] == "double_url_encode"
    assert len(result["attempts"]) == 2
    assert result["attempts"][1]["variant_id"] == "wafv_01"
    assert result["attempts"][1]["original_payload"]["path"] == "/search"
    assert calls[1]["query"]["q"] == "%27%20OR%201%3D1--"
    persisted = task["coverage"]["waf"]
    assert persisted["probe_bypassed"] is True
    assert persisted["probe_attempts"] == 2
    assert persisted["probe_variant_ids"] == ["wafv_01"]
    assert persisted["probe_successful_variant"] == "double_url_encode"
    assert persisted["probe_successful_variant_id"] == "wafv_01"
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
    mutation = evaluation["waf_mutation"]
    assert mutation["layer"] == "bounded_payload_mutator"
    assert mutation["variant_count"] >= 1
    assert mutation["variants"][0]["variant_id"] == "wafv_01"
    assert mutation["variants"][0]["original_payload"]["path"] == "/search"
