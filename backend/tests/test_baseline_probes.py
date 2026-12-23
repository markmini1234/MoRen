from app.agent.baseline_probes import build_parameterized_baseline


def test_baseline_generates_typed_injection_probes_from_real_params() -> None:
    endpoints = [
        {
            "path": "/",
            "params": [
                {"key": "id", "example": "2"},
                {"key": "v", "example": "0.4"},
                {"key": "tmpl", "example": "{0.__class__}"},
                {"key": "path", "example": "x"},
                {"key": "url", "example": "http://example.com"},
            ],
        }
    ]

    probes = build_parameterized_baseline(
        parameterized_endpoints=endpoints,
        target="http://127.0.0.1:65412",
        max_probes=10,
    )

    by_key = {next(iter(probe.query)): probe for probe in probes}
    assert by_key["id"].risk_signals == ["sql_injection"]
    assert by_key["id"].validation.kind == "length_delta"
    assert by_key["v"].risk_signals == ["xss"]
    assert by_key["v"].validation.kind == "response_marker"
    assert by_key["tmpl"].risk_signals == ["template_injection"]
    assert by_key["path"].risk_signals == ["path_traversal"]
    assert by_key["url"].risk_signals == ["ssrf_probe"]


def test_baseline_respects_probe_budget_and_dedupes() -> None:
    endpoints = [
        {
            "path": "/",
            "params": [
                {"key": "id", "example": "2"},
                {"key": "id", "example": "2"},
                {"key": "q", "example": "hello"},
                {"key": "s", "example": "world"},
            ],
        }
    ]

    probes = build_parameterized_baseline(
        parameterized_endpoints=endpoints,
        target="http://127.0.0.1:65412",
        max_probes=2,
    )

    assert len(probes) == 2
    keys = [probe.canonical_key for probe in probes]
    assert len(keys) == len(set(keys))
