from app.domain_probes import build_domain_probes


def test_domain_probe_generator_builds_targeted_probes_from_openapi() -> None:
    operations = [
        {
            "method": "GET",
            "path": "/search",
            "parameters": [
                {"name": "q", "location": "query"},
            ],
        },
        {
            "method": "POST",
            "path": "/api/orders",
            "body_fields": ["quantity"],
        },
        {
            "method": "GET",
            "path": "/fetch",
            "parameters": [
                {"name": "url", "location": "query"},
            ],
        },
        {
            "method": "POST",
            "path": "/api/upload",
            "body_fields": ["file"],
        },
        {
            "method": "GET",
            "path": "/users/{user_id}",
            "parameters": [
                {"name": "user_id", "location": "path"},
            ],
        },
    ]

    probes = build_domain_probes(
        operations,
        domains={
            "injection",
            "business_logic",
            "ssrf",
            "file_deserialization",
            "access_control",
        },
        auth_profiles=[
            {"id": "profile_high", "role": "admin"},
            {"id": "profile_low", "role": "user"},
        ],
        max_probes=10,
    )

    kinds = {probe.validation.kind for probe in probes if probe.validation}
    assert {"response_marker", "status_delta"} <= kinds
    assert any(
        probe.validation
        and probe.validation.kind == "authorization_delta"
        and probe.auth_profile_id == "profile_low"
        and probe.validation.control.auth_profile_id == "profile_high"
        for probe in probes
    )


def test_non_access_probes_reuse_the_first_bound_identity() -> None:
    operations = [
        {
            "method": "POST",
            "path": "/api/orders",
            "body_fields": ["quantity"],
        },
    ]

    probes = build_domain_probes(
        operations,
        domains={"injection", "business_logic"},
        auth_profiles=[
            {"id": "profile_high", "role": "admin"},
            {"id": "profile_low", "role": "user"},
        ],
    )

    assert probes
    for probe in probes:
        assert probe.auth_profile_id == "profile_high"
        assert probe.validation.control.auth_profile_id == "profile_high"


def test_body_probe_fills_sibling_fields_so_the_control_is_valid() -> None:
    operations = [
        {
            "method": "GET",
            "path": "/search",
            "parameters": [
                {"name": "username", "location": "query"},
                {"name": "password", "location": "query"},
            ],
        },
    ]

    probes = build_domain_probes(
        operations,
        domains={"injection"},
        auth_profiles=[{"id": "profile_user"}],
    )

    probe = next(
        item
        for item in probes
        if item.validation and item.validation.kind == "response_marker"
    )
    assert "username" in probe.validation.control.query
    assert probe.query["username"] != probe.validation.control.query["username"]


def test_injection_generates_post_body_probes_and_aliases() -> None:
    operations = [
        {
            "method": "POST",
            "path": "/api/search",
            "parameters": [{"name": "q", "location": "query"}],
            "body_fields": ["keyword"],
        }
    ]
    probes = build_domain_probes(
        operations,
        domains={"injection", "file", "mass_assignment"},
        max_probes=60,
    )
    assert any(probe.method == "POST" and probe.body for probe in probes)
    assert any(
        probe.validation and probe.validation.kind == "error_signature"
        for probe in probes
    )


def test_domain_probe_quota_scales_with_max_probes() -> None:
    operations = [
        {
            "method": "GET",
            "path": f"/api/items{i}",
            "parameters": [{"name": "id", "location": "query"}],
        }
        for i in range(30)
    ]
    small = build_domain_probes(operations, domains={"injection"}, max_probes=10)
    large = build_domain_probes(operations, domains={"injection"}, max_probes=60)
    assert len(large) > len(small)
