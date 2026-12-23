from app.domain_assessment import assess_domain_surface


def _by_domain(assessment: list[dict[str, str]]) -> dict[str, dict[str, str]]:
    return {item["domain"]: item for item in assessment}


def test_bearer_api_with_state_change_marks_na_and_partial() -> None:
    operations = [
        {"method": "POST", "path": "/users/v1/register", "body_fields": ["username", "password", "email"]},
        {"method": "GET", "path": "/users/v1/{username}"},
    ]
    domains = _by_domain(assess_domain_surface(operations, has_cookie_auth=False))

    assert set(domains) == {
        "csrf",
        "race_condition",
        "supply_chain",
        "ssrf",
        "file_deserialization",
        "business_logic",
        "cloud_config",
    }
    # 无 Cookie 会话的 Bearer/JSON 接口，CSRF 不适用
    assert domains["csrf"]["outcome"] == "not_applicable"
    # 有创建类 POST，竞态待复核
    assert domains["race_condition"]["outcome"] == "partial"
    assert domains["supply_chain"]["outcome"] == "partial"
    # 没有 url/file/业务/云字段
    assert domains["ssrf"]["outcome"] == "not_applicable"
    assert domains["file_deserialization"]["outcome"] == "not_applicable"
    assert domains["business_logic"]["outcome"] == "not_applicable"
    assert domains["cloud_config"]["outcome"] == "not_applicable"


def test_unknown_cookie_session_keeps_csrf_partial() -> None:
    operations = [{"method": "POST", "path": "/api/orders", "body_fields": ["quantity"]}]
    domains = _by_domain(assess_domain_surface(operations))
    assert domains["csrf"]["outcome"] == "partial"


def test_cookie_auth_with_state_change_makes_csrf_partial() -> None:
    operations = [{"method": "POST", "path": "/api/orders", "body_fields": ["quantity"]}]
    domains = _by_domain(
        assess_domain_surface(operations, has_cookie_auth=True)
    )
    assert domains["csrf"]["outcome"] == "partial"


def test_read_only_surface_marks_csrf_and_race_not_applicable() -> None:
    operations = [
        {"method": "GET", "path": "/health"},
        {"method": "GET", "path": "/items"},
    ]
    domains = _by_domain(assess_domain_surface(operations))
    assert domains["csrf"]["outcome"] == "not_applicable"
    assert domains["race_condition"]["outcome"] == "not_applicable"


def test_field_markers_trigger_partial_domains() -> None:
    operations = [
        {
            "method": "POST",
            "path": "/proxy",
            "body_fields": ["callback_url", "avatar_file", "price"],
        }
    ]
    domains = _by_domain(assess_domain_surface(operations))
    assert domains["ssrf"]["outcome"] == "partial"
    assert domains["file_deserialization"]["outcome"] == "partial"
    assert domains["business_logic"]["outcome"] == "partial"


def test_cloud_hint_in_path_makes_cloud_partial() -> None:
    operations = [
        {"method": "GET", "path": "/download?key=x", "description": "reads from s3.aws bucket"}
    ]
    domains = _by_domain(assess_domain_surface(operations))
    assert domains["cloud_config"]["outcome"] == "partial"


def test_explicit_cloud_hints_argument_is_respected() -> None:
    domains = _by_domain(
        assess_domain_surface(
            [{"method": "GET", "path": "/x"}],
            cloud_hints=["169.254.169.254"],
        )
    )
    assert domains["cloud_config"]["outcome"] == "partial"
