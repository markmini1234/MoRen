import pytest

from app.scope import (
    extract_targets,
    host_scope_authorized,
    normalize_target_url,
    parse_scope,
    target_base_url,
    target_is_authorized,
    validate_targets,
)


def test_origin_scope_matches_exact_scheme_host_and_port() -> None:
    scopes = ["http://127.0.0.1:8000/lab/demo"]
    assert target_is_authorized("http://127.0.0.1:8000/lab/demo", scopes)
    assert target_is_authorized("http://127.0.0.1:8000/lab/demo/child", scopes)
    assert not target_is_authorized("http://127.0.0.1:8000/other", scopes)
    assert not target_is_authorized("https://127.0.0.1:8000/lab/demo", scopes)
    assert not target_is_authorized("http://127.0.0.1:9000/lab/demo", scopes)


def test_wildcard_matches_subdomain_but_not_root() -> None:
    assert target_is_authorized("https://api.test.example.com", ["*.test.example.com"])
    assert not target_is_authorized("https://test.example.com", ["*.test.example.com"])


def test_cidr_matches_ip_literal() -> None:
    assert target_is_authorized("http://10.20.30.4:8080", ["10.20.30.0/24"])
    assert not target_is_authorized("http://10.20.31.4", ["10.20.30.0/24"])


def test_invalid_scope_and_unsafe_target_url_are_rejected() -> None:
    with pytest.raises(ValueError):
        parse_scope("not a target")
    with pytest.raises(ValueError, match="账号"):
        parse_scope("http://user:pass@example.com/app")
    with pytest.raises(ValueError, match="查询串"):
        parse_scope("https://example.com/app?token=secret")
    targets = extract_targets("测试 http://example.com/path?token=secret")
    with pytest.raises(ValueError, match="查询串"):
        validate_targets(targets, ["example.com"])


@pytest.mark.parametrize(
    "target",
    [
        "http://example.com/app/%2e%2e/admin",
        "http://example.com/app/%252e%252e/admin",
        "http://example.com/app/..%2fadmin",
        "http://example.com/app\\admin",
    ],
)
def test_encoded_and_backslash_traversal_are_rejected(target: str) -> None:
    with pytest.raises(ValueError, match="路径"):
        validate_targets([target], ["example.com"])


def test_target_must_be_inside_snapshot() -> None:
    targets = extract_targets("审计 https://outside.example.net/app 和 https://inside.example.com")
    with pytest.raises(ValueError, match="不在当前单位授权范围"):
        validate_targets(targets, ["inside.example.com"])


def test_target_url_normalization_stabilizes_fingerprints() -> None:
    assert normalize_target_url("HTTP://Example.COM:80/app///") == "http://example.com/app"
    assert normalize_target_url("https://Example.COM:443/") == "https://example.com"
    assert parse_scope("HTTP://Example.COM:80/app/").raw == "http://example.com/app"
    assert validate_targets(
        ["http://127.0.0.1:8000/lab/demo/"],
        ["http://127.0.0.1:8000/lab/demo"],
    ) == ["http://127.0.0.1:8000/lab/demo"]


def test_target_base_url_switches_host_port_and_keeps_path() -> None:
    assert (
        target_base_url("http://10.0.0.5:8000/app", port=3000)
        == "http://10.0.0.5:3000/app"
    )
    assert (
        target_base_url("https://10.0.0.5", port=443)
        == "https://10.0.0.5"
    )
    assert (
        target_base_url("http://10.0.0.5:8000/app", port=8443, scheme="https")
        == "https://10.0.0.5:8443/app"
    )


def test_host_scope_authorized_distinguishes_origin_only_scope() -> None:
    assert host_scope_authorized("http://10.0.0.5:8000", ["10.0.0.5"])
    assert host_scope_authorized("http://10.0.0.5:8000", ["10.0.0.0/24"])
    assert not host_scope_authorized(
        "http://10.0.0.5:8000", ["http://10.0.0.5:8000"]
    )
