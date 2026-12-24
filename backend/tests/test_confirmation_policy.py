from app.agent.orchestrator import _finding_endpoint_template
from app.candidate_queue import reconcile_findings
from app.finding_dedupe import issue_bucket
from app.agent.http_verifiers import looks_like_sql_error


def test_issue_bucket_keeps_nosql_ssti_and_traversal_apart() -> None:
    assert issue_bucket("NoSQL injection") == "nosqli"
    assert issue_bucket("SSTI 模板注入") == "ssti"
    assert issue_bucket("path traversal") == "path_traversal"
    assert issue_bucket("SQL injection") == "sqli"


def test_issue_bucket_routes_ssrf_to_oob_retest() -> None:
    assert issue_bucket("SSRF") == "ssrf"
    assert issue_bucket("Blind SSRF via webhook") == "ssrf"
    assert issue_bucket("服务端请求伪造") == "ssrf"


def test_absolute_url_endpoint_keeps_host_out_of_path() -> None:
    assert (
        _finding_endpoint_template("GET https://example.test/admin/login")
        == "/admin/login"
    )


def test_cross_identity_same_object_is_not_blocked_by_identical_bodies() -> None:
    from app.agent.orchestrator import _agent_cross_identity_retest
    import asyncio
    from types import SimpleNamespace

    class FakeClient:
        async def get(self, url, headers=None):
            if headers:
                return SimpleNamespace(status_code=200, text='{"username":"victim","email":"v@example.test"}')
            return SimpleNamespace(status_code=401, text="unauthorized")

    verdict = asyncio.run(
        _agent_cross_identity_retest(
            FakeClient(),
            finding={"title": "BOLA 越权读取他人资料"},
            matches=[{"method": "GET", "url": "https://example.test/users/v1/victim"}],
            identities={
                "alice": {"token": "a"},
                "bob": {"token": "b"},
            },
            target="https://example.test",
        )
    )
    assert verdict is not None
    assert verdict["status"] == "verified"


def test_sql_error_signature_ignores_bare_mysql_word() -> None:
    assert looks_like_sql_error("mysql client connected") is False
    assert looks_like_sql_error("ORA-01722 invalid number") is True


def test_reconcile_does_not_merge_same_path_across_assets() -> None:
    merged = reconcile_findings(
        [
            {
                "id": "a",
                "title": "SQL injection",
                "endpoint": "/search",
                "asset": "https://a.example",
                "status": "CONFIRMED",
                "severity": "HIGH",
            },
            {
                "id": "b",
                "title": "SQL injection",
                "endpoint": "/search",
                "asset": "https://b.example",
                "status": "NEEDS_REVIEW",
                "severity": "CRITICAL",
            },
        ]
    )
    assert merged["total_after_dedupe"] == 2
    assert len(merged["confirmed"]) == 1
    assert merged["confirmed"][0]["severity"] == "HIGH"


def test_reconcile_keeps_false_positive_out_of_unconfirmed() -> None:
    merged = reconcile_findings(
        [
            {
                "id": "fp",
                "title": "误报候选",
                "endpoint": "/x",
                "asset": "https://a.example",
                "status": "FALSE_POSITIVE",
                "severity": "LOW",
            }
        ]
    )
    assert merged["unconfirmed"] == []
    assert len(merged["closed"]) == 1
