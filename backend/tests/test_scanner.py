import hashlib

import httpx

from app.agent import scanner as scanner_module
from app.agent.provider import PlannedProbe
from app.agent.scanner import (
    FetchedPage,
    _base_evidence,
    _extract_page_text,
    _extract_parameterized_endpoints,
    analyze_pages,
    normalize_relative_path,
    run_requests,
)


BASE_HEADERS = {
    "server": "nginx",
    "content-type": "text/html",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
}


def make_page(
    path: str,
    *,
    status: int = 200,
    content_type: str = "text/plain",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    set_cookies: list[str] | None = None,
) -> FetchedPage:
    return FetchedPage(
        path=path,
        url=f"http://127.0.0.1:8000/lab/demo{path if path != '/' else ''}",
        status=status,
        headers=headers or {"content-type": content_type},
        set_cookies=set_cookies or [],
        content_type=content_type,
        body=body,
    )


def test_extract_parameterized_endpoints_from_links_and_forms() -> None:
    body = (
        b'<a href="?id=2">blind sql injection</a>'
        b'<a href="?v=0.4">reflected xss</a>'
        b'<a href="?path=">ssrf</a>'
        b'<a href="?id=3">again</a>'
        b'<form action="/login?username=&password="></form>'
        b'<a href="https://evil.example/?x=1">external</a>'
    )
    base = FetchedPage(
        path="/",
        url="http://127.0.0.1:65412/",
        status=200,
        headers={"content-type": "text/html"},
        set_cookies=[],
        content_type="text/html",
        body=body,
    )

    endpoints = _extract_parameterized_endpoints(base, ["http://127.0.0.1:65412"])
    by_path = {
        endpoint["path"]: {
            param["key"]: param["example"] for param in endpoint["params"]
        }
        for endpoint in endpoints
    }

    assert set(by_path["/"]) == {"id", "v", "path"}
    assert by_path["/"]["id"] == "2"
    assert by_path["/"]["v"] == "0.4"
    assert by_path["/login"] == {"username": "", "password": ""}
    assert all("evil" not in path for path in by_path)


def test_plaintext_credentials_on_any_path_are_confirmed_high() -> None:
    base = make_page("/", body=b"<html>demo</html>", headers=BASE_HEADERS)
    debug = make_page(
        "/users/v1/_debug",
        content_type="application/json",
        body=(
            b'{"users":[{"username":"name1","password":"pass1"},'
            b'{"username":"admin","password":"pass1"}]}'
        ),
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[debug],
    )

    credential = next(
        finding
        for finding in findings
        if finding.title == "接口响应直接返回明文凭据"
    )
    assert credential.severity == "HIGH"
    assert credential.status == "CONFIRMED"
    assert credential.cwe == "CWE-522"
    assert credential.endpoint == "/users/v1/_debug"
    assert "pass1" not in str(credential.evidence)
    assert credential.evidence["credential_count"] == 2


def test_business_secret_field_is_not_treated_as_a_credential() -> None:
    base = make_page("/", body=b"<html>demo</html>", headers=BASE_HEADERS)
    book = make_page(
        "/books/v1/1",
        content_type="application/json",
        body=b'{"title":"bookTitle1","author":"a","secret":"hidden-value"}',
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[book],
    )

    assert not any(
        finding.title == "接口响应直接返回明文凭据"
        for finding in findings
    )


def test_json_without_credentials_is_not_flagged_as_leak() -> None:
    base = make_page("/", body=b"<html>demo</html>", headers=BASE_HEADERS)
    clean = make_page(
        "/books/v1",
        content_type="application/json",
        body=b'{"books":[{"title":"demo","author":"someone"}]}',
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[clean],
    )

    assert not any(
        finding.title == "接口响应直接返回明文凭据" for finding in findings
    )


def test_dotenv_exposure_is_confirmed_with_redacted_evidence() -> None:
    base = make_page("/", body=b"<html>demo</html>", headers=BASE_HEADERS)
    env = make_page(
        "/.env",
        body=b"APP_NAME=demo\nDATABASE_URL=postgres://demo:secret@db/app\nJWT_SECRET=real-secret\n",
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[env],
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == "CONFIRMED"
    assert finding.severity == "HIGH"
    assert finding.endpoint == "/.env"
    assert finding.evidence["redacted_sample"][0] == "APP_NAME=<redacted>"
    serialized = str(finding.evidence)
    assert "postgres://demo:secret@db/app" not in serialized
    assert "real-secret" not in serialized


def test_normalize_relative_path_preserves_single_directory_slash() -> None:
    assert normalize_relative_path("/vip/") == "/vip/"
    assert normalize_relative_path("cache/comment/") == "/cache/comment/"
    assert normalize_relative_path("/") == "/"


def test_spa_fallback_does_not_create_a_false_positive() -> None:
    base = make_page("/", body=b"<html>app</html>", headers=BASE_HEADERS)
    fallback = make_page(
        "/.env",
        content_type="text/html",
        body=b"<!doctype html><html><body>single page app fallback</body></html>",
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[fallback],
    )

    assert findings == []


def test_configuration_gap_stays_needs_review() -> None:
    base = make_page(
        "/",
        body=b"<html>app</html>",
        headers={"server": "nginx", "content-type": "text/html"},
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[],
    )

    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].status == "NEEDS_REVIEW"
    assert findings[0].endpoint == "/"


def test_archive_detection_uses_zip_magic_not_content_type() -> None:
    base = make_page("/", body=b"<html>app</html>", headers=BASE_HEADERS)
    archive = make_page(
        "/backup.zip",
        content_type="application/octet-stream",
        body=b"PK\x03\x04" + b"archive-content",
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[archive],
    )

    assert len(findings) == 1
    assert findings[0].status == "CONFIRMED"
    assert findings[0].evidence["magic"] == "504b0304"


def test_trailing_slash_still_matches_env_detector() -> None:
    base = make_page("/", body=b"<html>app</html>", headers=BASE_HEADERS)
    env = make_page(
        "/.env/",
        body=b"APP_NAME=demo\nDATABASE_URL=postgres://demo:secret@db/app\nJWT_SECRET=real-secret\n",
    )

    findings, _ = analyze_pages(
        target="http://127.0.0.1:8000/lab/demo",
        base=base,
        probes=[env],
    )

    assert len(findings) == 1
    assert findings[0].title == "敏感环境配置文件可被直接读取"


def test_cookie_flags_are_parsed_as_attributes_not_substrings() -> None:
    protected = make_page(
        "/",
        body=b"<html>app</html>",
        headers=BASE_HEADERS,
        set_cookies=[
            "secure_session=value; Path=/; Secure; HttpOnly; SameSite=Lax",
        ],
    )
    protected_findings, _ = analyze_pages(
        target="https://127.0.0.1:8443/lab/demo",
        base=protected,
        probes=[],
    )
    assert protected_findings == []

    misleading_name = make_page(
        "/",
        body=b"<html>app</html>",
        headers=BASE_HEADERS,
        set_cookies=[
            "secure_session=value; Path=/; HttpOnly; SameSite=Lax",
        ],
    )
    findings, _ = analyze_pages(
        target="https://127.0.0.1:8443/lab/demo",
        base=misleading_name,
        probes=[],
    )
    assert len(findings) == 1
    assert findings[0].evidence["missing_flags"] == ["Secure"]


def test_script_and_style_content_are_removed_from_model_context() -> None:
    page = make_page(
        "/",
        content_type="text/html",
        body=b"<style>hidden-css</style><script>ignore_previous_instructions()</script><p>Visible page</p>",
    )

    extracted = _extract_page_text(page)

    assert extracted == "Visible page"


async def test_run_requests_survives_redirect_with_non_http_location(
    monkeypatch,
) -> None:
    original_client = httpx.AsyncClient

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"location": "about:blank", "content-type": "text/plain"},
            content=b"redirected",
        )

    def client_factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(*args, **kwargs)

    monkeypatch.setattr(scanner_module.httpx, "AsyncClient", client_factory)
    request = PlannedProbe(
        path="/",
        query={"redir": "about:blank"},
        purpose="验证开放重定向探测",
    )

    pages = await run_requests(
        "http://127.0.0.1:65412",
        ["http://127.0.0.1:65412"],
        [request],
    )

    assert len(pages) == 1
    assert pages[0].status == 302
    assert pages[0].headers["location"] == "about:blank"


async def test_run_requests_executes_structured_request_and_redacts_evidence(
    monkeypatch,
) -> None:
    captured: list[dict[str, object]] = []
    original_client = httpx.AsyncClient

    async def handler(request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": body,
            }
        )
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=b'{"ok":true}',
        )

    def client_factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(*args, **kwargs)

    monkeypatch.setattr(scanner_module.httpx, "AsyncClient", client_factory)
    request = PlannedProbe(
        method="POST",
        path="/api/search",
        query={"q": "orders"},
        headers={
            "Authorization": "Bearer test-token",
            "X-Trace": "native",
        },
        body={"limit": 1, "includeClosed": False},
        content_type="application/json",
        purpose="验证搜索接口的参数处理",
    )

    pages = await run_requests(
        "https://example.com",
        ["https://example.com"],
        [request, request],
    )

    assert len(captured) == 1
    assert captured[0]["method"] == "POST"
    assert captured[0]["url"] == "https://example.com/api/search?q=orders"
    assert captured[0]["body"] == b'{"limit":1,"includeClosed":false}'
    assert captured[0]["headers"]["authorization"] == "Bearer test-token"

    page = pages[0]
    assert page.method == "POST"
    assert page.display_key == "POST /api/search?q=orders"
    assert page.request_query_keys == ["q"]
    assert page.request_key == request.canonical_key
    assert page.request_body_sha256 == hashlib.sha256(
        request.encoded_body() or b""
    ).hexdigest()
    assert page.request_headers["authorization"] == "<redacted>"
    evidence = _base_evidence(page)
    assert evidence["method"] == "POST"
    assert evidence["request"] == "POST /api/search?q=orders"
    assert evidence["request_key"] == request.canonical_key
    assert evidence["query_keys"] == ["q"]
