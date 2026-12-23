import asyncio
from types import SimpleNamespace

from app.agent.http_verifiers import (
    derive_injection_target,
    looks_like_sql_error,
    verify_by_bucket,
    verify_path_traversal_diff,
    verify_sqli_diff,
    verify_ssti_diff,
)


class FakeClient:
    def __init__(self, respond):
        self.respond = respond
        self.calls = []

    async def request(self, method, url, params=None, json=None, **kw):
        self.calls.append((method, url, params, json))
        text = self.respond(url, json)
        return SimpleNamespace(status_code=200, text=text)


def _sqli_responder(url, body):
    # query or body: single quote (not doubled) -> SQL error
    from urllib.parse import unquote
    value = unquote(url) if not isinstance(body, dict) else " ".join(str(v) for v in body.values())
    if "'" in value:
        if "''" in value:
            return "ok"
        return "You have an error in your SQL syntax; check the manual"
    return "ok list of items"


def test_sqli_diff_confirms():
    c = FakeClient(_sqli_responder)
    target = {"location": "query", "param": "q", "method": "GET", "url": "http://t/search?q=1", "body": None}
    v = asyncio.run(verify_sqli_diff(c, target))
    assert v["status"] == "verified" and v["cwe"] == "CWE-89"


def test_sqli_diff_rejects_when_baseline_errors():
    def responder(url, body):
        return "You have an error in your SQL syntax"  # baseline always errors

    c = FakeClient(responder)
    target = {"location": "query", "param": "q", "method": "GET", "url": "http://t/search?q=1", "body": None}
    v = asyncio.run(verify_sqli_diff(c, target))
    assert v["status"] == "needs_review"


def test_ssti_diff_confirms_on_evaluated_math():
    def responder(url, body):
        value = " ".join(str(v) for v in (body or {}).values())
        if "7*7" in value:
            return "result: 49"
        if "7*6" in value:
            return "result: 42"
        return "no"

    c = FakeClient(responder)
    target = {"location": "body", "param": "name", "method": "POST", "url": "http://t/api", "body": {"name": "x"}}
    v = asyncio.run(verify_ssti_diff(c, target))
    assert v["status"] == "verified" and v["cwe"] == "CWE-1336"


def test_path_traversal_diff_confirms_with_missing_file_control():
    def responder(url, body):
        if "aip_not_exist" in url:
            return "not found"
        if "../" in url or "%2f" in url.lower():
            return "root:x:0:0:root:/root:/bin/bash"
        return "home page"

    c = FakeClient(responder)
    target = {"location": "query", "param": "file", "method": "GET", "url": "http://t/download?file=a.txt", "body": None}
    v = asyncio.run(verify_path_traversal_diff(c, target))
    assert v["status"] == "verified" and v["cwe"] == "CWE-22"


def test_derive_injection_target_prefers_query_then_body():
    t = derive_injection_target({"method": "GET", "url": "http://t/a?q=x", "request_body": None})
    assert t and t["location"] == "query" and t["param"] == "q"
    t2 = derive_injection_target({"method": "POST", "url": "http://t/a", "request_body": '{"name":"x","n":1}'})
    assert t2 and t2["location"] == "body" and t2["param"] == "name"


def test_verify_by_bucket_dispatches_only_matching_bucket():
    c = FakeClient(_sqli_responder)
    matches = [{"method": "GET", "url": "http://t/search?q=1", "request_body": None}]
    v = asyncio.run(verify_by_bucket(c, "sqli", matches))
    assert v and v["status"] == "verified"
    assert asyncio.run(verify_by_bucket(c, "storm", matches)) is None
    assert looks_like_sql_error("ORA-01722 invalid number")
