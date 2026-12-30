from __future__ import annotations

from typing import Any

import pytest

from app.agent import codex_mcp_server as mcp
from app.agent import poc_lookup as poc_module


def _mock_fetch(monkeypatch, routes: dict[str, tuple[str, str]]):
    calls: list[str] = []

    def fake_fetch(url: str, *, accept: str | None = None):
        calls.append(url)
        if url not in routes:
            raise RuntimeError(f"unexpected url {url}")
        body, content_type = routes[url]
        return body.encode(), content_type

    monkeypatch.setattr(poc_module, "_fetch", fake_fetch)
    return calls


def test_poc_lookup_reads_knowledge_and_zero_day_and_exploit_db(
    monkeypatch,
) -> None:
    poc_module._RESULT_CACHE.clear()
    poc_module._ZERO_DAY_TREE_CACHE.clear()
    monkeypatch.setattr(
        poc_module,
        "_local_candidates",
        lambda query, limit: [
            {
                "source": "knowledge",
                "url": "https://www.exploit-db.com/exploits/47463",
                "title": "Example",
                "tags": ["poc"],
            }
        ],
    )
    monkeypatch.setattr(
        poc_module,
        "_zero_day_tree_paths",
        lambda: [
            "product/oracle/ops-center-12/unauth-rce-ocdoctor/analysis.md",
            "product/oracle/ops-center-12/unauth-rce-ocdoctor/exploit/poc.py",
        ],
    )
    monkeypatch.setattr(poc_module, "_query_github_poc", lambda q, n: ([], ""))
    monkeypatch.setattr(poc_module, "audit", lambda *args, **kwargs: None)
    routes = {
        "https://www.exploit-db.com/raw/47463": (
            "import requests\n# exploit code\n",
            "text/plain",
        ),
        "https://raw.githubusercontent.com/Exploit-Garbage/0day-Rubbish/main/product/oracle/ops-center-12/unauth-rce-ocdoctor/analysis.md": (
            "# Analysis\n\nPOST /OCDoctor filename traversal\n",
            "text/plain",
        ),
        "https://raw.githubusercontent.com/Exploit-Garbage/0day-Rubbish/main/product/oracle/ops-center-12/unauth-rce-ocdoctor/exploit/poc.py": (
            "import requests\nrequests.post('https://target/OCDoctor')\n",
            "text/plain",
        ),
    }
    _mock_fetch(monkeypatch, routes)

    result = poc_module.poc_lookup("unauth-rce-ocdoctor")

    assert not result.get("errors")
    by_source = {item["source"]: item for item in result["results"]}
    assert by_source["knowledge"]["fetched"] is True
    assert "exploit code" in by_source["knowledge"]["text"]
    zero = by_source["0day_rubbish"]
    assert zero["fetched"] is True
    assert "POST /OCDoctor" in zero["text"]
    assert "requests.post" in zero["exploit_scripts"][0]["code"]


def test_poc_lookup_pocindex_url_reads_repo_markdown(monkeypatch) -> None:
    poc_module._RESULT_CACHE.clear()
    calls = _mock_fetch(
        monkeypatch,
        {
            "https://raw.githubusercontent.com/0xMarcio/pocindex/main/cves/2019/CVE-2019-2215.md": (
                "### Description\n\nUAF in binder\n#### Github\n- https://github.com/a/b\n",
                "text/plain",
            )
        },
    )

    result = poc_module.poc_lookup(url="https://pocindex.io/CVE-2019-2215")

    assert result["results"][0]["fetched"] is True
    assert "UAF in binder" in result["results"][0]["text"]
    assert calls == [
        "https://raw.githubusercontent.com/0xMarcio/pocindex/main/cves/2019/CVE-2019-2215.md"
    ]


def test_poc_lookup_html_extracts_code_blocks_and_blocks_loopback(monkeypatch) -> None:
    poc_module._RESULT_CACHE.clear()
    html_body = (
        "<html><head><script>evil()</script></head><body>"
        "<h2>PoC</h2><p>Upload a JSP shell</p>"
        "<pre>curl -F file=@shell.jsp https://example.test/upload</pre>"
        "</body></html>"
    )
    _mock_fetch(monkeypatch, {"https://example.test/poc": (html_body, "text/html")})

    result = poc_module.poc_lookup(url="https://example.test/poc")

    item = result["results"][0]
    assert "Upload a JSP shell" in item["text"]
    assert "evil()" not in item["text"]
    assert item["code_blocks"] == [
        "curl -F file=@shell.jsp https://example.test/upload"
    ]

    with pytest.raises(ValueError, match="环回"):
        poc_module._assert_fetch_safe("http://127.0.0.1:8000/api/health")
    with pytest.raises(ValueError, match="内网"):
        poc_module._assert_fetch_safe("http://10.0.0.5/internal")


def test_codex_mcp_poc_lookup_and_live_knowledge_query(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "_task",
        lambda: {
            "id": "task_1",
            "target": "https://example.test",
            "scope_snapshot": ["https://example.test"],
        },
    )
    captured: dict[str, Any] = {}

    def fake_poc_lookup(query: str, *, url: str = "", limit: int = 4):
        captured["poc"] = (query, url, limit)
        return {"results": [{"url": url or "https://github.com/a/b"}]}

    monkeypatch.setattr("app.agent.poc_lookup.poc_lookup", fake_poc_lookup)
    out = mcp._exec_tool(
        "poc_lookup", {"query": "CVE-2024-1234", "url": "https://pocindex.io/CVE-2024-1234"}
    )
    assert out["results"][0]["url"] == "https://pocindex.io/CVE-2024-1234"
    assert captured["poc"] == (
        "CVE-2024-1234",
        "https://pocindex.io/CVE-2024-1234",
        4,
    )
    assert mcp._exec_tool("poc_lookup", {})["error"]

    live_captured: dict[str, Any] = {}

    async def fake_query_research(role_id, spec):
        live_captured["role_id"] = role_id
        live_captured["spec"] = spec
        return {"status": "complete", "live_sources": {"status": "ok"}}

    monkeypatch.setattr(
        "app.knowledge_query.query_research_knowledge",
        fake_query_research,
    )
    live_out = mcp._exec_tool(
        "knowledge_query",
        {"text": "CVE-2026-160326", "domains": ["cve"], "include_live": True},
    )
    assert live_out["live_sources"]["status"] == "ok"
    assert live_captured["spec"].include_live is True
    assert live_captured["spec"].text == "CVE-2026-160326"
