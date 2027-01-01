from __future__ import annotations

import asyncio
import sys
import time
from dataclasses import replace
from urllib.parse import urlsplit

import pytest

from app import config as config_module
from app import db as db_module
from app import fingerprint_engine as fe
from app import store as store_module
from app import traffic_store as traffic_module
from app.agent import codex_cli, codex_mcp_server as mcp
from app.agent import orchestrator as orch_module
from app.agent.http_guard import evaluate_http_probe_guard
from app.agent.request_spec import PlannedProbe


def _setup_db(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (db_module, store_module, traffic_module, mcp):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    from app.agent import http_guard as hg_mod
    monkeypatch.setattr(hg_mod, "get_settings", lambda include_secret=False: store_module.get_settings(include_secret=include_secret))
    db_module.initialize_database()
    store_module.update_settings(
        model_base_url="https://example.com/v1",
        model_name="test-model",
        model_api_key="dummy-key",
        max_http_requests=0,
        max_runtime_seconds=0,
        max_model_calls=0,
        auto_approve_session=False,
    )
    org = store_module.get_organization("org_lab")
    task = store_module.create_task_record(
        "proj_default",
        org["id"],
        "测试",
        "https://target.test",
        ["https://target.test"],
        task_config={},
    )
    monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])
    return task


class _FakeResponse:
    def __init__(self, url, body=b'{"token":"jwt-abc"}', status=200, req_body=b'{}'):
        self.status_code = status
        self.content = body
        self.text = body.decode()
        self.headers = {"content-type": "application/json"}
        self.cookies = {}
        self.request = type("Req", (), {"url": url, "headers": {"content-type": "application/json"}, "content": req_body})()

    def json(self):
        import json as _json
        return _json.loads(self.text)


class _FakeClient:
    sent: list[str] = []

    def __init__(self, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def request(self, method, url, **kwargs):
        _FakeClient.sent.append(url)
        req_body = json_bytes(kwargs.get("json")) if kwargs.get("json") is not None else (str(kwargs.get("content") or "").encode())
        return _FakeResponse(str(url), body=b'{"ok": true}', req_body=req_body)

    def post(self, url, **kwargs):
        _FakeClient.sent.append(url)
        return _FakeResponse(url, req_body=json_bytes(kwargs.get("json")))


def json_bytes(value) -> bytes:
    import json
    return json.dumps(value or {}, ensure_ascii=False).encode()


def test_mcp_probe_guard_blocks_then_allows_after_approval(tmp_path, monkeypatch) -> None:
    _setup_db(tmp_path, monkeypatch)
    _FakeClient.sent = []
    monkeypatch.setattr(mcp.httpx, "Client", _FakeClient)
    sqli_args = {"method": "GET", "path": "/api/items", "query": {"q": "' OR 1=1--"}}

    first = mcp._exec_tool("probe", sqli_args)
    assert first["blocked"] is True and first["approval_required"] is True
    assert _FakeClient.sent == []

    second = mcp._exec_tool("probe", sqli_args)
    assert second["approval_id"] == first["approval_id"]

    store_module.decide_approval_record(first["approval_id"], approved=True, reviewer="tester")
    third = mcp._exec_tool("probe", sqli_args)
    assert third.get("status") == 200
    assert len(_FakeClient.sent) == 1

    sql_args_2 = {"method": "GET", "path": "/api/items", "query": {"q": "1 AND 2=2"}}
    ask2 = mcp._exec_tool("probe", sql_args_2)
    assert ask2.get("approval_required") is True
    store_module.decide_approval_record(ask2["approval_id"], approved=False, reviewer="tester")
    rejected = mcp._exec_tool("probe", sql_args_2)
    assert rejected["blocked"] is True and rejected["approval_required"] is False
    assert len(_FakeClient.sent) == 1


def test_mcp_login_totp_redacted_and_batch_guarded(tmp_path, monkeypatch) -> None:
    task = _setup_db(tmp_path, monkeypatch)
    store_module.update_settings(
        model_base_url="https://example.com/v1",
        model_name="test-model",
        model_api_key="dummy-key",
        max_http_requests=0,
        max_runtime_seconds=0,
        max_model_calls=0,
        auto_approve_session=True,
    )
    _FakeClient.sent = []
    monkeypatch.setattr(mcp.httpx, "Client", _FakeClient)
    login_res = mcp._exec_tool("login", {"username": "admin", "password": "secret-pw", "totp": "999888", "path": "/rest/user/login"})
    assert login_res["got_token"] is True
    rows, _ = traffic_module.list_traffic_page(task_id=task["id"], limit=20)
    login_row = next(r for r in rows if urlsplit(r["url"]).path == "/rest/user/login")
    assert "999888" not in (login_row["request_body"] or "")
    assert "secret-pw" not in (login_row["request_body"] or "")

    store_module.update_settings(
        model_base_url="https://example.com/v1",
        model_name="test-model",
        model_api_key="dummy-key",
        max_http_requests=0,
        max_runtime_seconds=0,
        max_model_calls=0,
        auto_approve_session=False,
    )
    batch = mcp._exec_tool("probe_batch", {"probes": [
        {"method": "GET", "path": "/api/public", "label": "benign"},
        {"method": "GET", "path": "/api/public", "query": {"id": "1' OR 1=1--"}, "label": "risky"},
    ]})
    assert batch["count"] == 2 and batch["blocked"] == 1
    statuses = {r["label"]: r.get("status") for r in batch["results"]}
    assert statuses["benign"] == 200
    risky_row = next(r for r in batch["results"] if r["label"] == "risky")
    assert risky_row.get("approval_required") is True


def test_http_guard_destructive_read_denied_even_with_auto_approve(tmp_path, monkeypatch) -> None:
    task = _setup_db(tmp_path, monkeypatch)
    store_module.update_settings(
        model_base_url="https://example.com/v1",
        model_name="test-model",
        model_api_key="dummy-key",
        max_http_requests=0,
        max_runtime_seconds=0,
        max_model_calls=0,
        auto_approve_session=True,
    )
    allowed, res = evaluate_http_probe_guard(
        task,
        PlannedProbe(method="GET", path="/api/init", query={"action": "reset"}, purpose="destructive test"),
    )
    assert allowed is False
    assert res["blocked"] is True and res["approval_required"] is False


def test_mcp_plan_domain_probes_reads_openapi_operations(tmp_path, monkeypatch) -> None:
    task = _setup_db(tmp_path, monkeypatch)
    store_module.update_task(
        task["id"],
        coverage={
            "api_recon": {
                "operations": [
                    {
                        "method": "GET",
                        "path": "/api/orders",
                        "parameters": [{"name": "id", "location": "query"}],
                    },
                    {
                        "method": "POST",
                        "path": "/api/orders",
                        "body_fields": ["quantity"],
                    },
                ],
            }
        },
    )

    result = mcp._exec_tool("plan_domain_probes", {"max_probes": 8})
    assert result.get("operations_available", 2) == 2
    probes = result["probes"]
    assert probes, "应从 OpenAPI operations 生成参数化探针"
    assert any(p.get("method") == "POST" and p.get("body") for p in probes)
    assert all("path" in p and p["path"] for p in probes)


def test_agent_unauth_retest_rejects_public_json_without_private_fields() -> None:
    class Resp:
        status_code = 200
        headers = {"content-type": "application/json"}
        text = '{"title": "Welcome", "version": "1.2.3", "data": [1, 2, 3]}'

    class Client:
        async def get(self, url, headers=None):
            return Resp()

    result = asyncio.run(orch_module._agent_unauth_retest(
        Client(),
        finding={"title": "未授权访问敏感接口"},
        matches=[{"url": "https://target.test/api/config", "method": "GET", "auth": False}],
    ))
    assert result is not None and result["status"] == "needs_review"


def test_codex_cli_process_group_cleanup_on_timeout(tmp_path, monkeypatch) -> None:
    script = tmp_path / "fake_codex.py"
    child_script = tmp_path / "child_worker_marker.py"
    child_script.write_text("import time\ntime.sleep(120)\n", encoding="utf-8")
    script.write_text(
        f"""import subprocess, sys, time
subprocess.Popen([sys.executable, {str(child_script)!r}])
time.sleep(120)
""",
        encoding="utf-8",
    )
    wrapper = tmp_path / "fake-codex"
    wrapper.write_text(f'#!/bin/sh\nexec {sys.executable} {script} "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    monkeypatch.setenv(codex_cli.CODEX_BINARY_ENV, str(wrapper))

    start = time.monotonic()
    res = asyncio.run(codex_cli.run_codex_agent("hello", cwd=str(tmp_path), timeout_seconds=2, steering_poll_seconds=0.2))
    elapsed = time.monotonic() - start
    assert res["timed_out"] is True
    assert elapsed < 10
    time.sleep(0.5)
    import subprocess
    ps_out = subprocess.run(["ps", "-eo", "command"], capture_output=True, text=True).stdout
    running_children = [line for line in ps_out.splitlines() if str(child_script) in line and "python" in line]
    assert running_children == []


def test_codex_cli_stderr_large_does_not_deadlock(tmp_path, monkeypatch) -> None:
    py_script = tmp_path / "emit.py"
    py_script.write_text(
        "import sys, json\n"
        "sys.stderr.write('x'*200000)\n"
        "sys.stdout.write(json.dumps({'type':'thread.started','thread_id':'t1'})+'\\n')\n"
        "sys.stdout.write(json.dumps({'type':'item.completed','item':{'type':'agent_message','text':'ok'}})+'\\n')\n",
        encoding="utf-8",
    )
    script = tmp_path / "ok-codex"
    script.write_text(f'#!/bin/sh\nexec {sys.executable} {py_script}\n', encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv(codex_cli.CODEX_BINARY_ENV, str(script))
    res = asyncio.run(codex_cli.run_codex_agent("hi", cwd=str(tmp_path), timeout_seconds=15))
    assert res["exit_code"] == 0
    assert res["reply"] == "ok"


def test_codex_agent_passes_docker_env_to_mcp_child(tmp_path, monkeypatch) -> None:
    args_file = tmp_path / "argv.txt"
    script = tmp_path / "dump-codex"
    script.write_text(
        f"""#!/bin/sh
printf '%s\\n' "$@" > {str(args_file)!r}
printf '%s\\n' '{{"type":"item.completed","item":{{"type":"agent_message","text":"ok"}}}}'
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv(codex_cli.CODEX_BINARY_ENV, str(script))
    monkeypatch.setattr(
        codex_cli,
        "codex_home_env",
        lambda: {
            "HOME": str(tmp_path / "codex-home"),
            "CODEX_HOME": str(tmp_path / "codex-home"),
            "DOCKER_HOST": "unix:///tmp/colima.sock",
            "DOCKER_CONFIG": "/tmp/host-docker",
        },
    )

    res = asyncio.run(codex_cli.run_codex_agent("hi", cwd=str(tmp_path), timeout_seconds=10))

    assert res["reply"] == "ok"
    argv = args_file.read_text(encoding="utf-8")
    assert 'DOCKER_HOST="unix:///tmp/colima.sock"' in argv
    assert 'DOCKER_CONFIG="/tmp/host-docker"' in argv


def test_fingerprint_matcher_and_product_match() -> None:
    ctx = {
        "status": 200,
        "headers": {"content-type": "text/html"},
        "header_text": "content-type: text/html",
        "body": '<title>OWASP Juice Shop</title>',
        "title": 'OWASP Juice Shop',
        "script_src": "", "meta": "", "favicon_hashes": set(),
    }
    m_and = {"http": [{"matchers-condition": "and", "matchers": [{"type": "word", "part": "body", "words": ["<title>OWASP Juice Shop</title>"]}, {"type": "status", "status": [500]}]}]}
    assert fe._evaluate_matcher("nuclei-http", m_and, ctx) is False
    m_and["http"][0]["matchers"][1]["status"] = [200]
    assert fe._evaluate_matcher("nuclei-http", m_and, ctx) is True
    assert fe._evaluate_matcher("nuclei-http", {"http": [{"matchers": [{"type": "word", "part": "body", "words": ["not-exist"], "negative": True}]}]}, ctx) is True

    matched = fe.match_product_version("Apache Log4j", "", {"product": "Log4j2", "version_range": "", "payload": {"affected_products": [{"product": "Log4j2", "vendor": "Apache", "display_name": "Apache Log4j2", "version_range": ""}]}})
    assert matched is not None


def test_promote_verified_agent_finding_binds_traffic(tmp_path, monkeypatch) -> None:
    task = _setup_db(tmp_path, monkeypatch)
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    exchange = traffic_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=organization["id"],
        tool_id="codex",
        method="GET",
        url="https://target.test/api/users",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"users": []}',
        response_truncated=False,
        duration_ms=5,
        content_type="application/json",
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="越权读取用户列表",
        severity="HIGH",
        status="NEEDS_REVIEW",
        category="codex",
        cwe="CWE-639",
        cve="",
        asset="https://target.test",
        endpoint="/api/users",
        evidence={
            "method": "GET",
            "url": "https://target.test/api/users",
            "status": 200,
            "headers": {"content-type": "application/json"},
        },
        impact="impact",
        remediation="remediation",
        source="Codex Agent",
        fingerprint="promote-bind-fp",
    )
    assert traffic_module.list_finding_traffic(finding["id"]) == []

    status = orch_module._promote_verified_agent_finding(
        task["id"],
        finding,
        {
            "status": "verified",
            "validator": "agent-loop-retest",
            "reason": "双身份复测通过",
            "cwe": "",
        },
        [
            {
                "exchange_id": exchange["id"],
                "method": "GET",
                "url": "https://target.test/api/users",
                "status": 200,
                "headers": {"content-type": "application/json"},
            }
        ],
    )

    linked = traffic_module.list_finding_traffic(finding["id"])
    assert [item["id"] for item in linked] == [exchange["id"]]
    assert linked[0]["role"] == (
        "proof" if status == "CONFIRMED" else "verification"
    )
