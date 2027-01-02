import asyncio
import json
from dataclasses import replace

import httpx
import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_store_module
from app.agent import codex_mcp_server as mcp
from app.agent import intent_planner as ip
from app.agent.sandbox_proxy import response_signature


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(traffic_store_module, "config", test_config)
    monkeypatch.setattr(ip, "config", test_config)
    db_module.initialize_database()
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="授权渗透测试本地 Juice Shop",
        target="http://127.0.0.1:3000",
        scope_snapshot=["http://127.0.0.1:3000"],
        task_config={"budget": {"max_http_requests": 0, "max_runtime_seconds": 0}},
    )
    return task


def _raw_intent(**overrides):
    base = {
        "title": "搜索接口 q 参数 SQL 注入",
        "hypothesis": "q 参数未参数化，拼接进 SQL 查询导致布尔盲注",
        "target_endpoint": "/rest/products/search?q=test",
        "method_hint": "GET",
        "success_criteria": "构造真/假条件响应内容出现稳定差分",
        "priority": 80,
        "budget_seconds": 600,
        "max_requests": 40,
        "vuln_type": "sqli",
        "cwe": "CWE-89",
        "parameters": ["q"],
        "parent_fact_ids": [],
    }
    base.update(overrides)
    return base


class _FakeResponse:
    def __init__(self, status: int, body: bytes, content_type: str = "application/json"):
        self.status_code = status
        self.content = body
        self.headers = {"content-type": content_type}
        self.cookies = {}
        self.request = httpx.Request("POST", "http://127.0.0.1:3000/rest/user/login", content=b"")
        self.content = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.content.decode("utf-8"))


class _FakeHttpClient:
    def __init__(self, handler):
        self._handler = handler

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def request(self, method, url, **kwargs):
        return self._handler(method, url, **kwargs)

    def post(self, url, **kwargs):
        return self._handler("POST", url, **kwargs)

    def get(self, url, **kwargs):
        return self._handler("GET", url, **kwargs)


def test_semantic_fingerprint_dedup_scope_and_budget_clamps(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)

    accepted, rejected = ip.filter_new_intents(
        task,
        [
            _raw_intent(budget_seconds=5000, max_requests=500),
            _raw_intent(
                title="换个说法测搜索框盲注",
                hypothesis="闭合单引号后用 or 1=1 判断注入",
            ),
            _raw_intent(
                title="SSRF 探测",
                vuln_type="ssrf",
                cwe="CWE-918",
                target_endpoint="http://evil-outside.test/internal",
            ),
        ],
    )
    assert len(accepted) == 1
    assert len(rejected) == 2
    spec = accepted[0]
    assert spec["budget_seconds"] == 900
    assert spec["max_requests"] == 80
    assert spec["max_turns"] == 25

    created = ip.persist_planner_intents(task["id"], accepted)
    assert len(created) == 1
    intent_id = created[0]["id"]
    store_module.update_runtime_intent(intent_id, status="COMPLETED")

    accepted_again, rejected_again = ip.filter_new_intents(
        task,
        [
            _raw_intent(
                title="重新检查商品搜索注入点",
                hypothesis="尝试联合查询提取表名",
                target_endpoint="GET /rest/products/search?q=apple",
            ),
        ],
    )
    assert not accepted_again
    assert len(rejected_again) == 1
    assert "重复" in rejected_again[0]["reason"]

    accepted_new_param, _ = ip.filter_new_intents(
        task,
        [_raw_intent(title="测 sort 参数排序注入", parameters=["sort"])],
    )
    assert len(accepted_new_param) == 1

    accepted_other_family, _ = ip.filter_new_intents(
        task,
        [_raw_intent(title="搜索框反射 XSS", vuln_type="xss", cwe="CWE-79", parameters=[])],
    )
    assert len(accepted_other_family) == 1
    assert accepted_other_family[0]["method_hint"] == "GET"

    capped_task = dict(task, task_config={"codex_intent_max_budget_seconds": 90})
    accepted_capped, _ = ip.filter_new_intents(capped_task, [_raw_intent(target_endpoint="/rest/basket/1?id=1")])
    assert accepted_capped[0]["budget_seconds"] == 90

    accepted_localhost, _ = ip.filter_new_intents(
        task,
        [_raw_intent(target_endpoint="http://localhost:3000/rest/basket/1", parameters=[])],
    )
    assert len(accepted_localhost) == 1
    assert accepted_localhost[0]["target_endpoint"] == "/rest/basket/1"


def test_intent_keeps_web_port_and_dedupes_per_port(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="授权测试同一 IP 的多个 Web 端口",
        target="http://10.0.0.5",
        scope_snapshot=["10.0.0.5"],
        mode="autonomous",
    )

    accepted, rejected = ip.filter_new_intents(
        task,
        [
            _raw_intent(
                target_endpoint="http://10.0.0.5:3000/admin",
                parameters=[],
            ),
            _raw_intent(
                target_endpoint="http://10.0.0.5:8000/admin",
                parameters=[],
            ),
        ],
    )

    assert rejected == []
    assert sorted(item["port"] for item in accepted) == [3000, 8000]
    assert accepted[0]["semantic_fingerprint"] != accepted[1]["semantic_fingerprint"]


def test_planner_context_includes_all_118_challenges(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    items = [
        {
            "name": f"Challenge {i:03d}",
            "solved": i % 3 == 0,
            "category": "Injection",
        }
        for i in range(118)
    ]

    class _AsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            return _FakeResponse(
                200, json.dumps({"data": items}).encode("utf-8")
            )

    monkeypatch.setattr(ip.httpx, "AsyncClient", _AsyncClient)
    fetched = asyncio.run(ip.fetch_public_challenge_status(task["target"]))
    assert len(fetched) == 118
    assert fetched[-1]["name"] == "Challenge 117"

    ctx = ip.build_planner_context(
        task,
        challenge_items=fetched,
        endpoints=[],
        remaining_seconds=1200,
        remaining_requests=300,
    )
    pub = ctx["public_challenges"]
    assert pub["total"] == 118
    assert pub["solved_count"] == sum(1 for x in items if x["solved"])
    assert len(pub["items"]) == 118
    assert pub["items"][-1]["name"] == "Challenge 117"
    assert pub["items"][1]["solved"] is False


def test_parse_planner_reply_strict_validation() -> None:
    good = {
        "new_intents": [_raw_intent()],
        "stop_intent_ids": [],
        "goal_met": False,
    }
    parsed = ip.parse_planner_reply("```json\n" + json.dumps(good) + "\n```")
    assert parsed["goal_met"] is False
    assert len(parsed["new_intents"]) == 1

    for bad in (
        "",
        "not json",
        json.dumps({"new_intents": [], "goal_met": False}),
        json.dumps({**good, "goal_met": "yes"}),
        json.dumps({**good, "extra": 1}),
        json.dumps({**good, "new_intents": [_raw_intent()] * 7}),
    ):
        with pytest.raises(ValueError):
            ip.parse_planner_reply(bad)


def test_settling_gate_blocks_offensive_and_allows_handoff(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    run_id = store_module.create_agent_run(task["id"], agent="worker-1", model="m")
    intent = store_module.create_runtime_intent(
        task["id"],
        agent="codex-intent-worker",
        objective="测试搜索接口 SQLi",
        paths=["/rest/products/search"],
        idempotency_key="k-settle",
        source="codex-planner",
        metadata={"max_requests": 10},
    )
    store_module.claim_specific_runtime_intent(task["id"], intent["id"], run_id)
    store_module.upsert_exploration_node(
        task["id"],
        node_id=f"intent:{intent['id']}",
        kind="intent",
        title=intent["objective"],
        payload={"intent_id": intent["id"]},
        status="running",
    )

    monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])
    monkeypatch.setenv("AIPENTEST_WORKER", run_id)
    monkeypatch.setenv("AIPENTEST_INTENT_ID", intent["id"])
    monkeypatch.delenv("AIPENTEST_PLANNER", raising=False)

    def _forbid_http(*args, **kwargs):
        raise AssertionError("settling 阶段禁止触网")

    monkeypatch.setattr(mcp.httpx, "Client", _forbid_http)

    store_module.mark_worker_settling(task["id"], run_id, reason="预算耗尽")
    for tool_name, tool_args in (
        ("probe", {"method": "GET", "path": "/rest/products/search"}),
        ("probe_batch", {"probes": [{"method": "GET", "path": "/rest/products/search"}]}),
        ("probe_race", {"method": "POST", "path": "/rest/user/login", "concurrency": 5}),
        ("waf_probe", {"method": "GET", "path": "/rest/products/search"}),
        ("sandbox_exec", {"command": "python3 -c 'print(1)'"}),
        ("browser_verify", {"path": "/"}),
        ("login", {"username": "a", "password": "b"}),
    ):
        res = mcp._exec_tool(tool_name, tool_args)
        assert res.get("blocked") is True, (tool_name, res)
        assert res.get("settling") is True

    fact_res = mcp._exec_tool(
        "report_fact",
        {
            "summary": "q 参数存在报错型 SQL 注入迹象",
            "conclusion": "单引号触发 SQLite 语法错误",
            "attempts": ["单引号", "注释符"],
            "open_questions": ["/rest/basket 是否同样拼接"],
            "outcome": "partial",
            "exchange_ids": ["nonexistent_exchange"],
        },
    )
    assert fact_res.get("recorded") is True

    finish_res = mcp._exec_tool("finish", {"summary": "已交卷", "goal_met": True})
    assert finish_res.get("finished") is True
    graph = store_module.get_task_exploration_graph(task["id"])
    node_ids = {n["id"] for n in graph["nodes"]}
    assert fact_res["node_id"] in node_ids
    assert f"intent:{intent['id']}:handoff" in node_ids
    assert f"intent:{intent['id']}" in node_ids
    assert any(
        e["source_id"] == f"intent:{intent['id']}"
        and e["target_id"] == fact_res["node_id"]
        and e["relation"] == "yields"
        for e in graph["edges"]
    )


def test_planner_env_blocks_all_mcp_tools(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])
    monkeypatch.setenv("AIPENTEST_PLANNER", "1")
    res = mcp._exec_tool("probe", {"method": "GET", "path": "/"})
    assert res["blocked"] is True
    assert res["rule"] == "planner_no_tools"


def test_payload_repeat_circuit_breaker_and_intent_budget(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    run_id = store_module.create_agent_run(task["id"], agent="worker-1", model="m")
    intent = store_module.create_runtime_intent(
        task["id"],
        agent="codex-intent-worker",
        objective="POST 注入测试",
        paths=["/rest/user/login"],
        idempotency_key="k-repeat",
        source="codex-planner",
        metadata={"max_requests": 10},
    )
    store_module.claim_specific_runtime_intent(task["id"], intent["id"], run_id)

    monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])
    monkeypatch.setenv("AIPENTEST_WORKER", run_id)
    monkeypatch.setenv("AIPENTEST_INTENT_ID", intent["id"])
    monkeypatch.delenv("AIPENTEST_PLANNER", raising=False)
    monkeypatch.setattr(mcp, "evaluate_http_probe_guard", lambda *a, **k: (True, None))
    monkeypatch.setattr(mcp, "_record_probe_session", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(mcp, "task_has_scoped_tool_approval", lambda *a, **k: True, raising=False)

    sent: list[tuple[str, str, object]] = []

    def handler(method, url, **kwargs):
        sent.append((method, url, kwargs.get("json") or kwargs.get("content")))
        return _FakeResponse(201, json.dumps({"status": "success", "data": ""}).encode())

    monkeypatch.setattr(mcp.httpx, "Client", lambda *a, **k: _FakeHttpClient(handler))

    probe_args = {
        "method": "POST",
        "path": "/rest/user/login",
        "raw_body": '{"email":"a","password":"b"}',
        "content_type": "application/json",
    }
    for i in range(3):
        res = mcp._exec_tool("probe", dict(probe_args))
        assert res.get("status") == 201, res
    assert len(sent) == 3

    blocked = mcp._exec_tool("probe", dict(probe_args))
    assert blocked.get("blocked") is True
    assert blocked.get("circuit_breaker") == "payload_repeat"
    assert "该 payload 已被服务端原样过滤/忽略（连续 3 次响应一致）" in blocked["reason"]
    assert len(sent) == 3, "第 4 次重复 payload 不得发往目标"
    _, traffic_count = traffic_store_module.list_traffic_page(task_id=task["id"], limit=10)
    assert traffic_count == 3, "被熔断拦截的请求不应写入流量库"

    changed = mcp._exec_tool(
        "probe",
        {**probe_args, "raw_body": '{"email":"a","password":"b1"}'},
    )
    assert changed.get("status") == 201
    assert len(sent) == 4

    # 预算硬上限验证：intent 上限设为 4，再发新 payload 应被 intent_request_budget_exhausted 拒绝
    store_module.merge_intent_metadata(intent["id"], {"max_requests": 4})
    budget_blocked = mcp._exec_tool(
        "probe",
        {**probe_args, "raw_body": '{"email":"a","password":"b2"}'},
    )
    assert budget_blocked.get("blocked") is True
    assert budget_blocked.get("rule") == "intent_request_budget_exhausted"
    assert len(sent) == 4

    store_module.merge_intent_metadata(intent["id"], {"requests_used": 0, "tool_calls_used": 25, "max_turns": 25})
    turn_blocked = mcp._exec_tool(
        "probe",
        {**probe_args, "raw_body": '{"email":"a","password":"b3"}'},
    )
    assert turn_blocked.get("blocked") is True
    assert turn_blocked.get("rule") == "intent_turn_budget_exhausted"
    assert len(sent) == 4
    assert mcp._exec_tool("report_fact", {"summary": "预算到限交卷"}).get("recorded") is True
    assert mcp._exec_tool("finish", {"summary": "done"}).get("finished") is True


def test_response_signature_handles_empty_json_shapes() -> None:
    assert response_signature(201, b'{"data":""}') == response_signature(201, b'{"data":""}')
    assert response_signature(201, b'{"data":""}') != response_signature(200, b'{"data":""}')
    assert response_signature(201, b'{"data":"abcdefgh"}') != response_signature(
        201, b'{"data":""}'
    )


def test_run_intent_worker_settlement_resume_same_thread(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    run_id = store_module.create_agent_run(task["id"], agent="worker-intent", model="m")
    intent = store_module.create_runtime_intent(
        task["id"],
        agent="codex-intent-worker",
        objective="验证搜索接口 SQLi",
        paths=["/rest/products/search"],
        idempotency_key="k-worker",
        source="codex-planner",
        metadata={
            "title": "搜索 SQLi",
            "target_endpoint": "/rest/products/search?q=1",
            "method_hint": "GET",
            "budget_seconds": 60,
            "max_requests": 20,
            "max_turns": 25,
        },
    )
    claimed = store_module.claim_specific_runtime_intent(task["id"], intent["id"], run_id)
    store_module.upsert_exploration_node(
        task["id"],
        node_id=f"intent:{intent['id']}",
        kind="intent",
        title=intent["objective"],
        payload={"intent_id": intent["id"]},
        status="running",
    )

    calls: list[dict] = []

    async def fake_codex(prompt, **kwargs):
        calls.append(kwargs)
        if kwargs.get("resume_thread") is None:
            return {
                "reply": "初步探测被过滤",
                "thread_id": "th_settle_1",
                "exit_code": -15,
                "timed_out": True,
                "turn_limit_reached": False,
                "steering": [],
                "usage": {"input_tokens": 100},
                "turns": 4,
            }
        # resume 阶段：断言网关侧已处于 settling，进攻工具被拒，随后交卷
        assert store_module.get_worker_settling(task["id"], run_id) is not None
        monkeypatch.setenv("AIPENTEST_TASK_ID", task["id"])
        monkeypatch.setenv("AIPENTEST_WORKER", run_id)
        monkeypatch.setenv("AIPENTEST_INTENT_ID", intent["id"])
        blocked = mcp._exec_tool("probe", {"method": "GET", "path": "/rest/products/search"})
        assert blocked.get("settling") is True
        mcp._exec_tool(
            "report_fact",
            {
                "summary": "单引号闭合被服务端清空 body，暂未绕过",
                "conclusion": "连续 3 次 201 空 data",
                "attempts": ["单引号", "双引号", "URL 编码"],
                "open_questions": ["可尝试 JSON Content-Type 绕过"],
                "outcome": "blocked",
            },
        )
        mcp._exec_tool("finish", {"summary": "payload 被过滤未绕过，建议换 Content-Type", "goal_met": False})
        return {
            "reply": "payload 被过滤未绕过，建议换 Content-Type",
            "thread_id": "th_settle_1",
            "exit_code": 0,
            "timed_out": False,
            "turn_limit_reached": False,
            "steering": [],
            "usage": {"input_tokens": 40},
            "turns": 1,
        }

    monkeypatch.setattr(ip, "run_codex_agent", fake_codex)

    summary = asyncio.run(
        ip.run_intent_worker(
            task=task,
            intent=claimed,
            run_id=run_id,
            workspace=str(tmp_path / "ws"),
            model="",
            settlement_grace_seconds=90,
        )
    )
    assert len(calls) == 2
    assert calls[0].get("resume_thread") is None
    assert calls[0]["max_turns"] == 25
    assert calls[1]["resume_thread"] == "th_settle_1"
    assert calls[1]["timeout_seconds"] == 90
    assert summary["status"] == "COMPLETED"
    assert summary["settled"] is True
    assert summary["handoff_received"] is True

    snap = ip.get_runtime_intent_snapshot(intent["id"])
    assert snap["status"] == "COMPLETED"
    assert snap["result"]["settled"] is True
    assert store_module.get_agent_run(run_id)["status"] == "COMPLETED"
    assert store_module.get_worker_settling(task["id"], run_id) is None
    assert ip._fact_written_for_intent(task["id"], intent["id"]) is True


def test_run_codex_intent_loop_dedup_and_goal_met(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)

    async def fake_challenges(target):
        return [{"name": "Login Admin", "solved": False, "category": "Injection"}]

    planner_calls = 0

    async def fake_planner(**kwargs):
        nonlocal planner_calls
        planner_calls += 1
        ctx = kwargs["context"]
        assert ctx["public_challenges"]["total"] == 1
        if planner_calls == 1:
            return (
                {
                    "new_intents": [
                        _raw_intent(),
                        _raw_intent(title="换个标题重复同一意图"),
                        _raw_intent(
                            title="越界意图",
                            target_endpoint="https://evil.invalid/x",
                        ),
                    ],
                    "stop_intent_ids": [],
                    "goal_met": False,
                },
                {"usage": {"input_tokens": 20}},
            )
        # 第 2 轮应能看到第 1 轮已完成 Intent 的摘要与门禁拒绝反馈
        finished = ctx["exploration_graph"]["recent_finished_intents"]
        assert finished and finished[0]["status"] == "COMPLETED"
        return (
            {
                "new_intents": [_raw_intent(title="历史已完成仍尝试重复")],
                "stop_intent_ids": [],
                "goal_met": True,
            },
            {"usage": {"input_tokens": 20}},
        )

    worker_runs: list[str] = []

    async def fake_worker(*, task, intent, run_id, **kwargs):
        worker_runs.append(intent["id"])
        store_module.upsert_exploration_node(
            task["id"],
            node_id=f"fact:fake_{intent['id'][-6:]}",
            kind="fact",
            title="已验证该方向",
            payload={"intent_id": intent["id"], "summary": "已验证", "outcome": "refuted"},
            status="refuted",
        )
        store_module.update_runtime_intent(
            intent["id"],
            status="COMPLETED",
            worker_id=run_id,
            result={"summary": "已验证该方向不成立", "requests_used": 3},
        )
        store_module.finish_agent_run(run_id, status="COMPLETED")
        return {
            "intent_id": intent["id"],
            "worker_id": run_id,
            "status": "COMPLETED",
            "summary": "已验证该方向不成立",
            "requests_used": 3,
            "usage": {},
        }

    monkeypatch.setattr(ip, "fetch_public_challenge_status", fake_challenges)
    monkeypatch.setattr(ip, "run_planner_once", fake_planner)
    monkeypatch.setattr(ip, "run_intent_worker", fake_worker)

    class _FakeOrchestrator:
        def __init__(self):
            self._worker_tasks = {}
            self._intent_worker_ids = set()

    orch = _FakeOrchestrator()
    result = asyncio.run(
        ip.run_codex_intent_loop(
            task=task,
            target=task["target"],
            endpoints=[{"method": "GET", "path": "/rest/products/search"}],
            workspace=str(tmp_path / "ws"),
            codex_model="",
            worker_count=2,
            max_runtime_seconds=120,
            max_http_requests=100,
            max_model_calls=10,
            max_rounds=10,
            orchestrator=orch,
        )
    )
    assert result["stop_reason"] == "goal_met"
    assert result["goal_met"] is True
    assert planner_calls == 2
    assert len(worker_runs) == 1, "重复与越界 Intent 必须被代码门禁拦截，不得派发"
    assert result["planner_rounds"][0]["rejected"]
    assert result["planner_rounds"][1]["rejected"], "历史 COMPLETED 后同方向仍应被拒绝"
    assert orch._intent_worker_ids == set()
    assert orch._worker_tasks == {}


def test_sandbox_proxy_enforces_budget_and_repeat_breaker() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from app.agent.sandbox_proxy import start_proxy_server

    upstream_hits: list[bytes] = []

    class _Upstream(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length") or 0)
            upstream_hits.append(self.rfile.read(length))
            payload = b'{"data":""}'
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    upstream = HTTPServer(("127.0.0.1", 0), _Upstream)
    u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    u_thread.start()
    uport = upstream.server_address[1]

    proxy = start_proxy_server(
        listen_host="127.0.0.1",
        listen_port=0,
        allow=[f"127.0.0.1:{uport}"],
        log_path="",
        rewrite_loopback=False,
        max_requests=5,
        initial_requests_used=0,
    )
    p_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    p_thread.start()
    pport = proxy.server_address[1]

    try:
        with httpx.Client(
            proxy=f"http://127.0.0.1:{pport}", trust_env=False, timeout=5.0
        ) as client:
            url = f"http://127.0.0.1:{uport}/x"
            for _ in range(3):
                r = client.post(url, content=b'{"a":1}')
                assert r.status_code == 201
            assert len(upstream_hits) == 3
            r4 = client.post(url, content=b'{"a":1}')
            assert r4.status_code == 429
            assert r4.json().get("circuit_breaker") == "payload_repeat"
            assert len(upstream_hits) == 3

            # 换 payload 后仍受 max_requests=5 限制（已用 3，剩 2）
            r5 = client.post(url, content=b'{"a":2}')
            r6 = client.post(url, content=b'{"a":3}')
            assert r5.status_code == 201 and r6.status_code == 201
            r7 = client.post(url, content=b'{"a":4}')
            assert r7.status_code == 429
            assert "预算" in r7.json().get("reason", "")
            assert len(upstream_hits) == 5
    finally:
        proxy.shutdown()
        proxy.server_close()
        upstream.shutdown()
        upstream.server_close()


def test_orchestrator_defaults_to_intent_loop_and_preserves_explicit_parallel(
    tmp_path, monkeypatch
) -> None:
    from app.agent import orchestrator as orch

    async def _run_case(task_cfg: dict, expected_mode: str) -> tuple[list, list]:
        task = {
            "id": f"task_{expected_mode}",
            "project_id": "proj",
            "organization_id": "org",
            "target": "http://127.0.0.1:3000",
            "scope_snapshot": ["http://127.0.0.1:3000"],
            "prompt": "test",
            "task_config": {
                "codex_timeout_seconds": 60,
                **task_cfg,
            },
        }
        monkeypatch.setattr(orch, "validate_targets", lambda targets, scopes: targets)
        updated: list[dict] = []
        monkeypatch.setattr(
            orch, "update_task", lambda task_id, **fields: updated.append(fields)
        )
        monkeypatch.setattr(orch, "add_event", lambda *a, **k: None)
        monkeypatch.setattr(orch, "get_settings", lambda **k: {})
        monkeypatch.setattr(orch, "resolve_codex_model", lambda name: "")
        monkeypatch.setattr(orch, "list_auth_profiles", lambda **k: [])
        monkeypatch.setattr(orch, "list_fingerprint_observations", lambda **k: [])
        monkeypatch.setattr(
            orch,
            "resolve_stage_knowledge",
            lambda **k: {"status": "empty", "items": []},
        )
        monkeypatch.setattr(orch, "render_knowledge_packet", lambda p: "")
        monkeypatch.setattr(orch, "knowledge_packet_summary", lambda p: {})
        monkeypatch.setattr(
            orch,
            "pipeline_model_endpoints",
            lambda p: [{"method": "GET", "path": "/rest/products/search"}],
        )
        monkeypatch.setattr(orch, "record_surface_anchors", lambda *a, **k: None)
        monkeypatch.setattr(orch, "finalize_surface_intents", lambda *a, **k: 0)
        monkeypatch.setattr(orch, "add_coverage_entry", lambda *a, **k: None)
        monkeypatch.setattr(orch, "_write_domain_surface_coverage", lambda *a, **k: None)
        monkeypatch.setattr(orch, "task_exists", lambda tid: False)
        monkeypatch.setattr(orch, "_list_task_traffic_index", lambda *a, **k: {})
        monkeypatch.setattr(orch, "list_findings", lambda **k: [])
        monkeypatch.setattr(orch, "list_task_steering", lambda *a, **k: [])
        monkeypatch.setattr(orch, "get_task", lambda tid: task)
        monkeypatch.setattr(
            orch, "config", type("C", (), {"data_dir": tmp_path})()
        )
        monkeypatch.setattr(
            orch, "_fetch_public_challenges", lambda t: asyncio.sleep(0, result=[])
        )

        async def fake_recon(*a, **k):
            return {"operations": [], "endpoints": []}

        async def fake_ids(*a, **k):
            return {}

        monkeypatch.setattr(orch, "run_recon_pipeline", fake_recon)
        monkeypatch.setattr(orch, "_agent_collect_identities", fake_ids)

        loop_calls: list[dict] = []
        codex_calls: list[dict] = []

        async def fake_loop(**kwargs):
            loop_calls.append(kwargs)
            return {
                "stop_reason": "goal_met",
                "goal_met": True,
                "planner_rounds": [{"round": 1, "created": 1}],
                "planner_calls": 1,
                "worker_summaries": [],
                "usage": {"input_tokens": 12},
                "planner_model": "test-model",
            }

        async def fake_codex(prompt, **kwargs):
            codex_calls.append(kwargs)
            return {
                "reply": "{}",
                "thread_id": "th_legacy",
                "exit_code": 0,
                "timed_out": False,
                "usage": {},
            }

        from app.agent import intent_planner as ip_mod

        monkeypatch.setattr(ip_mod, "run_codex_intent_loop", fake_loop)
        monkeypatch.setattr(orch, "run_codex_agent", fake_codex)

        await orch.NativeOrchestrator()._run_codex_agent(
            task, {"id": "org"}, []
        )
        completed = [u for u in updated if u.get("status") == "COMPLETED"]
        assert completed, f"任务未正常完成，updated={updated}"
        assert completed[-1]["coverage"]["mode"] == expected_mode
        return loop_calls, codex_calls

    loops, _ = asyncio.run(_run_case({}, "codex-intent"))
    assert len(loops) == 1
    assert loops[0]["max_runtime_seconds"] == 60

    loops2, codex2 = asyncio.run(
        _run_case({"codex_parallel_workers": True}, "codex-parallel")
    )
    assert loops2 == []
    assert len(codex2) == 4


def test_codex_cli_max_turns_counts_tool_calls(tmp_path, monkeypatch) -> None:
    from app.agent import codex_cli

    class _FakeStream:
        def __init__(self, lines):
            self._lines = list(lines)

        async def readline(self):
            if self._lines:
                await asyncio.sleep(0)
                return self._lines.pop(0)
            await asyncio.sleep(10)
            return b""

        async def read(self, n):
            await asyncio.sleep(10)
            return b""

    lines = [
        b'{"type":"thread.started","thread_id":"th_turn_test"}\n',
    ]
    for i in range(40):
        lines.append(
            json.dumps(
                {"type": "item.completed", "item": {"type": "mcp_tool_call", "name": "probe", "id": str(i)}}
            ).encode()
            + b"\n"
        )
        lines.append(
            json.dumps(
                {"type": "turn.completed", "usage": {"input_tokens": 10}}
            ).encode()
            + b"\n"
        )

    class _FakeProc:
        def __init__(self):
            self.pid = 999999
            self.returncode = None
            self.stdout = _FakeStream(lines)
            self.stderr = _FakeStream([])
            self._ev = asyncio.Event()

        async def wait(self):
            await self._ev.wait()
            return self.returncode

    proc = _FakeProc()
    monkeypatch.setattr(codex_cli, "resolve_codex_binary", lambda: "/fake/codex")

    async def fake_exec(*args, **kwargs):
        return proc

    monkeypatch.setattr(codex_cli.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(codex_cli.os, "killpg", lambda pid, sig: setattr(proc, "returncode", -15) or proc._ev.set())

    res = asyncio.run(
        codex_cli.run_codex_agent(
            "test",
            cwd=str(tmp_path),
            timeout_seconds=30,
            max_turns=25,
            steering_poll_seconds=0.05,
        )
    )
    assert res["turn_limit_reached"] is True
    assert res["tool_calls"] == 25
    assert res["thread_id"] == "th_turn_test"


def test_intent_loop_partial_worker_completion_triggers_planner_without_frontier_empty(
    tmp_path, monkeypatch
) -> None:
    task = _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(
        ip, "fetch_public_challenge_status", lambda t: asyncio.sleep(0, result=[])
    )
    monkeypatch.setattr(ip, "PLANNER_COOLDOWN_SECONDS", 0.0)

    planner_contexts: list[dict] = []
    a_finished = asyncio.Event()

    async def fake_planner(**kwargs):
        planner_contexts.append(kwargs["context"])
        call_no = len(planner_contexts)
        if call_no == 1:
            return (
                {
                    "new_intents": [
                        _raw_intent(title="方向A", target_endpoint="/a?p=1", parameters=["p"]),
                        _raw_intent(title="方向B", target_endpoint="/b?p=1", parameters=["p"]),
                    ],
                    "stop_intent_ids": [],
                    "goal_met": False,
                },
                {"usage": {}},
            )
        if call_no == 2:
            running_titles = [
                x["title"]
                for x in kwargs["context"]["exploration_graph"]["open_or_running_intents"]
            ]
            assert any("方向B" in t for t in running_titles), (
                f"预期第2轮 Planner 在方向B仍在跑时被唤醒，open={running_titles}"
            )
            assert len(kwargs["context"]["exploration_graph"]["facts"]) >= 1
            return (
                {
                    "new_intents": [],
                    "stop_intent_ids": [
                        x["id"]
                        for x in kwargs["context"]["exploration_graph"]["open_or_running_intents"]
                    ],
                    "goal_met": False,
                },
                {"usage": {}},
            )
        return (
            {
                "new_intents": [
                    _raw_intent(title="方向C", target_endpoint="/c?p=1", parameters=["p"])
                ],
                "stop_intent_ids": [],
                "goal_met": True,
            },
            {"usage": {}},
        )

    async def fake_worker(*, task, intent, run_id, **kwargs):
        meta = intent.get("metadata") or {}
        title = meta.get("title") or ""
        if "方向A" in title:
            await asyncio.sleep(0.05)
            store_module.upsert_exploration_node(
                task["id"],
                node_id=f"fact:partial_{intent['id'][-6:]}",
                kind="fact",
                title="方向A已验证",
                payload={
                    "intent_id": intent["id"],
                    "summary": "方向A验证完成",
                    "outcome": "partial",
                },
                status="confirmed",
            )
            store_module.update_runtime_intent(
                intent["id"],
                status="COMPLETED",
                worker_id=run_id,
                result={"summary": "方向A完成"},
            )
            store_module.finish_agent_run(run_id, status="COMPLETED")
            a_finished.set()
            return {
                "intent_id": intent["id"],
                "worker_id": run_id,
                "status": "COMPLETED",
                "usage": {},
            }
        for _ in range(100):
            if store_module.get_worker_settling(task["id"], run_id) is not None:
                break
            await asyncio.sleep(0.05)
        store_module.update_runtime_intent(
            intent["id"],
            status="STOPPED",
            worker_id=run_id,
            result={"summary": "已按Planner要求停止"},
        )
        store_module.finish_agent_run(run_id, status="STOPPED")
        return {
            "intent_id": intent["id"],
            "worker_id": run_id,
            "status": "STOPPED",
            "usage": {},
        }

    monkeypatch.setattr(ip, "run_planner_once", fake_planner)
    monkeypatch.setattr(ip, "run_intent_worker", fake_worker)

    result = asyncio.run(
        asyncio.wait_for(
            ip.run_codex_intent_loop(
                task=task,
                target=task["target"],
                endpoints=[],
                workspace=str(tmp_path / "ws2"),
                codex_model="",
                worker_count=2,
                max_runtime_seconds=300,
                max_http_requests=100,
                max_model_calls=10,
                max_rounds=10,
                settlement_grace_seconds=1,
            ),
            timeout=15,
        )
    )
    assert a_finished.is_set()
    assert len(planner_contexts) >= 2
    assert result["goal_met"] is True or result["stop_reason"] in {
        "goal_met",
        "no_new_non_duplicate_intents",
        "planner_budget_or_round_limit",
    }


def _make_claimed_worker_intent(task, key="k-recover", budget_seconds=120):
    run_id = store_module.create_agent_run(task["id"], agent="worker-rec", model="m")
    intent = store_module.create_runtime_intent(
        task["id"],
        agent="codex-intent-worker",
        objective="验证搜索接口 SQLi 恢复",
        paths=["/rest/products/search"],
        idempotency_key=key,
        source="codex-planner",
        metadata={
            "title": "搜索 SQLi 恢复测试",
            "target_endpoint": "/rest/products/search?q=1",
            "method_hint": "GET",
            "budget_seconds": budget_seconds,
            "max_requests": 20,
            "max_turns": 25,
        },
    )
    claimed = store_module.claim_specific_runtime_intent(task["id"], intent["id"], run_id)
    return claimed, run_id


def test_intent_worker_429_exit_resumes_same_thread_without_settling(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    claimed, run_id = _make_claimed_worker_intent(task)
    async def _instant_sleep(*args, **kwargs):
        return None

    monkeypatch.setattr(ip.asyncio, "sleep", _instant_sleep)

    calls: list[dict] = []

    async def fake_codex(prompt, **kwargs):
        calls.append({"prompt": prompt, **kwargs})
        n = len(calls)
        if n == 1:
            # 第一次：模拟 tool_search 后上游 429 重试耗尽，exit 非 0，error_detail 含 429
            return {
                "reply": "",
                "thread_id": "th_429_recover",
                "exit_code": 1,
                "timed_out": False,
                "turn_limit_reached": False,
                "error_detail": "exceeded retry limit, last status: 429 Too Many Requests",
                "usage": {"input_tokens": 100},
                "turns": 1,
            }
        if n == 2:
            # 第二次 resume：必须仍处于非 settling（可正常探测），随后上报交卷
            assert store_module.get_worker_settling(task["id"], run_id) is None
            store_module.upsert_exploration_node(
                task["id"],
                node_id=f"fact:recover_{intent_id_short(claimed)}",
                kind="fact",
                title="SQLi 已验证",
                payload={"intent_id": claimed["id"], "summary": "布尔差分确认注入", "outcome": "confirmed"},
                status="confirmed",
            )
            store_module.upsert_exploration_node(
                task["id"],
                node_id=f"intent:{claimed['id']}:handoff",
                kind="checkpoint",
                title="交卷",
                payload={"intent_id": claimed["id"], "summary": "确认 SQL 注入", "goal_met": True},
                status="confirmed",
            )
            return {
                "reply": "确认 SQL 注入",
                "thread_id": "th_429_recover",
                "exit_code": 0,
                "timed_out": False,
                "turn_limit_reached": False,
                "usage": {"input_tokens": 200},
                "turns": 3,
            }
        raise AssertionError("不应该进入 settling 第三次调用")

    monkeypatch.setattr(ip, "run_codex_agent", fake_codex)
    summary = asyncio.run(
        ip.run_intent_worker(
            task=task,
            intent=claimed,
            run_id=run_id,
            workspace=str(tmp_path / "ws"),
            model="m",
            settlement_grace_seconds=5,
        )
    )
    assert len(calls) == 2
    assert calls[0]["resume_thread"] is None
    assert calls[1]["resume_thread"] == "th_429_recover"
    assert "会话恢复指令" in calls[1]["prompt"]
    assert summary["status"] == "COMPLETED"
    assert summary["settled"] is False
    assert ip.get_runtime_intent_snapshot(claimed["id"])["status"] == "COMPLETED"


def intent_id_short(intent: dict) -> str:
    return str(intent["id"])[-8:]


def test_intent_worker_persistent_429_marks_failed_not_completed(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    claimed, run_id = _make_claimed_worker_intent(task, key="k-429-fail", budget_seconds=300)
    async def _instant_sleep(*args, **kwargs):
        return None

    monkeypatch.setattr(ip.asyncio, "sleep", _instant_sleep)

    calls = 0

    async def fake_codex(prompt, **kwargs):
        nonlocal calls
        calls += 1
        if "【收尾指令】" in prompt:
            return {
                "reply": "因上游持续 429 未能探测",
                "thread_id": "th_always_429",
                "exit_code": 0,
                "timed_out": False,
                "usage": {},
            }
        return {
            "reply": "",
            "thread_id": "th_always_429",
            "exit_code": 1,
            "timed_out": False,
            "error_detail": "exceeded retry limit, last status: 429 Too Many Requests",
            "usage": {},
        }

    monkeypatch.setattr(ip, "run_codex_agent", fake_codex)
    summary = asyncio.run(
        ip.run_intent_worker(
            task=task,
            intent=claimed,
            run_id=run_id,
            workspace=str(tmp_path / "ws"),
            model="m",
            settlement_grace_seconds=5,
        )
    )
    assert summary["status"] == "FAILED"
    assert ip.get_runtime_intent_snapshot(claimed["id"])["status"] == "FAILED"
    assert store_module.get_agent_run(run_id)["status"] == "FAILED"
    assert ip._fact_written_for_intent(task["id"], claimed["id"]) is True


def test_intent_worker_clean_early_exit_nudges_to_continue(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    claimed, run_id = _make_claimed_worker_intent(task, key="k-nudge")
    prompts: list[str] = []

    async def fake_codex(prompt, **kwargs):
        prompts.append(prompt)
        if len(prompts) == 1:
            return {
                "reply": "我先思考一下计划。",
                "thread_id": "th_nudge",
                "exit_code": 0,
                "timed_out": False,
                "error_detail": "",
                "usage": {},
            }
        assert "继续工作指令" in prompt
        assert store_module.get_worker_settling(task["id"], run_id) is None
        store_module.upsert_exploration_node(
            task["id"],
            node_id=f"intent:{claimed['id']}:handoff",
            kind="checkpoint",
            title="交卷",
            payload={"intent_id": claimed["id"], "summary": "已按 nudge 完成探测", "goal_met": False},
            status="confirmed",
        )
        store_module.upsert_exploration_node(
            task["id"],
            node_id=f"fact:nudge_{intent_id_short(claimed)}",
            kind="fact",
            title="未复现",
            payload={"intent_id": claimed["id"], "summary": "未复现", "outcome": "refuted"},
            status="refuted",
        )
        return {
            "reply": "已按 nudge 完成探测",
            "thread_id": "th_nudge",
            "exit_code": 0,
            "timed_out": False,
            "error_detail": "",
            "usage": {},
        }

    monkeypatch.setattr(ip, "run_codex_agent", fake_codex)
    summary = asyncio.run(
        ip.run_intent_worker(
            task=task,
            intent=claimed,
            run_id=run_id,
            workspace=str(tmp_path / "ws"),
            model="m",
            settlement_grace_seconds=5,
        )
    )
    assert summary["status"] == "COMPLETED"
    assert summary["handoff_received"] is True
    assert len(prompts) == 2


def test_worker_prompt_recalls_cwe_payload_knowledge(monkeypatch) -> None:
    captured: dict = {}

    def fake_resolve(**kwargs):
        captured.update(kwargs)
        return {
            "status": "complete",
            "items": [
                {
                    "id": "knowledge_corpus-deserialization",
                    "kind": "payload",
                    "title": "反序列化利用线索",
                    "summary": "不可信数据被原生反序列化",
                    "source_id": "source_pat",
                    "payload_excerpt": "java -jar ysoserial.jar CC6 'id'",
                }
            ],
        }

    monkeypatch.setattr(ip, "resolve_stage_knowledge", fake_resolve)
    prompt = ip.build_intent_worker_prompt(
        {
            "id": "task_prompt",
            "target": "http://127.0.0.1:3000",
            "prompt": "测一下",
            "scope_snapshot": ["http://127.0.0.1:3000"],
            "organization_id": "",
        },
        {
            "id": "intent_prompt",
            "metadata": {"cwe": "CWE-502", "title": "Java 反序列化 RCE"},
        },
    )

    assert captured["stage_id"] == "research"
    assert captured["role_id"] == "vulnerability_research"
    assert captured["queries"][0].domains == ("payload",)
    assert "知识召回（CWE-502" in prompt
    assert "knowledge_corpus-deserialization" in prompt
    assert "source_pat" in prompt
    assert "ysoserial" in prompt


def test_worker_prompt_skips_knowledge_without_cwe(monkeypatch) -> None:
    monkeypatch.setattr(
        ip,
        "resolve_stage_knowledge",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("不应查询知识库")),
    )

    prompt = ip.build_intent_worker_prompt(
        {
            "id": "task_prompt",
            "target": "http://127.0.0.1:3000",
            "prompt": "测一下",
            "scope_snapshot": ["http://127.0.0.1:3000"],
            "organization_id": "",
        },
        {"id": "intent_prompt", "metadata": {"title": "探测入口 /login"}},
    )

    assert "知识召回" not in prompt


def test_persist_dedupes_intents_by_path_and_cwe(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)
    first, _ = ip.filter_new_intents(task, [_raw_intent()])
    assert len(ip.persist_planner_intents(task["id"], first)) == 1

    same_target_other_param, _ = ip.filter_new_intents(
        task, [_raw_intent(title="测 sort 参数排序注入", parameters=["sort"])]
    )
    assert len(same_target_other_param) == 1
    assert ip.persist_planner_intents(task["id"], same_target_other_param) == []

    other_cwe, _ = ip.filter_new_intents(
        task,
        [_raw_intent(title="搜索框反射 XSS", vuln_type="xss", cwe="CWE-79", parameters=[])],
    )
    assert len(ip.persist_planner_intents(task["id"], other_cwe)) == 1
    assert len(store_module.list_runtime_intents(task["id"])) == 2


def test_intent_budget_scales_with_complexity(tmp_path, monkeypatch) -> None:
    task = _configure(tmp_path, monkeypatch)

    light, _ = ip.filter_new_intents(
        task,
        [
            _raw_intent(
                title="读取 robots 与备份文件",
                target_endpoint="/robots.txt",
                vuln_type="exposure",
                cwe="CWE-200",
                parameters=[],
                priority=30,
                budget_seconds=None,
                max_requests=None,
            )
        ],
    )
    heavy, _ = ip.filter_new_intents(
        task,
        [
            _raw_intent(
                title="登录接口批量赋值提权",
                target_endpoint="/rest/user/login",
                method_hint="POST",
                vuln_type="mass_assignment",
                cwe="CWE-915",
                parameters=["email", "password", "role"],
                priority=90,
                budget_seconds=None,
                max_requests=None,
            )
        ],
    )

    assert light[0]["budget_seconds"] < heavy[0]["budget_seconds"]
    assert light[0]["max_requests"] < heavy[0]["max_requests"]
    assert 60 <= light[0]["budget_seconds"] <= 900
    assert heavy[0]["budget_seconds"] <= 900
