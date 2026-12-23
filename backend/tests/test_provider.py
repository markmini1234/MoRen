import asyncio
from typing import Self

import httpx
import pytest
from pydantic import ValidationError

from app.agent.provider import (
    AgentPlan,
    KnowledgeQueryPlan,
    ModelCallError,
    ModelConfig,
    OpenAICompatibleProvider,
    PlannedProbe,
    RefinedSubtask,
    SourceReview,
)


async def _noop_sleep(*_args, **_kwargs) -> None:
    return None


async def test_complete_json_retries_transport_errors_then_succeeds(monkeypatch) -> None:
    calls = {"n": 0}

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self) -> dict:
            return {"choices": [{"message": {"content": '{"ok": true}'}}]}

    class FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *exc) -> None:
            return None

        async def post(self, *args, **kwargs) -> FakeResponse:
            calls["n"] += 1
            if calls["n"] < 3:
                raise httpx.ConnectTimeout("boom")
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(asyncio, "sleep", _noop_sleep)
    provider = OpenAICompatibleProvider(
        ModelConfig(base_url="http://127.0.0.1:9/v1", model="m", api_key="k")
    )
    result = await provider._complete_json("sys", "user")
    assert result == {"ok": True}
    assert calls["n"] == 3


async def test_complete_json_surfaces_error_after_bounded_retries(monkeypatch) -> None:
    class FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *exc) -> None:
            return None

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(asyncio, "sleep", _noop_sleep)
    provider = OpenAICompatibleProvider(
        ModelConfig(base_url="http://127.0.0.1:9/v1", model="m", api_key="k")
    )
    with pytest.raises(ModelCallError):
        await provider._complete_json("sys", "user")


async def test_complete_json_fails_over_to_next_model(monkeypatch) -> None:
    calls: list[str] = []

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self) -> dict:
            return {"choices": [{"message": {"content": '{"ok": true}'}}]}

    class FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *exc) -> None:
            return None

        async def post(self, url, headers=None, json=None):
            model = (json or {}).get("model", "")
            calls.append(model)
            if model == "dead-model":
                raise httpx.ConnectError("down")
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(asyncio, "sleep", _noop_sleep)
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="http://127.0.0.1:9/v1", model="dead-model", api_key="k"
        ),
        fallback_configs=[
            ModelConfig(
                base_url="http://127.0.0.1:9/v1", model="alive-model", api_key="k"
            ),
        ],
    )

    result = await provider._complete_json("sys", "user")

    assert result == {"ok": True}
    assert calls[0] == "dead-model"
    assert calls[-1] == "alive-model"
    assert provider.last_used_config is not None
    assert provider.last_used_config.model == "alive-model"
    assert provider.failover_notes


def test_model_can_only_propose_same_site_paths() -> None:
    with pytest.raises(ValidationError):
        PlannedProbe(path="https://outside.example.com/admin", purpose="越权目标")
    with pytest.raises(ValidationError):
        PlannedProbe(path="/files/../secret", purpose="目录回溯")
    with pytest.raises(ValidationError):
        PlannedProbe(path="/search?token=secret", purpose="携带查询串")
    with pytest.raises(ValidationError):
        PlannedProbe(path="/%2e%2e/admin", purpose="编码目录回溯")
    with pytest.raises(ValidationError):
        PlannedProbe(path="/%252e%252e/admin", purpose="双重编码目录回溯")
    with pytest.raises(ValidationError):
        PlannedProbe(path="/\\outside", purpose="反斜杠路径")


def test_plain_same_site_path_is_accepted() -> None:
    probe = PlannedProbe(path="/debug", purpose="检查调试信息暴露")
    assert probe.path == "/debug"
    root_probe = PlannedProbe(path="/", purpose="检查目标首页")
    assert root_probe.path == "/"


def test_empty_content_type_is_normalized_at_request_boundary() -> None:
    read_probe = PlannedProbe(
        method="GET",
        path="/",
        content_type="",
        purpose="检查目标首页",
    )
    write_probe = PlannedProbe(
        method="POST",
        path="/api/order",
        body={"quantity": 0},
        content_type=" Application/JSON; charset=utf-8 ",
        purpose="验证业务规则",
    )

    assert read_probe.content_type is None
    assert write_probe.content_type == "application/json"


def test_structured_same_site_request_keeps_method_query_headers_and_body() -> None:
    probe = PlannedProbe(
        method="patch",
        path="/api/profile",
        query={"dry_run": "true", "version": 2},
        headers={"Authorization": "Bearer test-token", "X-Trace": "planner"},
        body={"displayName": "security-check"},
        content_type="application/json",
        purpose="验证资料更新接口的字段级访问控制",
    )

    assert probe.method == "PATCH"
    assert probe.query == {"dry_run": "true", "version": "2"}
    assert probe.headers == {
        "authorization": "Bearer test-token",
        "x-trace": "planner",
    }
    assert probe.encoded_body() == b'{"displayName":"security-check"}'
    assert probe.display_key == (
        "PATCH /api/profile?dry_run=true&version=2"
    )


def test_structured_request_rejects_executor_headers_and_nested_form_body() -> None:
    with pytest.raises(ValidationError, match="由执行器控制"):
        PlannedProbe(
            method="POST",
            path="/api/order",
            headers={"Host": "outside.example"},
            body={"quantity": 1},
            purpose="验证请求头边界",
        )
    with pytest.raises(ValidationError, match="只接受标量或标量列表"):
        PlannedProbe(
            method="POST",
            path="/api/order",
            body={"filter": {"nested": "value"}},
            content_type="application/x-www-form-urlencoded",
            purpose="验证表单请求体边界",
        )
    with pytest.raises(ValidationError, match="不能携带请求体"):
        PlannedProbe(
            method="GET",
            path="/api/order",
            body={"quantity": 1},
            purpose="验证读取请求体边界",
        )


async def test_plan_checks_drops_only_invalid_probes(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "summary": "检查目标首页与登录入口",
            "focus_areas": ["首页", "认证入口"],
            "probes": [
                {"path": "/%5cadmin", "purpose": "越界路径"},
                {"path": "/", "purpose": "检查目标首页"},
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_checks(
        prompt="检查授权目标",
        target="https://example.com",
        recon={},
    )

    assert isinstance(plan, AgentPlan)
    assert [probe.path for probe in plan.probes] == ["/"]


async def test_plan_checks_salvages_probe_with_mismatched_control(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "summary": "检查用户接口越权",
            "focus_areas": ["越权"],
            "probes": [
                {
                    "method": "GET",
                    "path": "/users/v1/name1",
                    "purpose": "检查越权读取",
                    "validation": {
                        "kind": "authorization_delta",
                        "control": {"method": "GET", "path": "/users/v1"},
                    },
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_checks(
        prompt="检查授权目标",
        target="http://127.0.0.1:5051",
        recon={},
    )

    assert isinstance(plan, AgentPlan)
    assert [probe.path for probe in plan.probes] == ["/users/v1/name1"]
    assert plan.probes[0].validation is None


async def test_plan_checks_accepts_empty_content_type_from_model(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "summary": "检查首页和订单接口",
            "focus_areas": ["配置暴露", "业务逻辑"],
            "probes": [
                {
                    "method": "GET",
                    "path": "/",
                    "content_type": "",
                    "purpose": "检查目标首页",
                },
                {
                    "method": "POST",
                    "path": "/api/order",
                    "body": {"quantity": 0},
                    "content_type": " ",
                    "purpose": "验证订单业务规则",
                },
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_checks(
        prompt="检查授权目标",
        target="https://example.com",
        recon={},
    )

    assert [probe.content_type for probe in plan.probes] == [
        None,
        "application/json",
    ]


async def test_plan_checks_preserves_structured_write_requests(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )
    captured: dict[str, str] = {}

    async def fake_complete(system_prompt: str, user_prompt: str):
        captured["system"] = system_prompt
        return {
            "summary": "验证登录与订单接口的参数和状态边界",
            "focus_areas": ["业务逻辑", "状态变更"],
            "probes": [
                {
                    "method": "POST",
                    "path": "/api/login",
                    "query": {},
                    "headers": {},
                    "body": {"username": "probe", "password": "probe"},
                    "content_type": "application/json",
                    "purpose": "验证登录失败路径与参数处理",
                },
                {
                    "method": "PATCH",
                    "path": "/api/order",
                    "query": {"dry_run": "true"},
                    "headers": {"X-Test": "planner"},
                    "body": {"quantity": 0},
                    "content_type": "application/json",
                    "purpose": "验证订单字段的业务规则",
                },
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_checks(
        prompt="测试登录与订单接口",
        target="https://example.com",
        recon={},
    )

    assert [probe.method for probe in plan.probes] == ["POST", "PATCH"]
    assert plan.probes[0].body == {
        "username": "probe",
        "password": "probe",
    }
    assert plan.probes[1].query == {"dry_run": "true"}
    assert plan.probes[1].headers == {"x-test": "planner"}
    assert "可以规划状态变更请求" in captured["system"]


async def test_plan_mcp_calls_balances_servers_and_allows_multiple_sources(
    monkeypatch,
) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )
    captured: dict[str, str] = {}
    available_tools = [
        {
            "server_id": "server-a",
            "server_name": "知识库 A",
            "server_category": "knowledge",
            "tool_name": f"search_{index}",
            "description": "检索资料",
        }
        for index in range(35)
    ]
    available_tools.append(
        {
            "server_id": "server-b",
            "server_name": "仓库研究 B",
            "server_category": "research",
            "tool_name": "ask_wiki_question",
            "description": "分析仓库代码",
        }
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        captured["system"] = system_prompt
        captured["user"] = user_prompt
        return {"calls": []}

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_mcp_calls(
        prompt="分析目标框架和公开仓库",
        target="https://example.com",
        recon={"technologies": ["AstrBot"]},
        available_tools=available_tools,
    )

    assert plan.calls == []
    assert "0-4" in captured["system"]
    assert "同一 MCP 服务最多选择 2 个" in captured["system"]
    assert "ask_wiki_question" in captured["user"]
    assert "server-b" in captured["user"]


async def test_source_triage_receives_mcp_context_as_untrusted_evidence(
    monkeypatch,
) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )
    captured: dict[str, str] = {}

    async def fake_complete(system_prompt: str, user_prompt: str):
        captured["user"] = user_prompt
        return {
            "reviews": [
                {
                    "finding_id": "finding-1",
                    "disposition": "needs_review",
                    "confidence": "medium",
                    "attack_path": "入口到危险调用仍待结合路由可达性验证",
                    "verification_steps": ["核对调用方是否先执行了鉴权"],
                    "reason": "需要补充同源入口证据",
                }
            ]
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    await provider.triage_source_findings(
        prompt="优先核对 JWT 作用域，不要继续目录枚举",
        findings=[
            {
                "id": "finding-1",
                "title": "动态执行",
                "severity": "MEDIUM",
                "status": "NEEDS_REVIEW",
                "cwe": "CWE-95",
                "endpoint": "app.py",
                "evidence": {"file": "app.py", "line": 10},
            }
        ],
        mcp_context=[{"tool": "aisec_kb_search", "output": "方法论线索"}],
        capability_context={
            "role_id": "vulnerability_research",
            "stage_id": "research",
            "items": [
                {
                    "id": "skill-source-trace",
                    "kind": "skill",
                    "name": "源码入口到危险操作追踪",
                    "steps": ["核对可达性与净化位置"],
                }
            ],
        },
    )

    assert "MCP 辅助上下文" in captured["user"]
    assert "方法论线索" in captured["user"]
    assert "当前启用的源码审计能力包" in captured["user"]
    assert "skill-source-trace" in captured["user"]
    assert "优先核对 JWT 作用域" in captured["user"]


async def test_summary_bounds_model_priorities_and_length(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "executive_summary": "证" * 1700,
            "priorities": [f"优先级 {index}" for index in range(7)],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    summary = await provider.write_summary(
        prompt="测试授权目标",
        target="https://example.com",
        findings=[],
    )

    assert len(summary.executive_summary) == 1600
    assert len(summary.priorities) == 6


def test_pentagi_refined_subtask_inherits_same_site_path_guards() -> None:
    with pytest.raises(ValidationError):
        RefinedSubtask(
            agent="Vulnerability Research Agent",
            objective="继续验证授权目标中的调试入口",
            probes=[{"path": "https://outside.example/steal", "purpose": "外站目标"}],
        )


def test_shannon_source_review_requires_attack_path_and_verification_steps() -> None:
    with pytest.raises(ValidationError):
        SourceReview(
            finding_id="vuln_1",
            disposition="likely",
            reason="候选路径看起来可能可达",
            confidence="medium",
        )


async def test_pentagi_refiner_returns_bounded_subtasks(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        assert "PentAGI" in system_prompt
        assert "禁止重复" in user_prompt
        assert "RESEARCH-CAPABILITY-MARKER" in user_prompt
        return {
            "summary": "首轮发现调试入口，继续由专项 Agent 验证。",
            "subtasks": [
                {
                    "agent": "Vulnerability Research Agent",
                    "objective": "验证调试入口是否泄露运行时信息",
                    "coverage_domains": ["EXPOSURE", "unknown-domain"],
                    "probes": [
                        {"path": "/debug/state", "purpose": "补充验证调试响应"}
                    ],
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.refine_followup_subtasks(
        prompt="检查目标调试接口",
        target="https://example.com",
        graph_context={"first_wave_findings": [{"title": "debug"}]},
        rejected_paths=["/", "/debug"],
        remaining_requests=3,
        capability_context={
            "role_id": "vulnerability_research",
            "stage_id": "research",
            "items": [
                {
                    "id": "skill-marker",
                    "name": "RESEARCH-CAPABILITY-MARKER",
                }
            ],
        },
    )

    assert plan.subtasks[0].agent == "Vulnerability Research Agent"
    assert plan.subtasks[0].probes[0].path == "/debug/state"
    assert plan.subtasks[0].coverage_domains == ["exposure", "unknown-domain"]

    async def invalid_complete(system_prompt: str, user_prompt: str):
        return {
            "summary": "错误地提出外站路径。",
            "subtasks": [
                {
                    "agent": "Vulnerability Research Agent",
                    "objective": "越出授权范围的验证子任务",
                    "probes": [
                        {"path": "https://evil.example/x", "purpose": "外站"}
                    ],
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", invalid_complete)
    with pytest.raises(ModelCallError, match="后续子任务修正未通过校验"):
        await provider.refine_followup_subtasks(
            prompt="检查目标调试接口",
            target="https://example.com",
            graph_context={},
            rejected_paths=[],
            remaining_requests=2,
        )


async def test_plan_checks_can_request_bounded_knowledge_queries(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "action": "query_knowledge",
            "knowledge_queries": [
                {
                    "product": "demo-cms",
                    "version": "1.2.0",
                    "cwe": "CWE-89",
                    "reason": "核对版本影响范围和验证要点",
                    "limit": 3,
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    result = await provider.plan_checks(
        prompt="检查授权目标",
        target="https://example.com",
        recon={},
    )

    assert isinstance(result, KnowledgeQueryPlan)
    assert result.knowledge_queries[0].cwe == "CWE-89"
    assert result.knowledge_queries[0].limit == 3


async def test_plan_checks_keeps_capability_context_separate_and_untruncated(
    monkeypatch,
) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )
    captured: dict[str, str] = {}
    marker = "CAPABILITY_END_" + ("x" * 4500)

    async def fake_complete(system_prompt: str, user_prompt: str):
        captured["system"] = system_prompt
        captured["user"] = user_prompt
        return {
            "summary": "检查目标首页和认证入口",
            "focus_areas": ["首页"],
            "probes": [{"path": "/", "purpose": "检查目标首页"}],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    await provider.plan_checks(
        prompt="检查授权目标",
        target="https://example.com",
        recon={},
        capability_context={
            "role_id": "vulnerability_research",
            "stage_id": "research",
            "items": [{"id": "skill-demo", "guide_excerpt": marker}],
        },
    )

    assert marker in captured["user"]
    assert marker not in captured["system"]


async def test_plan_checks_rejects_a_second_query_round(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        return {
            "action": "query_knowledge",
            "knowledge_queries": [
                {
                    "cwe": "CWE-89",
                    "reason": "尝试继续无限查询",
                    "limit": 1,
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    with pytest.raises(ModelCallError, match="重复请求知识查询"):
        await provider.plan_checks(
            prompt="检查授权目标",
            target="https://example.com",
            recon={},
            allow_knowledge_queries=False,
        )


async def test_plan_checks_accepts_a_typed_http_validation_case(monkeypatch) -> None:
    provider = OpenAICompatibleProvider(
        ModelConfig(
            base_url="https://model.example/v1",
            model="demo",
            api_key="secret",
        )
    )

    async def fake_complete(system_prompt: str, user_prompt: str):
        assert "{{PROBE_NONCE}}" in system_prompt
        return {
            "summary": "对照正常输入与受控标记输入",
            "focus_areas": ["输入反射"],
            "probes": [
                {
                    "path": "/search",
                    "query": {"q": "{{PROBE_NONCE}}"},
                    "purpose": "检查响应是否反射受控标记",
                    "hypothesis_id": "hyp_123456789abc",
                    "validation": {
                        "kind": "response_marker",
                        "control": {
                            "path": "/search",
                            "query": {"q": "normal"},
                        },
                    },
                }
            ],
        }

    monkeypatch.setattr(provider, "_complete_json", fake_complete)

    plan = await provider.plan_checks(
        prompt="检查授权目标",
        target="https://example.com",
        recon={},
    )

    assert isinstance(plan, AgentPlan)
    assert plan.probes[0].validation is not None
    assert plan.probes[0].validation.kind == "response_marker"
    assert plan.probes[0].hypothesis_id == "hyp_123456789abc"
