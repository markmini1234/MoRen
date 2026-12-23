import time
from dataclasses import replace

import pytest
from pydantic import ValidationError

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent import orchestrator as orchestrator_module
from app.agent.mcp_policy import list_readonly_mcp_tools
from app.agent.orchestrator import (
    MCP_MAX_CALLS_PER_SERVER,
    MCP_MAX_CALLS_PER_TASK,
    NativeOrchestrator,
)
from app.agent.provider import McpToolCallRequest, McpToolPlan
from app.models import TaskCreate


def test_mcp_policy_only_exposes_enabled_connected_readonly_tools() -> None:
    servers = [
        {
            "id": "mcp_readonly",
            "name": "只读服务",
            "enabled": True,
            "status": "connected",
            "discovered_tools": [
                {
                    "name": "search_docs",
                    "description": "搜索文档",
                    "annotations": {"readOnlyHint": True},
                },
                {
                    "name": "create_issue",
                    "description": "写操作",
                    "annotations": {"readOnlyHint": False},
                },
            ],
        },
        {
            "id": "mcp_disabled",
            "name": "停用服务",
            "enabled": False,
            "status": "connected",
            "discovered_tools": [
                {
                    "name": "search_docs",
                    "annotations": {"readOnlyHint": True},
                }
            ],
        },
    ]

    tools = list_readonly_mcp_tools(servers)

    assert [(tool["server_id"], tool["tool_name"]) for tool in tools] == [
        ("mcp_readonly", "search_docs")
    ]


def test_knowledge_mcp_whitelist_ignores_missing_annotations_but_excludes_scanners() -> None:
    server = {
        "id": "mcp_knowledge",
        "name": "Zhishiku",
        "enabled": True,
        "status": "connected",
        "category": "knowledge",
        "discovered_tools": [
            {"name": "aisec_kb_search", "description": "知识检索"},
            {"name": "vulnpipe_lookup", "description": "漏洞详情"},
            {"name": "code_scan_semgrep", "description": "扫描源码"},
            {"name": "code_audit_scan_sinks", "description": "源码 sink 扫描"},
        ],
    }

    tools = list_readonly_mcp_tools([server])

    assert [tool["tool_name"] for tool in tools] == [
        "aisec_kb_search",
        "vulnpipe_lookup",
    ]


def test_trusted_deepwiki_tools_are_readonly_without_annotations() -> None:
    server = {
        "id": "mcp_deepwiki",
        "name": "DeepWiki",
        "enabled": True,
        "status": "connected",
        "category": "research",
        "discovered_tools": [
            {"name": "ask_wiki_question", "description": "提问"},
            {"name": "read_wiki_contents", "description": "读取文档"},
            {"name": "read_wiki_structure", "description": "读取目录"},
            {"name": "write_wiki_page", "description": "未知写工具"},
        ],
    }

    tools = list_readonly_mcp_tools([server])

    assert [tool["tool_name"] for tool in tools] == [
        "ask_wiki_question",
        "read_wiki_contents",
        "read_wiki_structure",
    ]
    assert all(tool["server_category"] == "research" for tool in tools)


def test_task_model_allows_source_readonly_mcp_but_rejects_api_recon() -> None:
    task = TaskCreate(
        organization_id="org_lab",
        prompt="审计源码访问控制与敏感信息处理路径",
        mode="source",
        source_id="source_demo",
        mcp_enabled=True,
    )
    assert task.mcp_enabled is True

    with pytest.raises(ValidationError, match="仅支持 Web"):
        TaskCreate(
            organization_id="org_lab",
            prompt="审计源码访问控制与敏感信息处理路径",
            mode="source",
            source_id="source_demo",
            api_recon_enabled=True,
        )


async def test_mcp_enrichment_calls_only_whitelisted_readonly_tools(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id=organization["id"],
        prompt="检查授权目标并查询相关官方安全文档",
        target="https://example.com",
        scope_snapshot=organization["scopes"],
        task_config={"mcp": {"enabled": True, "policy": "read_only"}},
    )
    server = store_module.create_mcp_server(
        name="文档 MCP",
        transport="streamable_http",
        endpoint="https://mcp.example.com/mcp",
        bearer_token_env="",
        headers={},
        env_headers={},
        stdio_command="",
        stdio_args=[],
        stdio_image="",
        description="测试服务",
        category="custom",
        enabled=True,
    )
    store_module.update_mcp_probe(
        server["id"],
        status="connected",
        tools=[
            {
                "name": "search_docs",
                "description": "搜索安全文档",
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "search_docs_detail",
                "description": "读取安全文档详情",
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "create_issue",
                "description": "创建工单",
                "annotations": {"readOnlyHint": False},
            },
        ],
        error="",
    )

    class FakeProvider:
        async def plan_mcp_calls(self, **kwargs):
            assert [
                item["tool_name"] for item in kwargs["available_tools"]
            ] == ["search_docs", "search_docs_detail"]
            return McpToolPlan(
                calls=[
                    McpToolCallRequest(
                        server_id=server["id"],
                        tool_name="search_docs",
                        arguments={"query": "authorization"},
                        purpose="查询授权相关的官方安全文档",
                    ),
                    McpToolCallRequest(
                        server_id=server["id"],
                        tool_name="search_docs_detail",
                        arguments={"query": "authorization"},
                        purpose="读取授权文档详情",
                    ),
                    McpToolCallRequest(
                        server_id=server["id"],
                        tool_name="search_docs",
                        arguments={"query": "excess"},
                        purpose="验证单服务调用上限",
                    ),
                    McpToolCallRequest(
                        server_id=server["id"],
                        tool_name="create_issue",
                        arguments={"title": "example"},
                        purpose="模型越权请求写工具",
                    ),
                ]
            )

    async def fake_call(endpoint, tool_name, arguments, **kwargs):
        assert endpoint == "https://mcp.example.com/mcp"
        assert tool_name in {"search_docs", "search_docs_detail"}
        assert arguments == {"query": "authorization"}
        return {
            "is_error": False,
            "text": "NIST 授权测试指南",
            "truncated": False,
            "content_types": ["text"],
        }

    monkeypatch.setattr(orchestrator_module, "call_mcp_tool", fake_call)

    context, model_calls, calls_used, block = await NativeOrchestrator()._run_mcp_enrichment(
        task_id=task["id"],
        task=task,
        target="https://example.com",
        recon={"server": "nginx"},
        provider=FakeProvider(),  # type: ignore[arg-type]
        budget={
            "max_http_requests": 30,
            "max_runtime_seconds": 180,
            "max_model_calls": 4,
        },
        task_started=time.monotonic(),
        model_calls_used=0,
    )

    assert model_calls == 1
    assert calls_used == 2
    assert len(context) == 2
    assert context[0]["output"] == "NIST 授权测试指南"
    assert block["status"] == "used"
    assert block["calls"][0]["status"] == "completed"
    assert block["calls"][1]["status"] == "completed"
    assert block["calls"][2]["status"] == "rejected"
    assert "最多调用 2 次" in block["calls"][2]["error"]
    assert block["calls"][3]["status"] == "rejected"
    assert MCP_MAX_CALLS_PER_TASK == 4
    assert MCP_MAX_CALLS_PER_SERVER == 2
    executions = store_module.list_tool_executions(task["id"])
    assert len(executions) == 2
    assert all(execution["status"] == "COMPLETED" for execution in executions)
    assert all(
        execution["coverage"]["argument_keys"] == ["query"]
        for execution in executions
    )
    assert "authorization" not in str(executions)
