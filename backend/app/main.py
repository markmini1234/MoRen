from __future__ import annotations

import asyncio
import base64
import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from .agent.mcp_policy import is_readonly_mcp_tool_allowed
from .agent.orchestrator import NativeOrchestrator
from .agent.provider import (
    ModelCallError,
    ModelConfig,
    OpenAICompatibleProvider,
    model_config_from_settings,
)
from .agent.tooling import tool_available
from .agent_capabilities import (
    import_agent_capabilities,
    list_agent_capabilities,
    set_agent_capability_enabled,
)
from .asset_store import list_asset_inventory
from .attachment_store import (
    attachments_for_findings,
    create_finding_attachment,
    delete_attachment,
    get_attachment,
    list_finding_attachments,
    read_attachment_bytes,
)
from .backup import create_backup, list_backups, restore_backup
from .config import config
from .connector_engine import (
    ConnectorError,
    create_connector,
    delete_connector,
    list_connectors,
    run_connector,
)
from .coverage_matrix import (
    coverage_cell_detail,
    organization_coverage_matrix,
    task_coverage_matrix,
)
from .db import audit, fetch_one, initialize_database
from .environment_status import environment_status
from .netguard import release_quarantined_endpoint
from .fingerprint_engine import (
    list_fingerprint_observations,
    match_knowledge_for_task,
    review_fingerprint_observation,
)
from .hypothesis_engine import (
    list_task_hypotheses,
    update_hypothesis_status,
)
from .knowledge_benchmark import list_evaluation_runs, run_knowledge_evaluation
from .knowledge_store import (
    bulk_review_knowledge_items,
    count_knowledge_items_for_source,
    create_knowledge_item,
    create_knowledge_relation,
    get_knowledge_item,
    import_knowledge,
    import_knowledge_sources,
    knowledge_facets,
    knowledge_overview,
    list_knowledge_page,
    list_knowledge_relations,
    list_knowledge_sources,
    review_knowledge_item,
)
from .knowledge_upload import import_uploaded_knowledge
from .knowledge_packs import (
    fetch_manifest as fetch_knowledge_pack_manifest,
    get_pack_job,
    list_pack_jobs,
    list_packs,
    pack_status,
    save_default_manifest_url,
    start_pack_install,
)
from .learning_engine import list_learning_records
from .live_sources import list_live_sources, query_live_sources
from .mcp_catalog import MCP_CATALOG
from .mcp_client import probe_mcp_server
from .mcp_stdio import probe_stdio_mcp
from .migrations import LATEST_SCHEMA_VERSION, schema_version
from .repo_updates import cached_repo_update, check_repo_update
from .task_views import task_retests
from .models import (
    AccessCheckCreate,
    AgentCapabilityImportRequest,
    AgentCapabilityToggleRequest,
    ApprovalDecision,
    ApprovalGrantRevoke,
    AttackEdgeBulkDismiss,
    AttackEdgeReview,
    AuthProfileCreate,
    ChatRequest,
    ExternalRunCreate,
    FindingAttachmentCreate,
    FindingTrafficBind,
    FindingUpdate,
    FindingReproduction,
    FingerprintReviewRequest,
    HoneypotQuarantineRelease,
    HypothesisStatusUpdate,
    KnowledgeBulkReviewRequest,
    KnowledgeConnectorCreate,
    KnowledgeImportRequest,
    KnowledgeItemCreate,
    KnowledgeLiveQueryRequest,
    KnowledgePackInstallRequest,
    KnowledgePackManifestUpdate,
    KnowledgeRelationCreate,
    KnowledgeReviewRequest,
    KnowledgeSourceImportRequest,
    KnowledgeUploadRequest,
    McpServerCreate,
    McpServerBindingUpdate,
    McpServerUpdate,
    ModelProfileCreate,
    ModelProfileUpdate,
    ModelSettingsUpdate,
    OperatorAnswerCreate,
    OrganizationCreate,
    OrganizationUpdate,
    ScheduleCreate,
    ScheduleUpdate,
    SourceCreate,
    TaskContinuationCreate,
    TaskCreate,
    TaskSteeringCreate,
)
from .report import (
    render_json_report,
    render_ledger_markdown_report,
    render_markdown_report,
    render_sarif_report,
)
from .scheduler import (
    run_due_intel_connectors,
    run_due_schedules,
    schedule_time,
)
from .scope import extract_targets, validate_targets
from .security import (
    TOKEN_COOKIE,
    LocalGuardMiddleware,
    get_api_token,
    harden_permissions,
)
from .sources import register_source
from .store import (
    activate_model_profile,
    add_event,
    add_task_qa_message,
    add_worker_control,
    answer_operator_question,
    create_approval,
    create_auth_profile,
    create_mcp_server,
    create_model_profile,
    create_organization,
    create_schedule,
    create_task_record,
    decide_approval_record,
    decide_approval_with_scope,
    delete_auth_profile,
    delete_mcp_server,
    delete_model_profile,
    delete_organization,
    delete_schedule,
    dismiss_historical_chain_reviews,
    get_agent_run,
    get_approval,
    get_auth_profile_secret,
    get_events,
    get_finding,
    get_mcp_server_secret,
    get_model_profile,
    get_operator_question,
    get_organization,
    get_settings,
    get_source,
    get_task,
    get_task_exploration_graph,
    list_approvals,
    list_audit_logs,
    list_auth_profiles,
    list_conversation_tasks,
    list_findings,
    list_findings_page,
    list_mcp_servers,
    list_model_profiles,
    list_organizations,
    list_runtime_intents,
    list_runtime_workers,
    list_task_qa_messages,
    list_schedules,
    list_semantic_edges,
    list_sources,
    list_tasks,
    list_tasks_page,
    list_tool_executions,
    list_tool_guard_decisions,
    mark_model_profile_test,
    overview,
    release_task_honeypot_quarantine,
    review_attack_edge,
    revoke_approval_grant,
    set_mcp_server_enabled,
    set_mcp_server_agent_binding,
    set_schedule_enabled,
    task_detail,
    tool_inventory,
    update_finding_status,
    update_finding_reproduction,
    update_mcp_probe,
    update_model_profile,
    update_organization,
    update_settings,
    update_task,
)
from .store import add_task_steering as add_task_steering_record
from .traffic_store import (
    bind_finding_traffic,
    get_traffic_exchange,
    list_finding_traffic,
    list_traffic_page,
    traffic_response_view,
)


orchestrator = NativeOrchestrator()
TERMINAL_TASK_STATUSES = {"COMPLETED", "FAILED", "CANCELLED"}
STEERABLE_TASK_MODES = {"web", "source", "autonomous"}


async def automation_loop() -> None:
    while True:
        await run_due_schedules(orchestrator)
        await run_due_intel_connectors()
        await asyncio.sleep(15)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    initialize_database()
    get_api_token()
    harden_permissions()
    orchestrator.recover_interrupted_tasks()
    automation_task = asyncio.create_task(automation_loop())
    try:
        yield
    finally:
        automation_task.cancel()
        with suppress(asyncio.CancelledError):
            await automation_task


app = FastAPI(
    title="AIPentest Native Agent API",
    version="0.1.0",
    description="轻量、可验证、可审计的授权渗透测试工作台",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(LocalGuardMiddleware)


def _project() -> dict[str, Any]:
    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    if not project:
        raise HTTPException(status_code=500, detail="默认项目尚未初始化")
    return project


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "version": "0.1.0", "data_dir": str(config.data_dir)}


@app.get("/api/session")
async def local_session() -> JSONResponse:
    response = JSONResponse({"ok": True})
    response.set_cookie(
        TOKEN_COOKIE,
        get_api_token(),
        httponly=True,
        samesite="strict",
        path="/",
    )
    return response


@app.get("/api/bootstrap")
async def bootstrap(
    organization_id: str | None = Query(default=None, max_length=120),
) -> dict[str, Any]:
    organizations = list_organizations()
    if organization_id and not get_organization(organization_id):
        raise HTTPException(status_code=404, detail="授权单位不存在")
    scoped_organization_id = organization_id or (
        organizations[0]["id"] if organizations else None
    )
    scoped_overview = overview(scoped_organization_id)
    return {
        "project": _project(),
        "organizations": organizations,
        "organization_id": scoped_organization_id,
        "sources": list_sources(organization_id=scoped_organization_id),
        "auth_profiles": list_auth_profiles(organization_id=scoped_organization_id),
        "tasks": list_tasks(limit=100, organization_id=scoped_organization_id),
        "settings": get_settings(),
        "overview": scoped_overview,
        "organization_overviews": (
            {scoped_organization_id: scoped_overview}
            if scoped_organization_id
            else {}
        ),
        "tools": tool_inventory(),
    }


@app.get("/api/overview")
async def get_overview(
    organization_id: str | None = Query(default=None, max_length=120),
) -> dict[str, Any]:
    return overview(organization_id)


@app.get("/api/assets")
async def get_asset_inventory(
    organization_id: str = Query(min_length=1, max_length=120),
    kind: str | None = Query(default=None, max_length=80),
    query: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    return list_asset_inventory(
        organization_id,
        kind=kind,
        query=query,
        limit=limit,
        offset=offset,
    )


@app.post("/api/organizations", status_code=201)
async def add_organization(payload: OrganizationCreate) -> dict[str, Any]:
    try:
        return create_organization(
            _project()["id"],
            payload.name,
            payload.authorization_ref,
            payload.scopes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/organizations/{organization_id}")
async def edit_organization(
    organization_id: str, payload: OrganizationUpdate
) -> dict[str, Any]:
    try:
        updated = update_organization(
            organization_id,
            payload.name,
            payload.authorization_ref,
            payload.scopes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    return updated


@app.delete("/api/organizations/{organization_id}")
async def remove_organization(organization_id: str) -> dict[str, Any]:
    try:
        deleted = delete_organization(organization_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    return {"deleted": True, "id": organization_id}


@app.get("/api/sources")
async def get_sources(
    organization_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return list_sources(organization_id=organization_id)


@app.post("/api/sources", status_code=201)
async def add_source(payload: SourceCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    try:
        return register_source(
            project_id=_project()["id"],
            organization=organization,
            name=payload.name,
            input_path=payload.path,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/auth-profiles")
async def get_auth_profiles(
    organization_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return list_auth_profiles(organization_id=organization_id)


@app.post("/api/auth-profiles", status_code=201)
async def add_auth_profile(payload: AuthProfileCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    return create_auth_profile(
        project_id=_project()["id"],
        organization_id=organization["id"],
        name=payload.name,
        role=payload.role,
        headers=payload.headers,
        login_path=payload.login_path,
        login_method=payload.login_method,
        login_body=payload.login_body,
        login_content_type=payload.login_content_type,
    )


@app.delete("/api/auth-profiles/{profile_id}")
async def remove_auth_profile(profile_id: str) -> dict[str, bool]:
    if not delete_auth_profile(profile_id):
        raise HTTPException(status_code=404, detail="认证身份不存在")
    return {"deleted": True}


@app.post("/api/access-checks", status_code=201)
async def create_access_check(payload: AccessCheckCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    high = get_auth_profile_secret(payload.high_profile_id)
    low = get_auth_profile_secret(payload.low_profile_id)
    if (
        not high
        or not low
        or high["organization_id"] != organization["id"]
        or low["organization_id"] != organization["id"]
        or high["id"] == low["id"]
    ):
        raise HTTPException(status_code=400, detail="请选择当前单位下两个不同的认证身份")
    try:
        target = validate_targets([payload.target], organization["scopes"])[0]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    task = create_task_record(
        project_id=_project()["id"],
        organization_id=organization["id"],
        prompt=(
            f"L2 跨身份访问对比：{payload.path}；"
            f"预期低权限身份应被拒绝：{'是' if payload.expect_low_denied else '否'}"
        ),
        target=target,
        scope_snapshot=organization["scopes"],
        mode="access",
        task_config={
            "path": payload.path,
            "high_profile_id": payload.high_profile_id,
            "low_profile_id": payload.low_profile_id,
            "expect_low_denied": payload.expect_low_denied,
            "budget": payload.budget.model_dump(),
        },
    )
    audit(
        task["project_id"],
        "本地操作员",
        "access_check.created",
        "task",
        task["id"],
        {
            "target": target,
            "path": payload.path,
            "high_profile_id": payload.high_profile_id,
            "low_profile_id": payload.low_profile_id,
        },
    )
    orchestrator.start(task["id"])
    detail = task_detail(task["id"])
    if detail is None:
        raise HTTPException(status_code=500, detail="越权对比任务创建后无法读取")
    return detail


@app.post("/api/external-runs", status_code=201)
async def create_external_run(payload: ExternalRunCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    if not tool_available(payload.tool_id):
        raise HTTPException(
            status_code=409,
            detail=f"{payload.tool_id} 尚未安装或配置，不能创建外部 Runner 任务",
        )
    target: str | None = None
    source_id: str | None = None
    if payload.target:
        try:
            target = validate_targets([payload.target], organization["scopes"])[0]
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.source_id:
        source = get_source(payload.source_id)
        if not source or source["organization_id"] != organization["id"]:
            raise HTTPException(status_code=404, detail="当前单位下不存在该源码快照")
        source_id = source["id"]
    if payload.tool_id in {"zap", "pentagi"} and not target:
        raise HTTPException(status_code=400, detail=f"{payload.tool_id} 必须填写授权目标 URL")
    if payload.tool_id in {"zap", "pentagi"} and source_id:
        raise HTTPException(status_code=400, detail=f"{payload.tool_id} 不接受源码快照")
    if payload.tool_id == "shannon" and (not target or not source_id):
        raise HTTPException(status_code=400, detail="Shannon 需要授权 URL 与源码快照")
    if payload.tool_id == "strix" and not target and not source_id:
        raise HTTPException(status_code=400, detail="Strix 至少需要一个授权目标或源码快照")
    task_target = target or f"源码：{source['name']}"
    settings = get_settings()
    task = create_task_record(
        project_id=_project()["id"],
        organization_id=organization["id"],
        prompt=payload.prompt.strip(),
        target=task_target,
        scope_snapshot=organization["scopes"],
        mode=payload.tool_id,
        source_id=source_id,
        task_config={
            "external_tool": payload.tool_id,
            "budget": {
                "max_http_requests": settings["max_http_requests"],
                "max_runtime_seconds": settings["max_runtime_seconds"],
                "max_model_calls": settings["max_model_calls"],
            },
        },
    )
    requires_approval = payload.tool_id != "zap"
    level = 3 if requires_approval else 2
    action = f"{payload.tool_id.upper()} 外部 Runner 执行"
    approval = create_approval(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=organization["id"],
        action=action,
        reason=payload.reason.strip(),
        target=task_target,
        level=level,
        tool_id=payload.tool_id,
        risk_class=f"tool:{payload.tool_id}",
        conversation_root_id=task["id"],
    )
    if requires_approval:
        update_task(
            task["id"],
            status="AWAITING_APPROVAL",
            phase="awaiting-approval",
        )
        add_event(
            task["id"],
            "status",
            "等待人工审批",
            f"L3 外部 Runner 需要审批后才能启动；审批编号 {approval['id']}。",
            {"approval_id": approval["id"]},
        )
    else:
        decide_approval_record(
            approval["id"],
            approved=True,
            reviewer="本地操作员（创建即授权）",
        )
        orchestrator.start(task["id"])
    detail = task_detail(task["id"])
    if detail is None:
        raise HTTPException(status_code=500, detail="外部任务创建后无法读取")
    return detail


@app.get("/api/schedules")
async def get_schedules(
    organization_id: str = Query(min_length=1, max_length=120),
) -> list[dict[str, Any]]:
    if not get_organization(organization_id):
        raise HTTPException(status_code=404, detail="授权单位不存在")
    return list_schedules(organization_id=organization_id)


@app.post("/api/schedules", status_code=201)
async def add_schedule(payload: ScheduleCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    if payload.mode == "source":
        if not payload.source_id:
            raise HTTPException(status_code=400, detail="源码自动化必须选择源码快照")
        source = get_source(payload.source_id)
        if not source or source["organization_id"] != organization["id"]:
            raise HTTPException(status_code=404, detail="当前单位下不存在该源码快照")
        target = f"源码：{source['name']}"
    else:
        try:
            targets = validate_targets(
                extract_targets(payload.prompt)
                or ([payload.target] if payload.target else []),
                organization["scopes"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if len(targets) != 1:
            raise HTTPException(status_code=400, detail="自动化计划只能绑定一个目标 URL")
        target = targets[0]
    schedule = create_schedule(
        project_id=_project()["id"],
        organization_id=organization["id"],
        name=payload.name.strip(),
        mode=payload.mode,
        prompt=payload.prompt.strip(),
        target=target,
        source_id=payload.source_id,
        task_config={"budget": payload.budget.model_dump()},
        interval_minutes=payload.interval_minutes,
        next_run_at=schedule_time(payload.interval_minutes, immediate=payload.run_now),
    )
    return schedule


@app.patch("/api/schedules/{schedule_id}")
async def toggle_schedule(schedule_id: str, payload: ScheduleUpdate) -> dict[str, Any]:
    next_run = schedule_time(5) if payload.enabled else None
    schedule = set_schedule_enabled(schedule_id, payload.enabled, next_run)
    if not schedule:
        raise HTTPException(status_code=404, detail="自动化计划不存在")
    return schedule


@app.post("/api/schedules/{schedule_id}/run-now")
async def run_schedule_now(schedule_id: str) -> dict[str, Any]:
    schedule = set_schedule_enabled(
        schedule_id,
        True,
        schedule_time(0, immediate=True),
    )
    if not schedule:
        raise HTTPException(status_code=404, detail="自动化计划不存在")
    return {"scheduled": True, "next_run_at": schedule["next_run_at"]}


@app.delete("/api/schedules/{schedule_id}")
async def remove_schedule(schedule_id: str) -> dict[str, bool]:
    if not delete_schedule(schedule_id):
        raise HTTPException(status_code=404, detail="自动化计划不存在")
    return {"deleted": True}


@app.get("/api/mcp/catalog")
async def get_mcp_catalog() -> dict[str, Any]:
    registered = list_mcp_servers()
    for server in registered:
        for tool in server.get("discovered_tools") or []:
            tool["effective_read_only"] = is_readonly_mcp_tool_allowed(
                server,
                str(tool.get("name") or ""),
            )
    return {
        "catalog": MCP_CATALOG,
        "servers": registered,
        "stdio_enabled": config.enable_stdio_mcp,
    }


@app.post("/api/mcp/servers", status_code=201)
async def add_mcp_server(payload: McpServerCreate) -> dict[str, Any]:
    if payload.transport == "stdio" and not config.enable_stdio_mcp:
        raise HTTPException(
            status_code=400,
            detail="当前轻量模式仅支持 Streamable HTTP MCP；STDIO 依赖完整 MCP 模式与 Docker",
        )
    if (
        payload.transport == "streamable_http"
        and any(server["endpoint"] == payload.endpoint for server in list_mcp_servers())
    ):
        raise HTTPException(status_code=409, detail="该 MCP 端点已经登记")
    return create_mcp_server(
        name=payload.name,
        transport=payload.transport,
        endpoint=payload.endpoint,
        bearer_token_env=payload.bearer_token_env,
        headers=payload.headers,
        env_headers=payload.env_headers,
        stdio_command=payload.stdio_command,
        stdio_args=payload.stdio_args,
        stdio_image=payload.stdio_image,
        description=payload.description,
        category=payload.category or "custom",
        agent_keys=payload.agent_keys,
        skill_keys=payload.skill_keys,
        deferred=payload.deferred,
        enabled=payload.enabled,
    )


@app.patch("/api/mcp/servers/{server_id}/binding")
async def update_mcp_binding(
    server_id: str,
    payload: McpServerBindingUpdate,
) -> dict[str, Any]:
    server = set_mcp_server_agent_binding(
        server_id,
        agent_keys=payload.agent_keys,
        skill_keys=payload.skill_keys,
        deferred=payload.deferred,
    )
    if not server:
        raise HTTPException(status_code=404, detail="MCP 服务不存在")
    return server


@app.patch("/api/mcp/servers/{server_id}")
async def toggle_mcp_server(server_id: str, payload: McpServerUpdate) -> dict[str, Any]:
    existing = get_mcp_server_secret(server_id)
    if (
        existing
        and payload.enabled
        and existing["transport"] == "stdio"
        and not config.enable_stdio_mcp
    ):
        raise HTTPException(
            status_code=400,
            detail="当前轻量模式未启用 STDIO MCP",
        )
    server = set_mcp_server_enabled(server_id, payload.enabled)
    if not server:
        raise HTTPException(status_code=404, detail="MCP 服务不存在")
    return server


@app.post("/api/mcp/servers/{server_id}/refresh")
async def refresh_mcp_server(server_id: str) -> dict[str, Any]:
    server = get_mcp_server_secret(server_id)
    if not server:
        raise HTTPException(status_code=404, detail="MCP 服务不存在")
    if server["transport"] == "stdio":
        if not config.enable_stdio_mcp:
            raise HTTPException(
                status_code=400,
                detail="当前轻量模式未启用 STDIO MCP",
            )
        try:
            tools = await probe_stdio_mcp(
                command=server["stdio_command"],
                args=server["stdio_args"],
                image=server["stdio_image"],
            )
        except (OSError, TypeError, ValueError) as exc:
            updated = update_mcp_probe(
                server_id,
                status="error",
                tools=[],
                error=str(exc),
            )
            if updated:
                return updated
            raise HTTPException(status_code=404, detail="MCP 服务不存在") from exc
        updated = update_mcp_probe(
            server_id,
            status="connected",
            tools=tools,
            error="",
        )
        if not updated:
            raise HTTPException(status_code=404, detail="MCP 服务不存在")
        audit(
            "proj_default",
            "本地操作员",
            "mcp_server.refreshed",
            "mcp_server",
            server_id,
            {"tool_count": len(tools), "transport": "stdio"},
        )
        return updated
    try:
        tools = await probe_mcp_server(
            server["endpoint"],
            headers=server["headers"],
            env_headers=server["env_headers"],
            bearer_token_env=server["bearer_token_env"],
        )
    except (TypeError, ValueError, httpx.HTTPError) as exc:
        updated = update_mcp_probe(
            server_id,
            status="error",
            tools=[],
            error=str(exc),
        )
        if updated:
            return updated
        raise HTTPException(status_code=404, detail="MCP 服务不存在") from exc
    updated = update_mcp_probe(
        server_id,
        status="connected",
        tools=tools,
        error="",
    )
    if not updated:
        raise HTTPException(status_code=404, detail="MCP 服务不存在")
    audit(
        "proj_default",
        "本地操作员",
        "mcp_server.refreshed",
        "mcp_server",
        server_id,
        {"tool_count": len(tools)},
    )
    return updated


@app.delete("/api/mcp/servers/{server_id}")
async def remove_mcp_server(server_id: str) -> dict[str, bool]:
    if not delete_mcp_server(server_id):
        raise HTTPException(status_code=404, detail="MCP 服务不存在")
    return {"deleted": True}


@app.get("/api/tasks")
async def get_tasks(
    response: Response,
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    organization_id: str = Query(min_length=1, max_length=120),
    status: str | None = Query(default=None, max_length=40),
    query: str | None = Query(default=None, max_length=200),
) -> list[dict[str, Any]]:
    if not get_organization(organization_id):
        raise HTTPException(status_code=404, detail="授权单位不存在")
    tasks, total = list_tasks_page(
        limit=limit,
        offset=offset,
        organization_id=organization_id,
        status=status,
        query=query,
    )
    response.headers["X-Total-Count"] = str(total)
    return tasks


@app.post("/api/tasks", status_code=201)
async def add_task(payload: TaskCreate) -> dict[str, Any]:
    organization = get_organization(payload.organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="请先选择或创建授权单位")
    auth_profile_ids = list(dict.fromkeys(
        profile_id.strip()
        for profile_id in payload.auth_profile_ids
        if profile_id.strip()
    ))
    for profile_id in auth_profile_ids:
        profile = get_auth_profile_secret(profile_id)
        if not profile or profile["organization_id"] != organization["id"]:
            raise HTTPException(
                status_code=400,
                detail="绑定的认证身份不存在或不属于当前授权单位",
            )
    if payload.mode == "source" and auth_profile_ids:
        raise HTTPException(
            status_code=400,
            detail="源码审计任务不能绑定 HTTP 认证身份",
        )
    if payload.mode == "source":
        if not payload.source_id:
            raise HTTPException(status_code=400, detail="源码审计任务必须选择源码快照")
        source = get_source(payload.source_id)
        if not source or source["organization_id"] != organization["id"]:
            raise HTTPException(status_code=404, detail="当前授权单位下不存在该源码快照")
        if not (source["snapshot_path"] and Path(source["snapshot_path"]).is_dir()):
            raise HTTPException(status_code=409, detail="源码快照目录已被移除，请重新注册")
        task = create_task_record(
            project_id=_project()["id"],
            organization_id=organization["id"],
            prompt=payload.prompt,
            target=f"源码：{source['name']}",
            scope_snapshot=organization["scopes"],
            mode="source",
            source_id=source["id"],
            task_config={
                "budget": payload.budget.model_dump(),
                "mcp": {"enabled": payload.mcp_enabled, "policy": "read_only"},
                "api_recon_enabled": payload.api_recon_enabled,
                "domain_recon_enabled": payload.domain_recon_enabled,
                "path_recon_enabled": payload.path_recon_enabled,
                "auth_profile_ids": auth_profile_ids,
                **{
                    k: v
                    for k, v in {
                        "worker_count": payload.worker_count,
                        "codex_planner_model": payload.codex_planner_model,
                        "codex_worker_model": payload.codex_worker_model,
                        "codex_orchestration": payload.codex_orchestration,
                    }.items()
                    if v is not None
                },
            },
        )
    else:
        if payload.source_id:
            raise HTTPException(status_code=400, detail="Web 任务不能绑定源码快照")
        targets = extract_targets(payload.prompt)
        try:
            valid_targets = validate_targets(targets, organization["scopes"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if len(valid_targets) != 1:
            raise HTTPException(
                status_code=400,
                detail="首版每个任务仅接收一个目标 URL；多目标任务将在后续版本支持",
            )
        task = create_task_record(
            project_id=_project()["id"],
            organization_id=organization["id"],
            prompt=payload.prompt,
            target=valid_targets[0],
            scope_snapshot=organization["scopes"],
            mode=payload.mode,
            engine=payload.engine,
            task_config={
                "budget": payload.budget.model_dump(),
                "mcp": {"enabled": payload.mcp_enabled, "policy": "read_only"},
                "api_recon_enabled": payload.api_recon_enabled,
                "domain_recon_enabled": payload.domain_recon_enabled,
                "path_recon_enabled": payload.path_recon_enabled,
                "auth_profile_ids": auth_profile_ids,
                **{
                    k: v
                    for k, v in {
                        "worker_count": payload.worker_count,
                        "codex_planner_model": payload.codex_planner_model,
                        "codex_worker_model": payload.codex_worker_model,
                        "codex_orchestration": payload.codex_orchestration,
                    }.items()
                    if v is not None
                },
            },
        )
    audit(
        task["project_id"],
        "本地操作员",
        "task.created",
        "task",
        task["id"],
        {
            "target": task["target"],
            "engine": payload.engine,
            "mode": task["mode"],
            "mcp_enabled": payload.mcp_enabled,
            "api_recon_enabled": payload.api_recon_enabled,
            "domain_recon_enabled": payload.domain_recon_enabled,
            "path_recon_enabled": payload.path_recon_enabled,
        },
    )
    orchestrator.start(task["id"])
    detail = task_detail(task["id"])
    if detail is None:
        raise HTTPException(status_code=500, detail="任务创建后无法读取")
    return detail


@app.get("/api/tasks/{task_id}")
async def get_task_by_id(task_id: str) -> dict[str, Any]:
    detail = task_detail(task_id)
    if not detail:
        raise HTTPException(status_code=404, detail="任务不存在")
    return detail


@app.get("/api/tasks/{task_id}/conversation")
async def get_task_conversation(task_id: str) -> list[dict[str, Any]]:
    members = list_conversation_tasks(task_id)
    if not members:
        raise HTTPException(status_code=404, detail="会话不存在")
    return [
        detail
        for member in members
        if (detail := task_detail(member["id"])) is not None
    ]


@app.get("/api/tasks/{task_id}/coverage-matrix")
async def get_task_coverage_matrix(task_id: str) -> dict[str, Any]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return task_coverage_matrix(task_id)


@app.get("/api/tasks/{task_id}/retests")
async def get_task_retests(task_id: str) -> dict[str, Any]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return task_retests(task_id)


@app.get("/api/organizations/{organization_id}/coverage-matrix")
async def get_organization_coverage_matrix(
    organization_id: str,
) -> dict[str, Any]:
    return organization_coverage_matrix(organization_id)


@app.get("/api/coverage/cell-detail")
async def get_coverage_cell_detail(
    asset: str = Query(min_length=1, max_length=1000),
    domain: str = Query(min_length=1, max_length=80),
    task_id: str | None = Query(default=None, max_length=120),
    organization_id: str | None = Query(default=None, max_length=120),
) -> dict[str, Any]:
    if bool(task_id) == bool(organization_id):
        raise HTTPException(
            status_code=400,
            detail="必须且只能指定 task_id 或 organization_id",
        )
    if task_id and not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    if organization_id and not get_organization(organization_id):
        raise HTTPException(status_code=404, detail="组织不存在")
    try:
        detail = coverage_cell_detail(
            task_id=task_id,
            organization_id=organization_id,
            asset=asset,
            domain_id=domain,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if detail is None:
        raise HTTPException(status_code=404, detail="覆盖单元格不存在")
    return detail


@app.get("/api/tasks/{task_id}/runtime")
async def get_task_runtime(task_id: str) -> dict[str, Any]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return {
        "intents": list_runtime_intents(task_id),
        "workers": list_runtime_workers(task_id),
        "tool_decisions": list_tool_guard_decisions(task_id),
    }


@app.post("/api/operator-questions/{question_id}/answer")
async def answer_operator_question_endpoint(
    question_id: str,
    payload: OperatorAnswerCreate,
) -> dict[str, Any]:
    question = get_operator_question(question_id)
    if not question:
        raise HTTPException(status_code=404, detail="提问不存在")
    if question["status"] != "PENDING":
        raise HTTPException(status_code=409, detail="该提问已被处理")
    task = get_task(question["task_id"])
    if not task:
        raise HTTPException(status_code=404, detail="提问关联任务不存在")
    answered = answer_operator_question(
        question_id,
        answer=payload.answer,
        answered_by=payload.answered_by.strip() or "本地操作员",
    )
    if not answered:
        raise HTTPException(status_code=409, detail="提问状态已变化")
    add_task_steering_record(
        task["id"],
        f"【回答主控 Agent 提问】{answered['question']}\n操作员回答：{answered['answer']}",
    )
    update_task(
        task["id"],
        status="QUEUED",
        phase="operator-answered",
        error="",
        finished_at=None,
    )
    add_event(
        task["id"],
        "status",
        "操作员已回答主控 Agent 提问",
        answered["answer"][:300],
        {
            "question_id": question_id,
            "answered_by": answered["answered_by"],
        },
    )
    audit(
        task["project_id"],
        payload.answered_by.strip() or "本地操作员",
        "task.operator_answer",
        "task",
        task["id"],
        {"question_id": question_id, "answer": payload.answer[:300]},
    )
    try:
        orchestrator.start(task["id"])
    except Exception as exc:
        add_event(
            task["id"],
            "error",
            "回答已记录但任务未能续跑",
            f"{exc.__class__.__name__}: {exc}；回答已保存，可重新触发续跑。",
        )
        raise HTTPException(
            status_code=500,
            detail=f"回答已保存，但任务续跑失败：{exc}",
        ) from exc
    return answered


@app.post("/api/tasks/{task_id}/steering", status_code=201)
async def add_task_steering(
    task_id: str,
    payload: TaskSteeringCreate,
) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if task["status"] not in {
        "QUEUED",
        "RUNNING",
        "AWAITING_APPROVAL",
        "AWAITING_INPUT",
    }:
        raise HTTPException(status_code=409, detail="任务已结束，不能再注入运行中提示")
    if task.get("mode") not in STEERABLE_TASK_MODES:
        raise HTTPException(
            status_code=409,
            detail="当前任务类型不使用运行中提示",
        )
    message = add_task_steering_record(
        task_id,
        payload.message,
        payload.mode,
    )
    audit(
        task["project_id"],
        "本地操作员",
        "task.steering_added",
        "task",
        task_id,
        {"message": payload.message[:300]},
    )
    return message


@app.post("/api/tasks/{task_id}/message", status_code=201)
async def send_task_message(
    task_id: str,
    payload: TaskSteeringCreate,
) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if (task.get("engine") or "") != "codex":
        raise HTTPException(
            status_code=409,
            detail="仅 Codex 主 Agent 任务支持消息续聊",
        )
    coverage = task.get("coverage") or {}
    if not coverage.get("codex_thread_id"):
        raise HTTPException(
            status_code=409,
            detail="该任务没有可续聊的 Codex 会话",
        )
    if task.get("status") == "RUNNING":
        raise HTTPException(
            status_code=409,
            detail="任务仍在运行，请稍后再发消息",
        )
    audit(
        task["project_id"],
        "本地操作员",
        "task.message_sent",
        "task",
        task_id,
        {"message": payload.message[:300]},
    )
    update_task(
        task_id,
        status="RUNNING",
        phase="resume",
        progress=50,
        error="",
        finished_at=None,
    )
    asyncio.create_task(
        orchestrator.resume_codex(task_id, payload.message)
    )
    return {"ok": True, "queued": True}


@app.get("/api/tasks/{task_id}/qa")
async def get_task_qa(task_id: str) -> list[dict[str, Any]]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return list_task_qa_messages(task_id)


@app.post("/api/tasks/{task_id}/qa", status_code=201)
async def ask_task_question(
    task_id: str,
    payload: TaskSteeringCreate,
) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    question = payload.message.strip()
    if len(question) < 2:
        raise HTTPException(status_code=400, detail="问题太短")
    add_task_qa_message(task_id, "operator", question)
    answer = await orchestrator.answer_task_question(task_id, question)
    add_task_qa_message(task_id, "assistant", answer)
    return {"answer": answer, "messages": list_task_qa_messages(task_id)}


@app.post("/api/tasks/{task_id}/continue", status_code=201)
async def continue_task(
    task_id: str,
    payload: TaskContinuationCreate,
) -> dict[str, Any]:
    previous = get_task(task_id)
    if not previous:
        raise HTTPException(status_code=404, detail="任务不存在")
    if previous["status"] not in TERMINAL_TASK_STATUSES:
        raise HTTPException(status_code=409, detail="任务仍在执行，请使用运行中纠偏")
    if previous.get("mode") not in STEERABLE_TASK_MODES:
        raise HTTPException(status_code=409, detail="当前任务类型不支持对话续挖")
    organization = get_organization(previous["organization_id"])
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")

    target = previous["target"]
    source_id = previous.get("source_id")
    if previous["mode"] == "source":
        source = get_source(source_id or "")
        if not source or not source["organization_id"] == organization["id"]:
            raise HTTPException(status_code=404, detail="当前单位下不存在该源码快照")
        if not (source["snapshot_path"] and Path(source["snapshot_path"]).is_dir()):
            raise HTTPException(status_code=409, detail="源码快照目录已被移除，无法继续深挖")
        target = f"源码：{source['name']}"
    else:
        try:
            validated = validate_targets([target], organization["scopes"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if len(validated) != 1:
            raise HTTPException(status_code=400, detail="续挖任务必须绑定一个授权目标")
        target = validated[0]

    previous_config = previous.get("task_config") or {}
    root_id = str(previous_config.get("conversation_root_id") or previous["id"])
    previous_findings = list_findings(task_id=previous["id"], limit=40)
    previous_coverage = previous.get("coverage") or {}
    task_config = {
        **previous_config,
        "budget": {
            "max_http_requests": 0,
            "max_runtime_seconds": 0,
            "max_model_calls": 0,
        },
        "relation": "continuation",
        "conversation_root_id": root_id,
        "continuation": {
            "parent_task_id": previous["id"],
            "previous_prompt": previous["prompt"][:2000],
            "previous_summary": str(previous.get("result_summary") or "")[:2400],
            "previous_findings": [
                {
                    "id": finding["id"],
                    "title": finding["title"][:180],
                    "severity": finding["severity"],
                    "status": finding["status"],
                    "endpoint": finding["endpoint"][:300],
                    "cwe": finding.get("cwe", ""),
                }
                for finding in previous_findings[:30]
            ],
            "previous_limitations": [
                str(item)[:300]
                for item in (previous_coverage.get("limitations") or [])[:12]
            ],
        },
    }
    continuation = create_task_record(
        project_id=previous["project_id"],
        organization_id=organization["id"],
        prompt=payload.message,
        target=target,
        scope_snapshot=organization["scopes"],
        mode=previous["mode"],
        engine=str(previous.get("engine") or "native"),
        source_id=source_id,
        parent_task_id=previous["id"],
        task_config=task_config,
    )
    audit(
        continuation["project_id"],
        "本地操作员",
        "task.continued",
        "task",
        continuation["id"],
        {
            "parent_task_id": previous["id"],
            "conversation_root_id": root_id,
            "message": payload.message[:300],
        },
    )
    orchestrator.start(continuation["id"])
    detail = task_detail(continuation["id"])
    if detail is None:
        raise HTTPException(status_code=500, detail="续挖任务创建后无法读取")
    return detail


@app.post("/api/tasks/{task_id}/workers/{worker_id}/steer", status_code=201)
async def steer_task_worker(
    task_id: str,
    worker_id: str,
    payload: TaskSteeringCreate,
) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if task["status"] not in {"QUEUED", "RUNNING", "AWAITING_APPROVAL"}:
        raise HTTPException(status_code=409, detail="任务已结束，不能再纠偏 Worker")
    worker = get_agent_run(worker_id)
    if not worker or worker["task_id"] != task_id:
        raise HTTPException(status_code=404, detail="Worker 不存在或不属于当前任务")
    if worker["status"] not in {"PENDING", "RUNNING"}:
        raise HTTPException(status_code=409, detail="Worker 已结束，不能再发送纠偏")
    control = add_worker_control(
        task_id,
        worker_id,
        kind="steer",
        message=payload.message,
    )
    audit(
        task["project_id"],
        "本地操作员",
        "worker.steered",
        "worker",
        worker_id,
        {"task_id": task_id, "message": payload.message[:300]},
    )
    return control


@app.post("/api/tasks/{task_id}/workers/{worker_id}/stop", status_code=201)
async def stop_task_worker(
    task_id: str,
    worker_id: str,
) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if task["status"] not in {"QUEUED", "RUNNING", "AWAITING_APPROVAL"}:
        raise HTTPException(status_code=409, detail="任务已结束，不能停止 Worker")
    worker = get_agent_run(worker_id)
    if not worker or worker["task_id"] != task_id:
        raise HTTPException(status_code=404, detail="Worker 不存在或不属于当前任务")
    if worker["status"] not in {"PENDING", "RUNNING"}:
        raise HTTPException(status_code=409, detail="Worker 已结束")
    control = add_worker_control(task_id, worker_id, kind="stop")
    orchestrator.request_worker_stop(worker_id)
    audit(
        task["project_id"],
        "本地操作员",
        "worker.stop_requested",
        "worker",
        worker_id,
        {"task_id": task_id},
    )
    return control


@app.post("/api/tasks/{task_id}/cancel")
async def cancel_task(task_id: str) -> dict[str, Any]:
    task = await orchestrator.cancel(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    detail = task_detail(task_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    return detail


@app.post("/api/tasks/{task_id}/honeypot/release")
async def release_honeypot_quarantine(
    task_id: str,
    payload: HoneypotQuarantineRelease | None = None,
) -> dict[str, Any]:
    body = payload or HoneypotQuarantineRelease()
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    result = release_task_honeypot_quarantine(
        task_id,
        released_by="本地操作员",
        note=body.note,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    cleared_memory = release_quarantined_endpoint(result["target"])
    audit(
        task["project_id"],
        "本地操作员",
        "task.honeypot_quarantine_released",
        "task",
        task_id,
        {
            "target": result["target"],
            "previous_score": result["previous_score"],
            "was_suspected": result["was_suspected"],
            "cleared_asset_risk_rows": result["cleared_asset_risk_rows"],
            "cleared_memory_quarantine": cleared_memory,
            "note": body.note,
        },
    )
    detail = task_detail(task_id)
    if detail is None:
        raise HTTPException(status_code=500, detail="任务读取失败")
    return detail


@app.post("/api/tasks/{task_id}/retest", status_code=201)
async def retest_task(task_id: str) -> dict[str, Any]:
    original = get_task(task_id)
    if not original:
        raise HTTPException(status_code=404, detail="任务不存在")
    if original["status"] not in TERMINAL_TASK_STATUSES:
        raise HTTPException(status_code=409, detail="只有已结束任务可以创建复测")
    organization = get_organization(original["organization_id"])
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    if original["mode"] == "source":
        source = get_source(original.get("source_id") or "")
        if not source or not Path(source["snapshot_path"]).is_dir():
            raise HTTPException(status_code=409, detail="源码快照已不存在，无法复测")
    retest_config = {
        **original["task_config"],
        "budget": {
            "max_http_requests": 0,
            "max_runtime_seconds": 0,
            "max_model_calls": 0,
        },
        "relation": "retest",
    }
    retest = create_task_record(
        project_id=original["project_id"],
        organization_id=organization["id"],
        prompt=original["prompt"],
        target=original["target"],
        scope_snapshot=original["scope_snapshot"],
        mode=original["mode"],
        engine=str(original.get("engine") or "native"),
        source_id=original["source_id"],
        parent_task_id=original["id"],
        task_config=retest_config,
    )
    audit(
        retest["project_id"],
        "本地操作员",
        "task.retest_created",
        "task",
        retest["id"],
        {"parent_task_id": original["id"], "target": original["target"]},
    )
    orchestrator.start(retest["id"])
    detail = task_detail(retest["id"])
    if detail is None:
        raise HTTPException(status_code=500, detail="复测任务创建后无法读取")
    return detail


@app.get("/api/tasks/{task_id}/events/stream")
async def stream_task_events(
    task_id: str,
    request: Request,
    after: int = Query(default=0, ge=0),
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
) -> StreamingResponse:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    cursor = max(after, int(last_event_id)) if last_event_id and last_event_id.isdigit() else after

    async def generate() -> AsyncIterator[str]:
        nonlocal cursor
        while True:
            events = get_events(task_id, after_id=cursor)
            for event in events:
                cursor = int(event["id"])
                payload = json.dumps({"type": "task_event", "event": event}, ensure_ascii=False)
                yield f"id: {cursor}\nevent: task-update\ndata: {payload}\n\n"
            latest = get_task(task_id)
            if latest and latest["status"] in TERMINAL_TASK_STATUSES and not events:
                yield "event: done\ndata: {\"type\":\"done\"}\n\n"
                break
            if await request.is_disconnected():
                break
            if not events:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.45)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/tasks/{task_id}/report")
async def export_task_report(
    task_id: str,
    format: str = Query(default="md", pattern="^(md|json|sarif)$"),
) -> Response:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    organization = get_organization(task["organization_id"])
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    findings = list_findings(task_id=task_id, limit=500)
    tool_executions = list_tool_executions(task_id)
    attachments = attachments_for_findings([str(item["id"]) for item in findings])
    if format == "json":
        return JSONResponse(
            render_json_report(
                task, organization, findings, tool_executions, attachments=attachments
            ),
            headers={"Content-Disposition": f'attachment; filename="{task_id}-report.json"'},
        )
    if format == "sarif":
        return JSONResponse(
            render_sarif_report(task, findings),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{task_id}.sarif"'},
        )
    report = render_markdown_report(
        task, organization, findings, tool_executions, attachments=attachments
    )
    return PlainTextResponse(
        report,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{task_id}-report.md"'},
    )


@app.get("/api/organizations/{organization_id}/findings-report")
async def export_org_findings_report(
    organization_id: str,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    query: str | None = Query(default=None),
) -> Response:
    organization = get_organization(organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="授权单位不存在")
    findings, _total = list_findings_page(
        limit=100000,
        offset=0,
        organization_id=organization_id,
        severity=severity,
        status=status,
        query=query,
        deduplicate=True,
    )
    tasks = list_tasks(limit=100000, organization_id=organization_id)
    assets = list_asset_inventory(organization_id, limit=100000).get("items", [])
    fingerprints = list_fingerprint_observations(organization_id=organization_id)
    attachments = attachments_for_findings([str(item["id"]) for item in findings])
    report = render_ledger_markdown_report(
        organization,
        findings,
        filters={"severity": severity, "status": status, "query": query},
        tasks=tasks,
        assets=assets,
        fingerprints=fingerprints,
        attachments=attachments,
    )
    return PlainTextResponse(
        report,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="organization-{organization_id}-ledger-report.md"'
            )
        },
    )


@app.get("/api/findings")
async def get_findings(
    response: Response,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    task_id: str | None = Query(default=None),
    organization_id: str | None = Query(default=None, max_length=120),
    query: str | None = Query(default=None, max_length=200),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=200, ge=1, le=500),
) -> list[dict[str, Any]]:
    findings, total = list_findings_page(
        limit=limit,
        offset=offset,
        task_id=task_id,
        organization_id=organization_id,
        severity=severity,
        status=status,
        query=query,
        deduplicate=task_id is None,
    )
    response.headers["X-Total-Count"] = str(total)
    return findings


@app.get("/api/traffic")
async def get_traffic(
    response: Response,
    task_id: str | None = Query(default=None),
    host: str | None = Query(default=None, max_length=300),
    query: str | None = Query(default=None, max_length=200),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    exchanges, total = list_traffic_page(
        task_id=task_id,
        host=host,
        query=query,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Total-Count"] = str(total)
    return exchanges


@app.get("/api/traffic/{exchange_id}")
async def get_traffic_by_id(exchange_id: str) -> dict[str, Any]:
    exchange = get_traffic_exchange(exchange_id)
    if not exchange:
        raise HTTPException(status_code=404, detail="流量记录不存在")
    return exchange


@app.get("/api/traffic/{exchange_id}/body")
async def get_traffic_body(exchange_id: str) -> dict[str, Any]:
    exchange = get_traffic_exchange(exchange_id)
    if not exchange:
        raise HTTPException(status_code=404, detail="流量记录不存在")
    try:
        return traffic_response_view(exchange)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/findings/{finding_id}/traffic")
async def get_finding_traffic(finding_id: str) -> list[dict[str, Any]]:
    if not get_finding(finding_id):
        raise HTTPException(status_code=404, detail="发现不存在")
    return list_finding_traffic(finding_id)


@app.post("/api/findings/{finding_id}/traffic")
async def add_finding_traffic(
    finding_id: str,
    payload: FindingTrafficBind,
) -> list[dict[str, Any]]:
    try:
        bindings = bind_finding_traffic(
            finding_id,
            [ref.model_dump() for ref in payload.refs],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if bindings is None:
        raise HTTPException(status_code=404, detail="发现不存在")
    return bindings


@app.get("/api/findings/{finding_id}")
async def get_finding_by_id(finding_id: str) -> dict[str, Any]:
    finding = get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="发现不存在")
    return finding


@app.get("/api/findings/{finding_id}/attachments")
async def get_finding_attachments(finding_id: str) -> list[dict[str, Any]]:
    if not get_finding(finding_id):
        raise HTTPException(status_code=404, detail="发现不存在")
    return list_finding_attachments(finding_id)


@app.post("/api/findings/{finding_id}/attachments")
async def add_finding_attachment(
    finding_id: str,
    payload: FindingAttachmentCreate,
) -> dict[str, Any]:
    try:
        content = base64.b64decode(payload.content_base64, validate=True)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="截图内容不是合法的 base64") from exc
    try:
        return create_finding_attachment(
            finding_id=finding_id,
            filename=payload.filename,
            content_type=payload.content_type,
            content=content,
            caption=payload.caption,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/attachments/{attachment_id}/content")
async def get_attachment_content(attachment_id: str) -> Response:
    attachment = get_attachment(attachment_id)
    if not attachment:
        raise HTTPException(status_code=404, detail="截图不存在")
    try:
        content = read_attachment_bytes(attachment)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type=str(attachment["content_type"]),
        headers={
            "Cache-Control": "private, max-age=3600",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'inline; filename="{attachment["filename"]}"',
        },
    )


@app.delete("/api/attachments/{attachment_id}")
async def remove_attachment(attachment_id: str) -> dict[str, Any]:
    if not delete_attachment(attachment_id):
        raise HTTPException(status_code=404, detail="截图不存在")
    return {"deleted": True}


@app.get("/api/tasks/{task_id}/exploration-graph")
async def get_exploration_graph(task_id: str) -> dict[str, Any]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return get_task_exploration_graph(task_id)


@app.put("/api/findings/{finding_id}/reproduction")
async def change_finding_reproduction(
    finding_id: str,
    payload: FindingReproduction,
) -> dict[str, Any]:
    finding = update_finding_reproduction(
        finding_id,
        payload.model_dump(),
    )
    if not finding:
        raise HTTPException(status_code=404, detail="发现不存在")
    return finding


@app.patch("/api/findings/{finding_id}")
async def change_finding_status(finding_id: str, payload: FindingUpdate) -> dict[str, Any]:
    try:
        finding = update_finding_status(finding_id, payload.status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not finding:
        raise HTTPException(status_code=404, detail="发现不存在")
    return finding


@app.get("/api/approvals")
async def get_approvals(
    organization_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return list_approvals(organization_id=organization_id)


@app.get("/api/audit-logs")
async def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    return list_audit_logs(limit)


@app.get("/api/attack-edges")
async def get_attack_edges(
    task_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    return list_semantic_edges(task_id=task_id, status=status)


@app.post("/api/attack-edges/{edge_id}/review")
async def review_edge(edge_id: str, payload: AttackEdgeReview) -> dict[str, Any]:
    edge = review_attack_edge(
        edge_id,
        decision=payload.decision,
        reviewer=payload.reviewer.strip(),
    )
    if not edge:
        raise HTTPException(status_code=404, detail="语义关系边不存在")
    return edge


@app.post("/api/attack-edges/bulk-dismiss")
async def bulk_dismiss_attack_edges(
    payload: AttackEdgeBulkDismiss,
) -> dict[str, Any]:
    """批量把已结束任务上的待复核候选链标记为不成立（不删除台账、不改 Finding）。"""
    return dismiss_historical_chain_reviews(
        reviewer=payload.reviewer.strip(),
        dry_run=payload.dry_run,
    )


@app.post("/api/approvals/{approval_id}/decision")
async def decide_approval(approval_id: str, payload: ApprovalDecision) -> dict[str, Any]:
    approval = get_approval(approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="审批记录不存在")
    if approval["status"] != "PENDING":
        raise HTTPException(status_code=409, detail="审批已经处理")
    task = get_task(approval["task_id"])
    if not task:
        raise HTTPException(status_code=404, detail="审批关联任务不存在")
    result = decide_approval_with_scope(
        approval_id,
        approved=payload.approved,
        reviewer=payload.reviewer.strip(),
        scope=payload.scope,
    )
    if not result or not result["approval"]:
        raise HTTPException(status_code=409, detail="审批状态已变化")
    decided = result["decided"]
    grant = result["grant"]
    resumed_tasks: set[str] = set()
    if payload.approved:
        for item in decided:
            task_id = item["task_id"]
            if task_id in resumed_tasks:
                continue
            resumed_tasks.add(task_id)
            update_task(
                task_id,
                status="QUEUED",
                phase="approved",
                error="",
            )
            if payload.scope == "conversation":
                title = "本会话审批已全部放行"
                detail = (
                    f"审批人：{payload.reviewer.strip()}；当前会话内后续需要审批的动作"
                    "将自动放行。授权范围与硬拒绝规则仍然生效，可随时撤销本会话授权。"
                )
            elif payload.scope == "similar":
                title = "本会话同类审批已全部通过"
                detail = (
                    f"审批人：{payload.reviewer.strip()}；当前会话内相同工具和风险类型"
                    "将自动放行，其他风险类型仍需人工审批。"
                )
            else:
                title = "人工审批已通过"
                detail = (
                    f"审批人：{payload.reviewer.strip()}；"
                    "任务将在已批准范围内恢复执行。"
                )
            add_event(
                task_id,
                "status",
                title,
                detail,
                {
                    "approval_id": approval_id,
                    "approval_ids": [item["id"] for item in decided],
                    "approval_scope": payload.scope,
                    "grant_id": grant["id"] if grant else "",
                },
            )
            orchestrator.start(task_id)
    else:
        update_task(
            task["id"],
            status="QUEUED",
            phase="approval-rejected",
            error="",
            finished_at=None,
        )
        add_event(
            task["id"],
            "status",
            "人工审批被拒绝",
            (
                f"审批人：{payload.reviewer.strip()}；当前动作不会执行，"
                "任务将跳过该动作继续后续检查。"
            ),
        )
        orchestrator.start(task["id"])
    return result["approval"]


@app.post("/api/approval-grants/{grant_id}/revoke")
async def revoke_grant(
    grant_id: str,
    payload: ApprovalGrantRevoke,
) -> dict[str, Any]:
    grant = revoke_approval_grant(
        grant_id,
        reviewer=payload.reviewer.strip(),
    )
    if not grant:
        raise HTTPException(status_code=404, detail="审批授权不存在")
    return grant


@app.get("/api/knowledge/fingerprints")
async def get_fingerprint_observations(
    task_id: str | None = Query(default=None),
    organization_id: str | None = Query(default=None),
    product: str | None = Query(default=None, max_length=160),
) -> list[dict[str, Any]]:
    return list_fingerprint_observations(
        task_id=task_id,
        organization_id=organization_id,
        product=product,
    )


@app.post("/api/knowledge/fingerprints/{observation_id}/review")
async def review_fingerprint(
    observation_id: str,
    payload: FingerprintReviewRequest,
) -> dict[str, Any]:
    observation = review_fingerprint_observation(
        observation_id,
        status=payload.status,
        reviewer=payload.reviewer.strip(),
    )
    if not observation:
        raise HTTPException(status_code=404, detail="指纹观察不存在")
    return observation


@app.get("/api/tasks/{task_id}/fingerprints")
async def get_task_fingerprints(task_id: str) -> list[dict[str, Any]]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return list_fingerprint_observations(task_id=task_id)


@app.get("/api/tasks/{task_id}/knowledge-matches")
async def get_task_knowledge_matches(task_id: str) -> list[dict[str, Any]]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return match_knowledge_for_task(task_id)


@app.get("/api/tasks/{task_id}/hypotheses")
async def get_task_hypotheses(task_id: str) -> list[dict[str, Any]]:
    if not get_task(task_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return list_task_hypotheses(task_id)


@app.post("/api/hypotheses/{hypothesis_id}/status")
async def change_hypothesis_status(
    hypothesis_id: str,
    payload: HypothesisStatusUpdate,
) -> dict[str, Any]:
    try:
        hypothesis = update_hypothesis_status(
            hypothesis_id,
            status=payload.status,
            reviewer=payload.reviewer.strip(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not hypothesis:
        raise HTTPException(status_code=404, detail="漏洞假设不存在")
    return hypothesis


@app.get("/api/tasks/{task_id}/learning")
async def get_task_learning(task_id: str) -> list[dict[str, Any]]:
    task = get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    return list_learning_records(task_id=task_id)


@app.get("/api/learning")
async def get_learning_records(
    task_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    return list_learning_records(task_id=task_id, limit=limit)


@app.get("/api/intel/connectors")
async def get_intel_connectors() -> list[dict[str, Any]]:
    return list_connectors()


@app.post("/api/intel/connectors", status_code=201)
async def add_intel_connector(
    payload: KnowledgeConnectorCreate,
) -> dict[str, Any]:
    try:
        return create_connector(
            name=payload.name,
            kind=payload.kind,
            url=payload.url,
            trust_level=payload.trust_level,
            license_note=payload.license_note,
            enabled=payload.enabled,
            auto_publish=payload.auto_publish,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/intel/connectors/{connector_id}/run")
async def execute_intel_connector(connector_id: str) -> dict[str, Any]:
    try:
        result = await run_connector(connector_id)
    except ConnectorError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    if not result:
        raise HTTPException(status_code=404, detail="Connector 不存在")
    return result


@app.delete("/api/intel/connectors/{connector_id}")
async def remove_intel_connector(connector_id: str) -> dict[str, bool]:
    if not delete_connector(connector_id):
        raise HTTPException(status_code=404, detail="Connector 不存在")
    return {"deleted": True}


@app.get("/api/knowledge/evaluations")
async def get_knowledge_evaluations(
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    return list_evaluation_runs(limit)


@app.post("/api/knowledge/evaluations/run")
async def execute_knowledge_evaluation() -> dict[str, Any]:
    return run_knowledge_evaluation()


@app.get("/api/knowledge/overview")
async def get_knowledge_overview() -> dict[str, Any]:
    return knowledge_overview()


@app.get("/api/knowledge/facets")
async def get_knowledge_facets(
    kind: str = Query(min_length=1, max_length=40),
) -> dict[str, Any]:
    return knowledge_facets(kind)


@app.get("/api/knowledge/sources")
async def get_knowledge_sources() -> list[dict[str, Any]]:
    return [
        {
            **source,
            "item_count": count_knowledge_items_for_source(source["id"]),
        }
        for source in list_knowledge_sources()
    ]


@app.get("/api/knowledge/live-sources")
async def get_knowledge_live_sources() -> dict[str, Any]:
    return list_live_sources()


@app.post("/api/knowledge/live-query")
async def run_knowledge_live_query(
    payload: KnowledgeLiveQueryRequest,
) -> dict[str, Any]:
    try:
        return await query_live_sources(
            query=payload.query,
            provider_ids=payload.provider_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/knowledge/sources/import")
async def import_knowledge_source_registry(
    payload: KnowledgeSourceImportRequest,
) -> dict[str, int]:
    return import_knowledge_sources([item.model_dump() for item in payload.items])


@app.get("/api/knowledge/items")
async def get_knowledge_items(
    response: Response,
    query: str | None = Query(default=None, max_length=200),
    kind: str | None = Query(default=None, max_length=40),
    status: str | None = Query(default=None, max_length=40),
    fp_kind: str | None = Query(default=None, max_length=60),
    fp_source: str | None = Query(default=None, max_length=120),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    items, total = list_knowledge_page(
        query=query,
        kind=kind,
        status=status,
        fp_kind=fp_kind,
        fp_source=fp_source,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Total-Count"] = str(total)
    return items


def _knowledge_kind_page(
    response: Response,
    *,
    kind: str,
    query: str | None,
    status: str | None,
    offset: int,
    limit: int,
) -> list[dict[str, Any]]:
    items, total = list_knowledge_page(
        query=query,
        kind=kind,
        status=status,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Total-Count"] = str(total)
    return items


@app.get("/api/knowledge/vulnerabilities")
async def get_knowledge_vulnerabilities(
    response: Response,
    query: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=40),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    return _knowledge_kind_page(
        response,
        kind="vulnerability",
        query=query,
        status=status,
        offset=offset,
        limit=limit,
    )


@app.get("/api/knowledge/rules")
async def get_knowledge_rules(
    response: Response,
    query: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=40),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    return _knowledge_kind_page(
        response,
        kind="rule",
        query=query,
        status=status,
        offset=offset,
        limit=limit,
    )


@app.get("/api/knowledge/validators")
async def get_knowledge_validators(
    response: Response,
    query: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=40),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    return _knowledge_kind_page(
        response,
        kind="validator",
        query=query,
        status=status,
        offset=offset,
        limit=limit,
    )


@app.get("/api/knowledge/playbooks")
async def get_knowledge_playbooks(
    response: Response,
    query: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=40),
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    return _knowledge_kind_page(
        response,
        kind="playbook",
        query=query,
        status=status,
        offset=offset,
        limit=limit,
    )


@app.post("/api/knowledge/items", status_code=201)
async def add_knowledge_item(payload: KnowledgeItemCreate) -> dict[str, Any]:
    try:
        return create_knowledge_item(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/knowledge/items/bulk-review")
async def bulk_review_knowledge(
    payload: KnowledgeBulkReviewRequest,
) -> dict[str, Any]:
    try:
        return bulk_review_knowledge_items(
            kind=payload.kind,
            source_id=payload.source_id,
            status=payload.status,
            query=payload.query,
            decision=payload.decision,
            reviewer=payload.reviewer.strip(),
            comment=payload.comment.strip(),
            max_items=payload.max_items,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/knowledge/items/{item_id}")
async def get_knowledge_item_by_id(item_id: str) -> dict[str, Any]:
    item = get_knowledge_item(item_id)
    if not item:
        raise HTTPException(status_code=404, detail="知识条目不存在")
    return item


@app.post("/api/knowledge/items/{item_id}/review")
async def review_knowledge(
    item_id: str,
    payload: KnowledgeReviewRequest,
) -> dict[str, Any]:
    try:
        item = review_knowledge_item(
            item_id,
            decision=payload.decision,
            reviewer=payload.reviewer.strip(),
            comment=payload.comment.strip(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not item:
        raise HTTPException(status_code=404, detail="知识条目不存在")
    return item


@app.post("/api/knowledge/import")
async def import_knowledge_items(payload: KnowledgeImportRequest) -> dict[str, Any]:
    return import_knowledge(
        source_name=payload.source_name.strip(),
        source_kind=payload.source_kind.strip(),
        source_url=payload.source_url.strip(),
        trust_level=payload.trust_level,
        license_note=payload.license_note.strip(),
        items=[item.model_dump() for item in payload.items],
    )


@app.post("/api/knowledge/upload")
async def upload_knowledge_file(payload: KnowledgeUploadRequest) -> dict[str, Any]:
    try:
        return import_uploaded_knowledge(
            kind=payload.kind,
            filename=payload.filename.strip(),
            content_base64=payload.content_base64,
            source_name=payload.source_name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/knowledge/packs/status")
async def get_knowledge_pack_status(
    manifest_url: str = Query(default="", max_length=1000),
) -> dict[str, Any]:
    """返回知识包安装状态与远端可下载包列表。"""
    overview = knowledge_overview()
    installed = pack_status()
    target_manifest = manifest_url.strip() or installed["manifest_url"]
    manifest: dict[str, Any] | None = None
    manifest_error = ""
    if target_manifest:
        try:
            manifest = await fetch_knowledge_pack_manifest(target_manifest)
        except (
            httpx.HTTPError,
            OSError,
            ValueError,
            KeyError,
            json.JSONDecodeError,
        ) as exc:
            manifest_error = str(exc)
    counts = fetch_one(
        "SELECT COUNT(*) AS total FROM fingerprint_matchers"
    )
    environment = await asyncio.to_thread(environment_status)
    return {
        "installed": installed["installed"],
        "default_manifest_url": installed["manifest_url"],
        "manifest_url_source": (
            "env"
            if str(os.environ.get("AIPENTEST_KNOWLEDGE_PACK_URL", "")).strip()
            else ("config" if installed["manifest_url"] else "")
        ),
        "active_manifest_url": target_manifest,
        "manifest_error": manifest_error,
        "packs": list_packs(manifest, manifest_error=manifest_error),
        "knowledge": overview,
        "fingerprint_matchers": int((counts or {}).get("total") or 0),
        "jobs": list_pack_jobs(10),
        "environment": environment,
    }


@app.put("/api/knowledge/packs/manifest")
async def update_knowledge_pack_manifest(
    payload: KnowledgePackManifestUpdate,
) -> dict[str, Any]:
    try:
        manifest = await fetch_knowledge_pack_manifest(payload.manifest_url.strip())
        save_default_manifest_url(payload.manifest_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"拉取知识包清单失败：{exc}") from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"无法读取本地知识包清单：{exc}") from exc
    except (KeyError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"知识包清单格式无效：{exc}") from exc
    return {
        "manifest_url": manifest["manifest_url"],
        "generated_at": manifest.get("generated_at", ""),
        "packs": list_packs(manifest),
    }


@app.post("/api/knowledge/packs/install", status_code=202)
async def install_knowledge_pack(
    payload: KnowledgePackInstallRequest,
) -> dict[str, Any]:
    try:
        manifest_url = payload.manifest_url.strip() or pack_status()["manifest_url"]
        manifest = await fetch_knowledge_pack_manifest(manifest_url)
        target = next(
            (pack for pack in manifest["packs"] if pack["id"] == payload.pack_id),
            None,
        )
        if target is None:
            raise ValueError(f"清单中不存在知识包：{payload.pack_id}")
        return start_pack_install(target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (httpx.HTTPError, OSError) as exc:
        raise HTTPException(status_code=502, detail=f"拉取知识包清单失败：{exc}") from exc


@app.get("/api/knowledge/packs/jobs")
async def get_knowledge_pack_jobs(
    limit: int = Query(default=20, ge=1, le=100),
) -> list[dict[str, Any]]:
    return list_pack_jobs(limit)


@app.get("/api/knowledge/packs/jobs/{job_id}")
async def get_knowledge_pack_job(job_id: str) -> dict[str, Any]:
    job = get_pack_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="知识包任务不存在")
    return job


@app.get("/api/knowledge/relations")
async def get_knowledge_relations(
    source_type: str | None = Query(default=None, max_length=40),
    source_id: str | None = Query(default=None, max_length=120),
    target_type: str | None = Query(default=None, max_length=40),
    target_id: str | None = Query(default=None, max_length=120),
) -> list[dict[str, Any]]:
    return list_knowledge_relations(
        source_type=source_type,
        source_id=source_id,
        target_type=target_type,
        target_id=target_id,
    )


@app.post("/api/knowledge/relations", status_code=201)
async def add_knowledge_relation(
    payload: KnowledgeRelationCreate,
) -> dict[str, Any]:
    return create_knowledge_relation(
        source_type=payload.source_type,
        source_id=payload.source_id,
        relation=payload.relation,
        target_type=payload.target_type,
        target_id=payload.target_id,
        evidence=payload.evidence,
    )


@app.get("/api/model-profiles")
async def get_model_profiles() -> list[dict[str, Any]]:
    return list_model_profiles()


@app.post("/api/model-profiles", status_code=201)
async def add_model_profile(payload: ModelProfileCreate) -> dict[str, Any]:
    try:
        return create_model_profile(
            name=payload.name,
            model_base_url=payload.model_base_url,
            model_name=payload.model_name,
            model_api_key=payload.model_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/model-profiles/{profile_id}")
async def edit_model_profile(
    profile_id: str,
    payload: ModelProfileUpdate,
) -> dict[str, Any]:
    try:
        profile = update_model_profile(
            profile_id,
            name=payload.name,
            model_base_url=payload.model_base_url,
            model_name=payload.model_name,
            model_api_key=payload.model_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not profile:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    return profile


@app.post("/api/model-profiles/{profile_id}/activate")
async def activate_profile(profile_id: str) -> dict[str, Any]:
    profile = activate_model_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    return profile


@app.post("/api/model-profiles/{profile_id}/test")
async def test_model_profile(profile_id: str) -> dict[str, Any]:
    profile = get_model_profile(profile_id, include_secret=True)
    if not profile:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    model_config = ModelConfig(
        base_url=profile["model_base_url"],
        model=profile["model_name"],
        api_key=profile["model_api_key"],
    )
    provider = OpenAICompatibleProvider(model_config)
    try:
        latency_ms = await provider.measure_latency_ms()
    except ModelCallError as exc:
        mark_model_profile_test(profile_id, status="error", error=str(exc))
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    updated = mark_model_profile_test(
        profile_id, status="ok", latency_ms=latency_ms
    )
    return {"ok": True, "latency_ms": latency_ms, "profile": updated}


@app.post("/api/model-profiles/probe-all")
async def probe_all_model_profiles() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for profile in list_model_profiles():
        profile_id = str(profile["id"])
        secret = get_model_profile(profile_id, include_secret=True)
        if not secret:
            continue
        config = ModelConfig(
            base_url=secret["model_base_url"],
            model=secret["model_name"],
            api_key=secret["model_api_key"],
        )
        try:
            latency_ms = await OpenAICompatibleProvider(config).measure_latency_ms()
        except ModelCallError as exc:
            mark_model_profile_test(profile_id, status="error", error=str(exc))
            results.append(
                {
                    "id": profile_id,
                    "name": profile["name"],
                    "status": "error",
                    "error": str(exc)[:300],
                }
            )
            continue
        mark_model_profile_test(profile_id, status="ok", latency_ms=latency_ms)
        results.append(
            {
                "id": profile_id,
                "name": profile["name"],
                "status": "ok",
                "latency_ms": latency_ms,
            }
        )
    ordered = [
        {
            "id": item["id"],
            "name": item["name"],
            "health_score": item.get("health_score", 0),
            "last_latency_ms": item.get("last_latency_ms", 0),
            "last_test_status": item.get("last_test_status", "untested"),
            "is_active": item.get("is_active", False),
        }
        for item in list_model_profiles(include_secret=False)
    ]
    ordered.sort(
        key=lambda item: (
            -float(item["health_score"] or 0.0),
            int(item["last_latency_ms"] or 0) or 10**9,
        )
    )
    return {"results": results, "order": ordered}


@app.delete("/api/model-profiles/{profile_id}")
async def remove_model_profile(profile_id: str) -> dict[str, bool]:
    if not delete_model_profile(profile_id):
        raise HTTPException(status_code=404, detail="模型配置不存在")
    return {"deleted": True}


@app.get("/api/settings")
async def read_settings() -> dict[str, Any]:
    return get_settings()


@app.put("/api/settings")
async def write_settings(payload: ModelSettingsUpdate) -> dict[str, Any]:
    try:
        return update_settings(
            payload.model_base_url,
            payload.model_name,
            payload.model_api_key,
            payload.max_http_requests,
            payload.max_runtime_seconds,
            payload.max_model_calls,
            payload.worker_count,
            payload.auto_approve_session,
            payload.codex_timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/settings/test-model")
async def test_model() -> dict[str, Any]:
    model_config = model_config_from_settings(get_settings(include_secret=True))
    if not model_config:
        raise HTTPException(status_code=409, detail="请先保存完整的模型地址、模型名与 API Key")
    try:
        await OpenAICompatibleProvider(model_config).check_connection()
    except ModelCallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"ok": True, "model": model_config.model}


@app.post("/api/chat")
async def chat(payload: ChatRequest) -> dict[str, Any]:
    model_config = model_config_from_settings(get_settings(include_secret=True))
    if not model_config:
        raise HTTPException(
            status_code=409,
            detail="请先在设置中配置模型地址、模型名与 API Key",
        )
    provider = OpenAICompatibleProvider(model_config)
    messages = [{"role": item.role, "content": item.content} for item in payload.messages]
    try:
        reply = await provider.chat(messages)
    except ModelCallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "reply": reply,
        "model": (provider.last_used_config or model_config).model,
    }


@app.get("/api/tools")
async def get_tools() -> list[dict[str, Any]]:
    return tool_inventory()


@app.get("/api/agent-capabilities")
async def get_agent_capabilities(
    kind: str | None = Query(default=None, pattern="^(skill|prompt)$"),
    query: str | None = Query(default=None, max_length=200),
    enabled: bool | None = Query(default=None),
) -> dict[str, Any]:
    return list_agent_capabilities(kind=kind, query=query, enabled=enabled)


@app.post("/api/agent-capabilities/import")
async def import_agent_capability_endpoint(
    payload: AgentCapabilityImportRequest,
) -> dict[str, Any]:
    try:
        return import_agent_capabilities(
            kind=payload.kind,
            content=payload.content,
            filename=payload.filename,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            risk_level=payload.risk_level,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/agent-capabilities/{capability_id}/enabled")
async def toggle_agent_capability(
    capability_id: str,
    payload: AgentCapabilityToggleRequest,
) -> dict[str, Any]:
    capability = set_agent_capability_enabled(
        capability_id,
        enabled=payload.enabled,
    )
    if not capability:
        raise HTTPException(status_code=404, detail="技能或提示词不存在")
    return capability


@app.get("/api/system/database")
async def get_database_status() -> dict[str, Any]:
    return {
        "schema_version": schema_version(config.db_path),
        "latest_schema_version": LATEST_SCHEMA_VERSION,
    }


@app.get("/api/system/repo-update")
async def get_repository_update_status() -> dict[str, Any]:
    return cached_repo_update()


@app.post("/api/system/repo-update/check")
async def check_repository_update() -> dict[str, Any]:
    try:
        return await check_repo_update()
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


def _scrub_diagnostic_text(raw: str) -> str:
    import re

    text = str(raw or "").strip()
    if not text:
        return ""
    text = re.sub(r"https?://[^\s'\"<>]+", "<redacted-url>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "<redacted-ip>", text)
    text = re.sub(r"(?:/Users/|/home/|C:\\\\Users\\\\)[^\s'\"<>:,;)]+", "<redacted-path>", text)
    text = re.sub(r"(?i)\b(bearer|token|api[_-]?key|secret|password)\s*[:=]\s*[^\s,;]+", r"\1=<redacted>", text)
    return text[:240]


@app.get("/api/system/diagnostics")
async def get_system_diagnostics() -> dict[str, Any]:
    """生成本地脱敏诊断报告（纯只读、零外联，不含任何目标、密钥或本地路径）。"""
    import platform as py_platform
    import shutil as py_shutil
    from .agent.browser_probe import browser_probe_available
    from .agent.codex_cli import resolve_codex_binary
    from .db import fetch_all as db_fetch_all

    status_rows = db_fetch_all(
        "SELECT status, COUNT(*) AS count FROM tasks GROUP BY status"
    )
    task_counts = {str(r["status"]): int(r["count"] or 0) for r in status_rows}
    failed_rows = db_fetch_all(
        "SELECT engine, error FROM tasks WHERE status = 'FAILED' AND error != '' "
        "ORDER BY created_at DESC LIMIT 5"
    )
    recent_errors = [
        {
            "engine": str(r.get("engine") or "native"),
            "error": _scrub_diagnostic_text(str(r.get("error") or "")),
        }
        for r in failed_rows
    ]
    runtime = {
        "docker": bool(py_shutil.which("docker")),
        "playwright": bool(browser_probe_available()),
        "codex_cli": bool(resolve_codex_binary()),
        "semgrep": bool(tool_available("semgrep")),
        "nuclei": bool(tool_available("nuclei")),
        "nmap": bool(tool_available("nmap")),
    }
    schema_cur = schema_version(config.db_path)
    os_info = f"{py_platform.system()} {py_platform.release()} ({py_platform.machine()})"
    py_ver = py_platform.python_version()
    lines = [
        "### Environment Diagnostics (Redacted / Zero-Telemetry)",
        f"- **Platform Version**: `0.1.0`",
        f"- **OS**: `{os_info}`",
        f"- **Python**: `{py_ver}`",
        f"- **DB Schema**: `v{schema_cur} / v{LATEST_SCHEMA_VERSION}`",
        "- **Runtime Capabilities**: "
        + ", ".join(f"`{k}={'ok' if v else 'missing'}`" for k, v in runtime.items()),
        "- **Task Counts**: "
        + (", ".join(f"`{k}={v}`" for k, v in sorted(task_counts.items())) or "`none`"),
    ]
    if recent_errors:
        lines.append("- **Recent Scrubbed Errors**:")
        for item in recent_errors:
            lines.append(f"  - `[{item['engine']}]` {item['error']}")
    markdown = "\n".join(lines)
    return {
        "platform_version": "0.1.0",
        "os": os_info,
        "python_version": py_ver,
        "schema_version": schema_cur,
        "latest_schema_version": LATEST_SCHEMA_VERSION,
        "runtime": runtime,
        "task_counts": task_counts,
        "recent_errors": recent_errors,
        "markdown": markdown,
    }


@app.get("/api/system/backups")
async def get_backups() -> list[dict[str, Any]]:
    return list_backups()


@app.post("/api/system/backups", status_code=201)
async def create_system_backup() -> dict[str, Any]:
    return create_backup("manual")


@app.post("/api/system/backups/{filename}/restore")
async def restore_system_backup(filename: str) -> dict[str, Any]:
    try:
        return restore_backup(filename)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


LAB_BASE_HTML = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Northstar Lab Portal 1.0</title></head>
<body>
  <main>
    <p>Northstar 本地授权靶场</p>
    <a href="/lab/demo/robots.txt">robots</a>
    <a href="/lab/demo/openapi.json">api</a>
  </main>
</body>
</html>"""


@app.get("/lab/demo", response_class=HTMLResponse)
async def lab_demo_base() -> HTMLResponse:
    return HTMLResponse(
        LAB_BASE_HTML,
        headers={
            "Server": "LabOrigin/1.0",
            "Set-Cookie": "lab_session=demo-only; Path=/",
        },
    )


@app.get("/lab/demo/robots.txt", response_class=PlainTextResponse)
async def lab_demo_robots() -> str:
    return "User-agent: *\nDisallow: /lab/demo/debug\n"


@app.get("/lab/demo/.env", response_class=PlainTextResponse)
async def lab_demo_env() -> str:
    return (
        "APP_NAME=Northstar Lab\n"
        "DATABASE_URL=postgresql://lab:demo@127.0.0.1/lab\n"
        "JWT_SECRET=lab_demo_not_a_real_secret\n"
        "DEBUG=true\n"
    )


@app.get("/lab/demo/.git/config", response_class=PlainTextResponse)
async def lab_demo_git_config() -> str:
    return (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tbare = false\n"
        '[remote "origin"]\n'
        "\turl = https://example.invalid/northstar.git\n"
    )


@app.get("/lab/demo/debug")
async def lab_demo_debug() -> JSONResponse:
    return JSONResponse(
        {
            "debug": True,
            "environment": "lab",
            "version": "1.0.0",
            "runtime": "python",
            "routes": ["/dashboard", "/admin"],
        }
    )


@app.get("/lab/demo/openapi.json")
async def lab_demo_openapi() -> JSONResponse:
    return JSONResponse(
        {
            "openapi": "3.0.3",
            "info": {"title": "Northstar Lab API", "version": "1.0.0"},
            "paths": {
                "/dashboard": {"get": {"summary": "Dashboard"}},
                "/admin": {"get": {"summary": "Admin"}},
            },
        }
    )


if config.frontend_dist.exists():
    assets_dir = config.frontend_dist / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/favicon.svg", include_in_schema=False)
    async def serve_favicon() -> FileResponse:
        return FileResponse(
            config.frontend_dist / "favicon.svg",
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API 路由不存在")
        response = FileResponse(
            config.frontend_dist / "index.html",
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            },
        )
        response.set_cookie(
            TOKEN_COOKIE, get_api_token(), httponly=True, samesite="strict", path="/"
        )
        return response
else:

    @app.get("/")
    async def frontend_not_built() -> dict[str, Any]:
        return {
            "message": "前端尚未构建，请运行 ./scripts/setup.sh；开发模式可使用 npm run dev。",
            "api_docs": "/docs",
        }
