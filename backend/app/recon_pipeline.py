from __future__ import annotations

import hashlib
import logging
from typing import Any

import httpx

from .agent.scanner import run_recon
from .api_recon import run_static_api_recon
from .domain_recon import discover_domain_surface
from .fingerprint_engine import sync_task_fingerprints
from .hypothesis_engine import build_task_hypotheses
from .learning_engine import build_task_learning
from .path_recon import discover_paths
from .session_auth import login_auth_profile
from .source_store import get_auth_profile_secret
from .store import (
    add_event,
    add_exploration_edge,
    build_task_graph,
    update_task,
    upsert_exploration_node,
)


logger = logging.getLogger(__name__)


def merge_api_recon_surfaces(
    anonymous: dict[str, Any], authenticated: dict[str, Any]
) -> dict[str, Any]:
    anonymous_paths = set(anonymous.get("endpoints") or [])
    authenticated_paths = set(authenticated.get("endpoints") or [])
    new_paths = sorted(authenticated_paths - anonymous_paths)
    operations = list(anonymous.get("operations") or [])
    seen = {
        (str(item.get("method") or "GET").upper(), str(item.get("path") or ""))
        for item in operations
    }
    for operation in authenticated.get("operations") or []:
        identity = (
            str(operation.get("method") or "GET").upper(),
            str(operation.get("path") or ""),
        )
        if identity not in seen:
            seen.add(identity)
            operations.append(operation)
    merged = {
        key: value
        for source in (anonymous, authenticated)
        for key, value in source.items()
        if key not in {"endpoints", "operations", "auth_surface"}
    }
    for key in (
        "requests_made",
        "scripts_fetched",
        "scripts_skipped",
        "js_finding_count",
    ):
        merged[key] = int(anonymous.get(key) or 0) + int(
            authenticated.get(key) or 0
        )
    for key in ("probe_paths", "js_findings"):
        merged[key] = list(
            dict.fromkeys(
                [
                    *(anonymous.get(key) or []),
                    *(authenticated.get(key) or []),
                ]
            )
        )
    merged["limitations"] = list(
        dict.fromkeys(
            [
                *(anonymous.get("limitations") or []),
                *(authenticated.get("limitations") or []),
            ]
        )
    )
    merged["routes"] = sorted(
        set(anonymous.get("routes") or []) | set(authenticated.get("routes") or [])
    )
    merged["openapi_documents"] = list(
        {
            str(item.get("url") or ""): item
            for item in [
                *(anonymous.get("openapi_documents") or []),
                *(authenticated.get("openapi_documents") or []),
            ]
        }.values()
    )
    return {
        **merged,
        "endpoints": sorted(anonymous_paths | authenticated_paths),
        "operations": operations,
        "operation_count": len(operations),
        "write_operation_count": sum(
            operation.get("method") not in {"GET", "HEAD", "OPTIONS"}
            for operation in operations
        ),
        "auth_surface": {
            "enabled": True,
            "endpoint_count": len(authenticated_paths),
            "new_endpoint_count": len(new_paths),
            "new_endpoints": new_paths[:100],
        },
    }


def pipeline_model_endpoints(pipeline: dict[str, Any]) -> list[dict[str, Any]]:
    endpoints = [
        {
            "method": str(operation.get("method") or "GET").upper(),
            "path": str(operation.get("path") or ""),
            "body_fields": list(operation.get("body_fields") or []),
        }
        for operation in pipeline.get("operations") or []
        if str(operation.get("path") or "").strip()
    ]
    paths = [
        *(pipeline.get("endpoints") or []),
        *(pipeline.get("paths") or []),
        *(pipeline.get("discovered_paths") or []),
    ]
    hosts = [
        str(item.get("host") or "")
        for item in (pipeline.get("domain") or {}).get("observations") or []
        if isinstance(item, dict) and item.get("in_scope")
    ]
    seen = {(item["method"], item["path"]) for item in endpoints}
    for path in [*paths, *(f"https://{host}/" for host in hosts if host)]:
        path = str(path).strip()
        if path and ("GET", path) not in seen:
            endpoints.append({"method": "GET", "path": path, "body_fields": []})
            seen.add(("GET", path))
    return endpoints


async def _auth_context(
    task: dict[str, Any],
    target: str,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    profile_ids = (task.get("task_config") or {}).get("auth_profile_ids") or []
    profiles: list[dict[str, Any]] = []
    headers_by_profile: dict[str, dict[str, str]] = {}
    for profile_id in profile_ids:
        profile = get_auth_profile_secret(str(profile_id))
        if not profile or profile["organization_id"] != task["organization_id"]:
            continue
        headers = profile.get("secret_headers") or {}
        info = {
            "id": profile["id"],
            "name": profile["name"],
            "role": profile["role"],
            "header_names": sorted(headers),
        }
        try:
            session = await login_auth_profile(
                target=target,
                scopes=task["scope_snapshot"],
                profile=profile,
            )
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            info["logged_in"] = False
            info["login_error"] = str(exc)[:200]
            headers_by_profile[profile["id"]] = headers
        else:
            headers_by_profile[profile["id"]] = session["headers"]
            info["logged_in"] = bool(session["logged_in"])
            info["cookie_count"] = int(session["cookie_count"])
            info["has_token"] = bool(
                session["headers"].get("authorization")
                or session["headers"].get("cookie")
            )
        profiles.append(info)
    return profiles, headers_by_profile


def sync_agent_surface_graph(
    task: dict[str, Any],
    endpoints: list[str],
) -> None:
    """Project Agent Loop/Codex discoveries into the same persistent graph."""
    task_id = task["id"]
    goal_id = f"goal:{task_id}"
    upsert_exploration_node(
        task_id,
        node_id=goal_id,
        kind="goal",
        title=str(task.get("prompt") or task.get("target") or "task")[:500],
        payload={
            "task_id": task_id,
            "target": task.get("target") or "",
            "scope_snapshot": task.get("scope_snapshot") or [],
        },
        status="open",
    )
    for endpoint in dict.fromkeys(str(item) for item in endpoints if item):
        fact_id = (
            "fact:"
            + hashlib.sha256(f"{task_id}|{endpoint}".encode()).hexdigest()[:20]
        )
        upsert_exploration_node(
            task_id,
            node_id=fact_id,
            kind="fact",
            title=endpoint[:500],
            payload={"endpoint": endpoint, "source": "agent_surface"},
            status="confirmed",
        )
        add_exploration_edge(
            task_id,
            source_id=goal_id,
            target_id=fact_id,
            relation="observed",
            evidence={"endpoint": endpoint},
        )


async def run_recon_pipeline(
    task: dict[str, Any],
    target: str,
    *,
    max_requests: int = 24,
) -> dict[str, Any]:
    """Shared recon chain for Agent Loop and Codex main-agent runs."""
    task_id = task["id"]
    scopes = list(task["scope_snapshot"])
    auth_profiles, headers_by_profile = await _auth_context(task, target)
    primary_headers = next(iter(headers_by_profile.values()), None)
    limitations: list[str] = []
    coverage: dict[str, Any] = {
        "mode": "recon_pipeline",
        "auth_sessions": auth_profiles,
    }

    base = await run_recon(target, scopes)
    auth_base_surface: dict[str, Any] = {}
    if primary_headers:
        try:
            auth_base = await run_recon(target, scopes, headers=primary_headers)
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            limitations.append(f"认证态首页侦察失败：{exc}")
            auth_base_surface = {"enabled": True, "error": str(exc)[:300]}
        else:
            new_base_paths = [
                path
                for path in auth_base.discovered_paths
                if path not in base.discovered_paths
            ]
            base.discovered_paths = list(
                dict.fromkeys([*base.discovered_paths, *auth_base.discovered_paths])
            )
            auth_base_surface = {
                "enabled": True,
                "status": auth_base.base.status,
                "title": auth_base.title,
                "technologies": auth_base.technologies,
                "new_paths": new_base_paths[:100],
                "new_path_count": len(new_base_paths),
            }
    api_result: dict[str, Any] = {"status": "disabled", "endpoints": [], "operations": []}
    try:
        api_result = await run_static_api_recon(
            target,
            scopes,
            max_requests=min(8, max(1, max_requests)),
        )
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        limitations.append(f"API Recon 失败：{exc}")
        api_result = {"status": "failed", "error": str(exc), "endpoints": [], "operations": []}
    coverage["api_recon"] = {
        "enabled": True,
        **{key: value for key, value in api_result.items() if key != "js_findings"},
    }

    if primary_headers:
        try:
            auth_api = await run_static_api_recon(
                target,
                scopes,
                max_requests=6,
                headers=primary_headers,
            )
            api_result = merge_api_recon_surfaces(api_result, auth_api)
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
            limitations.append(f"认证态 API Recon 失败：{exc}")
            api_result["auth_surface"] = {"enabled": True, "error": str(exc)}

    domain_result: dict[str, Any] = {"status": "disabled", "observations": []}
    if any(scope.strip().startswith(("*.", "http://", "https://")) or "." in scope for scope in scopes):
        try:
            domain_result = await discover_domain_surface(
                target=target,
                scopes=scopes,
                max_hosts=20,
            )
        except (httpx.HTTPError, ValueError) as exc:
            limitations.append(f"域名侦察失败：{exc}")
            domain_result = {"status": "failed", "error": str(exc), "observations": []}
    coverage["domain_recon"] = {"enabled": True, **domain_result}

    discovered_paths: list[str] = []
    try:
        path_result = await discover_paths(
            target=target,
            scopes=scopes,
            max_requests=min(16, max(2, max_requests - 8)),
            known_paths={"/", "/robots.txt", *base.discovered_paths},
            seed_paths=list(api_result.get("endpoints") or []),
            headers=primary_headers,
        )
        discovered_paths = list(path_result.get("discovered_paths") or [])
        coverage["path_recon"] = {"enabled": True, **path_result}
    except (httpx.HTTPError, RuntimeError, ValueError) as exc:
        limitations.append(f"主动路径发现失败：{exc}")
        coverage["path_recon"] = {"enabled": True, "status": "failed", "error": str(exc)}
    coverage["limitations"] = limitations

    add_event(
        task_id,
        "tool",
        "统一侦察完成",
        (
            f"HTTP {base.base.status} · 标题 {base.title or '无'} · "
            f"{len(api_result.get('endpoints') or [])} 个 API 路径 · "
            f"{len(discovered_paths)} 个主动路径 · "
            f"{len(domain_result.get('observations') or [])} 个域名主机"
        ),
        {
            "tool": "http-recon",
            "status": base.base.status,
            "title": base.title,
            "technologies": base.technologies,
            "fingerprint": base.fingerprint,
            "headers": dict(base.base.headers),
            "body_excerpt": base.base.text[:131072],
            "favicon": base.summary.get("favicon") or {},
            "discovered_paths": list(
                dict.fromkeys([*base.discovered_paths, *discovered_paths])
            ),
            "domain_surface": domain_result.get("observations") or [],
            "auth_surface": {
                "base": auth_base_surface,
                "api": api_result.get("auth_surface") or {},
            },
        },
    )
    update_task(task_id, coverage=coverage)
    sync_task_fingerprints(task_id)
    build_task_graph(task_id)
    try:
        build_task_learning(task_id)
    except Exception:
        logger.exception("任务 %s 的假设或学习记录生成失败", task_id)
        limitations.append("假设或学习记录生成失败，详见服务日志")
    sync_agent_surface_graph(task, list(api_result.get("endpoints") or []))

    return {
        "base": base,
        "api": api_result,
        "domain": domain_result,
        "paths": discovered_paths,
        "discovered_paths": list(base.discovered_paths),
        "auth_profiles": auth_profiles,
        "headers_by_profile": headers_by_profile,
        "coverage": coverage,
        "operations": list(api_result.get("operations") or []),
        "endpoints": list(api_result.get("endpoints") or []),
    }
