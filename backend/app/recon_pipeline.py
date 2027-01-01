from __future__ import annotations

import hashlib
import logging
from typing import Any

import httpx

from .agent.browser_probe import browser_probe_available, run_browser_recon
from .agent.scanner import FetchedPage, record_page_traffic, run_recon
from .target_contract import build_target_contract
from .upload_forms import extract_upload_forms, merge_upload_forms
from .api_recon import run_static_api_recon
from .domain_recon import discover_domain_surface
from .fingerprint_engine import sync_task_fingerprints_state
from .honeypot import assess_recon_surface, quarantine_policy
from .netguard import quarantine_endpoint
from .hypothesis_engine import build_task_hypotheses
from .learning_engine import build_task_learning
from .path_recon import MAX_PATH_PROBES, discover_paths
from .session_auth import login_auth_profile
from .source_store import get_auth_profile_secret
from .store import (
    add_event,
    add_exploration_edge,
    build_task_graph,
    update_task,
    update_asset_risk,
    upsert_exploration_node,
)
from .waf import detect_waf, waf_label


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
    merged["upload_forms"] = merge_upload_forms(
        anonymous.get("upload_forms"),
        authenticated.get("upload_forms"),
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


def assess_recon_protection(
    base: Any,
    pages: list[Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    waf = detect_waf(
        int(getattr(base, "status", 0) or 0),
        getattr(base, "headers", {}) or {},
        getattr(base, "body", None) or getattr(base, "text", ""),
    )
    honeypot = assess_recon_surface(base=base, pages=pages)
    waf_info = waf.to_dict()
    waf_info["detected"] = bool(
        waf_info.get("present") or waf_info.get("blocked")
    )
    return waf_info, honeypot.to_dict()


async def run_recon_pipeline(
    task: dict[str, Any],
    target: str,
    *,
    max_requests: int = 0,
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
    recon_traffic = {"tool_id": "recon", "recorded": 0}

    def record_recon_page(page: FetchedPage) -> None:
        record_page_traffic(task, tool_id="recon", page=page)
        recon_traffic["recorded"] += 1

    base = await run_recon(target, scopes, on_page=record_recon_page)
    base_waf = detect_waf(
        int(getattr(base.base, "status", 0) or 0),
        getattr(base.base, "headers", {}) or {},
        getattr(base.base, "text", "") or getattr(base.base, "body", b""),
    )
    if base_waf.present or base_waf.blocked:
        coverage["waf"] = {
            **base_waf.to_dict(),
            "detected": True,
            "detected_at": "base_recon",
            "probe_tool": "waf_probe",
        }
    auth_base_surface: dict[str, Any] = {}
    if primary_headers:
        try:
            auth_base = await run_recon(
                target,
                scopes,
                headers=primary_headers,
                on_page=record_recon_page,
            )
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
            max_requests=max_requests if max_requests > 0 else 40,
            on_page=record_recon_page,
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
                max_requests=min(30, max_requests) if max_requests > 0 else 24,
                headers=primary_headers,
                on_page=record_recon_page,
            )
            api_result = merge_api_recon_surfaces(api_result, auth_api)
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
            limitations.append(f"认证态 API Recon 失败：{exc}")
            api_result["auth_surface"] = {"enabled": True, "error": str(exc)}

    browser_result: dict[str, Any] = {
        "enabled": False,
        "status": "unavailable",
        "pages_visited": 0,
        "endpoints": [],
        "routes": [],
        "console_errors": [],
        "blocked_requests": 0,
    }
    if browser_probe_available():
        try:
            raw_browser = await run_browser_recon(
                target,
                scopes,
                headers=primary_headers or None,
                max_pages=3,
            )
            browser_result = {
                "enabled": True,
                **{k: v for k, v in raw_browser.items() if k != "findings"},
                "finding_count": len(raw_browser.get("findings") or []),
            }
            merged_endpoints = list(
                dict.fromkeys(
                    [
                        *(api_result.get("endpoints") or []),
                        *(raw_browser.get("endpoints") or []),
                        *(raw_browser.get("routes") or []),
                    ]
                )
            )
            api_result["endpoints"] = merged_endpoints
        except Exception as exc:
            limitations.append(f"Playwright 浏览器侦察失败：{exc}")
            browser_result = {"enabled": True, "status": "failed", "error": str(exc)}
    coverage["browser_recon"] = browser_result

    domain_result: dict[str, Any] = {"status": "disabled", "observations": []}
    if any(scope.strip().startswith(("*.", "http://", "https://")) or "." in scope for scope in scopes):
        try:
            domain_result = await discover_domain_surface(
                target=target,
                scopes=scopes,
                max_hosts=100,
            )
        except (httpx.HTTPError, ValueError) as exc:
            limitations.append(f"域名侦察失败：{exc}")
            domain_result = {"status": "failed", "error": str(exc), "observations": []}
    coverage["domain_recon"] = {"enabled": True, **domain_result}

    discovered_paths: list[str] = []
    recon_pages: list[Any] = []
    try:
        path_result = await discover_paths(
            target=target,
            scopes=scopes,
            max_requests=(
                min(MAX_PATH_PROBES + 1, max(2, max_requests - 8))
                if max_requests > 0
                else MAX_PATH_PROBES + 1
            ),
            known_paths={"/", "/robots.txt", *base.discovered_paths},
            seed_paths=list(api_result.get("endpoints") or []),
            headers=primary_headers,
            on_page=record_recon_page,
        )
        discovered_paths = list(path_result.get("discovered_paths") or [])
        recon_pages = list(path_result.get("pages") or [])
        coverage["path_recon"] = {
            "enabled": True,
            **{
                key: value
                for key, value in path_result.items()
                if key != "pages"
            },
        }
    except (httpx.HTTPError, RuntimeError, ValueError) as exc:
        limitations.append(f"主动路径发现失败：{exc}")
        coverage["path_recon"] = {"enabled": True, "status": "failed", "error": str(exc)}
    upload_forms = merge_upload_forms(api_result.get("upload_forms"))
    for page in [base.base, *recon_pages]:
        page_text = getattr(page, "text", None)
        if not isinstance(page_text, str):
            raw_body = getattr(page, "body", b"")
            page_text = (
                raw_body.decode("utf-8", errors="replace")
                if isinstance(raw_body, bytes)
                else str(raw_body or "")
            )
        if not page_text:
            continue
        upload_forms.extend(
            extract_upload_forms(
                page_text,
                page_url=str(getattr(page, "url", "") or target),
            )
        )
    upload_forms = merge_upload_forms(upload_forms)
    coverage["upload_forms"] = upload_forms[:80]
    coverage["target_contract"] = build_target_contract(
        target=target,
        api_operations=list(api_result.get("operations") or []),
        discovered_paths=[*discovered_paths, *(api_result.get("endpoints") or [])],
        browser_endpoints=list(browser_result.get("endpoints") or []),
        auth_profiles=auth_profiles,
        upload_forms=upload_forms,
    )
    waf_info, honeypot_info = assess_recon_protection(
        base.base,
        recon_pages,
    )
    if waf_info.get("present") or waf_info.get("blocked"):
        coverage["waf"] = {
            **coverage.get("waf", {}),
            **waf_info,
            "probe_tool": "waf_probe",
        }
    if honeypot_info["score"] > 0:
        coverage["honeypot"] = honeypot_info
    if honeypot_info["suspected"]:
        coverage["honeypot"] = {
            **honeypot_info,
            "quarantined_assets": [target],
            "policy": quarantine_policy(
                {"coverage": {"honeypot": honeypot_info}}
            ),
        }
        updated = update_asset_risk(
            str(task.get("organization_id") or ""),
            target,
            {"type": "honeypot", **coverage["honeypot"]},
        )
        if updated > 0:
            quarantine_endpoint(target)
        limitations.append(
            f"目标疑似蜜罐（评分 {honeypot_info['score']}/100："
            f"{'、'.join(honeypot_info['signals'][:4])}）；已进入隔离模式，"
            "自动利用与状态变更探针将被拒绝，请人工复核目标真实性。"
        )
        add_event(
            task_id,
            "tool",
            "疑似蜜罐：已隔离",
            (
                f"评分 {honeypot_info['score']}/100；"
                f"信号：{'、'.join(honeypot_info['signals'][:6])}"
            ),
            {"tool": "honeypot", **coverage["honeypot"]},
        )
    coverage["limitations"] = limitations

    observed_hosts = [
        item
        for item in domain_result.get("observations") or []
        if isinstance(item, dict) and item.get("in_scope")
    ]
    authenticated_base_status = int(auth_base_surface.get("status") or 0)
    has_continuing_surface = bool(
        base.discovered_paths
        or discovered_paths
        or api_result.get("endpoints")
        or observed_hosts
        or 200 <= authenticated_base_status < 400
    )
    blocked_by_403 = base.base.status == 403 and not has_continuing_surface
    if blocked_by_403:
        limitations.append(
            "目标首页返回 HTTP 403，且未发现可继续的授权入口；"
            f"检测到 {waf_label(str(waf_info.get('vendor') or 'unknown'))} 防护"
            f"（置信度 {float(waf_info.get('confidence') or 0):.0%}）；"
            "已保留侦察结果，可用 waf_probe 做有界变异重试。"
        )
        coverage["limitations"] = limitations

    event_title = "统一侦察受阻" if blocked_by_403 else "统一侦察完成"
    add_event(
        task_id,
        "tool",
        event_title,
        (
            f"HTTP {base.base.status} · 标题 {base.title or '无'} · "
            f"{len(api_result.get('endpoints') or [])} 个 API 路径 · "
            f"{len(discovered_paths)} 个主动路径 · "
            f"{len(domain_result.get('observations') or [])} 个域名主机"
            + (
                f"；未发现可继续的授权入口，疑似 "
                f"{waf_label(str(waf_info.get('vendor') or 'unknown'))} 防护"
                if blocked_by_403
                else ""
            )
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
            "recon_traffic": dict(recon_traffic),
        },
    )
    fingerprint_sync = sync_task_fingerprints_state(task_id)
    matcher_state = fingerprint_sync.get("matcher") or {}
    coverage["fingerprint_sync"] = {
        "status": fingerprint_sync.get("status") or "complete",
        **matcher_state,
    }
    if coverage["fingerprint_sync"]["status"] != "complete":
        coverage["limitations"].append(
            "指纹索引只完成部分匹配或执行失败，未命中不能视为无指纹"
        )
    hypotheses: list[dict[str, Any]] = []
    hypothesis_error = ""
    try:
        hypotheses = build_task_hypotheses(task_id)
    except (RuntimeError, ValueError, OSError) as exc:
        logger.exception("任务 %s 的假设生成失败", task_id)
        hypothesis_error = str(exc)[:300]
        limitations.append(f"漏洞假设生成失败：{hypothesis_error}")
    coverage["hypotheses"] = {
        "count": len(hypotheses),
        "status": "failed" if hypothesis_error else "completed",
        **({"error": hypothesis_error} if hypothesis_error else {}),
    }
    learning_error = ""
    try:
        build_task_learning(task_id)
    except (RuntimeError, ValueError, OSError) as exc:
        logger.exception("任务 %s 的学习记录生成失败", task_id)
        learning_error = str(exc)[:300]
        limitations.append(f"学习记录生成失败：{learning_error}")
    coverage["learning"] = {
        "status": "failed" if learning_error else "completed",
        **({"error": learning_error} if learning_error else {}),
    }
    coverage["limitations"] = list(dict.fromkeys(limitations))
    coverage["recon_traffic"] = recon_traffic
    update_task(task_id, coverage=coverage)
    task["coverage"] = coverage
    build_task_graph(task_id)
    graph_surfaces = list(
        dict.fromkeys(
            [
                *list(api_result.get("endpoints") or []),
                *discovered_paths,
                *list(base.discovered_paths or []),
            ]
        )
    )
    sync_agent_surface_graph(task, graph_surfaces)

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
        "hypotheses": hypotheses,
        "endpoints": list(api_result.get("endpoints") or []),
        "upload_forms": upload_forms[:80],
    }
