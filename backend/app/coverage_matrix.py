from __future__ import annotations

from typing import Any

from .asset_store import list_asset_inventory
from .finding_dedupe import issue_bucket
from .store import (
    get_task,
    get_task_graph,
    list_coverage_entries,
    list_findings,
    list_organization_coverage_entries,
)


PROBLEM_DOMAINS: tuple[dict[str, str], ...] = (
    {
        "id": "authentication",
        "label": "认证与会话",
        "description": "登录、会话、令牌和认证绕过。",
    },
    {
        "id": "access_control",
        "label": "越权与对象授权",
        "description": "对象归属、角色权限和功能级授权。",
    },
    {
        "id": "injection",
        "label": "注入与代码执行",
        "description": "SQL、命令、模板、表达式和反序列化。",
    },
    {
        "id": "xss",
        "label": "XSS 与浏览器执行",
        "description": "反射、存储、DOM XSS 与脚本上下文。",
    },
    {
        "id": "ssrf",
        "label": "SSRF 与出站请求",
        "description": "服务端 URL 获取、重定向和出站边界。",
    },
    {
        "id": "file_deserialization",
        "label": "文件与反序列化",
        "description": "上传、路径穿越、归档和反序列化。",
    },
    {
        "id": "business_logic",
        "label": "业务逻辑",
        "description": "流程状态、价格、权限和并发条件。",
    },
    {
        "id": "exposure",
        "label": "信息与敏感暴露",
        "description": "配置、备份、元数据和敏感信息暴露。",
    },
    {
        "id": "service_surface",
        "label": "服务面与配置",
        "description": "端口、服务、响应头、Cookie 和错误配置。",
    },
    {
        "id": "csrf",
        "label": "CSRF 与跨站请求",
        "description": "跨站请求伪造、SameSite 与会话副作用。",
    },
    {
        "id": "race_condition",
        "label": "竞态与并发",
        "description": "并发窗口、幂等性和重复提交。",
    },
    {
        "id": "api_security",
        "label": "API 与 GraphQL",
        "description": "接口暴露、批量操作、GraphQL 和参数边界。",
    },
    {
        "id": "supply_chain",
        "label": "供应链与依赖",
        "description": "依赖版本、组件漏洞和构建链。",
    },
    {
        "id": "cloud_config",
        "label": "云与部署配置",
        "description": "云存储、IAM、容器和基础设施配置。",
    },
)

DOMAIN_CWES: dict[str, set[str]] = {
    "authentication": {
        "CWE-287",
        "CWE-306",
        "CWE-307",
        "CWE-384",
        "CWE-522",
        "CWE-613",
        "CWE-798",
    },
    "access_control": {
        "CWE-269",
        "CWE-284",
        "CWE-285",
        "CWE-639",
        "CWE-653",
        "CWE-732",
        "CWE-862",
        "CWE-863",
        "CWE-915",
    },
    "injection": {
        "CWE-77",
        "CWE-78",
        "CWE-89",
        "CWE-90",
        "CWE-94",
        "CWE-95",
        "CWE-502",
        "CWE-917",
    },
    "xss": {"CWE-79", "CWE-80", "CWE-83", "CWE-87"},
    "ssrf": {"CWE-918"},
    "file_deserialization": {
        "CWE-22",
        "CWE-23",
        "CWE-434",
        "CWE-502",
        "CWE-611",
        "CWE-1336",
    },
    "business_logic": {
        "CWE-362",
        "CWE-367",
        "CWE-840",
        "CWE-841",
        "CWE-862",
    },
    "exposure": {
        "CWE-200",
        "CWE-209",
        "CWE-213",
        "CWE-215",
        "CWE-489",
        "CWE-527",
        "CWE-530",
        "CWE-538",
        "CWE-548",
        "CWE-798",
    },
    "service_surface": {
        "CWE-16",
        "CWE-209",
        "CWE-693",
        "CWE-1004",
        "CWE-1021",
        "CWE-614",
    },
    "csrf": {"CWE-352"},
    "race_condition": {"CWE-362", "CWE-367", "CWE-840"},
    "api_security": {"CWE-862", "CWE-863", "CWE-915"},
    "supply_chain": {"CWE-1104", "CWE-1395", "CWE-829"},
    "cloud_config": {"CWE-16", "CWE-284", "CWE-732"},
}

DOMAIN_KEYWORDS: dict[str, tuple[str, ...]] = {
    "authentication": ("auth", "login", "jwt", "session", "token", "credential", "密码", "认证", "弱口令", "默认口令", "口令", "登录"),
    "access_control": ("access-control", "authorization", "authz", "idor", "bola", "bfla", "越权", "未授权", "对象级", "横向", "冒充"),
    "injection": ("injection", "sqli", "sql", "command", "ssti", "template", "deserialize", "eval", "exec", "注入", "反序列化"),
    "xss": ("xss", "cross-site scripting", "html injection", "跨站"),
    "ssrf": ("ssrf", "server-side request", "metadata", "outbound", "出站", "回连"),
    "file_deserialization": ("upload", "traversal", "archive", "zip", "file read", "file write", "lfi",
                             "上传", "文件", "目录", "备份", "穿越", "空字节", "反序列化", "/ftp", "下载"),
    "business_logic": ("business", "logic", "race", "workflow", "coupon", "payment",
                       "业务", "逻辑", "价格", "改价", "数量", "负数", "订单", "结算", "优惠券", "支付", "流程"),
    "exposure": ("exposure", "disclosure", "secret", "debug", "backup", "robots", "敏感",
                 "暴露", "泄露", "日志", "配置", "堆栈", "文档", "密钥", "指标", "metrics", "源码", "回调"),
    "service_surface": ("security header", "cookie", "misconfiguration", "version", "server", "配置",
                        "服务面", "响应头", "指纹", "版本", "端口", "b2b", "xml 接口"),
    "csrf": ("csrf", "cross-site request", "samesite"),
    "race_condition": ("race", "concurrency", "idempotency", "并发", "竞态"),
    "api_security": ("graphql", "openapi", "swagger", "api", "接口"),
    "supply_chain": ("dependency", "supply chain", "sbom", "依赖", "供应链"),
    "cloud_config": ("cloud", "iam", "s3", "container", "kubernetes", "云"),
}


_BUCKET_DOMAINS: dict[str, set[str]] = {
    "xss": {"xss"},
    "sqli": {"injection"},
    "nosqli": {"injection"},
    "xxe": {"injection", "file_deserialization"},
    "takeover": {"authentication"},
    "weakcred": {"authentication"},
    "jwt": {"authentication"},
    "bola": {"access_control"},
    "bfla": {"access_control"},
    "fileread": {"file_deserialization"},
    "config": {"exposure", "service_surface"},
    "metrics": {"exposure", "service_surface"},
    "stack": {"exposure", "service_surface"},
    "enum": {"exposure"},
    "bizlogic": {"business_logic"},
    "csrf": {"csrf"},
    "b2b": {"service_surface"},
    "feedback": {"access_control", "business_logic"},
    "captcha": set(),
}


def _finding_domains(finding: dict[str, Any]) -> set[str]:
    cwe = str(finding.get("cwe") or "").upper()
    haystack = " ".join(
        str(finding.get(key) or "")
        for key in ("title", "category", "endpoint", "impact")
    ).lower()
    domains = {
        domain
        for domain, cwes in DOMAIN_CWES.items()
        if cwe in cwes
    }
    for domain, keywords in DOMAIN_KEYWORDS.items():
        if any(keyword in haystack for keyword in keywords):
            domains.add(domain)
    domains |= _BUCKET_DOMAINS.get(issue_bucket(str(finding.get("title") or "")), set())
    return domains


def _coverage_domains(entry: dict[str, Any]) -> set[str]:
    explicit = entry.get("domains")
    if isinstance(explicit, list) and explicit:
        return {
            str(domain)
            for domain in explicit
            if any(
                item["id"] == str(domain)
                for item in PROBLEM_DOMAINS
            )
        }
    haystack = f"{entry.get('category') or ''} {entry.get('limitation') or ''}".lower()
    domains = {
        domain
        for domain, keywords in DOMAIN_KEYWORDS.items()
        if domain in haystack or any(keyword in haystack for keyword in keywords)
    }
    if "config" in haystack:
        domains.add("service_surface")
    return domains


def _is_conclusive_coverage(
    entry: dict[str, Any],
    domain_id: str,
) -> bool:
    outcome = str(entry.get("outcome") or "").lower()
    if outcome == "completed":
        return True
    if outcome != "no_finding":
        return False
    for request in entry.get("requests") or []:
        if not isinstance(request, dict):
            continue
        if (
            request.get("assertion")
            or request.get("validation_kind")
            or request.get("domain") == domain_id
        ):
            return True
    return False


def _asset_kind(
    asset: str,
    graph_assets: list[dict[str, Any]],
) -> str:
    for graph_asset in graph_assets:
        keys = {
            str(graph_asset.get("natural_key") or ""),
            str(graph_asset.get("label") or ""),
        }
        if asset in keys:
            return str(graph_asset.get("kind") or "asset")
    if asset.startswith(("http://", "https://")):
        return "web_asset"
    return "asset"


def _asset_aliases(
    asset: str,
    graph_assets: list[dict[str, Any]],
) -> set[str]:
    aliases = {asset, asset.rstrip("/")}
    for graph_asset in graph_assets:
        keys = {
            str(graph_asset.get("natural_key") or ""),
            str(graph_asset.get("label") or ""),
        }
        if asset in keys or keys & aliases:
            aliases.update(keys)
    return {value for value in aliases if value}


def task_coverage_matrix(task_id: str) -> dict[str, Any]:
    task = get_task(task_id)
    if not task:
        return {
            "domains": list(PROBLEM_DOMAINS),
            "assets": [],
            "summary": {"tested": 0, "untested": 0, "gaps": []},
        }
    findings = list_findings(task_id=task_id, limit=500)
    coverage_entries = list_coverage_entries(task_id)
    primary_asset = str(task.get("target") or "")
    if primary_asset.startswith("源码："):
        primary_asset = primary_asset.removeprefix("源码：").strip() or primary_asset
    graph = get_task_graph(task_id)
    graph_assets = [
        asset
        for asset in graph.get("assets") or []
        if asset.get("kind")
        in {"web_asset", "host", "ip", "endpoint", "api_spec"}
    ]
    asset_keys = list(
        dict.fromkeys(
            [
                primary_asset,
                *[
                    str(asset.get("natural_key") or "")
                    for asset in graph_assets
                ],
                *[
                    str(finding.get("asset") or "")
                    for finding in findings
                    if finding.get("asset")
                ],
            ]
        )
    )
    asset_keys = [asset for asset in asset_keys if asset]
    matrix_assets: list[dict[str, Any]] = []
    gaps: list[dict[str, str]] = []
    tested_total = 0
    untested_total = 0

    for asset in asset_keys:
        aliases = _asset_aliases(asset, graph_assets)
        asset_findings = [finding for finding in findings if finding.get("asset") == asset]
        asset_entries = [
            entry
            for entry in coverage_entries
            if entry.get("target") in {*aliases, primary_asset, "web"}
        ]
        graph_matches = [
            graph_asset
            for graph_asset in graph_assets
            if {
                str(graph_asset.get("natural_key") or ""),
                str(graph_asset.get("label") or ""),
            }
            & aliases
        ]
        cells: dict[str, dict[str, Any]] = {}
        for domain in PROBLEM_DOMAINS:
            domain_id = domain["id"]
            matches = [finding for finding in asset_findings if domain_id in _finding_domains(finding)]
            covered_by = [
                entry for entry in asset_entries if domain_id in _coverage_domains(entry)
            ]
            if matches:
                status = "finding"
                tested_total += 1
            elif covered_by:
                if any(
                    _is_conclusive_coverage(entry, domain_id)
                    for entry in covered_by
                ):
                    status = "tested"
                    tested_total += 1
                elif any(
                    str(entry.get("outcome") or "").lower() == "not_applicable"
                    for entry in covered_by
                ):
                    status = "not_applicable"
                else:
                    status = "needs_review"
            else:
                status = "untested"
                untested_total += 1
                gaps.append(
                    {
                        "asset": asset,
                        "domain": domain_id,
                        "label": domain["label"],
                    }
                )
            cells[domain_id] = {
                "status": status,
                "findings": len(matches),
                "evidence": len(covered_by),
                "finding_ids": [
                    str(finding.get("id") or "")
                    for finding in matches
                ],
                "graph_asset_ids": [
                    str(graph_asset.get("id") or "")
                    for graph_asset in graph_matches
                ],
                "anchor_count": sum(
                    1
                    for anchor in graph.get("anchors") or []
                    if anchor.get("asset_id")
                    in {
                        graph_asset.get("id")
                        for graph_asset in graph_matches
                    }
                ),
                "coverage_outcomes": sorted(
                    {
                        str(entry.get("outcome") or "")
                        for entry in covered_by
                    }
                ),
                "confidence": (
                    str(covered_by[-1].get("confidence") or "medium")
                    if covered_by
                    else ""
                ),
                "requests": (
                    covered_by[-1].get("requests") or []
                    if covered_by
                    else []
                ),
            }
        matrix_assets.append(
            {
                "asset": asset,
                "asset_label": (
                    str(graph_matches[0].get("label") or asset)
                    if graph_matches
                    else asset
                ),
                "asset_type": _asset_kind(asset, graph_assets),
                "asset_key": asset,
                "graph_asset_ids": [
                    str(graph_asset.get("id") or "")
                    for graph_asset in graph_matches
                ],
                "cells": cells,
            }
        )

    return {
        "domains": list(PROBLEM_DOMAINS),
        "assets": matrix_assets,
        "summary": {
            "tested": tested_total,
            "untested": untested_total,
            "not_applicable": sum(
                1
                for asset in matrix_assets
                for cell in asset["cells"].values()
                if cell["status"] == "not_applicable"
            ),
            "finding": sum(
                1
                for asset in matrix_assets
                for cell in asset["cells"].values()
                if cell["status"] == "finding"
            ),
            "needs_review": sum(
                1
                for asset in matrix_assets
                for cell in asset["cells"].values()
                if cell["status"] == "needs_review"
            ),
            "gaps": gaps[:100],
            "asset_types": {
                kind: sum(
                    1
                    for row in matrix_assets
                    if row["asset_type"] == kind
                )
                for kind in {
                    row["asset_type"] for row in matrix_assets
                }
            },
        },
    }


def organization_coverage_matrix(
    organization_id: str,
    *,
    limit: int = 100,
) -> dict[str, Any]:
    entries = list_organization_coverage_entries(
        organization_id,
        limit=2000,
    )
    findings = list_findings(
        limit=1000,
        organization_id=organization_id,
    )
    inventory = list_asset_inventory(
        organization_id,
        limit=max(limit, 500),
    )
    inventory_by_key = {
        str(item.get("natural_key") or ""): item
        for item in inventory["items"]
    }
    asset_keys = sorted(
        {
            str(item.get("natural_key") or "")
            for item in inventory["items"]
            if item.get("natural_key")
        }
        | {
            str(entry.get("target") or "")
            for entry in entries
            if entry.get("target")
        }
        | {
            str(finding.get("asset") or "")
            for finding in findings
            if finding.get("asset")
        }
    )[:limit]
    matrix_assets: list[dict[str, Any]] = []
    gaps: list[dict[str, str]] = []
    tested_total = 0
    untested_total = 0
    finding_total = 0
    for asset in asset_keys:
        inventory_item = inventory_by_key.get(asset) or {}
        aliases = {
            asset,
            asset.rstrip("/"),
            str(inventory_item.get("label") or ""),
        }
        aliases = {value for value in aliases if value}
        asset_findings = [
            finding
            for finding in findings
            if finding.get("asset") in aliases
        ]
        asset_entries = [
            entry
            for entry in entries
            if entry.get("target") in aliases
        ]
        cells: dict[str, dict[str, Any]] = {}
        for domain in PROBLEM_DOMAINS:
            domain_id = domain["id"]
            matches = [
                finding
                for finding in asset_findings
                if domain_id in _finding_domains(finding)
            ]
            covered_by = [
                entry
                for entry in asset_entries
                if domain_id in _coverage_domains(entry)
            ]
            if matches:
                status = "finding"
                tested_total += 1
                finding_total += 1
            elif covered_by:
                if any(
                    _is_conclusive_coverage(entry, domain_id)
                    for entry in covered_by
                ):
                    status = "tested"
                    tested_total += 1
                elif any(
                    str(entry.get("outcome") or "").lower() == "not_applicable"
                    for entry in covered_by
                ):
                    status = "not_applicable"
                else:
                    status = "needs_review"
            else:
                status = "untested"
                untested_total += 1
                gaps.append(
                    {
                        "asset": asset,
                        "domain": domain_id,
                        "label": domain["label"],
                    }
                )
            latest = covered_by[0] if covered_by else None
            cells[domain_id] = {
                "status": status,
                "findings": len(matches),
                "evidence": len(covered_by),
                "finding_ids": [
                    str(finding.get("id") or "")
                    for finding in matches
                ],
                "graph_asset_ids": (
                    [str(inventory_item.get("id") or "")]
                    if inventory_item.get("id")
                    else []
                ),
                "task_count": len(
                    {
                        str(entry.get("task_id") or "")
                        for entry in covered_by
                    }
                ),
                "confidence": (
                    str(latest.get("confidence") or "")
                    if latest
                    else ""
                ),
                "last_tested_at": (
                    str(latest.get("created_at") or "")
                    if latest
                    else ""
                ),
                "coverage_outcomes": sorted(
                    {
                        str(entry.get("outcome") or "")
                        for entry in covered_by
                    }
                ),
            }
        matrix_assets.append(
            {
                "asset": asset,
                "asset_label": str(
                    inventory_item.get("label") or asset
                ),
                "asset_type": str(
                    inventory_item.get("kind") or "asset"
                ),
                "asset_key": asset,
                "graph_asset_ids": (
                    [str(inventory_item.get("id") or "")]
                    if inventory_item.get("id")
                    else []
                ),
                "cells": cells,
            }
        )
    return {
        "scope": "organization",
        "organization_id": organization_id,
        "domains": list(PROBLEM_DOMAINS),
        "assets": matrix_assets,
        "summary": {
            "tested": tested_total,
            "untested": untested_total,
            "not_applicable": sum(
                1
                for asset in matrix_assets
                for cell in asset["cells"].values()
                if cell["status"] == "not_applicable"
            ),
            "finding": finding_total,
            "needs_review": sum(
                1
                for asset in matrix_assets
                for cell in asset["cells"].values()
                if cell["status"] == "needs_review"
            ),
            "gaps": gaps[:100],
            "asset_types": {
                kind: sum(
                    1
                    for row in matrix_assets
                    if row["asset_type"] == kind
                )
                for kind in {
                    row["asset_type"] for row in matrix_assets
                }
            },
        },
    }


def coverage_cell_detail(
    *,
    task_id: str | None = None,
    organization_id: str | None = None,
    asset: str,
    domain_id: str,
) -> dict[str, Any] | None:
    if bool(task_id) == bool(organization_id):
        raise ValueError("必须且只能指定 task_id 或 organization_id")
    domain = next(
        (
            item
            for item in PROBLEM_DOMAINS
            if item["id"] == domain_id
        ),
        None,
    )
    if domain is None:
        raise ValueError(f"未知问题域：{domain_id}")

    if task_id:
        task = get_task(task_id)
        if not task:
            return None
        entries = list_coverage_entries(task_id)
        findings = list_findings(task_id=task_id, limit=500)
        graph = get_task_graph(task_id)
        graph_assets = [
            item
            for item in graph.get("assets") or []
            if item.get("kind")
            in {"web_asset", "host", "ip", "endpoint", "api_spec"}
        ]
        aliases = _asset_aliases(asset, graph_assets)
        primary_asset = str(task.get("target") or "")
        matched_entries = [
            entry
            for entry in entries
            if entry.get("target") in {*aliases, primary_asset, "web"}
            and domain_id in _coverage_domains(entry)
        ]
        matched_findings = [
            finding
            for finding in findings
            if finding.get("asset") in aliases
            and domain_id in _finding_domains(finding)
        ]
        graph_matches = [
            item
            for item in graph_assets
            if {
                str(item.get("natural_key") or ""),
                str(item.get("label") or ""),
            }
            & aliases
        ]
        asset_label = (
            str(graph_matches[0].get("label") or asset)
            if graph_matches
            else asset
        )
        asset_type = _asset_kind(asset, graph_assets)
        graph_asset_ids = [
            str(item.get("id") or "")
            for item in graph_matches
        ]
        task_context = {
            "task_id": task_id,
            "task_target": task.get("target") or "",
            "task_mode": task.get("mode") or "",
            "task_status": task.get("status") or "",
        }
        for entry in matched_entries:
            entry.update(task_context)
        scope = "task"
        resolved_organization_id = str(task["organization_id"])
    else:
        assert organization_id is not None
        resolved_organization_id = organization_id
        entries = list_organization_coverage_entries(
            organization_id,
            limit=2000,
        )
        findings = list_findings(
            limit=1000,
            organization_id=organization_id,
        )
        inventory = list_asset_inventory(
            organization_id,
            limit=500,
        )
        inventory_item = next(
            (
                item
                for item in inventory["items"]
                if asset
                in {
                    str(item.get("natural_key") or ""),
                    str(item.get("label") or ""),
                }
            ),
            None,
        )
        aliases = {
            asset,
            asset.rstrip("/"),
            str((inventory_item or {}).get("label") or ""),
        }
        aliases = {value for value in aliases if value}
        matched_entries = [
            entry
            for entry in entries
            if entry.get("target") in aliases
            and domain_id in _coverage_domains(entry)
        ]
        matched_findings = [
            finding
            for finding in findings
            if finding.get("asset") in aliases
            and domain_id in _finding_domains(finding)
        ]
        asset_label = str(
            (inventory_item or {}).get("label") or asset
        )
        asset_type = str(
            (inventory_item or {}).get("kind") or "asset"
        )
        graph_asset_ids = (
            [str(inventory_item["id"])]
            if inventory_item and inventory_item.get("id")
            else []
        )
        scope = "organization"

    outcomes = {
        str(entry.get("outcome") or "").lower()
        for entry in matched_entries
    }
    if matched_findings:
        status = "finding"
    elif matched_entries:
        status = (
            "tested"
            if "no_finding" in outcomes or "completed" in outcomes
            else "needs_review"
        )
    else:
        status = "untested"

    matched_entries.sort(
        key=lambda entry: str(entry.get("created_at") or "")
    )
    coverage_entries = [
        {
            "id": entry.get("id") or "",
            "task_id": entry.get("task_id") or "",
            "task_target": entry.get("task_target") or "",
            "task_mode": entry.get("task_mode") or "",
            "task_status": entry.get("task_status") or "",
            "category": entry.get("category") or "",
            "target": entry.get("target") or "",
            "outcome": entry.get("outcome") or "",
            "limitation": entry.get("limitation") or "",
            "evidence_ref": entry.get("evidence_ref") or "",
            "domains": entry.get("domains") or [],
            "confidence": entry.get("confidence") or "",
            "requests": entry.get("requests") or [],
            "created_at": entry.get("created_at") or "",
        }
        for entry in matched_entries
    ]
    finding_rows = [
        {
            "id": finding.get("id") or "",
            "title": finding.get("title") or "",
            "severity": finding.get("severity") or "",
            "status": finding.get("status") or "",
            "category": finding.get("category") or "",
            "cwe": finding.get("cwe") or "",
            "asset": finding.get("asset") or "",
            "endpoint": finding.get("endpoint") or "",
            "evidence": finding.get("evidence") or {},
            "impact": finding.get("impact") or "",
            "remediation": finding.get("remediation") or "",
            "source": finding.get("source") or "",
            "created_at": finding.get("created_at") or "",
        }
        for finding in matched_findings
    ]
    requests = [
        request
        for entry in coverage_entries
        for request in entry["requests"]
    ]
    return {
        "scope": scope,
        "task_id": task_id,
        "organization_id": resolved_organization_id,
        "asset": asset,
        "asset_label": asset_label,
        "asset_type": asset_type,
        "graph_asset_ids": graph_asset_ids,
        "domain": domain,
        "status": status,
        "confidence": (
            str(coverage_entries[-1]["confidence"] or "medium")
            if coverage_entries
            else ""
        ),
        "coverage_outcomes": sorted(outcomes),
        "coverage_entries": coverage_entries,
        "findings": finding_rows,
        "requests": requests[:200],
        "request_count": len(requests),
        "evidence_refs": [
            entry["evidence_ref"]
            for entry in coverage_entries
            if entry["evidence_ref"]
        ],
        "last_tested_at": (
            coverage_entries[-1]["created_at"]
            if coverage_entries
            else ""
        ),
    }
