from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

import httpx

from .connector_engine import _parse_cisa_kev, _parse_nvd
from .db import now_iso
from .knowledge_store import list_knowledge_sources
from .mcp_client import call_mcp_tool
from .store import get_mcp_server_secret, list_mcp_servers


CVE_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,}\b")
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_PROJECT_RAW_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
RED_HAT_CVE_URL = "https://access.redhat.com/hydra/rest/securitydata/cve"

MAX_PROVIDER_RESULTS = 8
MAX_TOTAL_RESULTS = 48
MAX_CACHE_ENTRIES = 128
_CACHE: dict[str, tuple[float, Any]] = {}

LIVE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "nvd",
        "name": "NVD",
        "source_names": ("NVD", "NVD CVE"),
        "supports": ["cve", "keyword"],
        "url": "https://nvd.nist.gov/vuln/search",
        "description": "按 CVE 或关键词实时查询 NVD，返回 CVSS、CWE、CPE、影响产品与参考链接。",
    },
    {
        "id": "cisa_kev",
        "name": "CISA KEV",
        "source_names": ("CISA KEV",),
        "supports": ["cve", "keyword"],
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "description": "实时读取 CISA KEV 官方目录，判断漏洞是否已确认在野利用。",
    },
    {
        "id": "first_epss",
        "name": "FIRST EPSS",
        "source_names": ("FIRST EPSS",),
        "supports": ["cve"],
        "url": "https://www.first.org/epss/",
        "description": "按 CVE 查询 FIRST EPSS 利用概率与年度百分位。",
    },
    {
        "id": "cve_project",
        "name": "CVE Project",
        "source_names": ("CVE Project",),
        "supports": ["cve"],
        "url": "https://github.com/CVEProject/cvelistV5",
        "description": "按 CVE 读取 CVE Program 官方 JSON 记录、CNA 描述和受影响产品。",
    },
    {
        "id": "github_advisory",
        "name": "GitHub Advisory Database",
        "source_names": ("GitHub Advisory Database",),
        "supports": ["cve"],
        "url": "https://github.com/advisories",
        "description": "按 CVE 查询 GitHub Advisory Database，返回 GHSA、CVSS、CWE、受影响包和引用。",
    },
    {
        "id": "osv",
        "name": "OSV.dev",
        "source_names": ("OSV.dev",),
        "supports": ["cve"],
        "url": "https://osv.dev/",
        "description": "按 CVE 查询 OSV 漏洞记录、别名、受影响包和修复线索。",
    },
    {
        "id": "redhat_security",
        "name": "Red Hat Security",
        "source_names": ("Red Hat Security",),
        "supports": ["cve"],
        "url": "https://access.redhat.com/security/cve/",
        "description": "按 CVE 查询 Red Hat CVE API，返回严重度、影响产品与修复版本。",
    },
)

_LIVE_BY_NAME = {
    source_name: spec["id"]
    for spec in LIVE_SPECS
    for source_name in spec["source_names"]
}

_NON_QUERYABLE_MODES: dict[str, tuple[str, str]] = {
    "Cisco PSIRT": ("api_key", "官方 API 需要 Cisco API Client Credentials，当前未配置。"),
    "MITRE ATT&CK": ("mirror", "STIX/TAXII 数据集，适合同步为本地快照后检索。"),
    "MITRE CTI": ("mirror", "STIX 威胁情报仓库，当前不作为实时 API 查询。"),
    "MITRE CWE": ("mirror", "CWE 分类数据适合下载后维护本地权威条目。"),
    "Microsoft MSRC": ("link", "MSRC 安全更新页按产品和月份组合查询，当前保留官方入口。"),
    "CodeQL": ("mirror", "查询包和规则仓库，不是实时漏洞查询接口。"),
    "Debian Security": ("link", "Debian 公告适合 RSS/页面解析或定时快照。"),
    "Fortinet PSIRT": ("link", "Fortinet PSIRT 当前以公告页和 RSS 为主。"),
    "MalwareBazaar": ("api_key", "Abuse.ch API 需要 Auth-Key，当前未配置。"),
    "Nuclei Templates": ("mirror", "规则模板仓库，适合 Git 镜像或本地规则同步。"),
    "Palo Alto Security": ("link", "厂商公告以页面/RSS 为主，当前保留官方入口。"),
    "Semgrep Registry": ("mirror", "规则注册表，适合规则包镜像和本地扫描。"),
    "Sigma Rules": ("mirror", "检测规则仓库，适合 Git 镜像后本地检索。"),
    "ThreatFox": ("api_key", "Abuse.ch API 需要 Auth-Key，当前未配置。"),
    "URLhaus": ("api_key", "Abuse.ch API 需要 Auth-Key，当前未配置。"),
    "Ubuntu Security Notices": ("link", "Ubuntu 公告以官方页面/RSS 为主。"),
    "YARA Rules": ("mirror", "YARA 规则仓库，适合镜像到本地规则库。"),
    "YARAify": ("api_key", "YARAify API 需要 Auth-Key，当前未配置。"),
    "Exploit-DB": ("link", "Exploit-DB 没有稳定公开搜索 API，当前保留官方入口。"),
    "GitHub POC检索": ("api_key", "GitHub 代码搜索需要令牌；当前保留官方入口。"),
    "POC Index": ("link", "未确认稳定公开查询协议，当前只登记来源。"),
    "Packet Storm": ("link", "Packet Storm 以页面/RSS 提供更新，当前保留官方入口。"),
    "VulnCheck": ("api_key", "VulnCheck 为商业 API，当前未配置授权。"),
    "内置安全基线": ("internal", "平台内置知识，不需要外部实时查询。"),
    "自进化学习引擎": ("internal", "平台内部学习记录，不需要外部实时查询。"),
}

Adapter = Callable[
    [httpx.AsyncClient, str, str | None],
    Awaitable[tuple[list[dict[str, Any]], bool]],
]


def _cache_read(key: str) -> tuple[bool, Any]:
    entry = _CACHE.get(key)
    if not entry:
        return False, None
    expires_at, value = entry
    if expires_at <= time.monotonic():
        _CACHE.pop(key, None)
        return False, None
    return True, value


def _cache_write(key: str, value: Any, ttl_seconds: int) -> None:
    if len(_CACHE) >= MAX_CACHE_ENTRIES:
        now = time.monotonic()
        for cached_key, (expires_at, _) in list(_CACHE.items()):
            if expires_at <= now:
                _CACHE.pop(cached_key, None)
        while len(_CACHE) >= MAX_CACHE_ENTRIES:
            _CACHE.pop(next(iter(_CACHE)))
    _CACHE[key] = (time.monotonic() + ttl_seconds, value)


async def _fetch_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    cache_key: str,
    ttl_seconds: int = 300,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    allow_404: bool = False,
) -> tuple[Any, bool]:
    hit, cached = _cache_read(cache_key)
    if hit:
        return cached, True
    response = await client.get(url, params=params, headers=headers)
    if allow_404 and response.status_code == 404:
        value = None
    else:
        response.raise_for_status()
        value = response.json()
    _cache_write(cache_key, value, ttl_seconds)
    return value, False


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _result(
    *,
    provider_id: str,
    source: str,
    external_id: str,
    title: str,
    summary: str,
    url: str,
    severity: str = "",
    cvss: float | None = None,
    published: str = "",
    updated: str = "",
    tags: list[str] | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "provider_id": provider_id,
        "source": source,
        "external_id": str(external_id or "").strip(),
        "title": str(title or external_id or "未命名记录").strip()[:240],
        "summary": str(summary or "").strip()[:1200],
        "url": str(url or "").strip(),
        "severity": str(severity or "").strip().upper(),
        "cvss": cvss,
        "published": str(published or "").strip(),
        "updated": str(updated or "").strip(),
        "tags": list(dict.fromkeys(str(tag).strip() for tag in (tags or []) if str(tag).strip()))[:8],
        "data": data or {},
    }


async def _query_nvd(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    params: dict[str, Any] = {"cveId": cve} if cve else {
        "keywordSearch": query,
        "resultsPerPage": 5,
    }
    headers: dict[str, str] = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    payload, cached = await _fetch_json(
        client,
        NVD_API_URL,
        cache_key=f"nvd:{cve or query.lower()}",
        ttl_seconds=300,
        params=params,
        headers=headers or None,
    )
    result: list[dict[str, Any]] = []
    for item in _parse_nvd(payload, NVD_API_URL)[:MAX_PROVIDER_RESULTS]:
        details = item.get("payload") or {}
        cvss_data = details.get("cvss") or {}
        cve_id = item["external_id"]
        products = [
            {
                "display_name": product.get("display_name"),
                "version_range": product.get("version_range"),
                "cpe": product.get("cpe"),
            }
            for product in (details.get("affected_products") or [])[:6]
        ]
        result.append(
            _result(
                provider_id="nvd",
                source="NVD",
                external_id=cve_id,
                title=item.get("title") or cve_id,
                summary=item.get("summary") or "",
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                severity=item.get("severity") or "",
                cvss=_number(cvss_data.get("base_score")),
                published=details.get("published") or "",
                updated=details.get("last_modified") or "",
                tags=[
                    item.get("cwe") or "",
                    "在野利用" if details.get("known_exploited") else "",
                    "NVD",
                ],
                data={
                    "cvss": cvss_data,
                    "weaknesses": (details.get("weaknesses") or [])[:6],
                    "products": products,
                    "references": (details.get("references") or [])[:8],
                },
            )
        )
    return result, cached


async def _query_cisa_kev(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    hit, items = _cache_read("cisa-kev:items")
    if not hit:
        payload, cached = await _fetch_json(
            client,
            CISA_KEV_URL,
            cache_key="cisa-kev:raw",
            ttl_seconds=1800,
        )
        items = _parse_cisa_kev(payload, CISA_KEV_URL)
        _cache_write("cisa-kev:items", items, 1800)
        cached_parsed = cached
    else:
        cached_parsed = True
    needle = (cve or query).lower()
    result: list[dict[str, Any]] = []
    for item in items:
        details = item.get("payload") or {}
        haystack = " ".join(
            str(value or "")
            for value in (
                item.get("external_id"),
                item.get("title"),
                item.get("summary"),
                details.get("vendor"),
                details.get("product"),
                details.get("required_action"),
            )
        ).lower()
        if cve and str(item.get("external_id") or "").upper() != cve:
            continue
        if not cve and needle not in haystack:
            continue
        cve_id = item["external_id"]
        result.append(
            _result(
                provider_id="cisa_kev",
                source="CISA KEV",
                external_id=cve_id,
                title=item.get("title") or cve_id,
                summary=item.get("summary") or "",
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                severity="HIGH",
                published=details.get("date_added") or "",
                tags=["CISA KEV", "在野利用", details.get("product") or ""],
                data={
                    "vendor": details.get("vendor"),
                    "product": details.get("product"),
                    "date_added": details.get("date_added"),
                    "required_action": details.get("required_action"),
                    "known_ransomware_use": details.get("known_ransomware_use"),
                    "references": (details.get("references") or [])[:8],
                },
            )
        )
        if len(result) >= MAX_PROVIDER_RESULTS:
            break
    return result, cached_parsed


async def _query_first_epss(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    if not cve:
        return [], False
    payload, cached = await _fetch_json(
        client,
        EPSS_URL,
        cache_key=f"epss:{cve}",
        ttl_seconds=300,
        params={"cve": cve},
    )
    result: list[dict[str, Any]] = []
    for row in (payload or {}).get("data") or []:
        epss = _number(row.get("epss"))
        percentile = _number(row.get("percentile"))
        if epss is None:
            continue
        result.append(
            _result(
                provider_id="first_epss",
                source="FIRST EPSS",
                external_id=str(row.get("cve") or cve),
                title=f"{row.get('cve') or cve} · 利用概率 {epss * 100:.2f}%",
                summary=(
                    f"EPSS 利用概率 {epss * 100:.2f}%，年度百分位 "
                    f"{(percentile or 0) * 100:.1f}%；评分日期 {row.get('date') or '未知'}。"
                ),
                url="https://www.first.org/epss/",
                tags=["EPSS"],
                data={
                    "epss": epss,
                    "percentile": percentile,
                    "score_date": row.get("date"),
                },
            )
        )
    return result, cached


def _cve_project_url(cve: str) -> str:
    _, year, sequence = cve.split("-", 2)
    bucket = f"{sequence[:2]}xxx"
    return f"{CVE_PROJECT_RAW_BASE}/{year}/{bucket}/{cve}.json"


def _first_text(values: Any) -> str:
    if not isinstance(values, list):
        return ""
    for value in values:
        if isinstance(value, dict) and value.get("lang", "").lower().startswith("en"):
            return str(value.get("value") or "")
    for value in values:
        if isinstance(value, dict) and value.get("value"):
            return str(value["value"])
    return ""


def _cve_project_cvss(cna: dict[str, Any]) -> dict[str, Any]:
    for metric in cna.get("metrics") or []:
        if not isinstance(metric, dict):
            continue
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            value = metric.get(key)
            if isinstance(value, dict) and value.get("baseScore") is not None:
                return {
                    "score": _number(value.get("baseScore")),
                    "severity": str(value.get("baseSeverity") or "").upper(),
                    "vector": str(value.get("vectorString") or ""),
                }
    return {}


async def _query_cve_project(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    if not cve:
        return [], False
    payload, cached = await _fetch_json(
        client,
        _cve_project_url(cve),
        cache_key=f"cve-project:{cve}",
        ttl_seconds=86400,
        allow_404=True,
    )
    if not payload:
        return [], cached
    metadata = payload.get("cveMetadata") or {}
    cna = (payload.get("containers") or {}).get("cna") or {}
    description = _first_text(cna.get("descriptions"))
    title = str(cna.get("title") or description.split(".", 1)[0] or cve).strip()
    cvss = _cve_project_cvss(cna)
    affected: list[dict[str, Any]] = []
    for item in (cna.get("affected") or [])[:8]:
        if not isinstance(item, dict):
            continue
        versions = [
            str(version.get("version") or version.get("lessThanOrEqual") or "")
            for version in (item.get("versions") or [])
            if isinstance(version, dict)
        ]
        affected.append(
            {
                "vendor": item.get("vendor"),
                "product": item.get("product"),
                "versions": [version for version in versions if version][:8],
            }
        )
    references = [
        str(reference.get("url"))
        for reference in (cna.get("references") or [])
        if isinstance(reference, dict) and reference.get("url")
    ][:8]
    return [
        _result(
            provider_id="cve_project",
            source="CVE Project",
            external_id=cve,
            title=title,
            summary=description,
            url=f"https://www.cve.org/CVERecord?id={cve}",
            severity=cvss.get("severity") or "",
            cvss=cvss.get("score"),
            published=metadata.get("datePublished") or "",
            updated=metadata.get("dateUpdated") or "",
            tags=[
                "CVE Program",
                str(metadata.get("state") or ""),
                str(metadata.get("assignerShortName") or ""),
            ],
            data={
                "state": metadata.get("state"),
                "assigner": metadata.get("assignerShortName"),
                "cvss": cvss,
                "affected": affected,
                "references": references,
            },
        )
    ], cached


async def _query_github_advisory(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    if not cve:
        return [], False
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload, cached = await _fetch_json(
        client,
        GITHUB_ADVISORIES_URL,
        cache_key=f"github-advisory:{cve}",
        ttl_seconds=900,
        params={"cve_id": cve, "per_page": 5},
        headers=headers,
    )
    result: list[dict[str, Any]] = []
    for advisory in payload if isinstance(payload, list) else []:
        if not isinstance(advisory, dict):
            continue
        cvss_data = advisory.get("cvss") or {}
        vulnerabilities = advisory.get("vulnerabilities") or []
        packages = []
        for vulnerability in vulnerabilities[:8]:
            package = (vulnerability or {}).get("package") or {}
            if package:
                packages.append(
                    {
                        "ecosystem": package.get("ecosystem"),
                        "name": package.get("name"),
                        "vulnerable_range": vulnerability.get("vulnerable_version_range"),
                    }
                )
        result.append(
            _result(
                provider_id="github_advisory",
                source="GitHub Advisory Database",
                external_id=str(advisory.get("ghsa_id") or cve),
                title=str(advisory.get("summary") or advisory.get("ghsa_id") or cve),
                summary=str(advisory.get("description") or ""),
                url=str(advisory.get("html_url") or "https://github.com/advisories"),
                severity=str(advisory.get("severity") or "").upper(),
                cvss=_number(cvss_data.get("score")),
                published=advisory.get("published_at") or "",
                updated=advisory.get("updated_at") or "",
                tags=[
                    "GHSA",
                    *(advisory.get("cwes") or []),
                    *(package.get("name") or "" for package in packages[:3]),
                ],
                data={
                    "ghsa_id": advisory.get("ghsa_id"),
                    "cve_id": advisory.get("cve_id"),
                    "cvss": cvss_data,
                    "cwes": advisory.get("cwes") or [],
                    "packages": packages,
                    "references": (advisory.get("references") or [])[:8],
                },
            )
        )
    return result[:MAX_PROVIDER_RESULTS], cached


async def _query_osv(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    if not cve:
        return [], False
    payload, cached = await _fetch_json(
        client,
        f"{OSV_VULN_URL}/{quote(cve, safe='')}",
        cache_key=f"osv:{cve}",
        ttl_seconds=900,
        allow_404=True,
    )
    if not payload:
        return [], cached
    affected_packages = []
    for affected in payload.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        if package:
            affected_packages.append(
                {
                    "ecosystem": package.get("ecosystem"),
                    "name": package.get("name"),
                }
            )
    severity = payload.get("severity") or []
    aliases = payload.get("aliases") or []
    return [
        _result(
            provider_id="osv",
            source="OSV.dev",
            external_id=str(payload.get("id") or cve),
            title=str(payload.get("summary") or payload.get("id") or cve),
            summary=str(payload.get("details") or ""),
            url=f"https://osv.dev/vulnerability/{quote(str(payload.get('id') or cve), safe='')}",
            published=payload.get("published") or "",
            updated=payload.get("modified") or "",
            tags=[
                "OSV",
                *(f"alias:{alias}" for alias in aliases[:4]),
                *(package.get("name") or "" for package in affected_packages[:3]),
            ],
            data={
                "aliases": aliases,
                "affected_packages": affected_packages[:8],
                "severity": severity[:5],
                "references": (payload.get("references") or [])[:8],
            },
        )
    ], cached


async def _query_redhat(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    if not cve:
        return [], False
    payload, cached = await _fetch_json(
        client,
        f"{RED_HAT_CVE_URL}/{cve}.json",
        cache_key=f"redhat:{cve}",
        ttl_seconds=1800,
        allow_404=True,
    )
    if not payload:
        return [], cached
    cvss3 = payload.get("cvss3") or {}
    bugzilla = payload.get("bugzilla") or {}
    details = payload.get("details") or []
    summary = details[0] if isinstance(details, list) and details else ""
    title = str(bugzilla.get("description") or cve)
    cwe = payload.get("cwe") or {}
    cwe_id = str(cwe.get("id") or "") if isinstance(cwe, dict) else ""
    releases = payload.get("affected_release") or []
    return [
        _result(
            provider_id="redhat_security",
            source="Red Hat Security",
            external_id=cve,
            title=title,
            summary=str(summary),
            url=f"https://access.redhat.com/security/cve/{cve}",
            severity=str(payload.get("threat_severity") or ""),
            cvss=_number(cvss3.get("cvss3_base_score")),
            published=payload.get("public_date") or "",
            tags=["Red Hat", cwe_id],
            data={
                "cvss3": cvss3,
                "cwe": cwe,
                "affected_release_count": len(releases),
                "affected_release": releases[:6],
                "package_state": (payload.get("package_state") or [])[:8],
                "references": (payload.get("references") or [])[:8],
            },
        )
    ], cached


def _knowledge_mcp_server() -> dict[str, Any] | None:
    for server in list_mcp_servers():
        if server.get("category") == "knowledge" and server.get("enabled"):
            return server
    return None


async def _query_zhishiku_mcp(
    client: httpx.AsyncClient,
    query: str,
    cve: str | None,
) -> tuple[list[dict[str, Any]], bool]:
    del client
    server = _knowledge_mcp_server()
    if not server or server.get("status") != "connected":
        raise RuntimeError("Zhishiku MCP 未连接")
    secret = get_mcp_server_secret(server["id"])
    if not secret:
        raise RuntimeError("Zhishiku MCP 配置不存在")

    async def call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = await call_mcp_tool(
            secret["endpoint"],
            tool_name,
            arguments,
            headers=secret.get("headers") or {},
            env_headers=secret.get("env_headers") or {},
            bearer_token_env=secret.get("bearer_token_env") or "",
        )
        if response.get("is_error"):
            raise ValueError(str(response.get("text") or "MCP 工具返回错误")[:300])
        if response.get("truncated"):
            raise ValueError("MCP 结果超过单次返回上限")
        try:
            parsed = json.loads(response.get("text") or "{}")
        except (TypeError, ValueError) as exc:
            raise ValueError("MCP 工具返回不是合法 JSON") from exc
        if not isinstance(parsed, dict):
            raise TypeError("MCP 工具返回顶层不是对象")
        return parsed

    if cve:
        payload = await call("vulnpipe_lookup", {"cve_id": cve})
        if not payload.get("found"):
            return [], False
        poc_links = payload.get("poc_links") or []
        refs = payload.get("refs") or []
        epss = payload.get("epss")
        return [
            _result(
                provider_id="zhishiku_mcp",
                source="Zhishiku 漏洞情报 MCP",
                external_id=str(payload.get("id") or cve),
                title=str(payload.get("title_zh") or payload.get("title") or cve),
                summary=str(
                    payload.get("description_zh")
                    or payload.get("description")
                    or "Zhishiku 漏洞情报库命中。"
                ),
                url=str(refs[0] if refs else f"https://www.cve.org/CVERecord?id={cve}"),
                severity=str(payload.get("severity") or ""),
                cvss=_number(payload.get("cvss_score")),
                published=payload.get("published") or "",
                updated=payload.get("modified") or "",
                tags=[
                    "Zhishiku MCP",
                    "KEV" if payload.get("kev") else "",
                    f"EPSS {epss}" if epss is not None else "",
                ],
                data={
                    "kev": payload.get("kev"),
                    "epss": epss,
                    "epss_percentile": payload.get("epss_percentile"),
                    "poc_total": payload.get("poc_total"),
                    "poc_links": poc_links[:6],
                    "references": refs[:6],
                },
            )
        ], False

    payload = await call("aisec_kb_search", {"query": query, "limit": 4})
    results: list[dict[str, Any]] = []
    for item in payload.get("items") or []:
        if not isinstance(item, dict):
            continue
        doc = str(item.get("doc") or "")
        collection = str(item.get("collection") or "")
        section = str(item.get("section") or "")
        results.append(
            _result(
                provider_id="zhishiku_mcp",
                source="Zhishiku 知识库 MCP",
                external_id=f"{collection}/{doc}#{section}"[:180],
                title=doc.rsplit("/", 1)[-1].removesuffix(".md") or collection or query,
                summary=str(item.get("snippet") or ""),
                url="",
                tags=["Zhishiku MCP", collection, section],
                data={
                    "collection": collection,
                    "doc": doc,
                    "section": section,
                    "score": item.get("score"),
                },
            )
        )
    return results[:MAX_PROVIDER_RESULTS], False


LIVE_ADAPTERS: dict[str, Adapter] = {
    "nvd": _query_nvd,
    "cisa_kev": _query_cisa_kev,
    "first_epss": _query_first_epss,
    "cve_project": _query_cve_project,
    "github_advisory": _query_github_advisory,
    "osv": _query_osv,
    "redhat_security": _query_redhat,
    "zhishiku_mcp": _query_zhishiku_mcp,
}


def _non_queryable_mode(source: dict[str, Any]) -> tuple[str, str]:
    name = str(source.get("name") or "")
    if name in _NON_QUERYABLE_MODES:
        return _NON_QUERYABLE_MODES[name]
    if source.get("kind") in {"internal", "internal_learning"}:
        return "internal", "平台内置知识，不需要外部实时查询。"
    collection = str((source.get("metadata") or {}).get("collection_method") or "")
    if "API" in collection:
        return "api_key", "该来源使用 API，但当前没有可用的无密钥查询适配器。"
    if "Git" in collection or "下载" in collection:
        return "mirror", "该来源适合镜像或定时采集，不作为实时 API 查询。"
    return "link", "当前仅提供官方入口，未确认稳定的公开查询接口。"


def list_live_sources() -> dict[str, Any]:
    sources = list_knowledge_sources()
    providers: list[dict[str, Any]] = []
    mcp_server = _knowledge_mcp_server()
    mcp_ready = bool(
        mcp_server
        and mcp_server.get("enabled")
        and mcp_server.get("status") == "connected"
    )
    mcp_reason = ""
    if not mcp_server:
        mcp_reason = "尚未登记知识库 MCP"
    elif not mcp_ready:
        mcp_reason = mcp_server.get("last_error") or "知识库 MCP 尚未连接"

    provider_order = 0
    for spec in LIVE_SPECS:
        matched_sources = [source for source in sources if source.get("name") in spec["source_names"]]
        first_source = matched_sources[0] if matched_sources else {}
        providers.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "mode": "live",
                "queryable": True,
                "ready": True,
                "supports": spec["supports"],
                "requires_auth": False,
                "reason": "",
                "description": spec["description"],
                "url": spec["url"],
                "category": (first_source.get("metadata") or {}).get("category")
                or first_source.get("kind")
                or "实时查询",
                "priority": (first_source.get("metadata") or {}).get("priority") or "",
                "registered_source_ids": [source["id"] for source in matched_sources],
                "provider_order": provider_order,
            }
        )
        provider_order += 1

    providers.append(
        {
            "id": "zhishiku_mcp",
            "name": "Zhishiku 知识库 MCP",
            "mode": "mcp",
            "queryable": True,
            "ready": mcp_ready,
            "supports": ["cve", "keyword"],
            "requires_auth": False,
            "reason": mcp_reason,
            "description": "调用已连接的 Zhishiku MCP，查询漏洞情报与本地知识片段。",
            "url": "",
            "category": "MCP",
            "priority": "P0",
            "registered_source_ids": [],
            "provider_order": provider_order,
        }
    )
    provider_order += 1
    for source in sources:
        if source.get("name") in _LIVE_BY_NAME:
            continue
        mode, reason = _non_queryable_mode(source)
        metadata = source.get("metadata") or {}
        providers.append(
            {
                "id": f"source:{source['id']}",
                "name": source["name"],
                "mode": mode,
                "queryable": False,
                "ready": False,
                "supports": [],
                "requires_auth": mode == "api_key",
                "reason": reason,
                "description": metadata.get("core_data") or source.get("url") or "",
                "url": source.get("url") or "",
                "category": metadata.get("category") or source.get("kind") or "",
                "priority": metadata.get("priority") or "",
                "registered_source_ids": [source["id"]],
                "provider_order": provider_order,
            }
        )
        provider_order += 1

    providers.sort(
        key=lambda item: (
            item["provider_order"],
            0 if item["queryable"] else 1,
            item["name"],
        )
    )
    return {
        "registered_sources": len(sources),
        "queryable_providers": sum(1 for provider in providers if provider["queryable"]),
        "providers": providers,
    }


async def query_live_sources(
    *,
    query: str,
    provider_ids: list[str] | None = None,
) -> dict[str, Any]:
    cleaned = " ".join(str(query or "").split())[:200]
    if len(cleaned) < 2:
        raise ValueError("实时查询词至少需要 2 个字符")
    cve_match = CVE_RE.search(cleaned)
    cve = cve_match.group(0).upper() if cve_match else None
    catalog = list_live_sources()
    providers_by_id = {provider["id"]: provider for provider in catalog["providers"]}
    if provider_ids:
        normalized_ids = list(dict.fromkeys(item.strip() for item in provider_ids if item.strip()))
        unknown = [item for item in normalized_ids if item not in providers_by_id]
        if unknown:
            raise ValueError(f"未知来源：{', '.join(unknown[:8])}")
        selected = [providers_by_id[item] for item in normalized_ids]
        unsupported = [provider["name"] for provider in selected if not provider["queryable"]]
        if unsupported:
            raise ValueError(f"这些来源当前不支持实时查询：{'、'.join(unsupported)}")
    else:
        selected = [
            provider
            for provider in catalog["providers"]
            if provider["queryable"] and provider["ready"]
        ]
    if not selected:
        raise ValueError("当前没有可用的实时查询来源")

    timeout = httpx.Timeout(16.0, connect=6.0)
    semaphore = asyncio.Semaphore(4)
    runs: list[dict[str, Any]] = []
    collected: list[dict[str, Any]] = []

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "AIPentest-LiveKnowledge/0.1"},
    ) as client:

        async def run_provider(provider: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            started = time.monotonic()
            base_run = {
                "id": provider["id"],
                "name": provider["name"],
                "mode": provider["mode"],
                "duration_ms": 0,
                "cached": False,
                "count": 0,
                "error": "",
                "reason": "",
            }
            if not provider["ready"]:
                return {
                    **base_run,
                    "status": "error",
                    "error": provider["reason"] or "来源当前不可用",
                }, []
            if cve is None and "keyword" not in provider["supports"]:
                return {
                    **base_run,
                    "status": "skipped",
                    "reason": "该来源只支持 CVE 编号精确查询",
                }, []
            adapter = LIVE_ADAPTERS.get(provider["id"])
            if adapter is None:
                return {
                    **base_run,
                    "status": "skipped",
                    "reason": "该来源没有无密钥实时适配器",
                }, []
            try:
                async with semaphore:
                    results, cached = await adapter(client, cleaned, cve)
            except Exception as exc:  # noqa: BLE001
                return {
                    **base_run,
                    "status": "error",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                }, []
            return {
                **base_run,
                "status": "ok" if results else "empty",
                "duration_ms": int((time.monotonic() - started) * 1000),
                "cached": bool(cached),
                "count": len(results),
            }, results

        provider_outputs = await asyncio.gather(
            *(run_provider(provider) for provider in selected)
        )
        for run, results in provider_outputs:
            runs.append(run)
            collected.extend(results)

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in collected:
        identity = (
            str(item.get("provider_id") or ""),
            str(item.get("external_id") or ""),
            str(item.get("url") or ""),
        )
        if identity in seen:
            continue
        seen.add(identity)
        deduped.append(item)
    limitations: list[str] = []
    if len(deduped) > MAX_TOTAL_RESULTS:
        limitations.append(
            f"结果超过 {MAX_TOTAL_RESULTS} 条，已截断，请缩小查询词或减少来源。"
        )
        deduped = deduped[:MAX_TOTAL_RESULTS]
    for run in runs:
        if run["status"] in {"error", "skipped"}:
            detail = run["error"] or run["reason"]
            if detail:
                limitations.append(f"{run['name']}：{detail}")
    success_count = sum(1 for run in runs if run["status"] in {"ok", "empty"})
    error_count = sum(1 for run in runs if run["status"] == "error")
    if error_count and success_count:
        status = "partial"
    elif error_count:
        status = "error"
    elif deduped:
        status = "ok"
    else:
        status = "empty"
    return {
        "query": cleaned,
        "normalized_cve": cve or "",
        "status": status,
        "results": deduped,
        "runs": runs,
        "limitations": limitations,
        "queried_at": now_iso(),
    }
