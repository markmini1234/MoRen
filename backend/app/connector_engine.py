from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from .config import config
from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .knowledge_store import (
    ensure_connector_source,
    import_knowledge,
    merge_poc_links,
)
from .netguard import assert_safe_endpoint


CONNECTOR_KINDS = {
    "cisa_kev",
    "nvd",
    "osv",
    "github_advisory",
    "json_feed",
    "pocindex",
    "snapshot_json",
}
OFFICIAL_STRUCTURED_KINDS = {"cisa_kev", "nvd", "osv", "github_advisory"}
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_IMPORT_ITEMS = 5000
MAX_POCINDEX_FILES = 40
MAX_POCINDEX_LINKS_PER_CVE = 25
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RESULTS_PER_PAGE = 2000
NVD_MAX_PAGES = 50
NVD_MAX_WINDOW_DAYS = 120
KNOWLEDGE_KINDS = {"cwe", "vulnerability", "fingerprint", "rule", "validator", "playbook"}


class ConnectorError(RuntimeError):
    pass


def _decode_connector(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["enabled"] = bool(decoded["enabled"])
    decoded["auto_publish"] = bool(decoded.get("auto_publish"))
    decoded["cursor"] = json.loads(decoded.pop("cursor_json") or "{}")
    return decoded


def list_connectors() -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM knowledge_connectors ORDER BY enabled DESC, updated_at DESC"
    )
    return [_decode_connector(row) for row in rows]


def get_connector(connector_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM knowledge_connectors WHERE id = ?",
        (connector_id,),
    )
    return _decode_connector(row) if row else None


def create_connector(
    *,
    name: str,
    kind: str,
    url: str,
    trust_level: int,
    license_note: str,
    enabled: bool = False,
    auto_publish: bool = False,
) -> dict[str, Any]:
    if kind not in CONNECTOR_KINDS:
        raise ValueError("不支持的 Connector 类型")
    assert_safe_endpoint(url)
    if auto_publish and (kind not in OFFICIAL_STRUCTURED_KINDS or trust_level < 4):
        raise ValueError(
            "自动发布仅适用于信任级别至少为 L4 的 CISA KEV/NVD/OSV/GitHub Advisory 官方结构化源"
        )
    if fetch_one("SELECT 1 FROM knowledge_connectors WHERE name = ?", (name,)):
        raise ValueError("Connector 名称已存在")
    connector_id = new_id("connector")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO knowledge_connectors
          (id, name, kind, url, enabled, trust_level, license_note, auto_publish,
           cursor_json, last_status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', 'never_run', ?, ?)
        """,
        (
            connector_id,
            name,
            kind,
            url,
            1 if enabled else 0,
            trust_level,
            license_note,
            1 if auto_publish else 0,
            timestamp,
            timestamp,
        ),
    )
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_connector.created",
        "knowledge_connector",
        connector_id,
        {"name": name, "kind": kind, "url": url, "enabled": enabled},
    )
    created = get_connector(connector_id)
    if created is None:
        raise RuntimeError("Connector 创建后无法读取")
    return created


def delete_connector(connector_id: str) -> bool:
    connector = get_connector(connector_id)
    if not connector:
        return False
    execute("DELETE FROM knowledge_connectors WHERE id = ?", (connector_id,))
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_connector.deleted",
        "knowledge_connector",
        connector_id,
        {"name": connector["name"], "kind": connector["kind"]},
    )
    return True


def _parse_cisa_kev(payload: Any, source_url: str) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise TypeError("CISA KEV 响应缺少 vulnerabilities 数组")
    items: list[dict[str, Any]] = []
    for entry in payload["vulnerabilities"][:MAX_IMPORT_ITEMS]:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID") or "").strip()
        if not cve_id:
            continue
        title = str(entry.get("vulnerabilityName") or cve_id).strip()
        summary = str(entry.get("shortDescription") or title).strip()
        items.append(
            {
                "kind": "vulnerability",
                "external_id": cve_id,
                "title": title,
                "summary": summary,
                "severity": "HIGH",
                "cwe": "",
                "product": str(entry.get("product") or "").strip(),
                "version_range": "",
                "version": "1.0.0",
                "confidence": 0.9,
                "source_url": source_url,
                "payload": {
                    "vendor": entry.get("vendorProject"),
                    "product": entry.get("product"),
                    "date_added": entry.get("dateAdded"),
                    "required_action": entry.get("requiredAction"),
                    "known_ransomware_use": entry.get("knownRansomwareCampaignUse"),
                    "known_exploited": True,
                    "affected_products": [
                        {
                            "vendor": str(entry.get("vendorProject") or ""),
                            "product": str(entry.get("product") or ""),
                            "display_name": " ".join(
                                value
                                for value in (
                                    str(entry.get("vendorProject") or ""),
                                    str(entry.get("product") or ""),
                                )
                                if value
                            ),
                            "part": "a",
                            "cpe": "",
                            "version_range": "",
                        }
                    ],
                    "references": [
                        {
                            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                            "source": "CISA KEV",
                            "tags": ["known-exploited"],
                        },
                        {
                            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                            "source": "NVD detail",
                            "tags": ["official-record"],
                        },
                        {
                            "url": f"https://www.cve.org/CVERecord?id={cve_id}",
                            "source": "CVE Program",
                            "tags": ["official-record"],
                        },
                    ],
                },
            }
        )
    return items


def _parse_nvd(payload: Any, source_url: str) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise TypeError("NVD 响应缺少 vulnerabilities 数组")
    items: list[dict[str, Any]] = []
    for entry in payload["vulnerabilities"][:MAX_IMPORT_ITEMS]:
        if not isinstance(entry, dict) or not isinstance(entry.get("cve"), dict):
            continue
        cve = entry["cve"]
        cve_id = str(cve.get("id") or "").strip()
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        summary = next(
            (
                str(item.get("value"))
                for item in descriptions
                if isinstance(item, dict) and item.get("lang") == "en"
            ),
            cve_id,
        ).strip()
        first_sentence = re.split(r"(?<=[.!?])\s+", summary, maxsplit=1)[0].rstrip(".")
        if len(first_sentence) > 140:
            first_sentence = first_sentence[:137].rsplit(" ", 1)[0] + "…"
        title = first_sentence or cve_id

        metrics = cve.get("metrics") or {}
        cvss: dict[str, Any] = {}
        for metric_key in (
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2",
        ):
            values = metrics.get(metric_key)
            if isinstance(values, list) and values:
                first = next(
                    (
                        value
                        for value in values
                        if isinstance(value, dict)
                        and value.get("type") == "Primary"
                    ),
                    values[0],
                )
                if not isinstance(first, dict):
                    continue
                data = first.get("cvssData")
                data = data if isinstance(data, dict) else {}
                cvss = {
                    "version": str(data.get("version") or metric_key.removeprefix("cvssMetric")),
                    "vector": str(data.get("vectorString") or ""),
                    "base_score": data.get("baseScore"),
                    "base_severity": str(
                        data.get("baseSeverity")
                        or first.get("baseSeverity")
                        or ""
                    ).upper(),
                    "exploitability_score": first.get("exploitabilityScore"),
                    "impact_score": first.get("impactScore"),
                    "source": first.get("source"),
                    "type": first.get("type"),
                }
                break
        severity = str(cvss.get("base_severity") or "UNKNOWN").upper()

        cwe = ""
        weakness_values: list[str] = []
        for weakness in cve.get("weaknesses") or []:
            if not isinstance(weakness, dict):
                continue
            for description in weakness.get("description") or []:
                value = str(description.get("value") or "").strip()
                if value and value not in weakness_values:
                    weakness_values.append(value)
                match = re.search(r"\bCWE-\d+\b", value.upper())
                if match and not cwe:
                    cwe = match.group(0)

        affected_products: list[dict[str, Any]] = []
        seen_products: set[tuple[str, str]] = set()
        for configuration in cve.get("configurations") or []:
            if not isinstance(configuration, dict):
                continue
            for node in configuration.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                for match in node.get("cpeMatch") or []:
                    if not isinstance(match, dict) or match.get("vulnerable") is not True:
                        continue
                    criteria = str(match.get("criteria") or "")
                    parts = criteria.split(":")
                    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
                        continue
                    part = parts[2]
                    vendor = parts[3].replace("_", " ").strip()
                    product = parts[4].replace("_", " ").strip()
                    cpe_version = parts[5]
                    range_parts: list[str] = []
                    if cpe_version not in {"", "*", "-"}:
                        range_parts.append(cpe_version)
                    for field, operator in (
                        ("versionStartIncluding", ">="),
                        ("versionStartExcluding", ">"),
                        ("versionEndIncluding", "<="),
                        ("versionEndExcluding", "<"),
                    ):
                        value = match.get(field)
                        if value:
                            range_parts.append(f"{operator} {value}")
                    version_range = ", ".join(range_parts)
                    key = (criteria, version_range)
                    if key in seen_products:
                        continue
                    seen_products.add(key)
                    affected_products.append(
                        {
                            "vendor": vendor,
                            "product": product,
                            "display_name": " ".join(
                                value
                                for value in (vendor, product)
                                if value and value.lower() != "n/a"
                            ),
                            "part": part,
                            "cpe": criteria,
                            "version_range": version_range,
                            "match_criteria_id": match.get("matchCriteriaId"),
                        }
                    )

        product_labels = list(
            dict.fromkeys(
                item["display_name"]
                for item in affected_products
                if item["display_name"]
            )
        )
        product_label = (
            " / ".join(product_labels[:3])
            + (f" +{len(product_labels) - 3}" if len(product_labels) > 3 else "")
            if product_labels
            else ""
        )
        version_range = next(
            (
                item["version_range"]
                for item in affected_products
                if item["version_range"]
            ),
            "",
        )
        references: list[dict[str, Any]] = []
        seen_references: set[str] = set()
        for reference in cve.get("references") or []:
            if not isinstance(reference, dict):
                continue
            url = str(reference.get("url") or "").strip()
            if not url or url in seen_references:
                continue
            seen_references.add(url)
            references.append(
                {
                    "url": url,
                    "source": reference.get("source"),
                    "tags": [
                        str(tag)
                        for tag in (reference.get("tags") or [])
                        if isinstance(tag, str)
                    ],
                }
            )
        items.append(
            {
                "kind": "vulnerability",
                "external_id": cve_id,
                "title": title,
                "summary": summary[:4000],
                "severity": severity,
                "cwe": cwe,
                "product": product_label[:160],
                "version_range": version_range[:160],
                "version": "1.0.0",
                "confidence": 0.95 if cvss and affected_products else 0.9,
                "source_url": source_url,
                "payload": {
                    "source_identifier": cve.get("sourceIdentifier"),
                    "published": cve.get("published"),
                    "last_modified": cve.get("lastModified"),
                    "vuln_status": cve.get("vulnStatus"),
                    "cvss": cvss,
                    "weaknesses": weakness_values,
                    "affected_products": affected_products,
                    "references": references,
                    "cve_tags": cve.get("cveTags") or [],
                },
            }
        )
    return items


def _parse_snapshot(payload: Any, source_url: str) -> list[dict[str, Any]]:
    raw_items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(raw_items, list):
        raise TypeError("snapshot_json 需要顶层数组或 items 数组")
    items: list[dict[str, Any]] = []
    for raw in raw_items[:MAX_IMPORT_ITEMS]:
        if not isinstance(raw, dict):
            continue
        kind = str(raw.get("kind") or "")
        external_id = str(raw.get("external_id") or "").strip()
        title = str(raw.get("title") or "").strip()
        if kind not in KNOWLEDGE_KINDS or not external_id or not title:
            continue
        items.append(
            {
                **raw,
                "version": str(raw.get("version") or "0.1.0"),
                "source_url": raw.get("source_url") or source_url,
                "payload": raw.get("payload") if isinstance(raw.get("payload"), dict) else {},
            }
        )
    return items


def _osv_version_range(affected: dict[str, Any]) -> str:
    expressions: list[str] = []
    for range_item in affected.get("ranges") or []:
        if not isinstance(range_item, dict):
            continue
        start: str | None = None
        for event in range_item.get("events") or []:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                start = str(event.get("introduced") or "").strip()
                continue
            if start is None:
                continue
            if "fixed" in event:
                fixed = str(event.get("fixed") or "").strip()
                parts = []
                if start not in {"", "0", "0.0.0"}:
                    parts.append(f">= {start}")
                if fixed:
                    parts.append(f"< {fixed}")
                if parts:
                    expressions.append(", ".join(parts))
                start = None
            elif "last_affected" in event:
                last = str(event.get("last_affected") or "").strip()
                parts = []
                if start not in {"", "0", "0.0.0"}:
                    parts.append(f">= {start}")
                if last:
                    parts.append(f"<= {last}")
                if parts:
                    expressions.append(", ".join(parts))
                start = None
            elif "limit" in event:
                limit = str(event.get("limit") or "").strip()
                if limit:
                    expressions.append(f"< {limit}")
                start = None
        if start not in {None, "", "0", "0.0.0"}:
            expressions.append(f">= {start}")
    if not expressions:
        versions = [
            str(item).strip()
            for item in affected.get("versions") or []
            if str(item).strip()
        ]
        if versions:
            expressions = [f"= {version}" for version in versions[:20]]
    return " || ".join(dict.fromkeys(expressions))[:300]


def _parse_osv(payload: Any, source_url: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        raw_vulns = payload
    elif isinstance(payload, dict) and isinstance(payload.get("vulns"), list):
        raw_vulns = payload["vulns"]
    elif isinstance(payload, dict) and payload.get("id"):
        raw_vulns = [payload]
    else:
        raise TypeError("OSV 响应需要 vulns 数组、单个漏洞对象或漏洞数组")
    items: list[dict[str, Any]] = []
    for vuln in raw_vulns[:MAX_IMPORT_ITEMS]:
        if not isinstance(vuln, dict):
            continue
        osv_id = str(vuln.get("id") or "").strip()
        if not osv_id:
            continue
        aliases = [
            str(alias).strip()
            for alias in (vuln.get("aliases") or [])
            if str(alias).strip()
        ]
        cve_aliases = [
            alias for alias in aliases if re.fullmatch(r"CVE-\d{4}-\d{4,}", alias)
        ]
        external_id = (cve_aliases or [osv_id])[0]
        affected_products: list[dict[str, Any]] = []
        for affected in vuln.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package") or {}
            name = str(package.get("name") or "").strip()
            ecosystem = str(package.get("ecosystem") or "").strip()
            if not name:
                continue
            affected_products.append(
                {
                    "vendor": ecosystem,
                    "product": name,
                    "display_name": name,
                    "part": "a",
                    "cpe": "",
                    "version_range": _osv_version_range(affected),
                    "ecosystem": ecosystem,
                }
            )
        product_names = list(
            dict.fromkeys(
                item["product"] for item in affected_products if item["product"]
            )
        )
        version_range = next(
            (
                item["version_range"]
                for item in affected_products
                if item["version_range"]
            ),
            "",
        )
        severity_values = vuln.get("severity") or []
        database_specific = vuln.get("database_specific") or {}
        severity = str(
            database_specific.get("severity")
            or (
                severity_values[0].get("score")
                if severity_values
                and isinstance(severity_values[0], dict)
                and severity_values[0].get("score")
                and not str(severity_values[0].get("score")).startswith("CVSS:")
                else ""
            )
            or "UNKNOWN"
        ).upper()
        if severity in {"MODERATE"}:
            severity = "MEDIUM"
        cwe_ids = database_specific.get("cwe_ids") or []
        cwe = str(cwe_ids[0]) if cwe_ids else ""
        summary = str(vuln.get("summary") or external_id).strip()
        details = str(vuln.get("details") or summary).strip()
        items.append(
            {
                "kind": "vulnerability",
                "external_id": external_id,
                "title": summary[:200],
                "summary": details[:4000],
                "severity": severity,
                "cwe": cwe,
                "product": " / ".join(product_names[:3])[:160],
                "version_range": version_range[:200],
                "version": "1.0.0",
                "confidence": 0.94 if affected_products else 0.85,
                "source_url": source_url,
                "payload": {
                    "osv_id": osv_id,
                    "aliases": aliases,
                    "affected_products": affected_products,
                    "published": vuln.get("published"),
                    "modified": vuln.get("modified"),
                    "severity": severity_values,
                    "database_specific": database_specific,
                    "references": (vuln.get("references") or [])[:12],
                },
            }
        )
    return items


def _parse_github_advisory(
    payload: Any,
    source_url: str,
) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        raw_advisories = payload
    elif isinstance(payload, dict) and isinstance(payload.get("advisories"), list):
        raw_advisories = payload["advisories"]
    elif isinstance(payload, dict) and payload.get("ghsa_id"):
        raw_advisories = [payload]
    else:
        raise TypeError("GitHub Advisory 响应需要 advisories 数组或公告数组")
    items: list[dict[str, Any]] = []
    for advisory in raw_advisories[:MAX_IMPORT_ITEMS]:
        if not isinstance(advisory, dict):
            continue
        ghsa_id = str(advisory.get("ghsa_id") or "").strip()
        cve_id = str(advisory.get("cve_id") or "").strip()
        external_id = cve_id or ghsa_id
        if not external_id:
            continue
        affected_products: list[dict[str, Any]] = []
        for vulnerability in advisory.get("vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            package = vulnerability.get("package") or {}
            name = str(package.get("name") or "").strip()
            ecosystem = str(package.get("ecosystem") or "").strip()
            if not name:
                continue
            version_range = str(
                vulnerability.get("vulnerable_version_range") or ""
            ).strip()
            patched = vulnerability.get("first_patched_version")
            affected_products.append(
                {
                    "vendor": ecosystem,
                    "product": name,
                    "display_name": name,
                    "part": "a",
                    "cpe": "",
                    "version_range": version_range,
                    "ecosystem": ecosystem,
                    "first_patched_version": (
                        str(patched.get("identifier") or "")
                        if isinstance(patched, dict)
                        else str(patched or "")
                    ),
                }
            )
        product_names = list(
            dict.fromkeys(
                item["product"] for item in affected_products if item["product"]
            )
        )
        version_range = next(
            (
                item["version_range"]
                for item in affected_products
                if item["version_range"]
            ),
            "",
        )
        cvss = advisory.get("cvss") or {}
        severity = str(
            advisory.get("severity")
            or (cvss.get("score") if isinstance(cvss, dict) else "")
            or "UNKNOWN"
        ).upper()
        cwes = [
            str(value)
            for value in (advisory.get("cwes") or [])
            if value
        ]
        items.append(
            {
                "kind": "vulnerability",
                "external_id": external_id,
                "title": str(
                    advisory.get("summary") or ghsa_id or external_id
                )[:200],
                "summary": str(
                    advisory.get("description")
                    or advisory.get("summary")
                    or ""
                )[:4000],
                "severity": severity,
                "cwe": cwes[0] if cwes else "",
                "product": " / ".join(product_names[:3])[:160],
                "version_range": version_range[:200],
                "version": "1.0.0",
                "confidence": 0.92 if affected_products else 0.85,
                "source_url": source_url,
                "payload": {
                    "ghsa_id": ghsa_id,
                    "cve_id": cve_id,
                    "cwes": cwes,
                    "cvss": cvss if isinstance(cvss, dict) else {},
                    "affected_products": affected_products,
                    "published_at": advisory.get("published_at"),
                    "updated_at": advisory.get("updated_at"),
                    "references": (advisory.get("references") or [])[:12],
                },
            }
        )
    return items


def _parse_json_feed(payload: Any, source_url: str) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise TypeError("json_feed 需要 JSON Feed 1.x（含 items 数组）")
    feed_title = str(payload.get("title") or "").strip()
    items: list[dict[str, Any]] = []
    for raw in payload["items"][:MAX_IMPORT_ITEMS]:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or raw.get("external_url") or "").strip()
        feed_id = str(raw.get("id") or "").strip()
        external_id = url or feed_id
        title = str(raw.get("title") or "").strip()
        if not external_id or not title:
            continue
        tags = [
            str(tag).strip()
            for tag in (raw.get("tags") or [])
            if str(tag).strip()
        ]
        cwes = [
            tag.upper()
            for tag in tags
            if re.fullmatch(r"CWE-\d{1,6}", tag, re.IGNORECASE)
        ]
        summary = str(
            raw.get("content_text") or raw.get("summary") or ""
        ).strip()
        items.append(
            {
                "kind": "vulnerability",
                "external_id": external_id,
                "title": title[:200],
                "summary": summary[:4000],
                "severity": "",
                "cwe": cwes[0] if cwes else "",
                "product": "",
                "version_range": "",
                "version": "1.0.0",
                "confidence": 0.6,
                "source_url": url or source_url,
                "payload": {
                    "feed_title": feed_title,
                    "feed_id": feed_id,
                    "tags": tags[:20],
                    "cwes": cwes,
                    "published_at": str(
                        raw.get("date_published") or raw.get("date_modified") or ""
                    ),
                    "content_html": str(raw.get("content_html") or "")[:8000],
                },
            }
        )
    return items


def _parse_payload(kind: str, payload: Any, source_url: str) -> list[dict[str, Any]]:
    if kind == "cisa_kev":
        return _parse_cisa_kev(payload, source_url)
    if kind == "nvd":
        return _parse_nvd(payload, source_url)
    if kind == "osv":
        return _parse_osv(payload, source_url)
    if kind == "github_advisory":
        return _parse_github_advisory(payload, source_url)
    if kind == "json_feed":
        return _parse_json_feed(payload, source_url)
    return _parse_snapshot(payload, source_url)


def _parse_pocindex_listing(payload: Any) -> list[str]:
    if not isinstance(payload, list):
        raise TypeError("pocindex 目录响应需要 GitHub contents 数组")
    urls: list[str] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        url = str(entry.get("download_url") or "")
        size = entry.get("size")
        if not name.endswith(".json") or not url.startswith("https://"):
            continue
        if isinstance(size, int) and size > MAX_RESPONSE_BYTES:
            continue
        urls.append(url)
    if not urls:
        raise ConnectorError("pocindex 目录中没有可用的数据文件")
    return sorted(urls)[:MAX_POCINDEX_FILES]


def _parse_pocindex_year(payload: Any) -> dict[str, list[dict[str, Any]]]:
    entries = payload.get("entries") if isinstance(payload, dict) else None
    if not isinstance(entries, dict):
        raise TypeError("pocindex 年度数据需要 entries 对象")
    links_by_cve: dict[str, list[dict[str, Any]]] = {}
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        cve = str(entry.get("cve") or "").strip().upper()
        url = str(entry.get("url") or "").strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        if not url.startswith(("http://", "https://")):
            continue
        bucket = links_by_cve.setdefault(cve, [])
        if any(link["url"] == url for link in bucket):
            continue
        if len(bucket) >= MAX_POCINDEX_LINKS_PER_CVE:
            continue
        section = str(entry.get("section") or "").lstrip("# ").strip().lower()
        tags = ["poc"]
        if section in {"github", "reference"}:
            tags.append(section)
        if entry.get("reference_verified"):
            tags.append("verified")
        bucket.append({"url": url, "tags": tags})
    return links_by_cve


async def _fetch_payload(url: str, kind: str = "") -> tuple[bytes, str]:
    assert_safe_endpoint(url)
    timeout = httpx.Timeout(20.0, connect=8.0)
    raw = b""
    for attempt in range(3):
        try:
            headers = {"User-Agent": "AIPentest-Knowledge-Connector/0.2"}
            if kind == "nvd":
                api_key = os.environ.get("NVD_API_KEY", "").strip()
                if api_key:
                    headers["apiKey"] = api_key
            if kind == "github_advisory" or urlsplit(url).hostname == "api.github.com":
                headers["Accept"] = "application/vnd.github+json"
                token = (
                    os.environ.get("GITHUB_TOKEN")
                    or os.environ.get("GITHUB_ADVISORY_TOKEN")
                    or ""
                ).strip()
                if token:
                    headers["Authorization"] = f"Bearer {token}"
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers=headers,
            ) as client, client.stream("GET", url) as response:
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt < 2:
                        await asyncio.sleep(attempt + 1)
                        continue
                    raise ConnectorError(
                        f"Connector 返回 HTTP {response.status_code}，重试 3 次后仍失败"
                    )
                if response.status_code >= 400:
                    raise ConnectorError(f"Connector 返回 HTTP {response.status_code}")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise ConnectorError("Connector 响应超过 10 MiB 上限")
                    body.extend(chunk)
                raw = bytes(body)
                break
        except httpx.TransportError as exc:
            if attempt >= 2:
                raise ConnectorError(
                    f"Connector 网络请求失败，重试 3 次后仍失败：{exc}"
                ) from exc
            await asyncio.sleep(attempt + 1)
    try:
        return raw, raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConnectorError("Connector 响应不是 UTF-8 文本") from exc


def _store_raw_document(
    *,
    source_id: str,
    connector: dict[str, Any],
    raw: bytes,
    text: str,
) -> dict[str, Any]:
    content_hash = hashlib.sha256(raw).hexdigest()
    existing = fetch_one(
        """
        SELECT * FROM knowledge_documents
        WHERE source_id = ? AND content_hash = ?
        """,
        (source_id, content_hash),
    )
    if existing:
        return existing
    relative = (
        Path("knowledge_raw")
        / connector["id"]
        / f"{content_hash}.json"
    )
    absolute = config.data_dir / relative
    absolute.parent.mkdir(parents=True, exist_ok=True)
    absolute.parent.chmod(0o700)
    temporary = absolute.with_suffix(".tmp")
    temporary.write_bytes(raw)
    temporary.chmod(0o600)
    temporary.replace(absolute)
    document_id = new_id("kraw")
    execute(
        """
        INSERT INTO knowledge_documents
          (id, source_id, title, url, content_type, content_hash, content_text,
           storage_path, status, parser_version, imported_at)
        VALUES (?, ?, ?, ?, 'application/json', ?, ?, ?, 'parsed',
                'connector-raw-v1', ?)
        """,
        (
            document_id,
            source_id,
            f"{connector['name']} 原始响应",
            connector["url"],
            content_hash,
            text[:20_000],
            str(relative),
            now_iso(),
        ),
    )
    document = fetch_one("SELECT * FROM knowledge_documents WHERE id = ?", (document_id,))
    if document is None:
        raise RuntimeError("原始情报文档写入后无法读取")
    return document


def _mark_connector_run(
    connector_id: str,
    *,
    status: str,
    error: str = "",
    cursor: dict[str, Any] | None = None,
) -> None:
    timestamp = now_iso()
    execute(
        """
        UPDATE knowledge_connectors
        SET cursor_json = ?, last_run_at = ?, last_status = ?, last_error = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            json.dumps(cursor or {}, ensure_ascii=False),
            timestamp,
            status,
            error[:2000],
            timestamp,
            connector_id,
        ),
    )


def _auto_activate_quality_gate(
    item_ids: list[str],
    connector: dict[str, Any],
) -> dict[str, int]:
    activated = 0
    rejected = 0
    if (
        not connector.get("auto_publish")
        or connector["kind"] not in OFFICIAL_STRUCTURED_KINDS
        or int(connector["trust_level"]) < 4
    ):
        return {"activated": 0, "rejected": 0}
    timestamp = now_iso()
    reviewer = "自动质量门（官方结构化源）"
    with transaction() as connection:
        for item_id in item_ids:
            item = connection.execute(
                "SELECT * FROM knowledge_items WHERE id = ?",
                (item_id,),
            ).fetchone()
            if not item or item["status"] not in {"draft", "testing"}:
                continue
            valid = bool(
                re.fullmatch(r"CVE-\d{4}-\d{4,}", str(item["external_id"]))
                and str(item["title"]).strip()
                and str(item["summary"]).strip()
                and str(item["content_hash"]).strip()
                and item["source_id"]
                and str(item["source_url"]).strip()
            )
            if not valid:
                rejected += 1
                continue
            connection.execute(
                """
                UPDATE knowledge_items
                SET status = 'active', reviewed_at = ?, reviewed_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (timestamp, reviewer, timestamp, item_id),
            )
            connection.execute(
                """
                INSERT INTO knowledge_reviews
                  (id, item_id, decision, reviewer, comment, created_at)
                VALUES (?, ?, 'auto_approve', ?, ?, ?)
                """,
                (
                    new_id("kreview"),
                    item_id,
                    reviewer,
                    "官方结构化源通过字段完整性、CVE 编号、来源和内容哈希质量门",
                    timestamp,
                ),
            )
            activated += 1
    return {"activated": activated, "rejected": rejected}


async def _run_pocindex_connector(connector: dict[str, Any]) -> dict[str, Any]:
    _, listing_text = await _fetch_payload(connector["url"], connector["kind"])
    try:
        listing = json.loads(listing_text)
    except json.JSONDecodeError as exc:
        raise ConnectorError(f"pocindex 目录响应不是合法 JSON：{exc.msg}") from exc
    file_urls = _parse_pocindex_listing(listing)
    links_by_cve: dict[str, list[dict[str, Any]]] = {}
    for file_url in file_urls:
        _, file_text = await _fetch_payload(file_url)
        try:
            year_payload = json.loads(file_text)
        except json.JSONDecodeError as exc:
            raise ConnectorError(f"pocindex 数据文件不是合法 JSON：{exc.msg}") from exc
        for cve, links in _parse_pocindex_year(year_payload).items():
            bucket = links_by_cve.setdefault(cve, [])
            known = {link["url"] for link in bucket}
            for link in links:
                if link["url"] in known:
                    continue
                if len(bucket) >= MAX_POCINDEX_LINKS_PER_CVE:
                    break
                known.add(link["url"])
                bucket.append(link)
    if not links_by_cve:
        raise ConnectorError("pocindex 未解析出可用的 PoC 链接")
    source_id = ensure_connector_source(
        source_name=connector["name"],
        source_kind=f"connector:{connector['kind']}",
        source_url=connector["url"],
        trust_level=connector["trust_level"],
        license_note=connector["license_note"],
    )
    enrichment = merge_poc_links(links_by_cve)
    summary = json.dumps(
        {
            "connector": connector["name"],
            "files": len(file_urls),
            "cve_count": len(links_by_cve),
            "link_count": sum(len(links) for links in links_by_cve.values()),
            "enrichment": enrichment,
        },
        ensure_ascii=False,
        sort_keys=True,
    ).encode()
    raw_document = _store_raw_document(
        source_id=source_id,
        connector=connector,
        raw=summary,
        text=summary.decode(),
    )
    _mark_connector_run(
        connector["id"],
        status="completed",
        cursor={
            "files": len(file_urls),
            "cve_count": len(links_by_cve),
            "link_count": sum(len(links) for links in links_by_cve.values()),
            "enriched_items": enrichment["updated"],
        },
    )
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_connector.completed",
        "knowledge_connector",
        connector["id"],
        {
            "kind": connector["kind"],
            "files": len(file_urls),
            "cve_count": len(links_by_cve),
            "matched": enrichment["matched"],
            "updated": enrichment["updated"],
            "links_added": enrichment["links_added"],
            "raw_document_id": raw_document["id"],
        },
    )
    updated = get_connector(connector["id"])
    if updated is None:
        raise RuntimeError("Connector 运行后无法读取")
    return {
        "connector": updated,
        "imported": {
            "source_id": source_id,
            "document_id": raw_document["id"],
            "inserted": 0,
            "updated": enrichment["updated"],
            "skipped": 0,
            "conflicts": 0,
        },
        "quality_gate": {"activated": 0, "rejected": 0},
        "raw_document": {
            "id": raw_document["id"],
            "content_hash": raw_document["content_hash"],
            "storage_path": raw_document["storage_path"],
        },
        "enrichment": enrichment,
    }


def _parse_iso_utc(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _nvd_watermark(entries: list[dict[str, Any]], field: str) -> datetime | None:
    latest: datetime | None = None
    for entry in entries:
        cve = entry.get("cve") if isinstance(entry, dict) else None
        if not isinstance(cve, dict):
            continue
        parsed = _parse_iso_utc(cve.get(field))
        if parsed and (latest is None or parsed > latest):
            latest = parsed
    return latest


async def _fetch_nvd_window(
    base_url: str,
    start_param: str,
    end_param: str,
    since: datetime,
    until: datetime,
) -> tuple[list[dict[str, Any]], bool]:
    """拉取一个 NVD 时间窗口（按 startIndex 翻页），返回 (vulnerabilities, truncated)。"""
    delay = 0.7 if os.environ.get("NVD_API_KEY", "").strip() else 6.5
    vulnerabilities: list[dict[str, Any]] = []
    start_index = 0
    truncated = False
    for page in range(NVD_MAX_PAGES):
        if page:
            await asyncio.sleep(delay)
        params = {
            start_param: since.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            end_param: until.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": NVD_RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        _, text = await _fetch_payload(f"{base_url}?{urlencode(params)}", "nvd")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConnectorError(f"NVD 响应不是合法 JSON：{exc.msg}") from exc
        page_items = payload.get("vulnerabilities") if isinstance(payload, dict) else None
        if not isinstance(page_items, list):
            raise ConnectorError("NVD 响应缺少 vulnerabilities 数组")
        vulnerabilities.extend(page_items)
        total = int(payload.get("totalResults") or 0)
        start_index += len(page_items)
        if not page_items or start_index >= total:
            break
        if page == NVD_MAX_PAGES - 1:
            truncated = True
    return vulnerabilities, truncated


async def _run_nvd_connector(connector: dict[str, Any]) -> dict[str, Any]:
    base_url = NVD_API_URL
    parts = urlsplit(connector["url"])
    if parts.scheme and parts.netloc and parts.path:
        base_url = f"{parts.scheme}://{parts.netloc}{parts.path}"
    now = datetime.now(UTC)
    cursor = connector.get("cursor") or {}
    since = _parse_iso_utc(cursor.get("last_synced_at")) or (now - timedelta(hours=24))
    if since >= now:
        since = now - timedelta(hours=1)
    if now - since > timedelta(days=NVD_MAX_WINDOW_DAYS):
        since = now - timedelta(days=NVD_MAX_WINDOW_DAYS)

    published, published_truncated = await _fetch_nvd_window(
        base_url, "pubStartDate", "pubEndDate", since, now
    )
    # NVD 无 API Key 时限制 5 请求/30 秒，窗口切换也必须留出间隔。
    await asyncio.sleep(
        0.7 if os.environ.get("NVD_API_KEY", "").strip() else 6.5
    )
    modified, modified_truncated = await _fetch_nvd_window(
        base_url, "lastModStartDate", "lastModEndDate", since, now
    )

    merged: dict[str, dict[str, Any]] = {}
    for entry in published + modified:
        cve = entry.get("cve") if isinstance(entry, dict) else None
        cve_id = str(cve.get("id") or "") if isinstance(cve, dict) else ""
        if cve_id:
            merged[cve_id] = entry

    all_vulns = list(merged.values())
    totals = {"inserted": 0, "updated": 0, "skipped": 0, "conflicts": 0}
    item_ids: list[str] = []
    source_id = ""
    document_id = ""
    for offset in range(0, len(all_vulns), MAX_IMPORT_ITEMS):
        chunk = all_vulns[offset:offset + MAX_IMPORT_ITEMS]
        items = _parse_nvd({"vulnerabilities": chunk}, base_url)
        if not items:
            continue
        imported = import_knowledge(
            source_name=connector["name"],
            source_kind=f"connector:{connector['kind']}",
            source_url=base_url,
            trust_level=connector["trust_level"],
            license_note=connector["license_note"],
            items=items,
            collect_ids=True,
            merge_official_updates=True,
        )
        for key in totals:
            totals[key] += int(imported.get(key) or 0)
        item_ids.extend(imported.pop("item_ids", []))
        source_id = str(imported.get("source_id") or source_id)
        document_id = str(imported.get("document_id") or document_id)
    quality_gate = _auto_activate_quality_gate(item_ids, connector)

    next_sync = now
    if published_truncated:
        watermark = _nvd_watermark(published, "published")
        if watermark and watermark < next_sync:
            next_sync = watermark
    if modified_truncated:
        watermark = _nvd_watermark(modified, "lastModified")
        if watermark and watermark < next_sync:
            next_sync = watermark
    if next_sync <= since:
        next_sync = since + timedelta(minutes=1)

    raw_document: dict[str, Any] | None = None
    if source_id:
        summary = json.dumps(
            {
                "connector": connector["name"],
                "window_start": since.isoformat(),
                "window_end": now.isoformat(),
                "published": len(published),
                "modified": len(modified),
                "cves": len(merged),
                "imported": totals,
                "truncated": published_truncated or modified_truncated,
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode()
        stored = _store_raw_document(
            source_id=source_id,
            connector=connector,
            raw=summary,
            text=summary.decode(),
        )
        raw_document = {
            "id": stored["id"],
            "content_hash": stored["content_hash"],
            "storage_path": stored["storage_path"],
        }

    _mark_connector_run(
        connector["id"],
        status="completed",
        cursor={
            "last_synced_at": next_sync.isoformat(),
            "window_start": since.isoformat(),
            "item_count": len(merged),
            "inserted": totals["inserted"],
            "updated": totals["updated"],
        },
    )
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_connector.completed",
        "knowledge_connector",
        connector["id"],
        {
            "kind": connector["kind"],
            "window_start": since.isoformat(),
            "window_end": now.isoformat(),
            "published": len(published),
            "modified": len(modified),
            "items": len(merged),
            "inserted": totals["inserted"],
            "updated": totals["updated"],
            "auto_activated": quality_gate["activated"],
            "truncated": published_truncated or modified_truncated,
        },
    )
    updated = get_connector(connector["id"])
    if updated is None:
        raise RuntimeError("Connector 运行后无法读取")
    return {
        "connector": updated,
        "imported": {
            "source_id": source_id,
            "document_id": document_id,
            **totals,
        },
        "quality_gate": quality_gate,
        "raw_document": raw_document,
    }


_RUNNING_CONNECTORS: set[str] = set()


async def run_connector(connector_id: str) -> dict[str, Any] | None:
    connector = get_connector(connector_id)
    if not connector:
        return None
    if connector_id in _RUNNING_CONNECTORS:
        raise ConnectorError("Connector 正在运行中，请稍后重试")
    _RUNNING_CONNECTORS.add(connector_id)
    try:
        return await _run_connector(connector)
    finally:
        _RUNNING_CONNECTORS.discard(connector_id)


async def _run_connector(connector: dict[str, Any]) -> dict[str, Any]:
    connector_id = connector["id"]
    try:
        if connector["kind"] == "pocindex":
            return await _run_pocindex_connector(connector)
        if connector["kind"] == "nvd":
            return await _run_nvd_connector(connector)
        raw, text = await _fetch_payload(connector["url"], connector["kind"])
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConnectorError(f"Connector 响应不是合法 JSON：{exc.msg}") from exc
        items = _parse_payload(connector["kind"], payload, connector["url"])
        if not items:
            raise ConnectorError("Connector 未解析出可导入知识条目")
        imported = import_knowledge(
            source_name=connector["name"],
            source_kind=f"connector:{connector['kind']}",
            source_url=connector["url"],
            trust_level=connector["trust_level"],
            license_note=connector["license_note"],
            items=items,
            collect_ids=True,
            merge_official_updates=connector["kind"] in OFFICIAL_STRUCTURED_KINDS,
        )
        quality_gate = _auto_activate_quality_gate(
            imported.pop("item_ids", []),
            connector,
        )
        raw_document = _store_raw_document(
            source_id=imported["source_id"],
            connector=connector,
            raw=raw,
            text=text,
        )
        content_hash = hashlib.sha256(raw).hexdigest()
        _mark_connector_run(
            connector_id,
            status="completed",
            cursor={"content_hash": content_hash, "item_count": len(items)},
        )
        audit(
            "proj_default",
            "本地操作员",
            "knowledge_connector.completed",
            "knowledge_connector",
            connector_id,
            {
                "kind": connector["kind"],
                "items": len(items),
                "inserted": imported["inserted"],
                "skipped": imported["skipped"],
                "auto_activated": quality_gate["activated"],
                "quality_rejected": quality_gate["rejected"],
                "raw_document_id": raw_document["id"],
            },
        )
        updated = get_connector(connector_id)
        if updated is None:
            raise RuntimeError("Connector 运行后无法读取")
        return {
            "connector": updated,
            "imported": imported,
            "quality_gate": quality_gate,
            "raw_document": {
                "id": raw_document["id"],
                "content_hash": raw_document["content_hash"],
                "storage_path": raw_document["storage_path"],
            },
        }
    except (ConnectorError, httpx.HTTPError, TypeError, ValueError, OSError) as exc:
        _mark_connector_run(
            connector_id,
            status="failed",
            error=str(exc),
        )
        audit(
            "proj_default",
            "本地操作员",
            "knowledge_connector.failed",
            "knowledge_connector",
            connector_id,
            {"kind": connector["kind"], "error": str(exc)},
        )
        raise ConnectorError(str(exc)) from exc
