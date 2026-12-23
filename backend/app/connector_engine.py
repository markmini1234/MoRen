from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx

from .config import config
from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .knowledge_store import import_knowledge
from .netguard import assert_safe_endpoint


CONNECTOR_KINDS = {"cisa_kev", "nvd", "snapshot_json"}
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_IMPORT_ITEMS = 5000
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
    if auto_publish and (kind not in {"cisa_kev", "nvd"} or trust_level < 4):
        raise ValueError("自动发布仅适用于信任级别至少为 L4 的 CISA KEV/NVD 官方结构化源")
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


def _parse_payload(kind: str, payload: Any, source_url: str) -> list[dict[str, Any]]:
    if kind == "cisa_kev":
        return _parse_cisa_kev(payload, source_url)
    if kind == "nvd":
        return _parse_nvd(payload, source_url)
    return _parse_snapshot(payload, source_url)


async def _fetch_payload(url: str) -> tuple[bytes, str]:
    assert_safe_endpoint(url)
    timeout = httpx.Timeout(20.0, connect=8.0)
    raw = b""
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers={"User-Agent": "AIPentest-Knowledge-Connector/0.1"},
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
        or connector["kind"] not in {"cisa_kev", "nvd"}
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


async def run_connector(connector_id: str) -> dict[str, Any] | None:
    connector = get_connector(connector_id)
    if not connector:
        return None
    try:
        raw, text = await _fetch_payload(connector["url"])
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
            merge_official_updates=connector["kind"] in {"cisa_kev", "nvd"},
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
