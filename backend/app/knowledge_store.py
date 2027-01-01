from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any

from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .knowledge_tagging import infer_cwe


STATUS_TRANSITIONS: dict[str, tuple[set[str], str]] = {
    "approve": ({"draft", "testing"}, "approved"),
    "reject": ({"draft", "testing", "approved"}, "draft"),
    "return": ({"draft", "testing", "approved"}, "draft"),
    "activate": ({"approved"}, "active"),
    "deprecate": ({"approved", "active"}, "deprecated"),
}


def _hash_payload(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


def _decode_item(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["confidence"] = float(decoded.get("confidence") or 0)
    decoded["payload"] = json.loads(decoded.pop("payload_json") or "{}")
    return decoded


def _decode_relation(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["evidence"] = json.loads(decoded.pop("evidence_json") or "{}")
    return decoded


def _merge_official_payload(
    existing: dict[str, Any],
    incoming: dict[str, Any],
) -> dict[str, Any]:
    merged = copy.deepcopy(existing)
    for key, value in incoming.items():
        if key == "affected_products" and isinstance(value, list):
            records = copy.deepcopy(merged.get(key) or [])
            indexes: dict[tuple[str, ...], int] = {}

            def product_identity(record: dict[str, Any]) -> tuple[str, ...]:
                cpe = str(record.get("cpe") or "").strip()
                if cpe:
                    return ("cpe", cpe)
                return (
                    "product",
                    str(record.get("vendor") or "").strip().lower(),
                    str(record.get("product") or "").strip().lower(),
                    str(record.get("version_range") or "").strip().lower(),
                )

            for index, record in enumerate(records):
                if isinstance(record, dict):
                    indexes[product_identity(record)] = index
            for incoming_record in value:
                if not isinstance(incoming_record, dict):
                    continue
                identity = product_identity(incoming_record)
                if identity in indexes:
                    current = records[indexes[identity]]
                    current.update(
                        {
                            field: field_value
                            for field, field_value in incoming_record.items()
                            if field_value not in (None, "", [], {})
                        }
                    )
                else:
                    indexes[identity] = len(records)
                    records.append(copy.deepcopy(incoming_record))
            merged[key] = records
            continue
        if key in {"references", "provenance"} and isinstance(value, list):
            identity_fields = (
                ("url",)
                if key == "references"
                else ("source_kind", "source_url")
            )
            records = copy.deepcopy(merged.get(key) or [])
            indexes = {
                tuple(str(record.get(field) or "") for field in identity_fields): index
                for index, record in enumerate(records)
                if isinstance(record, dict)
            }
            for incoming_record in value:
                if not isinstance(incoming_record, dict):
                    continue
                identity = tuple(
                    str(incoming_record.get(field) or "")
                    for field in identity_fields
                )
                if identity in indexes:
                    records[indexes[identity]].update(
                        {
                            field: field_value
                            for field, field_value in incoming_record.items()
                            if field_value not in (None, "", [], {})
                        }
                    )
                else:
                    indexes[identity] = len(records)
                    records.append(copy.deepcopy(incoming_record))
            merged[key] = records
            continue
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            nested = copy.deepcopy(merged[key])
            for field, field_value in value.items():
                if field_value not in (None, "", [], {}):
                    nested[field] = copy.deepcopy(field_value)
            merged[key] = nested
            continue
        if key in {"weaknesses", "cve_tags"} and isinstance(value, list):
            merged[key] = list(
                dict.fromkeys(
                    [
                        *(merged.get(key) or []),
                        *[
                            entry
                            for entry in value
                            if isinstance(entry, str) and entry
                        ],
                    ]
                )
            )
            continue
        if value not in (None, "", [], {}):
            merged[key] = copy.deepcopy(value)
    return merged


def list_knowledge_sources() -> list[dict[str, Any]]:
    rows = fetch_all(
        "SELECT * FROM knowledge_sources ORDER BY enabled DESC, trust_level DESC, name ASC"
    )
    for row in rows:
        row["enabled"] = bool(row["enabled"])
        row["metadata"] = json.loads(row.pop("metadata_json") or "{}")
    return rows


def import_knowledge_sources(items: list[dict[str, Any]]) -> dict[str, int]:
    inserted = 0
    updated = 0
    timestamp = now_iso()
    with transaction() as connection:
        for item in items:
            existing = connection.execute(
                "SELECT id FROM knowledge_sources WHERE name = ?",
                (item["name"],),
            ).fetchone()
            metadata = {
                "category": item["category"],
                "priority": item["priority"],
                "core_data": item["core_data"],
                "collection_method": item["collection_method"],
                "agent_value": item["agent_value"],
            }
            if existing:
                connection.execute(
                    """
                    UPDATE knowledge_sources
                    SET kind = ?, url = ?, trust_level = ?, license_note = ?,
                        metadata_json = ?, enabled = 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        item["category"],
                        item["url"],
                        item["trust_level"],
                        item.get("license_note", ""),
                        json.dumps(metadata, ensure_ascii=False),
                        timestamp,
                        existing["id"],
                    ),
                )
                updated += 1
            else:
                source_id = new_id("ksource")
                connection.execute(
                    """
                    INSERT INTO knowledge_sources
                      (id, name, kind, url, trust_level, license_note,
                       metadata_json, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        source_id,
                        item["name"],
                        item["category"],
                        item["url"],
                        item["trust_level"],
                        item.get("license_note", ""),
                        json.dumps(metadata, ensure_ascii=False),
                        timestamp,
                        timestamp,
                    ),
                )
                inserted += 1
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_sources.imported",
        "knowledge_source",
        "registry",
        {"inserted": inserted, "updated": updated},
    )
    return {"inserted": inserted, "updated": updated}


def knowledge_overview() -> dict[str, Any]:
    kind_rows = fetch_all(
        "SELECT kind, COUNT(*) AS count FROM knowledge_items GROUP BY kind"
    )
    status_rows = fetch_all(
        "SELECT status, COUNT(*) AS count FROM knowledge_items GROUP BY status"
    )
    source_count = fetch_one("SELECT COUNT(*) AS count FROM knowledge_sources")
    document_count = fetch_one("SELECT COUNT(*) AS count FROM knowledge_documents")
    item_count = fetch_one("SELECT COUNT(*) AS count FROM knowledge_items")
    relation_count = fetch_one("SELECT COUNT(*) AS count FROM knowledge_relations")
    review_count = fetch_one("SELECT COUNT(*) AS count FROM knowledge_reviews")
    counts = {
        "sources": source_count["count"] if source_count else 0,
        "documents": document_count["count"] if document_count else 0,
        "items": item_count["count"] if item_count else 0,
        "relations": relation_count["count"] if relation_count else 0,
        "reviews": review_count["count"] if review_count else 0,
    }
    return {
        **counts,
        "by_kind": {row["kind"]: row["count"] for row in kind_rows},
        "by_status": {row["status"]: row["count"] for row in status_rows},
    }


def list_knowledge_page(
    *,
    query: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    fp_kind: str | None = None,
    fp_source: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if kind:
        clauses.append("i.kind = ?")
        params.append(kind)
    if status:
        clauses.append("i.status = ?")
        params.append(status)
    if fp_kind:
        clauses.append("i.fp_kind = ?")
        params.append(fp_kind)
    if fp_source:
        clauses.append("i.fp_source = ?")
        params.append(fp_source)
    if query and query.strip():
        normalized_query = query.strip()
        escaped = (
            normalized_query
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        if len(normalized_query) >= 3:
            fts_query = '"' + normalized_query.replace('"', '""') + '"'
            clauses.append(
                "i.rowid IN (SELECT rowid FROM knowledge_fts "
                "WHERE knowledge_fts MATCH ?)"
            )
            params.append(fts_query)
        else:
            clauses.append(
                "(i.external_id LIKE ? ESCAPE '\\' OR i.title LIKE ? ESCAPE '\\' "
                "OR i.summary LIKE ? ESCAPE '\\' OR i.product LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 4)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = fetch_one(
        f"SELECT COUNT(*) AS count FROM knowledge_items i {where}",
        tuple(params),
    )
    rows = fetch_all(
        f"""
        SELECT i.*, s.name AS source_name
        FROM (
          SELECT i.id, i.status, i.updated_at, i.external_id
          FROM knowledge_items i
          {where}
          ORDER BY
            (i.status != 'active'),
            i.updated_at DESC,
            i.external_id ASC
          LIMIT ? OFFSET ?
        ) page
        JOIN knowledge_items i ON i.id = page.id
        LEFT JOIN knowledge_sources s ON s.id = i.source_id
        ORDER BY page.updated_at DESC, page.external_id ASC
        """,
        (*params, limit, offset),
    )
    return [_decode_item(row) for row in rows], (
        int(total_row["count"]) if total_row else 0
    )


def _payload_topic(title: str, source_url: str, source_name: str) -> str:
    if "PayloadsAllTheThings/" in source_url:
        rest = source_url.split("PayloadsAllTheThings/", 1)[1]
        return rest.split("/", 1)[0] if "/" in rest else "General"
    if "prompt_injections" in source_url:
        return "Prompt Injection"
    lowered = title.lower()
    for keyword, topic in (
        ("xss", "XSS"),
        ("ssrf", "SSRF"),
        ("xxe", "XXE"),
        ("sql", "SQL Injection"),
        ("jwt", "JWT"),
        ("反序列化", "反序列化"),
        ("路径穿越", "路径穿越"),
        ("文件上传", "文件上传"),
        ("nosql", "NoSQL Injection"),
    ):
        if keyword in lowered:
            return topic
    return source_name or "其他"


def _playbook_topic(title: str, source_url: str, source_name: str) -> str:
    if "/wstg/document/" in source_url:
        folder = source_url.split("/wstg/document/", 1)[1].split("/", 1)[0]
        cleaned = folder.split("-", 1)[1] if "-" in folder else folder
        return cleaned.replace("_", " ")
    if "/NeuroSploit/" in source_url:
        return source_url.split("/NeuroSploit/", 1)[1].split("/", 1)[0]
    return source_name or "其他"


def knowledge_facets(kind: str) -> dict[str, Any]:
    total_row = fetch_one(
        "SELECT COUNT(*) AS count FROM knowledge_items WHERE kind = ?",
        (kind,),
    )
    status_rows = fetch_all(
        "SELECT status, COUNT(*) AS count FROM knowledge_items "
        "WHERE kind = ? GROUP BY status",
        (kind,),
    )
    by_status = {row["status"]: row["count"] for row in status_rows}
    groups: list[dict[str, Any]] = []
    if kind == "fingerprint":
        for column, label in (
            ("fp_kind", "指纹类型"),
            ("fp_source", "来源"),
            ("fp_dataset", "数据集"),
        ):
            rows = fetch_all(
                f"SELECT {column} AS value, COUNT(*) AS count FROM knowledge_items "
                f"WHERE kind = ? AND {column} IS NOT NULL AND {column} != '' "
                f"GROUP BY {column} ORDER BY count DESC, value ASC",
                (kind,),
            )
            groups.append(
                {
                    "key": column,
                    "label": label,
                    "values": [
                        {"value": row["value"], "count": row["count"]}
                        for row in rows
                    ],
                }
            )
        return {
            "kind": kind,
            "total": int(total_row["count"]) if total_row else 0,
            "by_status": by_status,
            "groups": groups,
        }
    rows = fetch_all(
        """
        SELECT i.title, i.source_url, i.severity, s.name AS source_name
        FROM knowledge_items i
        LEFT JOIN knowledge_sources s ON s.id = i.source_id
        WHERE i.kind = ?
        """,
        (kind,),
    )
    if kind == "payload":
        topics: dict[str, int] = {}
        for row in rows:
            topic = _payload_topic(
                str(row["title"] or ""),
                str(row["source_url"] or ""),
                str(row["source_name"] or ""),
            )
            topics[topic] = topics.get(topic, 0) + 1
        groups.append(
            {
                "key": "topic",
                "label": "Payload 类型",
                "values": [
                    {"value": value, "count": count}
                    for value, count in sorted(
                        topics.items(), key=lambda item: (-item[1], item[0])
                    )
                ],
            }
        )
    elif kind == "playbook":
        topics = {}
        for row in rows:
            topic = _playbook_topic(
                str(row["title"] or ""),
                str(row["source_url"] or ""),
                str(row["source_name"] or ""),
            )
            topics[topic] = topics.get(topic, 0) + 1
        groups.append(
            {
                "key": "topic",
                "label": "Playbook 类型",
                "values": [
                    {"value": value, "count": count}
                    for value, count in sorted(
                        topics.items(), key=lambda item: (-item[1], item[0])
                    )
                ],
            }
        )
    elif kind == "vulnerability":
        severities: dict[str, int] = {}
        for row in rows:
            severity = str(row["severity"] or "").strip().upper() or "未评级"
            severities[severity] = severities.get(severity, 0) + 1
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "未评级"]
        groups.append(
            {
                "key": "severity",
                "label": "严重度",
                "values": [
                    {"value": value, "count": severities[value]}
                    for value in order
                    if value in severities
                ]
                + [
                    {"value": value, "count": count}
                    for value, count in sorted(severities.items())
                    if value not in order
                ],
            }
        )
    sources: dict[str, int] = {}
    for row in rows:
        name = str(row["source_name"] or "").strip() or "未标注来源"
        sources[name] = sources.get(name, 0) + 1
    if sources:
        groups.append(
            {
                "key": "source",
                "label": "来源",
                "values": [
                    {"value": value, "count": count}
                    for value, count in sorted(
                        sources.items(), key=lambda item: (-item[1], item[0])
                    )
                ],
            }
        )
    return {
        "kind": kind,
        "total": int(total_row["count"]) if total_row else 0,
        "by_status": by_status,
        "groups": groups,
    }


def count_knowledge_items_for_source(source_id: str) -> int:
    row = fetch_one(
        "SELECT COUNT(*) AS count FROM knowledge_items WHERE source_id = ?",
        (source_id,),
    )
    return int(row["count"]) if row else 0


def get_knowledge_item(item_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        """
        SELECT i.*, s.name AS source_name
        FROM knowledge_items i
        LEFT JOIN knowledge_sources s ON s.id = i.source_id
        WHERE i.id = ?
        """,
        (item_id,),
    )
    if not row:
        return None
    item = _decode_item(row)
    versions = fetch_all(
        """
        SELECT id, item_id, version, content_hash, snapshot_json, change_reason,
          created_by, created_at
        FROM knowledge_item_versions
        WHERE item_id = ?
        ORDER BY created_at DESC
        """,
        (item_id,),
    )
    for version in versions:
        version["snapshot"] = json.loads(version.pop("snapshot_json") or "{}")
    reviews = fetch_all(
        """
        SELECT * FROM knowledge_reviews
        WHERE item_id = ?
        ORDER BY created_at DESC
        """,
        (item_id,),
    )
    relations = list_knowledge_relations(
        source_type="knowledge_item",
        source_id=item_id,
    )
    item["versions"] = versions
    item["reviews"] = reviews
    item["relations"] = relations
    return item


def _insert_item(
    connection: Any,
    *,
    item_id: str,
    item: dict[str, Any],
    status: str,
    source_id: str | None,
    document_id: str | None,
    timestamp: str,
) -> str:
    payload_json = json.dumps(item.get("payload") or {}, ensure_ascii=False, sort_keys=True)
    content_hash = _hash_payload(
        {
            "kind": item["kind"],
            "external_id": item["external_id"],
            "title": item["title"],
            "summary": item.get("summary", ""),
            "payload": item.get("payload") or {},
        }
    )
    cwe = str(item.get("cwe") or "").strip() or infer_cwe(
        item["title"], item.get("summary", ""), payload_json
    )
    connection.execute(
        """
        INSERT INTO knowledge_items
          (id, kind, external_id, title, summary, severity, cwe, product,
           version_range, status, version, confidence, source_id, source_url,
           document_id, content_hash, license_note, payload_json, created_at,
           updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            item_id,
            item["kind"],
            item["external_id"],
            item["title"],
            item.get("summary", ""),
            item.get("severity", ""),
            cwe,
            item.get("product", ""),
            item.get("version_range", ""),
            status,
            item.get("version", "0.1.0"),
            item.get("confidence", 0.5),
            source_id,
            item.get("source_url", ""),
            document_id,
            content_hash,
            item.get("license_note", ""),
            payload_json,
            timestamp,
            timestamp,
        ),
    )
    connection.execute(
        """
        INSERT INTO knowledge_item_versions
          (id, item_id, version, content_hash, snapshot_json, change_reason,
           created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            new_id("kver"),
            item_id,
            item.get("version", "0.1.0"),
            content_hash,
            payload_json,
            "created",
            "本地操作员",
            timestamp,
        ),
    )
    return content_hash


def create_knowledge_item(item: dict[str, Any]) -> dict[str, Any]:
    external_id = item.get("external_id") or new_id("manual")
    normalized = {**item, "external_id": external_id}
    item_id = new_id("knowledge")
    timestamp = now_iso()
    try:
        with transaction() as connection:
            _insert_item(
                connection,
                item_id=item_id,
                item=normalized,
                status="draft",
                source_id=item.get("source_id"),
                document_id=None,
                timestamp=timestamp,
            )
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            raise ValueError("相同类型、编号和版本的条目已存在") from exc
        raise
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_item.created",
        "knowledge_item",
        item_id,
        {
            "kind": normalized["kind"],
            "external_id": external_id,
            "version": normalized.get("version", "0.1.0"),
        },
    )
    created = get_knowledge_item(item_id)
    if created is None:
        raise RuntimeError("知识条目创建后无法读取")
    return created


def import_knowledge(
    *,
    source_name: str,
    source_kind: str,
    source_url: str,
    trust_level: int,
    license_note: str,
    items: list[dict[str, Any]],
    collect_ids: bool = False,
    merge_official_updates: bool = False,
    initial_status: str = "draft",
) -> dict[str, Any]:
    timestamp = now_iso()
    source_id = new_id("ksource")
    inserted = 0
    updated = 0
    skipped = 0
    conflicts = 0
    affected_item_ids: list[str] = []
    with transaction() as connection:
        existing_source = connection.execute(
            "SELECT id FROM knowledge_sources WHERE name = ?",
            (source_name,),
        ).fetchone()
        if existing_source:
            source_id = existing_source["id"]
            connection.execute(
                """
                UPDATE knowledge_sources
                SET kind = ?, url = ?, trust_level = ?, license_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (source_kind, source_url, trust_level, license_note, timestamp, source_id),
            )
        else:
            connection.execute(
                """
                INSERT INTO knowledge_sources
                  (id, name, kind, url, trust_level, license_note, enabled,
                   created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    source_id,
                    source_name,
                    source_kind,
                    source_url,
                    trust_level,
                    license_note,
                    timestamp,
                    timestamp,
                ),
            )
        canonical = json.dumps(items, ensure_ascii=False, sort_keys=True)
        document_hash = _hash_payload(items)
        existing_document = connection.execute(
            """
            SELECT id FROM knowledge_documents
            WHERE source_id = ? AND content_hash = ?
            """,
            (source_id, document_hash),
        ).fetchone()
        if existing_document:
            document_id = existing_document["id"]
        else:
            document_id = new_id("kdoc")
            connection.execute(
                """
                INSERT INTO knowledge_documents
                  (id, source_id, title, url, content_hash, content_text, status,
                   parser_version, imported_at)
                VALUES (?, ?, ?, ?, ?, ?, 'imported', 'json-import-v1', ?)
                """,
                (
                    document_id,
                    source_id,
                    f"{source_name} 导入文档",
                    source_url,
                    document_hash,
                    canonical,
                    timestamp,
                ),
            )
        for raw_item in items:
            item = {
                **raw_item,
                "external_id": raw_item.get("external_id")
                or new_id("item"),
                "version": raw_item.get("version") or "0.1.0",
                "source_url": raw_item.get("source_url") or source_url,
                "license_note": raw_item.get("license_note") or license_note,
            }
            if merge_official_updates:
                payload = dict(item.get("payload") or {})
                payload["provenance"] = [
                    {
                        "source_id": source_id,
                        "source_kind": source_kind,
                        "source_url": item["source_url"],
                    }
                ]
                item["payload"] = payload
            content_hash = _hash_payload(
                {
                    "kind": item["kind"],
                    "external_id": item["external_id"],
                    "title": item["title"],
                    "summary": item.get("summary", ""),
                    "payload": item.get("payload") or {},
                }
            )
            existing_row = connection.execute(
                """
                SELECT i.*, COALESCE(s.kind, '') AS existing_source_kind
                FROM knowledge_items i
                LEFT JOIN knowledge_sources s ON s.id = i.source_id
                WHERE i.kind = ? AND i.external_id = ? AND i.version = ?
                """,
                (item["kind"], item["external_id"], item["version"]),
            ).fetchone()
            existing = dict(existing_row) if existing_row else None
            if existing:
                if (
                    merge_official_updates
                    and existing["status"] in {"approved", "active"}
                ):
                    incoming_priority = (
                        2
                        if source_kind
                        in {
                            "connector:nvd",
                            "connector:osv",
                            "connector:github_advisory",
                        }
                        else 1
                        if source_kind == "connector:cisa_kev"
                        else 0
                    )
                    existing_priority = (
                        2
                        if existing["existing_source_kind"]
                        in {
                            "connector:nvd",
                            "connector:osv",
                            "connector:github_advisory",
                        }
                        else 1
                        if existing["existing_source_kind"] == "connector:cisa_kev"
                        else 0
                    )
                    prefer_incoming = (
                        float(item.get("confidence") or 0)
                        > float(existing.get("confidence") or 0)
                        or (
                            float(item.get("confidence") or 0)
                            == float(existing.get("confidence") or 0)
                            and incoming_priority >= existing_priority
                        )
                    )
                    merged_payload = _merge_official_payload(
                        json.loads(existing["payload_json"] or "{}"),
                        item.get("payload") or {},
                    )
                    merged_fields: dict[str, Any] = {}
                    for field in (
                        "title",
                        "summary",
                        "severity",
                        "cwe",
                        "product",
                        "version_range",
                        "license_note",
                    ):
                        current = str(existing.get(field) or "")
                        incoming = str(item.get(field) or "")
                        merged_fields[field] = (
                            incoming
                            if not current.strip()
                            or (prefer_incoming and incoming.strip())
                            else current
                        )
                    merged_fields["confidence"] = max(
                        float(existing.get("confidence") or 0),
                        float(item.get("confidence") or 0),
                    )
                    merged_fields["source_id"] = (
                        source_id
                        if prefer_incoming or not existing.get("source_id")
                        else existing["source_id"]
                    )
                    merged_fields["source_url"] = (
                        item["source_url"]
                        if prefer_incoming or not existing.get("source_url")
                        else existing["source_url"]
                    )
                    merged_fields["document_id"] = (
                        document_id
                        if prefer_incoming or not existing.get("document_id")
                        else existing["document_id"]
                    )
                    merged_fields["payload"] = merged_payload
                    merged_hash = _hash_payload(
                        {
                            "kind": existing["kind"],
                            "external_id": existing["external_id"],
                            "title": merged_fields["title"],
                            "summary": merged_fields["summary"],
                            "payload": merged_payload,
                        }
                    )
                    if existing["content_hash"] == merged_hash:
                        skipped += 1
                        affected_item_ids.append(existing["id"])
                        continue
                    connection.execute(
                        """
                        UPDATE knowledge_items
                        SET title = ?, summary = ?, severity = ?, cwe = ?, product = ?,
                            version_range = ?, confidence = ?, source_id = ?,
                            source_url = ?, document_id = ?, content_hash = ?,
                            license_note = ?, payload_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            merged_fields["title"],
                            merged_fields["summary"],
                            merged_fields["severity"],
                            merged_fields["cwe"],
                            merged_fields["product"],
                            merged_fields["version_range"],
                            merged_fields["confidence"],
                            merged_fields["source_id"],
                            merged_fields["source_url"],
                            merged_fields["document_id"],
                            merged_hash,
                            merged_fields["license_note"],
                            json.dumps(
                                merged_payload,
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                            timestamp,
                            existing["id"],
                        ),
                    )
                    connection.execute(
                        """
                        INSERT INTO knowledge_item_versions
                          (id, item_id, version, content_hash, snapshot_json,
                           change_reason, created_by, created_at)
                        VALUES (?, ?, ?, ?, ?, 'official_source_merge',
                                '本地操作员', ?)
                        """,
                        (
                            new_id("kver"),
                            existing["id"],
                            item["version"],
                            merged_hash,
                            json.dumps(
                                merged_payload,
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                            timestamp,
                        ),
                    )
                    updated += 1
                    affected_item_ids.append(existing["id"])
                    continue
                if existing["content_hash"] == content_hash:
                    skipped += 1
                    affected_item_ids.append(existing["id"])
                    continue
                if existing["status"] in {"approved", "active", "deprecated"}:
                    conflicts += 1
                    affected_item_ids.append(existing["id"])
                    continue
                connection.execute(
                    """
                    UPDATE knowledge_items
                    SET title = ?, summary = ?, severity = ?, cwe = ?, product = ?,
                        version_range = ?, confidence = ?, source_id = ?,
                        source_url = ?, document_id = ?, content_hash = ?,
                        license_note = ?, payload_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        item["title"],
                        item.get("summary", ""),
                        item.get("severity", ""),
                        item.get("cwe", ""),
                        item.get("product", ""),
                        item.get("version_range", ""),
                        item.get("confidence", 0.5),
                        source_id,
                        item["source_url"],
                        document_id,
                        content_hash,
                        item["license_note"],
                        json.dumps(
                            item.get("payload") or {},
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        timestamp,
                        existing["id"],
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO knowledge_item_versions
                      (id, item_id, version, content_hash, snapshot_json,
                       change_reason, created_by, created_at)
                    VALUES (?, ?, ?, ?, ?, 'import_update', '本地操作员', ?)
                    """,
                    (
                        new_id("kver"),
                        existing["id"],
                        item["version"],
                        content_hash,
                        json.dumps(
                            item.get("payload") or {},
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        timestamp,
                    ),
                )
                updated += 1
                affected_item_ids.append(existing["id"])
                continue
            item_id = new_id("knowledge")
            _insert_item(
                connection,
                item_id=item_id,
                item=item,
                status=initial_status,
                source_id=source_id,
                document_id=document_id,
                timestamp=timestamp,
            )
            inserted += 1
            affected_item_ids.append(item_id)
    audit(
        "proj_default",
        "本地操作员",
        "knowledge.imported",
        "knowledge_document",
        document_id,
        {
            "source_name": source_name,
            "inserted": inserted,
            "updated": updated,
            "skipped": skipped,
            "conflicts": conflicts,
        },
    )
    result = {
        "source_id": source_id,
        "document_id": document_id,
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "conflicts": conflicts,
    }
    if collect_ids:
        result["item_ids"] = affected_item_ids
    return result


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def ensure_connector_source(
    *,
    source_name: str,
    source_kind: str,
    source_url: str,
    trust_level: int,
    license_note: str,
) -> str:
    timestamp = now_iso()
    with transaction() as connection:
        existing = connection.execute(
            "SELECT id FROM knowledge_sources WHERE name = ?",
            (source_name,),
        ).fetchone()
        if existing:
            source_id = existing["id"]
            connection.execute(
                """
                UPDATE knowledge_sources
                SET kind = ?, url = ?, trust_level = ?, license_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (source_kind, source_url, trust_level, license_note, timestamp, source_id),
            )
            return source_id
        source_id = new_id("ksource")
        connection.execute(
            """
            INSERT INTO knowledge_sources
              (id, name, kind, url, trust_level, license_note, enabled,
               created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                source_id,
                source_name,
                source_kind,
                source_url,
                trust_level,
                license_note,
                timestamp,
                timestamp,
            ),
        )
        return source_id


def _item_cve_id(row: dict[str, Any], payload: dict[str, Any]) -> str:
    for value in (row.get("external_id"), row.get("title"), row.get("source_url")):
        match = _CVE_RE.search(str(value or ""))
        if match:
            return match.group(0).upper()
    for reference in payload.get("references") or []:
        if isinstance(reference, dict):
            match = _CVE_RE.search(str(reference.get("url") or ""))
            if match:
                return match.group(0).upper()
    return ""


def merge_poc_links(
    links_by_cve: dict[str, list[dict[str, Any]]],
) -> dict[str, int]:
    """把外部 PoC 索引的链接合并进已有漏洞条目的 references。"""
    rows = fetch_all(
        "SELECT id, kind, external_id, title, summary, source_url, payload_json "
        "FROM knowledge_items WHERE kind = 'vulnerability'"
    )
    timestamp = now_iso()
    matched = 0
    updated = 0
    links_added = 0
    with transaction() as connection:
        for row in rows:
            payload = json.loads(row["payload_json"] or "{}")
            cve = _item_cve_id(row, payload)
            links = links_by_cve.get(cve) or []
            if not links:
                continue
            matched += 1
            references = payload.get("references")
            references = list(references) if isinstance(references, list) else []
            known = {
                str(reference.get("url") or "")
                for reference in references
                if isinstance(reference, dict)
            }
            added = 0
            for link in links:
                url = str(link.get("url") or "").strip()
                if not url or url in known:
                    continue
                known.add(url)
                references.append(
                    {
                        "url": url,
                        "source": "pocindex",
                        "tags": list(link.get("tags") or []),
                    }
                )
                added += 1
            if not added:
                continue
            payload["references"] = references
            connection.execute(
                """
                UPDATE knowledge_items
                SET payload_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    timestamp,
                    row["id"],
                ),
            )
            updated += 1
            links_added += added
    return {"matched": matched, "updated": updated, "links_added": links_added}


def review_knowledge_item(
    item_id: str,
    *,
    decision: str,
    reviewer: str,
    comment: str,
) -> dict[str, Any] | None:
    existing = get_knowledge_item(item_id)
    if not existing:
        return None
    if decision not in STATUS_TRANSITIONS:
        raise ValueError("不支持的审核动作")
    allowed, target_status = STATUS_TRANSITIONS[decision]
    if existing["status"] not in allowed:
        raise ValueError(
            f"当前状态 {existing['status']} 不能执行 {decision}"
        )
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO knowledge_reviews
              (id, item_id, decision, reviewer, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (new_id("kreview"), item_id, decision, reviewer, comment[:1000], timestamp),
        )
        connection.execute(
            """
            UPDATE knowledge_items
            SET status = ?, reviewed_at = ?, reviewed_by = ?, updated_at = ?
            WHERE id = ?
            """,
            (target_status, timestamp, reviewer, timestamp, item_id),
        )
    audit(
        "proj_default",
        reviewer,
        f"knowledge_item.{decision}",
        "knowledge_item",
        item_id,
        {
            "from": existing["status"],
            "to": target_status,
            "external_id": existing["external_id"],
        },
    )
    return get_knowledge_item(item_id)


def bulk_review_knowledge_items(
    *,
    kind: str | None,
    source_id: str | None,
    status: str | None,
    query: str | None,
    decision: str,
    reviewer: str,
    comment: str,
    max_items: int,
) -> dict[str, Any]:
    transition = {
        "approve": ({"draft", "testing"}, "approved"),
        "activate": ({"approved"}, "active"),
        "approve_and_activate": ({"draft", "testing", "approved"}, "active"),
        "return": ({"draft", "testing", "approved"}, "draft"),
        "reject": ({"draft", "testing", "approved"}, "draft"),
    }.get(decision)
    if transition is None:
        raise ValueError("不支持的批量审核动作")
    allowed_statuses, target_status = transition
    clauses: list[str] = []
    params: list[Any] = []
    if kind:
        clauses.append("kind = ?")
        params.append(kind)
    if source_id:
        clauses.append("source_id = ?")
        params.append(source_id)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if query and query.strip():
        escaped = (
            query.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        clauses.append(
            "(external_id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' "
            "OR summary LIKE ? ESCAPE '\\' OR product LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern] * 4)
    allowed_status_list = sorted(allowed_statuses)
    clauses.append(
        f"status IN ({', '.join('?' for _ in allowed_status_list)})"
    )
    params.extend(allowed_status_list)
    where = f"WHERE {' AND '.join(clauses)}"
    timestamp = now_iso()
    updated = 0
    skipped = 0
    with transaction() as connection:
        rows = connection.execute(
            f"""
            SELECT id, status FROM knowledge_items
            {where}
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (*params, max_items),
        ).fetchall()
        for row in rows:
            connection.execute(
                """
                UPDATE knowledge_items
                SET status = ?, reviewed_at = ?, reviewed_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (target_status, timestamp, reviewer, timestamp, row["id"]),
            )
            connection.execute(
                """
                INSERT INTO knowledge_reviews
                  (id, item_id, decision, reviewer, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("kreview"),
                    row["id"],
                    decision,
                    reviewer,
                    comment[:1000] or "批量审核",
                    timestamp,
                ),
            )
            updated += 1
    remaining_row = fetch_one(
        f"SELECT COUNT(*) AS count FROM knowledge_items {where}",
        tuple(params),
    )
    remaining = int(remaining_row["count"]) if remaining_row else 0
    audit(
        "proj_default",
        reviewer,
        "knowledge_item.bulk_review",
        "knowledge_item",
        "bulk",
        {
            "kind": kind,
            "source_id": source_id,
            "status": status,
            "decision": decision,
            "target_status": target_status,
            "matched": len(rows),
            "updated": updated,
            "skipped": skipped,
            "remaining": remaining,
        },
    )
    return {
        "matched": len(rows),
        "updated": updated,
        "skipped": skipped,
        "remaining": remaining,
        "target_status": target_status,
    }


def list_knowledge_relations(
    *,
    source_type: str | None = None,
    source_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in (
        ("source_type", source_type),
        ("source_id", source_id),
        ("target_type", target_type),
        ("target_id", target_id),
    ):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = fetch_all(
        f"""
        SELECT * FROM knowledge_relations
        {where}
        ORDER BY created_at DESC
        """,
        tuple(params),
    )
    return [_decode_relation(row) for row in rows]


def create_knowledge_relation(
    *,
    source_type: str,
    source_id: str,
    relation: str,
    target_type: str,
    target_id: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    relation_id = new_id("krel")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO knowledge_relations
          (id, source_type, source_id, relation, target_type, target_id,
           evidence_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_type, source_id, relation, target_type, target_id)
        DO UPDATE SET evidence_json = excluded.evidence_json
        """,
        (
            relation_id,
            source_type,
            source_id,
            relation,
            target_type,
            target_id,
            json.dumps(evidence, ensure_ascii=False),
            timestamp,
        ),
    )
    audit(
        "proj_default",
        "本地操作员",
        "knowledge_relation.created",
        "knowledge_relation",
        relation_id,
        {
            "source": f"{source_type}:{source_id}",
            "relation": relation,
            "target": f"{target_type}:{target_id}",
        },
    )
    row = fetch_one(
        """
        SELECT * FROM knowledge_relations
        WHERE source_type = ? AND source_id = ? AND relation = ?
          AND target_type = ? AND target_id = ?
        """,
        (source_type, source_id, relation, target_type, target_id),
    )
    if row is None:
        raise RuntimeError("知识关系写入后无法读取")
    return _decode_relation(row)
