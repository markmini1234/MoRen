#!/usr/bin/env python3
"""Import the full zhishiku fingerprint pack into AIPentest knowledge_items."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_NAME = "zhishiku 指纹库（全量）"
SOURCE_ID = "ksource_zhishiku_fingerprints"
DOCUMENT_ID = "kdoc_zhishiku_fingerprints"
PACK_VERSION = "1.0.0"
SNAPSHOT = "2026-12-08"


def normalized_product(value: str) -> str:
    return re.sub(r"[_\s-]+", " ", value.strip().lower()).strip()[:160]


def parse_json_text(value: object) -> object:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def open_rows(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return path.open("r", encoding="utf-8")


def backup_database(db_path: Path) -> Path:
    backup_dir = db_path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    target = backup_dir / (
        f"aipentest-before-fingerprints-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}.db"
    )
    source = sqlite3.connect(db_path)
    try:
        dest = sqlite3.connect(target)
        try:
            source.backup(dest)
        finally:
            dest.close()
    finally:
        source.close()
    return target


def make_item(row: dict[str, object], timestamp: str) -> tuple:
    dataset = str(row.get("_dataset") or "")
    name = str(row.get("name") or "").strip()
    original_id = str(row.get("id") or "").strip()
    source = str(row.get("source") or "").strip()
    kind = str(row.get("kind") or "").strip()
    match = parse_json_text(row.get("match"))
    meta = parse_json_text(row.get("meta"))
    if isinstance(meta, dict):
        descriptions = meta.get("descriptions")
        if isinstance(descriptions, list):
            description = "；".join(str(item) for item in descriptions if str(item).strip())
        else:
            description = str(meta.get("description") or "")
        aliases = meta.get("aliases")
        if not isinstance(aliases, list):
            aliases = []
    else:
        description = ""
        aliases = []
    if not description:
        description = f"{dataset} · {kind} · {source}"
    summary = description.strip()[:4000]
    external_id = f"zhishiku:{dataset}:{row.get('rid')}"
    fingerprint_id = "kid_fp_" + hashlib.sha1(external_id.encode()).hexdigest()[:24]
    payload = {
        "dataset": dataset,
        "zhishiku_id": original_id,
        "name": name,
        "source": source,
        "kind": kind,
        "kinds": row.get("kinds") or [],
        "origins": row.get("origins") or [],
        "aliases": aliases,
        "match": match,
        "meta": meta,
        "raw_ref": row.get("raw_ref") or "",
        "snapshot": SNAPSHOT,
    }
    serialized = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    content_hash = hashlib.sha256(serialized.encode()).hexdigest()
    confidence = 0.55 if dataset == "unified" else 0.5
    return (
        fingerprint_id,
        "fingerprint",
        external_id,
        name[:240],
        summary,
        "",
        "",
        normalized_product(name),
        "",
        "active",
        PACK_VERSION,
        confidence,
        SOURCE_ID,
        f"local://zhishiku/fingerprints/{dataset}/{row.get('rid')}",
        DOCUMENT_ID,
        content_hash,
        "zhishiku 指纹库同步；原始来源见 payload；未在线复核",
        serialized,
        timestamp,
        timestamp,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="JSONL / JSONL.GZ export of zhishiku fingerprints")
    parser.add_argument("--db", default=str(ROOT / "data" / "aipentest.db"))
    parser.add_argument("--no-backup", action="store_true")
    args = parser.parse_args()

    db_path = Path(args.db).resolve()
    input_path = Path(args.input).resolve()
    if not args.no_backup:
        print(f"backup -> {backup_database(db_path)}")

    timestamp = datetime.now(UTC).isoformat(timespec="seconds")
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = NORMAL")
    try:
        with connection:
            existing_source = connection.execute(
                "SELECT id FROM knowledge_sources WHERE name = ?",
                (SOURCE_NAME,),
            ).fetchone()
            source_id = existing_source[0] if existing_source else SOURCE_ID
            connection.execute(
                """
                INSERT INTO knowledge_sources
                  (id, name, kind, url, trust_level, license_note,
                   metadata_json, enabled, created_at, updated_at)
                VALUES (?, ?, 'fingerprint_pack', ?, 3, ?, ?, 1, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                  kind = excluded.kind,
                  url = excluded.url,
                  trust_level = excluded.trust_level,
                  license_note = excluded.license_note,
                  metadata_json = excluded.metadata_json,
                  enabled = 1,
                  updated_at = excluded.updated_at
                """,
                (
                    source_id,
                    SOURCE_NAME,
                    "local://zhishiku/fingerprint_db",
                    "zhishiku 指纹库（旧库 + 统一库），未在线复核",
                    json.dumps({"snapshot": SNAPSHOT, "datasets": ["legacy", "unified"]}),
                    timestamp,
                    timestamp,
                ),
            )
            connection.execute(
                "INSERT OR IGNORE INTO knowledge_documents "
                "(id, source_id, title, url, content_hash, content_text, status, "
                "parser_version, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    DOCUMENT_ID,
                    source_id,
                    "zhishiku 指纹库全量快照",
                    "local://zhishiku/fingerprint_db",
                    hashlib.sha256(SNAPSHOT.encode()).hexdigest(),
                    json.dumps({"snapshot": SNAPSHOT, "source": "zhishiku fingerprint_db"}),
                    "imported",
                    "zhishiku-fingerprint-v1",
                    timestamp,
                ),
            )
            connection.execute(
                "DELETE FROM knowledge_items WHERE source_id = ?",
                (source_id,),
            )
            batch: list[tuple] = []
            total = 0
            with open_rows(input_path) as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    batch.append(make_item(row, timestamp))
                    if len(batch) >= 500:
                        connection.executemany(
                            """
                            INSERT INTO knowledge_items
                              (id, kind, external_id, title, summary, severity, cwe,
                               product, version_range, status, version, confidence,
                               source_id, source_url, document_id, content_hash,
                               license_note, payload_json, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            batch,
                        )
                        total += len(batch)
                        batch.clear()
                        if total % 50000 == 0:
                            print(f"imported {total}")
            if batch:
                connection.executemany(
                    """
                    INSERT INTO knowledge_items
                      (id, kind, external_id, title, summary, severity, cwe,
                       product, version_range, status, version, confidence,
                       source_id, source_url, document_id, content_hash,
                       license_note, payload_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    batch,
                )
                total += len(batch)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_status_product "
                "ON knowledge_items(kind, status, product)"
            )
            print(f"done: {total} fingerprint items imported from {input_path.name}")
    finally:
        connection.close()


if __name__ == "__main__":
    main()
