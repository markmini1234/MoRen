#!/usr/bin/env python3
"""Build the executable matcher index from imported zhishiku fingerprint items."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.fingerprint_engine import _matcher_tokens  # noqa: E402

SUPPORTED = {
    "favicon",
    "wappalyzer",
    "kscan",
    "fingerprinthub-web",
    "goby",
    "dismap",
    "fofa",
    "fingers",
    "p1finger",
    "tide",
    "nuclei-http",
    "ehole",
    "whatweb",
}
LEGACY_HTTP_ENGINES = {
    "fingers",
    "p1finger",
    "tide",
    "nuclei-http",
    "ehole",
    "whatweb",
}


def matcher_key(engine: str, matcher: dict) -> str:
    if engine == "favicon":
        return f"{matcher.get('hash_type') or 'mmh3'}:{matcher.get('value') or ''}"
    return ""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(ROOT / "data" / "aipentest.db"))
    args = parser.parse_args()
    db_path = Path(args.db).resolve()
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            connection.execute("DELETE FROM fingerprint_matchers")
            batch: list[tuple[str, str, str, str, str]] = []
            total = 0
            for item_id, product, payload_json in connection.execute(
                "SELECT id, product, payload_json FROM knowledge_items "
                "WHERE kind = 'fingerprint' AND status = 'active'"
            ):
                payload = json.loads(payload_json or "{}")
                match = payload.get("match")
                if not isinstance(match, dict):
                    continue
                engine = str(match.get("engine") or match.get("type") or "")
                matchers: list[dict] = []
                if engine == "unified" or isinstance(match.get("matchers"), list):
                    matchers = [
                        entry
                        for entry in match.get("matchers") or []
                        if isinstance(entry, dict)
                    ]
                elif match.get("type") == "wappalyzer" and isinstance(
                    match.get("detections"), dict
                ):
                    matchers = [
                        {
                            "engine": "wappalyzer",
                            "detections": match["detections"],
                        }
                    ]
                elif str(match.get("type") or "") in LEGACY_HTTP_ENGINES:
                    matchers = [{"engine": str(match["type"]), **match}]
                for entry in matchers:
                    entry_engine = str(entry.get("engine") or entry.get("type") or engine)
                    if entry_engine not in SUPPORTED:
                        continue
                    batch.append(
                        (
                            item_id,
                            entry_engine,
                            matcher_key(entry_engine, entry),
                            json.dumps(entry, ensure_ascii=False, separators=(",", ":")),
                            product,
                        )
                    )
                    if len(batch) >= 2000:
                        connection.executemany(
                            "INSERT INTO fingerprint_matchers "
                            "(knowledge_item_id, engine, match_key, matcher_json, product) "
                            "VALUES (?, ?, ?, ?, ?)",
                            batch,
                        )
                        total += len(batch)
                        batch.clear()
            if batch:
                connection.executemany(
                    "INSERT INTO fingerprint_matchers "
                    "(knowledge_item_id, engine, match_key, matcher_json, product) "
                    "VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                total += len(batch)
            connection.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS fingerprint_matcher_fts USING fts5(
                  tokens,
                  tokenize='unicode61'
                )
                """
            )
            connection.execute("DELETE FROM fingerprint_matcher_fts")
            connection.executemany(
                "INSERT INTO fingerprint_matcher_fts(rowid, tokens) VALUES (?, ?)",
                (
                    (
                        int(matcher_id),
                        " ".join(
                            _matcher_tokens(str(matcher_json or ""))
                        ),
                    )
                    for matcher_id, matcher_json in connection.execute(
                        "SELECT id, matcher_json FROM fingerprint_matchers ORDER BY id"
                    )
                ),
            )
            print(f"done: {total} executable matchers indexed")
    finally:
        connection.close()


if __name__ == "__main__":
    main()
