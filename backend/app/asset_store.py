from __future__ import annotations

import json
from typing import Any

from .db import fetch_all, fetch_one, new_id, now_iso, transaction


def record_asset_observation(
    *,
    organization_id: str,
    asset_id: str,
    task_id: str,
    source: str,
    attributes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    observation_id = new_id("aobs")
    timestamp = now_iso()
    with transaction() as connection:
        connection.execute(
            """
            INSERT INTO asset_observations
              (id, organization_id, asset_id, task_id, source,
               attributes_json, observed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_id, task_id, source) DO UPDATE SET
              attributes_json = excluded.attributes_json,
              observed_at = excluded.observed_at
            """,
            (
                observation_id,
                organization_id,
                asset_id,
                task_id,
                source,
                json.dumps(attributes or {}, ensure_ascii=False),
                timestamp,
            ),
        )
    row = fetch_one(
        """
        SELECT * FROM asset_observations
        WHERE asset_id = ? AND task_id = ? AND source = ?
        """,
        (asset_id, task_id, source),
    )
    if row is None:
        raise RuntimeError("资产观察记录写入后无法读取")
    row["attributes"] = json.loads(row.pop("attributes_json") or "{}")
    return row


def list_asset_inventory(
    organization_id: str,
    *,
    kind: str | None = None,
    query: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    clauses = ["a.organization_id = ?"]
    params: list[Any] = [organization_id]
    if kind:
        clauses.append("a.kind = ?")
        params.append(kind)
    if query and query.strip():
        pattern = f"%{query.strip()}%"
        clauses.append(
            "(a.natural_key LIKE ? OR a.label LIKE ? OR a.attributes LIKE ?)"
        )
        params.extend([pattern, pattern, pattern])
    where = " AND ".join(clauses)
    total_row = fetch_one(
        f"SELECT COUNT(*) AS total FROM asset_nodes a WHERE {where}",
        tuple(params),
    )
    rows = fetch_all(
        f"""
        SELECT
          a.*,
          COUNT(DISTINCT o.task_id) AS task_count,
          GROUP_CONCAT(DISTINCT o.source) AS sources,
          MAX(o.observed_at) AS last_observed_at
        FROM asset_nodes a
        LEFT JOIN asset_observations o ON o.asset_id = a.id
        WHERE {where}
        GROUP BY a.id
        ORDER BY a.last_seen_at DESC, a.id DESC
        LIMIT ? OFFSET ?
        """,
        (*params, limit, offset),
    )
    items: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["attributes"] = json.loads(
            item.pop("attributes") or "{}"
        )
        item["asset_risk"] = json.loads(
            item.pop("asset_risk") or "{}"
        )
        item["sources"] = sorted(
            {
                value
                for value in str(item.pop("sources") or "").split(",")
                if value
            }
        )
        item["task_count"] = int(item.get("task_count") or 0)
        items.append(item)
    return {
        "items": items,
        "total": int(total_row["total"]) if total_row else 0,
        "limit": limit,
        "offset": offset,
    }
