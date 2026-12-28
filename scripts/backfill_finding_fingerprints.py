#!/usr/bin/env python3
"""按统一指纹公式回填历史 findings 的 fingerprint，并合并同一组织内的重复项。

只处理非源码证据（evidence_kind != "source"）的历史发现；源码审计发现的
fingerprint 仍然按文件/行号/规则计算，不在本脚本处理范围内。

默认 dry-run，只打印统计；追加 --apply 才会在一个事务内真正写库。
回填前会先备份数据库到 data/backups（可用 --backup-dir 指定）。
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.finding_dedupe import canonical_finding_fingerprint  # noqa: E402

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}


def default_db_path() -> Path:
    try:
        from app.config import config

        return config.db_path
    except Exception:  # pragma: no cover - 仅在无法导入应用配置时兜底
        data_dir = Path((ROOT / "data")).resolve()
        return data_dir / "aipentest.db"


def _parse_evidence(evidence_text: str | None) -> dict[str, Any]:
    if not evidence_text:
        return {}
    try:
        evidence = json.loads(evidence_text)
    except json.JSONDecodeError:
        return {}
    return evidence if isinstance(evidence, dict) else {}


def _is_source_finding(evidence_text: str | None) -> bool:
    return _parse_evidence(evidence_text).get("evidence_kind") == "source"


def _evidence_hint(evidence_text: str | None) -> str:
    evidence = _parse_evidence(evidence_text)
    return " ".join(
        str(evidence.get(key) or "")
        for key in ("url", "request", "verification")
    )


def _keeper_sort_key(row: sqlite3.Row) -> tuple[int, int, str, str]:
    return (
        1 if str(row["status"]).upper() == "CONFIRMED" else 0,
        SEVERITY_RANK.get(str(row["severity"]).upper(), 0),
        str(row["updated_at"] or ""),
        str(row["id"]),
    )


def plan_backfill(
    connection: sqlite3.Connection, organization: str = ""
) -> dict[str, Any]:
    organization = organization.strip()
    if organization:
        rows = connection.execute(
            "SELECT f.id, f.task_id, f.organization_id, f.title, f.severity, "
            "f.status, f.asset, f.endpoint, f.evidence, f.fingerprint, f.updated_at "
            "FROM findings f JOIN organizations o ON o.id = f.organization_id "
            "WHERE f.organization_id = ? OR o.name = ? ORDER BY f.id",
            (organization, organization),
        ).fetchall()
    else:
        rows = connection.execute(
            "SELECT id, task_id, organization_id, title, severity, status, asset, "
            "endpoint, evidence, fingerprint, updated_at FROM findings ORDER BY id"
        ).fetchall()
    source_count = 0
    groups: dict[tuple[str, str], list[sqlite3.Row]] = defaultdict(list)
    new_fingerprints: dict[str, str] = {}
    for row in rows:
        if _is_source_finding(row["evidence"]):
            source_count += 1
            continue
        new_fp = canonical_finding_fingerprint(
            str(row["asset"] or ""),
            str(row["title"] or ""),
            str(row["endpoint"] or ""),
            _evidence_hint(row["evidence"]),
        )
        new_fingerprints[str(row["id"])] = new_fp
        groups[(str(row["organization_id"] or ""), new_fp)].append(row)
    merge_groups = {
        key: group_rows
        for key, group_rows in groups.items()
        if len(group_rows) > 1
        or str(group_rows[0]["fingerprint"] or "") != key[1]
    }
    unchanged = len(rows) - source_count - sum(
        len(group_rows) for group_rows in merge_groups.values()
    )
    return {
        "total": len(rows),
        "source_skipped": source_count,
        "unchanged": unchanged,
        "rekey_groups": merge_groups,
        "new_fingerprints": new_fingerprints,
    }


def _reassign_bindings(
    connection: sqlite3.Connection, old_id: str, keeper_id: str
) -> int:
    cursor = connection.execute(
        "UPDATE OR IGNORE finding_traffic_bindings SET finding_id = ? "
        "WHERE finding_id = ?",
        (keeper_id, old_id),
    )
    moved = cursor.rowcount
    connection.execute(
        "DELETE FROM finding_traffic_bindings WHERE finding_id = ?", (old_id,)
    )
    return max(0, moved)


def _reassign_attachments(
    connection: sqlite3.Connection, old_id: str, keeper_id: str
) -> int:
    cursor = connection.execute(
        "UPDATE finding_attachments SET finding_id = ? WHERE finding_id = ?",
        (keeper_id, old_id),
    )
    return max(0, cursor.rowcount)


def _merge_exploration_node(
    connection: sqlite3.Connection,
    old_row: sqlite3.Row,
    keeper_row: sqlite3.Row,
) -> None:
    old_node_id = f"finding:{old_row['id']}"
    keeper_node_id = f"finding:{keeper_row['id']}"
    old_node = connection.execute(
        "SELECT id, task_id, payload_json FROM exploration_nodes WHERE id = ?",
        (old_node_id,),
    ).fetchone()
    if old_node is None:
        return
    keeper_node = connection.execute(
        "SELECT id, task_id FROM exploration_nodes WHERE id = ?",
        (keeper_node_id,),
    ).fetchone()
    if keeper_node is not None and str(keeper_node["task_id"]) == str(old_node["task_id"]):
        edges = connection.execute(
            "SELECT id, source_id, target_id, relation, evidence_json, created_at "
            "FROM exploration_edges WHERE source_id = ? OR target_id = ?",
            (old_node_id, old_node_id),
        ).fetchall()
        for edge in edges:
            source_id = keeper_node_id if edge["source_id"] == old_node_id else edge["source_id"]
            target_id = keeper_node_id if edge["target_id"] == old_node_id else edge["target_id"]
            connection.execute(
                "INSERT OR IGNORE INTO exploration_edges "
                "(id, task_id, source_id, target_id, relation, evidence_json, created_at) "
                "SELECT ?, task_id, ?, ?, relation, ?, ? FROM exploration_edges WHERE id = ?",
                (
                    f"edge_merged_{edge['id']}",
                    source_id,
                    target_id,
                    edge["evidence_json"],
                    edge["created_at"],
                    edge["id"],
                ),
            )
        connection.execute(
            "DELETE FROM exploration_edges WHERE source_id = ? OR target_id = ?",
            (old_node_id, old_node_id),
        )
        connection.execute("DELETE FROM exploration_nodes WHERE id = ?", (old_node_id,))
        return
    if keeper_node is not None:
        edges = connection.execute(
            "SELECT id, source_id, target_id, relation, evidence_json, created_at "
            "FROM exploration_edges WHERE source_id = ? OR target_id = ?",
            (old_node_id, old_node_id),
        ).fetchall()
        for edge in edges:
            source_id = keeper_node_id if edge["source_id"] == old_node_id else edge["source_id"]
            target_id = keeper_node_id if edge["target_id"] == old_node_id else edge["target_id"]
            connection.execute(
                "INSERT OR IGNORE INTO exploration_edges "
                "(id, task_id, source_id, target_id, relation, evidence_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    f"edge_merged_{edge['id']}",
                    keeper_node["task_id"],
                    source_id,
                    target_id,
                    edge["relation"],
                    edge["evidence_json"],
                    edge["created_at"],
                ),
            )
    connection.execute(
        "DELETE FROM exploration_edges WHERE source_id = ? OR target_id = ?",
        (old_node_id, old_node_id),
    )
    connection.execute("DELETE FROM exploration_nodes WHERE id = ?", (old_node_id,))


def _rewrite_event_details(
    connection: sqlite3.Connection, old_id: str, keeper_id: str
) -> None:
    events = connection.execute(
        "SELECT id, payload FROM task_events WHERE payload LIKE ?",
        (f"%{old_id}%",),
    ).fetchall()
    for event in events:
        try:
            payload = json.loads(event["payload"])
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        changed = False
        if payload.get("finding_id") == old_id:
            payload["finding_id"] = keeper_id
            changed = True
        finding_ids = payload.get("finding_ids")
        if isinstance(finding_ids, list):
            replaced = [keeper_id if item == old_id else item for item in finding_ids]
            if replaced != finding_ids:
                payload["finding_ids"] = replaced
                changed = True
        if changed:
            connection.execute(
                "UPDATE task_events SET payload = ? WHERE id = ?",
                (json.dumps(payload, ensure_ascii=False), event["id"]),
            )


def _backup_database(db_path: Path, backup_dir: Path) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = backup_dir / f"{db_path.stem}-pre-fingerprint-backfill-{stamp}.db"
    counter = 1
    while destination.exists():
        destination = backup_dir / f"{db_path.stem}-pre-fingerprint-backfill-{stamp}-{counter}.db"
        counter += 1
    source = sqlite3.connect(str(db_path))
    try:
        target = sqlite3.connect(str(destination))
        with target:
            source.backup(target)
        target.close()
    finally:
        source.close()
    return destination


def apply_backfill(
    connection: sqlite3.Connection,
    groups: dict[tuple[str, str], list[sqlite3.Row]],
    new_fingerprints: dict[str, str],
) -> dict[str, int]:
    stats = Counter()
    replacements: dict[str, str] = {}
    for (_organization_id, new_fp), rows in sorted(groups.items()):
        keeper = max(rows, key=_keeper_sort_key)
        for row in rows:
            if row["id"] == keeper["id"]:
                continue
            stats["rows_removed"] += 1
            stats["bindings_moved"] += _reassign_bindings(
                connection, str(row["id"]), str(keeper["id"])
            )
            stats["attachments_moved"] += _reassign_attachments(
                connection, str(row["id"]), str(keeper["id"])
            )
            _merge_exploration_node(connection, row, keeper)
            _rewrite_event_details(connection, str(row["id"]), str(keeper["id"]))
            connection.execute("DELETE FROM findings WHERE id = ?", (row["id"],))
        for old_fp in {
            *{str(row["fingerprint"] or "") for row in rows},
            *(new_fingerprints.get(str(row["id"]), "") for row in rows),
        } - {new_fp, ""}:
            replacements[old_fp] = new_fp
        if str(keeper["fingerprint"] or "") != new_fp:
            connection.execute(
                "UPDATE findings SET fingerprint = ? WHERE id = ?",
                (new_fp, keeper["id"]),
            )
            stats["fingerprints_updated"] += 1
        connection.execute(
            "UPDATE findings SET updated_at = ? WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(timespec="milliseconds"), keeper["id"]),
        )
        stats["groups_processed"] += 1
    for old_fp, new_fp in replacements.items():
        connection.execute(
            "UPDATE coverage_entries SET evidence_ref = ? WHERE evidence_ref = ?",
            (new_fp, old_fp),
        )
    events = connection.execute(
        "SELECT id, payload FROM task_events "
        "WHERE payload LIKE '%\"fingerprint\"%' OR payload LIKE '%\"evidence_ref\"%'"
    ).fetchall()
    for event in events:
        try:
            payload = json.loads(event["payload"])
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict):
            continue
        changed = False
        for key in ("fingerprint", "evidence_ref"):
            old_value = payload.get(key)
            if isinstance(old_value, str) and old_value in replacements:
                payload[key] = replacements[old_value]
                changed = True
        if changed:
            connection.execute(
                "UPDATE task_events SET payload = ? WHERE id = ?",
                (json.dumps(payload, ensure_ascii=False), event["id"]),
            )
    return dict(stats)


def summarize(groups: dict[tuple[str, str], list[sqlite3.Row]]) -> dict[str, Any]:
    by_asset: Counter[str] = Counter()
    remove = 0
    for (_, _), rows in groups.items():
        keeper = max(rows, key=_keeper_sort_key)
        by_asset[str(keeper["asset"] or "")] += 1
        remove += len(rows) - 1
    return {
        "groups": len(groups),
        "rows_deleted": remove,
        "assets": by_asset,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=None, help="SQLite 数据库路径")
    parser.add_argument(
        "--organization",
        default="",
        help="只处理指定组织（组织 ID 或名称）；默认处理全部组织",
    )
    parser.add_argument("--apply", action="store_true", help="真正写库（默认只做 dry-run）")
    parser.add_argument(
        "--backup-dir",
        type=Path,
        default=ROOT / "data" / "backups",
        help="写库前的备份目录",
    )
    args = parser.parse_args()
    db_path = (args.db or default_db_path()).expanduser().resolve()
    if not db_path.exists():
        print(f"数据库不存在：{db_path}", file=sys.stderr)
        return 1

    connection = sqlite3.connect(str(db_path))
    connection.row_factory = sqlite3.Row
    try:
        plan = plan_backfill(connection, args.organization)
        groups = plan["rekey_groups"]
        summary = summarize(groups)
        rekeyed_rows = sum(
            1
            for rows in groups.values()
            for row in rows
            if str(row["fingerprint"] or "") != plan["new_fingerprints"].get(str(row["id"]), "")
        )
        print(f"数据库：{db_path}")
        print(
            f"总发现 {plan['total']} 条：源码类跳过 {plan['source_skipped']} 条，"
            f"无需变更 {plan['unchanged']} 条，指纹需重算 {rekeyed_rows} 条"
        )
        print(
            f"将形成 {summary['groups']} 个指纹分组，合并删除 {summary['rows_deleted']} 条重复记录"
        )
        for asset, count in summary["assets"].most_common(10):
            print(f"  {asset or '(空资产)'}: {count} 个分组")
        if not args.apply:
            print("dry-run 结束，未写入数据库；确认后可加 --apply 执行。")
            return 0
        connection.close()
        backup_path = _backup_database(db_path, args.backup_dir)
        print(f"已备份到：{backup_path}")
        connection = sqlite3.connect(str(db_path))
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            stats = apply_backfill(connection, groups, plan["new_fingerprints"])
        print(
            "回填完成：指纹更新 {fingerprints_updated} 条，合并删除 {rows_removed} 条，"
            "迁移流量绑定 {bindings_moved} 条，迁移附件 {attachments_moved} 条，"
            "处理 {groups_processed} 个分组".format(**stats)
        )
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
