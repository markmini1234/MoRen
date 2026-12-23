"""候选合并去重 + PoC 硬门禁（No exploit, no report）。

合并多来源候选（codex/agent_loop/native/codex JSON 等）按"端点+问题桶"签名去重；
只有 CONFIRMED（经证据门禁复测通过）才计入报告/门禁，其余进"待复核"不计入。
"""

from __future__ import annotations

from typing import Any

from .finding_dedupe import finding_signature

_SEV_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}


def _sev(value: Any) -> int:
    return _SEV_ORDER.get(str(value or "").upper(), 0)


def reconcile_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """按签名合并去重，再按 PoC 门禁切分为 confirmed / unconfirmed。"""
    order: list[tuple[str, str, str]] = []
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        path, bucket = finding_signature(
            str(finding.get("title") or ""), str(finding.get("endpoint") or "")
        )
        asset = str(finding.get("asset") or "").strip().rstrip("/").lower()
        sig = (asset, path, bucket)
        item = dict(finding)
        item["_merged_ids"] = [str(finding.get("id") or "")] if finding.get("id") else []
        if sig in groups:
            existing = groups[sig]
            existing["_merged_ids"].extend(item["_merged_ids"])
            # 确认优先：任一为 CONFIRMED 则整组视为 CONFIRMED（保留确认项的字段/证据）
            if (
                str(item.get("status") or "").upper() == "CONFIRMED"
                and str(existing.get("status") or "").upper() != "CONFIRMED"
            ):
                merged_ids = existing["_merged_ids"]
                existing.clear()
                existing.update(item)
                existing["_merged_ids"] = merged_ids
            incoming_confirmed = str(item.get("status") or "").upper() == "CONFIRMED"
            existing_confirmed = str(existing.get("status") or "").upper() == "CONFIRMED"
            if _sev(item.get("severity")) > _sev(existing.get("severity")) and (
                incoming_confirmed or not existing_confirmed
            ):
                existing["severity"] = item.get("severity")
            continue
        groups[sig] = item
        order.append(sig)
    merged = [groups[s] for s in order]
    confirmed = [
        m for m in merged if str(m.get("status") or "").upper() == "CONFIRMED"
    ]
    unconfirmed = [
        m
        for m in merged
        if str(m.get("status") or "").upper() not in {"CONFIRMED", "FALSE_POSITIVE", "FIXED"}
    ]
    closed = [
        m
        for m in merged
        if str(m.get("status") or "").upper() in {"FALSE_POSITIVE", "FIXED"}
    ]
    return {
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "closed": closed,
        "duplicates_merged": len(findings) - len(merged),
        "total_after_dedupe": len(merged),
    }
