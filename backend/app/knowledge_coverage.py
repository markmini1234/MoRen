"""Tradecraft 风格的"知识覆盖地图"：把本地知识/技能覆盖压成一行注入角色提示。

让 Research/Validation 角色知道"本地有哪些类别的知识/技能可用"，避免盲查或重复造轮子。
"""

from __future__ import annotations

from typing import Any

from .db import fetch_all


def knowledge_coverage_map() -> dict[str, Any]:
    kinds: dict[str, int] = {}
    try:
        rows = fetch_all(
            "SELECT kind, COUNT(*) AS c FROM knowledge_items "
            "WHERE status = 'active' GROUP BY kind"
        )
        kinds = {str(r["kind"]): int(r["c"]) for r in rows}
    except Exception:  # noqa: BLE001 - 覆盖地图是提示增强，失败不应中断
        kinds = {}
    try:
        from .agent.attack_skills import ATTACK_SKILLS

        skill_ids = [s.id for s in ATTACK_SKILLS]
    except Exception:  # noqa: BLE001
        skill_ids = []
    return {"kinds": kinds, "attack_skills": skill_ids, "skill_count": len(skill_ids)}


def coverage_line() -> str:
    mapping = knowledge_coverage_map()
    kinds = ", ".join(f"{k}={v}" for k, v in sorted(mapping["kinds"].items()))
    skills = ", ".join(mapping["attack_skills"][:30])
    return (
        f"本地知识覆盖：{kinds or '无'}；攻击技能 {mapping['skill_count']} 类"
        + (f"（{skills}）" if skills else "")
    )
