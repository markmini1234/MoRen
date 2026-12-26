"""角色智能化执行单元（MVP）：把 Research / Validation 两个角色变成会推理的执行体。

每个 run 用角色的 mission/forbidden/工具白名单 + 阶段能力注入 + 阶段事实拼系统提示，
调模型产出结构化产物；产物仍须通过确定性 Evidence Verifier 才可能确认。
"""

from __future__ import annotations

import json
from typing import Any

from ..agent_capabilities import build_agent_capability_context
from ..knowledge_coverage import coverage_line
from ..knowledge_router import (
    render_knowledge_packet,
    resolve_knowledge_for_text,
)
from .attack_skills import route_and_prompt
from .team import AGENT_ROLES_BY_ID

RESEARCH_ACTIONS = set(AGENT_ROLES_BY_ID["vulnerability_research"].actions)
VALIDATION_ACTIONS = set(AGENT_ROLES_BY_ID["exploit_validation"].actions)


def _render_capabilities(
    role_id: str,
    stage_id: str,
    context_text: str,
    *,
    product: str = "",
    version: str = "",
    cwe: str = "",
    knowledge_packet: dict[str, Any] | None = None,
) -> str:
    try:
        payload = build_agent_capability_context(
            role_id=role_id,
            stage_id=stage_id,
            mode="web",
            context_text=context_text,
            max_skills=3,
            max_prompts=2,
        )
    except (ValueError, TypeError):
        return ""
    parts: list[str] = []
    for item in payload.get("items") or []:
        bits = [str(item.get("title") or item.get("id") or "")]
        for key in ("steps", "instructions", "required_evidence", "stop_conditions"):
            value = item.get(key)
            if isinstance(value, list):
                bits.extend(str(entry) for entry in value)
        excerpt = item.get("guide_excerpt")
        if excerpt:
            bits.append(str(excerpt))
        rendered = " / ".join(bit for bit in bits if bit)
        if rendered:
            parts.append(rendered)
    if knowledge_packet is None:
        knowledge_packet = resolve_knowledge_for_text(
            role_id=role_id,
            stage_id=stage_id,
            text=context_text,
            product=product,
            version=version,
            cwe=cwe,
        )
    rendered_knowledge = render_knowledge_packet(knowledge_packet)
    if rendered_knowledge:
        parts.append(rendered_knowledge)
    return "\n".join(parts)


def role_system_prompt(
    role_id: str,
    stage_id: str,
    context_text: str,
    *,
    product: str = "",
    version: str = "",
    cwe: str = "",
    knowledge_packet: dict[str, Any] | None = None,
) -> str:
    role = AGENT_ROLES_BY_ID[role_id]
    capabilities = _render_capabilities(
        role_id,
        stage_id,
        context_text,
        product=product,
        version=version,
        cwe=cwe,
        knowledge_packet=knowledge_packet,
    )
    lines = [
        f"你是 {role.name}（{role.title}）。",
        f"使命：{role.mission}",
        f"允许动作（工具白名单，只能用这些）：{', '.join(role.actions)}",
        f"禁止：{', '.join(role.forbidden)}",
        f"输出契约：{', '.join(role.output_contract)}",
        "只输出严格 JSON，不要任何多余文字或解释。",
    ]
    if capabilities:
        lines.append("【可参考的能力/技能片段】\n" + capabilities[:7600])
    return "\n".join(lines)


async def run_research_role(
    provider: Any,
    *,
    target: str,
    observations: list[str],
    hypotheses: list[str],
    gaps: list[str],
    max_items: int = 8,
    knowledge_packet: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Research 角色：结合观测/知识/缺口产出最小验证计划（结构化）。"""

    context_text = " ".join(observations + hypotheses)[:2000]
    system = role_system_prompt(
        "vulnerability_research",
        "research",
        " ".join(observations + hypotheses + gaps),
        knowledge_packet=knowledge_packet,
    )
    skill_route = route_and_prompt(
        " ".join(observations + hypotheses + gaps)
    )
    if skill_route.get("prompt"):
        system += (
            "\n\n" + skill_route["prompt"]
            + "\n（该攻击技能只提供方法与载荷，不改变授权范围，也不能直接确认漏洞；仍需证据门禁。）"
        )
    try:
        system += "\n\n" + coverage_line()
    except Exception:  # noqa: BLE001 - 覆盖地图仅提示增强
        pass
    user = (
        f"目标：{target}\n"
        f"已观测接口/路径（可参考）：{json.dumps(observations[:40], ensure_ascii=False)}\n"
        f"已有假设：{json.dumps(hypotheses[:20], ensure_ascii=False)}\n"
        f"覆盖缺口（优先）：{json.dumps(gaps[:12], ensure_ascii=False)}\n\n"
        "请设计最小、可对照的验证计划。返回 JSON："
        '{"plan":[{"hypothesis":"","domain":"","action":"safe_http_probe|query_knowledge|'
        'cve_lookup|build_validation_plan","method":"GET|POST|PUT|PATCH|DELETE","path":"",'
        '"expected_signal":"","control":"","priority":"high|medium|low"}],"notes":""}。'
        "action 只能是允许动作；只做无需审批的低影响只读计划，禁止状态变更与破坏性载荷。"
    )
    data = await provider._complete_json(system, user)
    plan: list[dict[str, Any]] = []
    for item in (data.get("plan") or [])[:max_items]:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip()
        if action and action not in RESEARCH_ACTIONS:
            continue
        plan.append(
            {
                "hypothesis": str(item.get("hypothesis") or "")[:200],
                "domain": str(item.get("domain") or "")[:40],
                "action": action or "build_validation_plan",
                "method": str(item.get("method") or "GET").upper()[:8],
                "path": str(item.get("path") or "")[:300],
                "expected_signal": str(item.get("expected_signal") or "")[:200],
                "control": str(item.get("control") or "")[:200],
                "priority": str(item.get("priority") or "medium")[:10],
            }
        )
    return {
        "plan": plan,
        "notes": str(data.get("notes") or "")[:500],
        "attack_skill": skill_route.get("skill_id", ""),
    }


async def run_validation_role(
    provider: Any,
    *,
    target: str,
    finding: dict[str, Any],
    evidence_summary: str,
) -> dict[str, Any]:
    """Validation 角色：对已收集证据做独立裁决建议（不直接确认，供 Verifier 参考）。"""

    context_text = (
        f"{finding.get('title') or ''} {finding.get('endpoint') or ''} "
        f"{evidence_summary[:1200]}"
    )
    system = role_system_prompt(
        "exploit_validation",
        "validate",
        context_text,
        cwe=str(finding.get("cwe") or ""),
    )
    skill_route = route_and_prompt(
        f"{finding.get('title') or ''} {finding.get('endpoint') or ''}"
    )
    if skill_route.get("prompt"):
        system += (
            "\n\n" + skill_route["prompt"]
            + "\n（该攻击技能只提供方法与载荷，不改变授权范围，也不能直接确认漏洞；仍需证据门禁。）"
        )
    user = (
        f"目标：{target}\n"
        f"候选漏洞：{str(finding.get('title') or '')}\n"
        f"端点：{str(finding.get('endpoint') or '')}\n"
        f"证据摘要：{evidence_summary[:1500]}\n\n"
        "请独立判断该候选是否被证据支持。返回 JSON："
        '{"verdict":"confirmed|refuted|inconclusive","reason":"","cwe":"CWE-xxx"}。'
        "只在证据充分时给 confirmed；证据不足给 inconclusive。"
    )
    data = await provider._complete_json(system, user)
    verdict = str(data.get("verdict") or "").lower()
    if verdict not in {"confirmed", "refuted", "inconclusive"}:
        verdict = "inconclusive"
    return {
        "verdict": verdict,
        "reason": str(data.get("reason") or "")[:300],
        "cwe": str(data.get("cwe") or "")[:20],
        "attack_skill": skill_route.get("skill_id", ""),
    }
