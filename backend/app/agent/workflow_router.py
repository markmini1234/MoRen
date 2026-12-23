from __future__ import annotations

from typing import Any


EXPLICIT_DOMAIN_SCENARIOS = {
    "authentication",
    "access_control",
    "injection",
    "xss",
    "ssrf",
    "file_deserialization",
    "business_logic",
}

VERIFICATION_MARKERS = (
    "验证",
    "复现",
    "利用",
    "检查",
    "测试",
    "verify",
    "validate",
    "exploit",
    "reproduce",
)


def decide_workflow_route(
    *,
    prompt: str,
    scenario: Any,
    recon_summary: dict[str, Any],
    coverage: dict[str, Any],
) -> dict[str, Any]:
    lowered = prompt.lower()
    verification_intent = any(
        marker in lowered
        for marker in VERIFICATION_MARKERS
    )
    parameterized = recon_summary.get("parameterized_endpoints") or []
    path_recon = coverage.get("path_recon") or {}
    discovered = [
        *(
            path_recon.get("discovered_paths") or []
        ),
        *(
            recon_summary.get("discovered_same_origin_paths") or []
        ),
    ]
    explicit_domain = str(getattr(scenario, "id", "")) in (
        EXPLICIT_DOMAIN_SCENARIOS
    )
    has_entry = bool(parameterized) or len(set(discovered)) >= 2
    if explicit_domain and verification_intent and has_entry:
        return {
            "route": "direct_validation",
            "skip_analysis": True,
            "skip_research": False,
            "confidence": "high" if parameterized else "medium",
            "reason": (
                f"已识别明确漏洞域“{getattr(scenario, 'label', scenario)}”，"
                "且存在参数化入口或已发现路径；按验证优先路由，"
                "跳过 Analysis 以节省模型和请求预算。"
            ),
            "basis": {
                "explicit_domain": True,
                "verification_intent": True,
                "parameterized_endpoints": len(parameterized),
                "discovered_paths": len(set(discovered)),
            },
        }
    return {
        "route": "standard",
        "skip_analysis": False,
        "skip_research": False,
        "confidence": "high",
        "reason": (
            "未同时满足“明确漏洞域、验证意图、可验证入口”三个条件，"
            "保留 Analysis 阶段以先建立假设和反证条件。"
        ),
        "basis": {
            "explicit_domain": explicit_domain,
            "verification_intent": verification_intent,
            "parameterized_endpoints": len(parameterized),
            "discovered_paths": len(set(discovered)),
        },
    }
