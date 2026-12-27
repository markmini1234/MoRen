from __future__ import annotations

from typing import Any

from .db import fetch_one
from .evidence import validate_confirmation_evidence


RULE_BINDINGS: dict[str, tuple[str, ...]] = {
    "http-probe": ("RULE-NATIVE-HTTP-PROBE",),
    "native-source": ("RULE-NATIVE-SOURCE",),
    "native-source-analysis": ("RULE-SHANNON-RECONCILIATION",),
    "semgrep": ("RULE-SEMGREP-LOCAL",),
    "nuclei": ("RULE-NUCLEI-LOCAL",),
    "nmap": ("RULE-NMAP-LOCAL",),
    "codeql": ("RULE-CODEQL-LOCAL",),
    "zap": ("RULE-ZAP-BASELINE",),
}
VALIDATOR_BINDINGS = {
    "source": "VALIDATOR-SOURCE-EVIDENCE",
    "web": "VALIDATOR-HTTP-EVIDENCE",
    "tool": "VALIDATOR-HTTP-EVIDENCE",
    "browser": "VALIDATOR-HTTP-EVIDENCE",
    "oob": "VALIDATOR-HTTP-EVIDENCE",
    "concurrency": "VALIDATOR-HTTP-EVIDENCE",
    "differential": "VALIDATOR-HTTP-EVIDENCE",
}


def _active_knowledge_item(external_id: str, kind: str) -> dict[str, Any] | None:
    return fetch_one(
        """
        SELECT id, kind, external_id, title, version, status
        FROM knowledge_items
        WHERE kind = ? AND external_id = ? AND status = 'active'
        ORDER BY updated_at DESC
        LIMIT 1
        """,
        (kind, external_id),
    )


def resolve_rule_bindings(tool_id: str) -> list[dict[str, Any]]:
    bindings: list[dict[str, Any]] = []
    for external_id in RULE_BINDINGS.get(tool_id, ()):
        item = _active_knowledge_item(external_id, "rule")
        if item:
            bindings.append(
                {
                    "knowledge_item_id": item["id"],
                    "external_id": item["external_id"],
                    "title": item["title"],
                    "version": item["version"],
                    "status": item["status"],
                }
            )
    return bindings


def ensure_tool_rules_active(tool_id: str) -> list[dict[str, Any]]:
    expected = RULE_BINDINGS.get(tool_id)
    if not expected:
        return []
    bindings = resolve_rule_bindings(tool_id)
    if not bindings:
        raise ValueError(
            f"工具 {tool_id} 缺少 Active 规则元数据，已阻止执行"
        )
    return bindings


def validate_confirmation_with_registry(
    evidence: dict[str, Any],
) -> dict[str, Any]:
    evidence_kind = str(evidence.get("evidence_kind") or "web")
    validator_external_id = VALIDATOR_BINDINGS.get(
        evidence_kind,
        "VALIDATOR-HTTP-EVIDENCE",
    )
    validator = _active_knowledge_item(validator_external_id, "validator")
    if not validator:
        return {
            "allowed": False,
            "error": (
                f"确认所需验证器 {validator_external_id} 未注册或未启用，"
                "已降级为待人工复核。"
            ),
            "validator": None,
        }
    try:
        validate_confirmation_evidence(evidence)
    except ValueError as exc:
        return {
            "allowed": False,
            "error": str(exc),
            "validator": {
                "knowledge_item_id": validator["id"],
                "external_id": validator["external_id"],
                "version": validator["version"],
            },
        }
    return {
        "allowed": True,
        "error": "",
        "validator": {
            "knowledge_item_id": validator["id"],
            "external_id": validator["external_id"],
            "version": validator["version"],
        },
    }
