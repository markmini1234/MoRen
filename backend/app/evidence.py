from __future__ import annotations

from typing import Any


REQUIRED_WEB_FIELDS = ("method", "url", "status", "headers", "verification")
REQUIRED_SOURCE_FIELDS = ("file", "line", "snippet", "verification")
TOOL_EVIDENCE_REFERENCES = ("url", "endpoint", "report_id", "file", "flow_id")


def validate_confirmation_evidence(evidence: dict[str, Any]) -> None:
    kind = evidence.get("evidence_kind")
    if kind == "source":
        required = REQUIRED_SOURCE_FIELDS
    elif kind == "tool":
        verification = evidence.get("verification")
        reference_present = any(evidence.get(field) for field in TOOL_EVIDENCE_REFERENCES)
        if (
            isinstance(verification, str)
            and verification.strip()
            and reference_present
        ):
            return
        raise ValueError(
            "工具证据字段不完整，不能标记为已确认；需要验证说明与 URL、端点、报告或 Flow 引用"
        )
    else:
        required = REQUIRED_WEB_FIELDS
    missing = [field for field in required if field not in evidence]
    if missing or not isinstance(evidence.get("verification"), str) or not evidence["verification"].strip():
        raise ValueError(
            "证据字段不完整，不能标记为已确认；请检查源码位置或 HTTP 响应证据"
        )
