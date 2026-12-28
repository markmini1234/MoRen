from __future__ import annotations

from typing import Any


REQUIRED_WEB_FIELDS = ("method", "url", "status", "headers", "verification")
REQUIRED_SOURCE_FIELDS = ("file", "line", "snippet", "verification")
REQUIRED_BROWSER_FIELDS = ("url", "verification")
BROWSER_OBSERVATION_FIELDS = (
    "dom_canary_reflected",
    "dialog_observed",
    "execution_observed",
    "csp_violations",
    "dom_matched",
    "console_errors",
    "headers",
    "routes",
    "endpoints",
)
REQUIRED_OOB_FIELDS = ("url", "callback_token", "callback_received", "verification")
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
    elif kind == "browser":
        required = REQUIRED_BROWSER_FIELDS
        if not any(field in evidence for field in BROWSER_OBSERVATION_FIELDS):
            raise ValueError(
                "浏览器证据缺少运行时观测字段（DOM/Console/Headers/Routes），不能确认"
            )
    elif kind == "oob":
        required = REQUIRED_OOB_FIELDS
        if not bool(evidence.get("callback_received")):
            raise ValueError("OOB 证据未记录有效回连命中（callback_received!=True），不能确认")
    else:
        required = REQUIRED_WEB_FIELDS
    missing = [field for field in required if field not in evidence]
    if missing or not isinstance(evidence.get("verification"), str) or not evidence["verification"].strip():
        raise ValueError(
            "证据字段不完整，不能标记为已确认；请检查源码位置、浏览器/OOB 或 HTTP 响应证据"
        )
