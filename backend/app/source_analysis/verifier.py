from __future__ import annotations

from typing import Any

from ..agent.tooling import ToolFinding


def verify_source_candidates(
    findings: list[ToolFinding],
) -> tuple[list[ToolFinding], dict[str, Any]]:
    verified: list[ToolFinding] = []
    accepted = 0
    incomplete = 0
    for finding in findings:
        evidence = finding.evidence
        has_path = bool(
            evidence.get("file")
            and evidence.get("line")
            and evidence.get("verification")
            and (
                evidence.get("dataflow")
                or evidence.get("sink_location")
                or evidence.get("guard_location") is not None
            )
        )
        if has_path:
            evidence["verification_gate"] = "static-evidence-accepted-for-review"
            accepted += 1
        else:
            evidence["verification_gate"] = "insufficient-path-evidence"
            incomplete += 1
        verified.append(finding)
    return verified, {
        "reviewed": len(verified),
        "path_evidence_complete": accepted,
        "insufficient_path_evidence": incomplete,
        "auto_confirmed": 0,
    }
