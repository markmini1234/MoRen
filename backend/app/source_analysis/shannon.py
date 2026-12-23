"""Shannon-style finding reconciliation adapted from the vendored source.

Behavior reference:
third_party/shannon/apps/worker/src/ai/reconciliation/sast/cwe-mapper.ts
third_party/shannon/apps/worker/src/ai/reconciliation/sast/context-extractor.ts
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from ..agent.tooling import ToolFinding


SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PRODUCER_RANK = {
    "Native Source Analysis": 5,
    "CodeQL": 4,
    "Semgrep": 3,
    "Native Source Rules": 2,
}

CWE_TO_CATEGORY: dict[str, dict[str, str]] = {
    "CWE-89": {"category": "INJECTION", "name": "SQL Injection", "priority": "P1"},
    "CWE-78": {"category": "INJECTION", "name": "OS Command Injection", "priority": "P1"},
    "CWE-95": {"category": "INJECTION", "name": "Code/Eval Injection", "priority": "P1"},
    "CWE-94": {"category": "INJECTION", "name": "Code Injection", "priority": "P1"},
    "CWE-502": {"category": "INJECTION", "name": "Deserialization", "priority": "P1"},
    "CWE-611": {"category": "INJECTION", "name": "XXE", "priority": "P1"},
    "CWE-22": {"category": "INJECTION", "name": "Path Traversal", "priority": "P1"},
    "CWE-434": {"category": "INJECTION", "name": "Unrestricted File Upload", "priority": "P1"},
    "CWE-943": {"category": "INJECTION", "name": "NoSQL Injection", "priority": "P1"},
    "CWE-93": {"category": "INJECTION", "name": "CRLF Injection", "priority": "P2"},
    "CWE-117": {"category": "INJECTION", "name": "Log Injection", "priority": "P2"},
    "CWE-470": {"category": "INJECTION", "name": "Unsafe Reflection", "priority": "P2"},
    "CWE-829": {"category": "INJECTION", "name": "Untrusted Function Inclusion", "priority": "P1"},
    "CWE-643": {"category": "INJECTION", "name": "XPath Injection", "priority": "P2"},
    "CWE-90": {"category": "INJECTION", "name": "LDAP Injection", "priority": "P2"},
    "CWE-91": {"category": "INJECTION", "name": "XML Injection", "priority": "P2"},
    "CWE-1336": {"category": "INJECTION", "name": "Template Injection", "priority": "P1"},
    "CWE-1427": {"category": "INJECTION", "name": "Prompt Injection", "priority": "P2"},
    "CWE-1321": {"category": "INJECTION", "name": "Prototype Pollution", "priority": "P1"},
    "CWE-548": {"category": "INJECTION", "name": "Directory Listing", "priority": "P3"},
    "CWE-79": {"category": "XSS", "name": "Cross-Site Scripting", "priority": "P1"},
    "CWE-287": {"category": "AUTH", "name": "Broken Authentication", "priority": "P1"},
    "CWE-798": {"category": "AUTH", "name": "Hard-coded Credentials", "priority": "P1"},
    "CWE-319": {"category": "AUTH", "name": "Cleartext Transmission", "priority": "P2"},
    "CWE-330": {"category": "AUTH", "name": "Insufficient Randomness", "priority": "P2"},
    "CWE-346": {"category": "AUTH", "name": "Origin Validation Error", "priority": "P2"},
    "CWE-295": {"category": "AUTH", "name": "Improper Certificate Validation", "priority": "P2"},
    "CWE-347": {"category": "AUTH", "name": "Improper Signature Verification", "priority": "P2"},
    "CWE-326": {"category": "AUTH", "name": "Inadequate Encryption", "priority": "P3"},
    "CWE-329": {"category": "AUTH", "name": "Predictable IV", "priority": "P3"},
    "CWE-323": {"category": "AUTH", "name": "Nonce or Key Pair Reuse", "priority": "P2"},
    "CWE-327": {"category": "AUTH", "name": "Broken Cryptographic Algorithm", "priority": "P3"},
    "CWE-328": {"category": "AUTH", "name": "Weak Hash", "priority": "P3"},
    "CWE-916": {"category": "AUTH", "name": "Weak Password Hash Effort", "priority": "P3"},
    "CWE-614": {"category": "AUTH", "name": "Cookie without Secure Flag", "priority": "P3"},
    "CWE-942": {"category": "AUTH", "name": "Permissive Cross-domain Policy", "priority": "P3"},
    "CWE-1004": {"category": "AUTH", "name": "Cookie without HttpOnly", "priority": "P3"},
    "CWE-522": {"category": "AUTH", "name": "Insufficiently Protected Credentials", "priority": "P1"},
    "CWE-306": {"category": "AUTH", "name": "Missing Authentication", "priority": "P1"},
    "CWE-208": {"category": "AUTH", "name": "Timing Side-Channel", "priority": "P2"},
    "CWE-338": {"category": "AUTH", "name": "Weak PRNG", "priority": "P2"},
    "CWE-639": {"category": "AUTHZ", "name": "IDOR", "priority": "P1"},
    "CWE-285": {"category": "AUTHZ", "name": "Broken Authorization", "priority": "P1"},
    "CWE-269": {"category": "AUTHZ", "name": "Privilege Escalation", "priority": "P1"},
    "CWE-284": {"category": "AUTHZ", "name": "Improper Access Control", "priority": "P1"},
    "CWE-653": {"category": "AUTHZ", "name": "Data Isolation Failure", "priority": "P1"},
    "CWE-732": {"category": "AUTHZ", "name": "Incorrect Permission Assignment", "priority": "P2"},
    "CWE-862": {"category": "AUTHZ", "name": "Missing Authorization", "priority": "P1"},
    "CWE-378": {"category": "AUTHZ", "name": "Permission Issue", "priority": "P2"},
    "CWE-359": {"category": "AUTHZ", "name": "PII Exposure", "priority": "P1"},
    "CWE-915": {"category": "AUTHZ", "name": "Mass Assignment", "priority": "P1"},
    "CWE-918": {"category": "SSRF", "name": "Server-Side Request Forgery", "priority": "P1"},
    "CWE-601": {"category": "MISC", "name": "Open Redirect", "priority": "P2"},
    "CWE-693": {"category": "MISC", "name": "Protection Mechanism Failure", "priority": "P3"},
    "CWE-1021": {"category": "MISC", "name": "Clickjacking", "priority": "P3"},
    "CWE-1333": {"category": "MISC", "name": "ReDoS", "priority": "P3"},
    "CWE-489": {"category": "MISC", "name": "Active Debug Code", "priority": "P3"},
    "CWE-352": {"category": "MISC", "name": "CSRF", "priority": "P1"},
    "CWE-532": {"category": "MISC", "name": "Sensitive Logging", "priority": "P3"},
    "CWE-311": {"category": "MISC", "name": "Missing Encryption at Rest", "priority": "P3"},
    "CWE-922": {"category": "MISC", "name": "Insecure Storage", "priority": "P3"},
    "CWE-1236": {"category": "MISC", "name": "CSV Formula Injection", "priority": "P2"},
}


def classify_cwe(cwe: str) -> dict[str, str]:
    normalized = cwe.strip().upper()
    return CWE_TO_CATEGORY.get(
        normalized,
        {"category": "MISC", "name": normalized or "Unclassified", "priority": "P3"},
    )


def _finding_identity(finding: ToolFinding) -> tuple[str, str, int, str]:
    evidence = finding.evidence
    file_path = str(
        evidence.get("file")
        or evidence.get("route_file")
        or (finding.endpoint if evidence.get("evidence_kind") == "source" else "")
    ).replace("\\", "/")
    route = str(evidence.get("route") or "")
    method = str(evidence.get("method") or "").upper()
    return (
        finding.cwe.strip().upper() or finding.category,
        file_path.lstrip("./"),
        int(finding.line or evidence.get("line") or 0),
        f"{method} {route}".strip(),
    )


def _producer_rank(finding: ToolFinding) -> tuple[int, int, int]:
    evidence_size = len(json.dumps(finding.evidence, ensure_ascii=False))
    return (
        1 if finding.status == "CONFIRMED" else 0,
        PRODUCER_RANK.get(finding.source, 1),
        evidence_size,
    )


def reconcile_source_findings(
    findings: list[ToolFinding],
) -> tuple[list[ToolFinding], dict[str, Any]]:
    groups: dict[tuple[str, str, int, str], list[ToolFinding]] = {}
    for finding in findings:
        groups.setdefault(_finding_identity(finding), []).append(finding)

    reconciled: list[ToolFinding] = []
    for group in groups.values():
        ordered = sorted(group, key=_producer_rank, reverse=True)
        primary = ordered[0]
        classification = classify_cwe(primary.cwe)
        producers = list(dict.fromkeys(item.source for item in ordered))
        evidence = dict(primary.evidence)
        evidence["reconciliation"] = {
            "engine": "Shannon-style",
            "class": classification["category"],
            "classification": classification["name"],
            "priority": classification["priority"],
            "producers": producers,
            "merged_count": len(ordered),
            "producer_findings": [
                {
                    "source": item.source,
                    "rule_id": item.rule_id,
                    "fingerprint": item.fingerprint,
                    "status": item.status,
                }
                for item in ordered
            ],
        }
        severity = max(
            (item.severity.upper() for item in ordered),
            key=lambda value: SEVERITY_RANK.get(value, -1),
        )
        status = (
            "CONFIRMED"
            if any(item.status == "CONFIRMED" for item in ordered)
            else primary.status
        )
        reconciled.append(
            ToolFinding(
                rule_id=primary.rule_id,
                title=primary.title,
                severity=severity,
                status=status,
                category=primary.category,
                cwe=primary.cwe,
                asset=primary.asset,
                endpoint=primary.endpoint,
                evidence=evidence,
                impact=primary.impact,
                remediation=primary.remediation,
                source=primary.source,
                fingerprint=primary.fingerprint,
                line=primary.line,
            )
        )

    reconciled.sort(
        key=lambda item: (
            {"P1": 0, "P2": 1, "P3": 2}.get(classify_cwe(item.cwe)["priority"], 3),
            -SEVERITY_RANK.get(item.severity.upper(), 0),
            item.endpoint,
            item.line or 0,
        )
    )
    by_class = Counter(classify_cwe(item.cwe)["category"] for item in reconciled)
    by_priority = Counter(classify_cwe(item.cwe)["priority"] for item in reconciled)
    producers = Counter(
        producer for item in reconciled for producer in item.evidence["reconciliation"]["producers"]
    )
    return reconciled, {
        "input": len(findings),
        "output": len(reconciled),
        "merged": len(findings) - len(reconciled),
        "by_class": dict(by_class),
        "by_priority": dict(by_priority),
        "producers": dict(producers),
    }
