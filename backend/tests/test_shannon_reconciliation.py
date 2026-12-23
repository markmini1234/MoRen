from app.agent.tooling import ToolFinding
from app.source_analysis.shannon import classify_cwe, reconcile_source_findings


def _finding(
    *,
    source: str,
    fingerprint: str,
    severity: str = "HIGH",
    cwe: str = "CWE-89",
    line: int = 18,
) -> ToolFinding:
    return ToolFinding(
        rule_id=f"{source}-rule",
        title=f"{source} SQL candidate",
        severity=severity,
        status="NEEDS_REVIEW",
        category="injection",
        cwe=cwe,
        asset="demo-source",
        endpoint="app/orders.py",
        evidence={
            "evidence_kind": "source",
            "file": "app/orders.py",
            "line": line,
            "snippet": "cursor.execute(query)",
            "dataflow": ["app/orders.py:12 source", "app/orders.py:18 sink"],
            "verification": "source-to-sink candidate",
        },
        impact="impact",
        remediation="remediation",
        source=source,
        fingerprint=fingerprint,
        line=line,
    )


def test_shannon_reconciliation_merges_same_location_across_tools() -> None:
    native = _finding(
        source="Native Source Analysis",
        fingerprint="native-fp",
        severity="MEDIUM",
    )
    semgrep = _finding(
        source="Semgrep",
        fingerprint="semgrep-fp",
        severity="HIGH",
    )
    codeql = _finding(
        source="CodeQL",
        fingerprint="codeql-fp",
        severity="HIGH",
        line=41,
    )

    findings, coverage = reconcile_source_findings([native, semgrep, codeql])

    assert len(findings) == 2
    merged = next(item for item in findings if item.line == 18)
    reconciliation = merged.evidence["reconciliation"]
    assert merged.severity == "HIGH"
    assert reconciliation["class"] == "INJECTION"
    assert reconciliation["priority"] == "P1"
    assert reconciliation["merged_count"] == 2
    assert set(reconciliation["producers"]) == {"Native Source Analysis", "Semgrep"}
    assert coverage["input"] == 3
    assert coverage["output"] == 2
    assert coverage["merged"] == 1
    assert coverage["by_class"] == {"INJECTION": 2}


def test_shannon_cwe_mapping_keeps_unknown_bare_cwe() -> None:
    assert classify_cwe("cwe-639") == {
        "category": "AUTHZ",
        "name": "IDOR",
        "priority": "P1",
    }
    assert classify_cwe("CWE-99999") == {
        "category": "MISC",
        "name": "CWE-99999",
        "priority": "P3",
    }
