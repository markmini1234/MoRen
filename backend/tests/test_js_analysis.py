from app.agent.js_analysis import analyze_javascript
from app.agent.scanner import FindingCandidate


def _titles(findings):
    return [item["title"] for item in findings]


def test_detects_hardcoded_aws_key_and_redacts() -> None:
    script = 'var k = "AKIAABCDEFGHIJKLMNOP"; fetch("/x")'
    findings = analyze_javascript(script, "https://t.local/assets/app.js")
    assert any("AWS Access Key" in title for title in _titles(findings))
    secret = next(item for item in findings if "AWS Access Key" in item["title"])
    assert secret["cwe"] == "CWE-798"
    assert secret["status"] == "NEEDS_REVIEW"
    assert "AKIAABCDEFGHIJKLMNOP" not in secret["evidence"]["match_preview"]


def test_detects_generic_secret_assignment() -> None:
    script = 'const apiKey = "sk_live_0123456789abcdefXYZ";'
    findings = analyze_javascript(script, "https://t.local/assets/app.js")
    assert any("疑似硬编码密钥" in title for title in _titles(findings))


def test_placeholder_secret_is_ignored() -> None:
    script = 'const apiKey = "YOUR_API_KEY_HERE";'
    findings = analyze_javascript(script, "https://t.local/assets/app.js")
    assert not any("疑似硬编码密钥" in title for title in _titles(findings))


def test_detects_source_map_and_dom_sink() -> None:
    script = "el.innerHTML = data;\n//# sourceMappingURL=app.js.map"
    findings = analyze_javascript(script, "https://t.local/assets/app.js")
    titles = _titles(findings)
    assert any("sourceMappingURL" in title for title in titles)
    assert any("innerHTML" in title for title in titles)
    assert all(item["status"] == "NEEDS_REVIEW" for item in findings)


def test_analyzer_output_builds_finding_candidate() -> None:
    findings = analyze_javascript("eval(x)", "https://t.local/assets/v.js?v=1")
    candidate = FindingCandidate(**findings[0])
    assert candidate.endpoint == "/assets/v.js"
    assert candidate.cwe == "CWE-95"
