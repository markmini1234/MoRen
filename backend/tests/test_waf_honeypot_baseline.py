from app import honeypot, waf


def test_modsecurity_crs_mock_baseline_detected() -> None:
    detection = waf.detect_waf(
        403,
        {"server": "Apache/2.4.58 (Debian) mod_security2/2.9.7"},
        (
            "ModSecurity: Access denied with code 403 (phase 2). "
            "Match of 'rx (?i:union.*select)' against ARGS:q. "
            '[file "/etc/modsecurity/crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"]'
        ),
    )
    assert detection.vendor == "modsecurity"
    assert detection.blocked is True
    assert detection.block_type == "block"
    assert detection.confidence >= 0.9


def test_benign_app_page_not_flagged_as_waf_or_honeypot() -> None:
    headers = {
        "server": "nginx/1.25.3",
        "content-type": "text/html; charset=utf-8",
    }
    body = (
        "<html><head><title>Blog</title></head>"
        "<body><h1>Forbidden knowledge and security notes</h1>"
        "<p>An article about access denied errors and SQL injection defense.</p>"
        "</body></html>"
    )
    detection = waf.detect_waf(200, headers, body)
    assessment = honeypot.assess_response(200, headers, body, duration_ms=80)

    assert detection.vendor == "none"
    assert detection.blocked is False
    assert assessment.suspected is False


def test_mock_honeypot_cowrie_baseline_detected_as_true_positive() -> None:
    assessment = honeypot.assess_response(
        200,
        {"server": "CowrieSSH", "content-type": "text/html"},
        "<html>Cowrie honeypot login</html>",
        duration_ms=50,
    )
    assert assessment.suspected is True
    assert "server:cowries" in assessment.signals or any(
        signal.startswith("server:") or signal.startswith("body:")
        for signal in assessment.signals
    )


def test_mock_honeypot_catch_all_alone_is_not_false_positive() -> None:
    class Page:
        def __init__(self, path: str) -> None:
            self.path = path
            self.url = f"https://example.test{path}"
            self.status = 200
            self.headers = {"content-type": "text/html"}
            self.body = b"<html><body>single page app shell</body></html>"
            self.duration_ms = 30

    pages = [Page(f"/route-{index}") for index in range(5)]
    assessment = honeypot.assess_recon_surface(pages=pages)
    assert assessment.suspected is False
    assert "catch_all:identical_body_paths=5" in assessment.signals
