from app.fingerprint_engine import _evaluate_matcher


def test_fingerprint_matcher_engines() -> None:
    context = {
        "headers": {"server": "nginx"},
        "header_text": "server: nginx",
        "body": '<title>Demo</title><script src="/app.js"></script>',
        "title": "Demo",
        "script_src": "/app.js",
        "meta": "",
        "favicon_hashes": set(),
    }
    assert _evaluate_matcher(
        "fofa",
        {"engine": "fofa", "value": 'body="Demo" || title="Nope"'},
        context,
    )
    assert _evaluate_matcher(
        "kscan",
        {
            "engine": "kscan",
            "rules": [
                {
                    "conditions": [
                        {"field": "title", "op": "contains", "value": "Demo"}
                    ]
                }
            ],
        },
        context,
    )
    assert _evaluate_matcher(
        "fingerprinthub-web",
        {
            "engine": "fingerprinthub-web",
            "http": {
                "matchers": [
                    {"type": "word", "words": ["app.js"], "part": "body"}
                ]
            },
        },
        context,
    )
    assert _evaluate_matcher(
        "goby",
        {
            "engine": "goby",
            "logic": "a||b",
            "rules": [{"label": "a", "field": "body", "value": "Demo"}],
        },
        context,
    )
    assert _evaluate_matcher(
        "dismap",
        {
            "engine": "dismap",
            "matchers": [
                {"field": "title", "type": "regex", "value": "De.o"}
            ],
        },
        context,
    )
    assert _evaluate_matcher(
        "wappalyzer",
        {
            "engine": "wappalyzer",
            "field": "scriptSrc",
            "value": r"app\.js",
        },
        context,
    )
