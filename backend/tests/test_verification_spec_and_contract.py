from __future__ import annotations

import asyncio

from app.agent.codex_mcp_server import _tool_defs
from app.learning_engine import capability_feedback_weights
from app.target_contract import build_target_contract
from app.verification_spec import (
    SpecAssertion,
    SpecRequest,
    SpecResponse,
    VerificationSpec,
    evaluate_spec_assertions,
)
from app.web_benchmark import run_web_benchmark


def test_verification_spec_assertions_pass_and_return_counter_evidence() -> None:
    spec = VerificationSpec(
        title="双身份越权读取",
        cwe="CWE-639",
        baseline=SpecRequest(method="GET", path="/api/users/2", session="bob"),
        probe=SpecRequest(method="GET", path="/api/users/2", session="alice"),
        assertions=[
            SpecAssertion(op="status_in", expected=[200]),
            SpecAssertion(op="body_equals_baseline"),
            SpecAssertion(op="json_field_equals", field="role", expected="admin"),
        ],
    )
    baseline = SpecResponse(
        method="GET",
        url="http://bench.local/api/users/2",
        status=200,
        body_text='{"id":"2","role":"admin"}',
    )
    probe_ok = SpecResponse(
        method="GET",
        url="http://bench.local/api/users/2",
        status=200,
        body_text='{"id":"2","role":"admin"}',
    )
    ok_res = evaluate_spec_assertions(spec, baseline_resp=baseline, probe_resp=probe_ok)
    assert ok_res["passed"] is True
    assert ok_res["counter_evidence"] == []

    probe_denied = SpecResponse(
        method="GET",
        url="http://bench.local/api/users/2",
        status=403,
        body_text='{"error":"forbidden"}',
    )
    fail_res = evaluate_spec_assertions(spec, baseline_resp=baseline, probe_resp=probe_denied)
    assert fail_res["passed"] is False
    assert len(fail_res["counter_evidence"]) == 3


def test_target_contract_derives_prioritized_hypotheses_without_hardcoding() -> None:
    contract = build_target_contract(
        target="http://example.local",
        api_operations=[
            {"method": "GET", "path": "/v2/orders/{order_id}", "parameters": [{"name": "order_id", "location": "path"}], "body_fields": []},
            {"method": "PUT", "path": "/v2/accounts/profile", "parameters": [], "body_fields": ["email", "role"]},
            {"method": "GET", "path": "/v2/jump", "parameters": [{"name": "next", "location": "query"}], "body_fields": []},
        ],
        discovered_paths=["/v2/admin/settings"],
        auth_profiles=[{"id": "u1", "name": "U1", "role": "user"}, {"id": "a1", "name": "A1", "role": "admin"}],
    )
    kinds = {h["kind"] for h in contract["derived_hypotheses"]}
    assert {"idor_bola", "mass_assignment", "unauth_or_bfla", "open_redirect"} <= kinds
    assert contract["role_count"] == 2


def test_codex_mcp_exposes_verify_spec_tool() -> None:
    names = {tool["name"] for tool in _tool_defs()}
    assert "verify_spec" in names


def test_web_benchmark_measures_clear_before_after_improvement() -> None:
    report = asyncio.run(run_web_benchmark())
    assert report["contract_hypotheses_generated"] >= 4
    assert report["upgraded"]["confirmed"] > report["baseline"]["confirmed"]
    assert report["upgraded"]["conversion_rate"] > report["baseline"]["conversion_rate"]
    assert report["upgraded"]["confirmed_precision"] == 1.0
    assert report["upgraded"]["requests_per_confirmed"] < report["baseline"]["requests_per_confirmed"]


def test_capability_feedback_weights_returns_dict() -> None:
    weights = capability_feedback_weights()
    assert isinstance(weights, dict)


def test_self_audit_regressions() -> None:
    import asyncio
    from app.agent import codex_mcp_server
    from app.agent.codex_home import _sanitize_codex_config
    from app.agent.orchestrator import _agent_verify_with_retests

    # 1. codex_mcp_server 必须导入 asyncio（browser_recon / verify_spec 依赖）
    assert hasattr(codex_mcp_server, "asyncio")

    # 2. _sanitize_codex_config 剥离宿主 agents/hooks/memories/plugins/mcp_servers
    raw_toml = (
        'model = "test"\n'
        '[agents.explorer]\nconfig_file = "/tmp/x.toml"\n'
        '[hooks.state."ecc"]\ntrusted_hash = "abc"\n'
        '[memories]\ngenerate_memories = true\n'
        '[model_providers.magpie]\nname = "jie"\n'
    )
    sanitized = _sanitize_codex_config(raw_toml)
    assert "[agents.explorer]" not in sanitized
    assert "[hooks.state" not in sanitized
    assert "[memories]" not in sanitized
    assert "[model_providers.magpie]" in sanitized

    # 3. _agent_verify_with_retests 认可 verify_spec 通过的断言
    finding = {
        "id": "f1",
        "title": "BOLA",
        "endpoint": "/api/items/2",
        "evidence": {
            "verification_spec": {"title": "BOLA", "cwe": "CWE-639"},
            "assertion_results": {"passed": True, "passed_assertions": [{"op": "status_in"}]},
        },
    }
    verdict = asyncio.run(
        _agent_verify_with_retests(
            None,
            finding=finding,
            matches=[{"exchange_id": "ex1", "method": "GET", "url": "http://t/api/items/2", "status": 200}],
            identities={},
            target="http://t",
        )
    )
    assert verdict["status"] == "verified"
    assert verdict["validator"] == "verification-spec"


def test_verification_spec_multi_step_extract_and_rigor_gate() -> None:
    import asyncio
    import httpx
    from fastapi import FastAPI, Header
    from app.verification_spec import VerificationSpec, execute_verification_spec

    app = FastAPI()

    @app.post("/api/login")
    def login(body: dict):
        if body.get("password") == "wrong":
            return {"error": "invalid"}
        return {"authentication": {"token": "tok_secret_99"}}

    @app.get("/api/whoami")
    def whoami(authorization: str = Header(default="")):
        if authorization == "Bearer tok_secret_99":
            return {"user": "admin", "role": "admin"}
        return {"error": "unauthorized"}

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test.local") as client:
            # 1. 多步变量提取：probe 登录提取 token -> follow_up_read 持 {{token}} 验真身份
            spec = VerificationSpec(
                title="SQLi login bypass chain",
                cwe="CWE-89",
                probe={
                    "method": "POST",
                    "path": "/api/login",
                    "body": {"email": "' OR 1=1--", "password": "x"},
                    "extract": {"token": "json:authentication.token"},
                },
                follow_up_read={
                    "method": "GET",
                    "path": "/api/whoami",
                    "headers": {"Authorization": "Bearer {{token}}"},
                },
                assertions=[
                    {"op": "status_in", "target": "probe", "expected": [200]},
                    {"op": "json_field_equals", "target": "follow_up", "field": "role", "expected": "admin"},
                ],
            )
            res = await execute_verification_spec(
                spec, target="http://test.local", scopes=["http://test.local"], client=client
            )
            assert res["verified"] is True
            assert res["rigorous"] is True
            assert "token" in res["extracted_keys"]

            # 2. 弱规约（仅 status_in，无对照组/无内容断言）-> rigorous=False（不假确认）
            weak = VerificationSpec(
                title="Weak status only check",
                probe={"method": "GET", "path": "/api/whoami"},
                assertions=[{"op": "status_in", "target": "probe", "expected": [200]}],
            )
            weak_res = await execute_verification_spec(
                weak, target="http://test.local", scopes=["http://test.local"], client=client
            )
            assert weak_res["verified"] is True
            assert weak_res["rigorous"] is False
            assert weak_res["rigor_tier"] == "weak_status_only"

    asyncio.run(_run())


def test_coverage_ledger_chain_leads_and_naming_dedupe() -> None:
    from app.finding_naming import normalize_finding_titles
    from app.target_contract import (
        compute_domain_coverage_ledger,
        derive_follow_up_leads,
    )

    traffic = [
        {
            "method": "GET",
            "url": "http://localhost:3000/ftp",
            "response_status": 200,
            "response_preview": "Index of /ftp: package.json.bak coupons_2013.md.bak",
        },
        {
            "method": "GET",
            "url": "http://localhost:3000/rest/products/search?q='",
            "response_status": 500,
            "response_preview": "SequelizeDatabaseError: SQLITE_ERROR syntax error",
        },
    ]
    findings = [
        {
            "title": "JWT 签名绕过 — 接受 alg=none 伪造令牌",
            "endpoint": "/api/Users",
            "severity": "CRITICAL",
            "status": "NEEDS_REVIEW",
            "evidence": {},
        }
    ]
    ledger = compute_domain_coverage_ledger(
        contract={"endpoints": [{"path": "/api/Users"}]},
        traffic_rows=traffic,
        findings=findings,
        tool_executions=[],
    )
    assert ledger["total_domains"] == 8
    assert "ai_modern_api" in ledger["untouched_domains"]
    assert "business_logic" in ledger["untouched_domains"]

    leads = derive_follow_up_leads(
        traffic_rows=traffic, findings=findings, tool_executions=[]
    )
    lead_kinds = {item["kind"] for item in leads}
    assert "exposed_file_fetch" in lead_kinds
    assert "error_driven_injection" in lead_kinds
    assert "verify_high_value_finding" in lead_kinds

    # 双前缀去重检查
    norm = normalize_finding_titles("JWT 签名绕过 — 接受 alg=none 未签名伪造令牌", endpoint="/api/Users")
    assert norm["title_zh"] == "JWT 认证绕过 — 接受 alg=none 未签名伪造令牌"
    assert norm["title_zh"].count("—") == 1


def test_browser_verify_promotion_and_null_byte_dedupe() -> None:
    import asyncio
    from app.agent.codex_mcp_server import _tool_defs
    from app.agent.orchestrator import _agent_verify_with_retests
    from app.evidence import validate_confirmation_evidence
    from app.finding_dedupe import canonical_finding_fingerprint

    # 1. MCP 工具列表必须包含 browser_verify
    names = [item["name"] for item in _tool_defs()]
    assert "browser_verify" in names

    # 2. %2500.pdf 空字节后缀归一化为同一指纹
    fp1 = canonical_finding_fingerprint(
        "http://localhost:3000",
        "文件扩展名白名单绕过 — 双重编码空字节读取备份文件",
        "/ftp/coupons_2013.md.bak%2500.pdf",
    )
    fp2 = canonical_finding_fingerprint(
        "http://localhost:3000",
        "文件扩展名白名单绕过 — 双重编码空字节读取备份文件",
        "/ftp/coupons_2013.md.bak",
    )
    assert fp1 == fp2

    # 3. browser_verify 产出的证据满足 evidence.py 门禁并在 _agent_verify_with_retests 直接通过
    browser_evidence = {
        "evidence_kind": "browser",
        "url": "http://localhost:3000/#/search?q=%3Ciframe%20src%3D%22javascript:alert(1)%22%3E",
        "status": 200,
        "headers": {"content-type": "text/html"},
        "dialog_observed": True,
        "dialog_messages": ["alert:1"],
        "execution_observed": False,
        "csp_violations": [],
        "dom_matched": False,
        "verification": "弹窗触发=是 ['alert:1']",
        "browser_verify_passed": True,
    }
    validate_confirmation_evidence(browser_evidence)
    verdict = asyncio.run(
        _agent_verify_with_retests(
            None,
            finding={
                "id": "f_xss",
                "title": "DOM XSS",
                "endpoint": "/#/search",
                "evidence": browser_evidence,
            },
            matches=[],
            identities={},
            target="http://localhost:3000",
        )
    )
    assert verdict["status"] == "verified"
    assert verdict["validator"] == "browser-verify"
    assert verdict["cwe"] == "CWE-79"
