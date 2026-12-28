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
