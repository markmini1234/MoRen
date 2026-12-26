import re
from dataclasses import replace

import pytest
from pydantic import ValidationError

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_store_module
from app.agent import orchestrator as orchestrator_module
from app.agent.request_spec import (
    PROBE_NONCE_PLACEHOLDER,
    PlannedProbe,
)
from app.agent.scanner import FetchedPage, FindingCandidate
from app.http_validation import (
    evaluate_probe_case,
    materialize_probe_case,
    verify_http_validation_evidence,
)


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(traffic_store_module, "config", test_config)
    db_module.initialize_database()
    return test_config


def _page(
    request: PlannedProbe,
    body: bytes,
    *,
    status: int = 200,
    content_type: str = "application/json",
    truncated: bool = False,
) -> FetchedPage:
    return FetchedPage(
        path=request.path,
        url=f"https://example.com{request.path}",
        status=status,
        headers={"content-type": content_type},
        set_cookies=[],
        content_type=content_type,
        body=body,
        truncated=truncated,
        method=request.method,
        display_key=request.display_key,
        request_key=request.canonical_key,
    )


def test_response_marker_materializes_a_unique_server_nonce() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )

    case = materialize_probe_case("task_1", probe)

    assert re.fullmatch(r"PROBE-[0-9a-f]{24}", case.marker)
    assert case.test.query["q"] == case.marker
    assert case.control is not None
    assert case.control.query["q"] == "normal"
    assert case.test.validation is None
    assert case.control.validation is None


def test_response_marker_requires_server_placeholder() -> None:
    with pytest.raises(ValidationError, match="占位符"):
        PlannedProbe(
            path="/search",
            query={"q": "ordinary-value"},
            purpose="检查普通输入",
            validation={
                "kind": "response_marker",
                "control": {"path": "/search", "query": {"q": "normal"}},
            },
        )


def test_authorization_delta_only_allows_identity_header_changes() -> None:
    accepted = PlannedProbe(
        path="/api/orders/1",
        headers={"X-Test": "same"},
        purpose="比较不同身份的响应",
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/api/orders/1",
                "headers": {
                    "X-Test": "same",
                    "Authorization": "Bearer control",
                },
            },
        },
    )
    assert accepted.validation is not None
    assert accepted.validation.kind == "authorization_delta"

    with pytest.raises(ValidationError, match="只能改变身份相关请求头"):
        PlannedProbe(
            path="/api/orders/1",
            query={"owner": "attacker"},
            purpose="改变业务参数后比较",
            validation={
                "kind": "authorization_delta",
                "control": {
                    "path": "/api/orders/1",
                    "query": {"owner": "victim"},
                    "headers": {"Authorization": "Bearer control"},
                },
            },
        )
    with pytest.raises(ValidationError, match="不能改变身份以外"):
        PlannedProbe(
            path="/api/orders/1",
            headers={"X-Trace": "test"},
            purpose="改变无关请求头后比较",
            validation={
                "kind": "authorization_delta",
                "control": {
                    "path": "/api/orders/1",
                    "headers": {
                        "X-Trace": "control",
                        "Authorization": "Bearer control",
                    },
                },
            },
        )


def test_planned_request_budget_never_splits_a_paired_case() -> None:
    paired = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    single = PlannedProbe(
        path="/health",
        purpose="检查服务健康状态",
    )

    selected = orchestrator_module._fit_planned_requests(
        [paired, single],
        available_slots=1,
    )

    assert selected == [single]


def test_model_hypothesis_link_must_exist_in_current_task() -> None:
    valid = PlannedProbe(
        path="/one",
        purpose="验证第一条假设",
        hypothesis_id="hyp_valid",
    )
    invalid = PlannedProbe(
        path="/two",
        purpose="验证不存在的假设",
        hypothesis_id="hyp_other_task",
    )

    accepted, rejected = orchestrator_module._accept_known_hypothesis_ids(
        [valid, invalid],
        {"hyp_valid"},
    )

    assert rejected == 1
    assert accepted[0].hypothesis_id == "hyp_valid"
    assert accepted[1].hypothesis_id == ""


def test_auth_profiles_are_hydrated_server_side_for_both_sides() -> None:
    probe = PlannedProbe(
        path="/api/orders/1",
        purpose="比较两个认证身份的对象授权",
        auth_profile_id="profile_low",
        headers={"X-Test": "same"},
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/api/orders/1",
                "headers": {"X-Test": "same"},
                "auth_profile_id": "profile_high",
            },
        },
    )

    hydrated = orchestrator_module._hydrate_probe_auth(
        [probe],
        {
            "profile_high": {"authorization": "Bearer high"},
            "profile_low": {"authorization": "Bearer low"},
        },
    )

    assert hydrated[0].headers["authorization"] == "Bearer low"
    assert hydrated[0].validation.control.headers["authorization"] == (
        "Bearer high"
    )
    assert hydrated[0].headers["x-test"] == "same"


def test_matched_http_case_writes_finding_back_to_its_hypothesis(
    monkeypatch,
) -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="验证假设对应的响应反射",
        hypothesis_id="hyp_123",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    case = materialize_probe_case("task_1", probe)
    recorded: list[dict] = []
    monkeypatch.setattr(
        orchestrator_module,
        "record_hypothesis_action",
        lambda hypothesis_id, **kwargs: recorded.append(
            {"hypothesis_id": hypothesis_id, **kwargs}
        ),
    )

    orchestrator_module._record_http_hypothesis_actions(
        "task_1",
        probes=[probe],
        evaluations=[
            {
                "request": probe.display_key,
                "assertion": "response_marker",
                "verdict": "matched",
                "reason": "响应标记命中",
                "fingerprint": "finding-fp",
            }
        ],
        pages=[_page(case.test, b"{}")],
        findings=[{"id": "finding_1", "fingerprint": "finding-fp"}],
    )

    assert recorded[0]["hypothesis_id"] == "hyp_123"
    assert recorded[0]["outcome"] == "matched"
    assert recorded[0]["finding_ids"] == ["finding_1"]


def test_response_marker_creates_only_a_needs_review_candidate() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b'{"ok":true}', content_type="application/json")
    test = _page(
        case.test,
        f'{{"result":"{case.marker}"}}'.encode(),
    )
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert evaluation["verdict"] == "matched"
    assert len(candidates) == 1
    assert candidates[0].status == "NEEDS_REVIEW"
    assert candidates[0].category == "response-reflection"
    assert candidates[0].cwe == ""
    assert candidates[0].evidence["http_validation"]["traffic_bindings"] == [
        {"exchange_id": "traffic_control", "role": "control"},
        {"exchange_id": "traffic_test", "role": "verification"},
    ]


def test_reflected_script_payload_upgrades_to_confirmed_xss() -> None:
    probe = PlannedProbe(
        path="/",
        query={"v": f'0.4<script>alert("{PROBE_NONCE_PLACEHOLDER}")</script>'},
        purpose="验证反射型 XSS",
        validation={
            "kind": "response_marker",
            "control": {"path": "/", "query": {"v": "0.4"}},
        },
    )
    case = materialize_probe_case("task_xss", probe)
    control = _page(case.control, b"<html>0.4</html>", content_type="text/html")
    reflected = f'0.4<script>alert("{case.marker}")</script>'
    test = _page(
        case.test,
        f"<html>{reflected}</html>".encode(),
        content_type="text/html",
    )
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_xss",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].severity == "MEDIUM"
    assert candidates[0].cwe == "CWE-79"
    assert candidates[0].evidence["proposed_status"] == "CONFIRMED"
    assert candidates[0].evidence["payload_reflected_raw"].startswith("0.4<script>")


def test_boolean_sqli_differential_upgrades_to_high() -> None:
    probe = PlannedProbe(
        path="/",
        query={"id": "2 AND 1=1"},
        purpose="验证布尔 SQL 注入",
        validation={
            "kind": "length_delta",
            "control": {"path": "/", "query": {"id": "2 AND 1=2"}},
        },
    )
    case = materialize_probe_case("task_sqli", probe)
    control = _page(case.control, b"no rows", content_type="text/html")
    test = _page(
        case.test,
        b"<table>dricci dian ricci amason anthony mason</table>" * 4,
        content_type="text/html",
    )
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_sqli",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].severity == "HIGH"
    assert candidates[0].cwe == "CWE-89"
    assert candidates[0].evidence["proposed_status"] == "CONFIRMED"


def test_authorization_delta_normalizes_volatile_fields_before_matching() -> None:
    probe = PlannedProbe(
        path="/api/orders/1",
        purpose="比较不同身份的响应",
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/api/orders/1",
                "headers": {"Authorization": "Bearer high"},
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(
        case.control,
        b'{"id":1,"data":"order","timestamp":"2026-01-01","csrf_token":"a"}',
    )
    test = _page(
        case.test,
        b'{"id":1,"data":"order","timestamp":"2026-12-20","csrf_token":"b"}',
    )
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].status == "NEEDS_REVIEW"
    assert candidates[0].category == "access-control"


def test_authorization_delta_without_control_credentials_flags_missing_auth() -> None:
    probe = PlannedProbe(
        path="/users/v1/alice1",
        purpose="确认接口是否要求认证",
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/users/v1/alice1",
                "headers": {"Authorization": "Bearer token-of-alice"},
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b'{"username":"alice1","email":"a@x"}')
    test = _page(case.test, b'{"username":"alice1","email":"a@x"}')

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].status == "NEEDS_REVIEW"
    assert candidates[0].cwe == "CWE-306"
    assert "认证" in candidates[0].title


def test_authorization_delta_does_not_match_different_business_content() -> None:
    probe = PlannedProbe(
        path="/api/orders/1",
        purpose="比较不同身份的响应",
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/api/orders/1",
                "headers": {"Authorization": "Bearer high"},
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b'{"id":1,"data":"private-order"}')
    test = _page(case.test, b'{"id":2,"data":"public-catalog"}')
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert candidates == []
    assert evaluation["verdict"] == "not_matched"


@pytest.mark.parametrize(
    ("control_status", "expected_fragment"),
    [
        (401, "权限不足"),
        (404, "未命中有效接口"),
        (500, "触发服务端错误"),
    ],
)
def test_unusable_control_response_reports_why_it_is_inconclusive(
    control_status: int,
    expected_fragment: str,
) -> None:
    probe = PlannedProbe(
        path="/users/v1/1",
        purpose="比较两个身份访问同一对象",
        validation={
            "kind": "authorization_delta",
            "control": {
                "path": "/users/v1/1",
                "headers": {"Authorization": "Bearer high"},
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b'{"detail":"no"}', status=control_status)
    test = _page(case.test, b'{"detail":"no"}', status=control_status)

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert candidates == []
    assert evaluation["verdict"] == "inconclusive"
    assert expected_fragment in evaluation["reason"]


def test_unauthenticated_control_rejection_reports_missing_session() -> None:
    probe = PlannedProbe(
        path="/books/v1",
        purpose="确认接口是否要求认证",
        headers={"Authorization": "Bearer low"},
        validation={
            "kind": "authorization_delta",
            "control": {"path": "/books/v1"},
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b'{"detail":"no"}', status=401)
    test = _page(case.test, b'{"detail":"no"}', status=401)

    _, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert evaluation["verdict"] == "inconclusive"
    assert "认证或会话未生效" in evaluation["reason"]


@pytest.mark.parametrize(
    ("kind", "control_body", "test_body", "test_status", "category"),
    [
        ("status_delta", b'{"ok":true}', b'{"error":"bad"}', 500, "response-delta"),
        (
            "length_delta",
            b'{"items":[]}',
            ('{"items":["' + ("x" * 48) + '"]}').encode(),
            200,
            "response-delta",
        ),
        (
            "body_hash_delta",
            b'{"result":"normal"}',
            b'{"result":"changed"}',
            200,
            "response-delta",
        ),
        (
            "error_signature",
            b'{"ok":true}',
            b'{"error":"TemplateSyntaxError: unexpected token"}',
            500,
            "error-signature",
        ),
    ],
)
def test_additional_http_differentials_only_create_review_candidates(
    kind: str,
    control_body: bytes,
    test_body: bytes,
    test_status: int,
    category: str,
) -> None:
    probe = PlannedProbe(
        path="/api/items",
        query={"filter": "controlled-input"},
        purpose="比较受控输入与正常输入",
        validation={
            "kind": kind,
            "control": {
                "path": "/api/items",
                "query": {"filter": "normal"},
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, control_body)
    test = _page(case.test, test_body, status=test_status)
    traffic = [
        (control, {"id": "traffic_control"}),
        (test, {"id": "traffic_test"}),
    ]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert evaluation["verdict"] == "matched"
    assert len(candidates) == 1
    assert candidates[0].status == "NEEDS_REVIEW"
    assert candidates[0].category == category


def test_path_variant_sql_error_upgrades_to_high_injection() -> None:
    probe = PlannedProbe(
        path="/users/v1/admin'",
        purpose="验证路径参数注入边界",
        validation={
            "kind": "error_signature",
            "path_variant": True,
            "control": {"path": "/users/v1/admin"},
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(
        case.control,
        b'{"username":"admin","email":"a@x"}',
    )
    test = _page(
        case.test,
        b"sqlalchemy.exc.OperationalError: unrecognized token",
        status=500,
    )

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].status == "CONFIRMED"
    assert candidates[0].severity == "HIGH"
    assert candidates[0].cwe == "CWE-89"


def test_verifier_recomputes_http_differential_from_raw_traffic(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证受控输入反射",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    case = materialize_probe_case(task["id"], probe)
    control_body = b'{"ok":true}'
    test_body = f'{{"result":"{case.marker}"}}'.encode()
    control_exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method=case.control.method,
        url="https://example.com/search?q=normal",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=control_body,
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    test_exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method=case.test.method,
        url=f"https://example.com/search?q={case.marker}",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=test_body,
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    control_page = _page(case.control, control_body)
    test_page = _page(case.test, test_body)
    candidates, _ = evaluate_probe_case(
        task_id=task["id"],
        target="https://example.com",
        probe=probe,
        pages=[control_page, test_page],
        traffic=[
            (control_page, control_exchange),
            (test_page, test_exchange),
        ],
    )

    verification = verify_http_validation_evidence(candidates[0].evidence)

    assert verification["allowed"] is True
    assert verification["kind"] == "response_marker"

    status, staged_evidence = (
        orchestrator_module._stage_evidence_for_verification(
            "CONFIRMED",
            candidates[0].evidence,
            producer="测试生产者",
        )
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="未重放的响应反射",
        severity="LOW",
        status=status,
        category="response-reflection",
        cwe="",
        cve="",
        asset="https://example.com",
        endpoint="/search",
        evidence=staged_evidence,
        impact="待复核",
        remediation="待复核",
        source="Native Agent",
        fingerprint="needs-independent-replay",
    )
    verified_findings, summary = (
        orchestrator_module._apply_evidence_verification(
            task["id"],
            [finding],
        )
    )
    assert verified_findings[0]["status"] == "NEEDS_REVIEW"
    assert summary["confirmed"] == 0
    assert "独立重放" in verified_findings[0]["evidence"][
        "independent_verification"
    ]["reason"]

    response_path = traffic_store_module.config.data_dir / test_exchange[
        "response_body_path"
    ]
    response_path.write_bytes(b'{"result":"tampered"}')
    with pytest.raises(ValueError, match="哈希与记录不一致"):
        verify_http_validation_evidence(candidates[0].evidence)


@pytest.mark.parametrize(
    ("kind", "control_body", "test_body", "test_status"),
    [
        ("status_delta", b'{"ok":true}', b'{"error":"bad"}', 500),
        (
            "length_delta",
            b'{"items":[]}',
            ('{"items":["' + ("x" * 48) + '"]}').encode(),
            200,
        ),
        (
            "body_hash_delta",
            b'{"result":"normal"}',
            b'{"result":"changed"}',
            200,
        ),
        (
            "error_signature",
            b'{"ok":true}',
            b'{"error":"SQL syntax error near input"}',
            500,
        ),
    ],
)
def test_verifier_recomputes_additional_http_comparators(
    tmp_path,
    monkeypatch,
    kind: str,
    control_body: bytes,
    test_body: bytes,
    test_status: int,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证差分比较器",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    control = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="GET",
        url="https://example.com/api/items?filter=normal",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=control_body,
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    test = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="GET",
        url="https://example.com/api/items?filter=controlled",
        response_status=test_status,
        response_headers={"content-type": "application/json"},
        response_body=test_body,
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    evidence = {
        "http_validation": {
            "comparator_version": "http-differential-v1",
            "kind": kind,
            "control": {"traffic_exchange_id": control["id"]},
            "test": {"traffic_exchange_id": test["id"]},
        }
    }

    verification = verify_http_validation_evidence(evidence)

    assert verification["allowed"] is True
    assert verification["kind"] == kind


def test_verifier_accepts_effect_verified_empty_body_write(
    tmp_path,
    monkeypatch,
) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证账号接管证据",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    control = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="PUT",
        url="https://example.com/users/v1/admin/password",
        response_status=204,
        response_headers={"content-type": "application/json"},
        response_body=b"",
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    test = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="PUT",
        url="https://example.com/users/v1/admin/password",
        response_status=204,
        response_headers={"content-type": "application/json"},
        response_body=b"",
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    evidence = {
        "http_validation": {
            "comparator_version": "http-differential-v1",
            "kind": "authorization_delta",
            "effect_verified": True,
            "control": {"traffic_exchange_id": control["id"]},
            "test": {"traffic_exchange_id": test["id"]},
        }
    }

    verification = verify_http_validation_evidence(evidence)

    assert verification["allowed"] is True


async def test_worker_guards_and_executes_both_case_requests(monkeypatch) -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    guarded: list[str] = []
    executed: list[str] = []

    monkeypatch.setattr(
        orchestrator_module,
        "list_worker_controls",
        lambda **_: [],
    )
    monkeypatch.setattr(
        orchestrator_module,
        "process_worker_controls",
        lambda *_, **__: None,
    )

    async def fake_execute(*, target: str, scope_snapshot: list[str], requests):
        executed.extend(request.display_key for request in requests)
        return [_page(request, b"{}") for request in requests]

    monkeypatch.setattr(
        orchestrator_module,
        "_execute_probe_requests",
        fake_execute,
    )

    def guard(request: PlannedProbe) -> bool:
        guarded.append(request.display_key)
        return True

    result = await orchestrator_module._run_worker_requests(
        worker_id="worker_1",
        task_id="task_1",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        requests=[probe],
        guard_request=guard,
    )

    assert len(guarded) == 2
    assert len(executed) == 2
    assert "q=normal" in guarded[0]
    assert "PROBE-" in guarded[1]
    assert executed == guarded
    assert result.http_requests == 2
    assert len(result.pages) == 2
    assert result.completed_paths == [probe.display_key]


async def test_worker_does_not_execute_control_without_pair_approval(
    monkeypatch,
) -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    guarded: list[str] = []
    executed: list[str] = []

    monkeypatch.setattr(
        orchestrator_module,
        "list_worker_controls",
        lambda **_: [],
    )
    monkeypatch.setattr(
        orchestrator_module,
        "process_worker_controls",
        lambda *_, **__: None,
    )

    async def fake_execute(*, target: str, scope_snapshot: list[str], requests):
        executed.extend(request.display_key for request in requests)
        return []

    monkeypatch.setattr(
        orchestrator_module,
        "_execute_probe_requests",
        fake_execute,
    )

    def guard(request: PlannedProbe) -> bool:
        guarded.append(request.display_key)
        return len(guarded) == 1

    result = await orchestrator_module._run_worker_requests(
        worker_id="worker_1",
        task_id="task_1",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        requests=[probe],
        guard_request=guard,
    )

    assert len(guarded) == 2
    assert executed == []
    assert result.http_requests == 0
    assert result.completed_paths == []


def test_verifier_blocks_a_fabricated_confirmed_http_difference(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证伪造差分不能确认",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    marker = "PROBE-" + ("a" * 24)
    control_exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="GET",
        url="https://example.com/search?q=normal",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"ok":true}',
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    test_exchange = traffic_store_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=task["organization_id"],
        tool_id="http-case",
        method="GET",
        url=f"https://example.com/search?q={marker}",
        response_status=200,
        response_headers={"content-type": "application/json"},
        response_body=b'{"ok":true}',
        response_truncated=False,
        duration_ms=1,
        content_type="application/json",
    )
    evidence = {
        "evidence_kind": "web",
        "method": "GET",
        "url": f"https://example.com/search?q={marker}",
        "status": 200,
        "headers": {"content-type": "application/json"},
        "verification": "模型声称已经观察到响应标记，但原始回包不包含标记。",
        "request": f"/search?q={marker}",
        "request_key": "fabricated-key",
        "http_validation": {
            "comparator_version": "http-differential-v1",
            "kind": "response_marker",
            "verdict": "matched",
            "marker": marker,
            "control": {
                "traffic_exchange_id": control_exchange["id"],
            },
            "test": {
                "traffic_exchange_id": test_exchange["id"],
            },
            "traffic_bindings": [
                {
                    "exchange_id": control_exchange["id"],
                    "role": "control",
                },
                {
                    "exchange_id": test_exchange["id"],
                    "role": "verification",
                },
            ],
        },
    }
    status, staged_evidence = (
        orchestrator_module._stage_evidence_for_verification(
            "CONFIRMED",
            evidence,
            producer="伪造生产者",
        )
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id=task["project_id"],
        organization_id=task["organization_id"],
        title="伪造的响应反射",
        severity="LOW",
        status=status,
        category="response-reflection",
        cwe="",
        cve="",
        asset="https://example.com",
        endpoint="/search",
        evidence=staged_evidence,
        impact="待复核",
        remediation="待复核",
        source="Native Agent",
        fingerprint="fabricated-http-validation",
    )

    verified, summary = orchestrator_module._apply_evidence_verification(
        task["id"],
        [finding],
    )

    assert verified[0]["status"] == "NEEDS_REVIEW"
    assert summary["confirmed"] == 0
    gate = verified[0]["evidence"]["independent_verification"]
    assert gate["semantic_validation"]["allowed"] is False
    assert "原始流量未复现" in gate["reason"]


async def test_verifier_replays_safe_case_with_negative_control(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="验证确认前的独立重放",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    probe = PlannedProbe(
        path="/search",
        query={"q": PROBE_NONCE_PLACEHOLDER},
        purpose="检查受控输入是否被响应反射",
        validation={
            "kind": "response_marker",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    replay = probe.model_dump(mode="json")

    async def fake_execute(*, task_id, target, scope_snapshot, requests):
        case = materialize_probe_case(task_id, requests[0])
        return [
            _page(case.control, b'{"ok":true}'),
            _page(case.test, f'{{"result":"{case.marker}"}}'.encode()),
        ]

    monkeypatch.setattr(
        orchestrator_module,
        "_execute_planned_probe_cases",
        fake_execute,
    )
    candidate = FindingCandidate(
        title="待独立重放的响应反射",
        severity="LOW",
        status="CONFIRMED",
        category="response-reflection",
        cwe="",
        endpoint="/search",
        evidence={
            "evidence_kind": "web",
            "method": "GET",
            "url": "https://example.com/search",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "verification": "生产阶段提出确认，等待独立重放。",
            "http_validation": {
                "comparator_version": "http-differential-v1",
                "kind": "response_marker",
                "verdict": "matched",
                "marker": materialize_probe_case(task["id"], probe).marker,
                "replay": {
                    "safe": True,
                    "reason": "可重放",
                    "spec": replay,
                },
                "traffic_bindings": [],
            },
        },
        impact="待复核",
        remediation="待复核",
        fingerprint="replay-marker",
    )

    await orchestrator_module.NativeOrchestrator()._replay_confirmed_http_cases(
        task,
        target="https://example.com",
        candidates=[candidate],
    )

    assert candidate.status == "CONFIRMED"
    replay_result = candidate.evidence["independent_replay"]
    assert replay_result["status"] == "verified"
    assert replay_result["control"]["request_key"] != replay_result["test"]["request_key"]
    assert len(candidate.evidence["http_validation"]["traffic_bindings"]) == 2


async def test_verifier_downgrades_case_that_cannot_be_safely_replayed(
    tmp_path,
    monkeypatch,
):
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="身份头案例不能自动重放",
        target="https://example.com",
        scope_snapshot=["https://example.com"],
        mode="web",
    )
    candidate = FindingCandidate(
        title="待重放的授权差分",
        severity="HIGH",
        status="CONFIRMED",
        category="access-control",
        cwe="CWE-284",
        endpoint="/api/orders/1",
        evidence={
            "evidence_kind": "web",
            "method": "GET",
            "url": "https://example.com/api/orders/1",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "verification": "生产阶段提出确认，等待独立重放。",
            "http_validation": {
                "comparator_version": "http-differential-v1",
                "kind": "authorization_delta",
                "verdict": "matched",
                "replay": {
                    "safe": False,
                    "reason": "案例使用敏感身份头，禁止自动重放。",
                    "spec": None,
                },
            },
        },
        impact="待复核",
        remediation="待复核",
        fingerprint="unsafe-replay",
    )

    await orchestrator_module.NativeOrchestrator()._replay_confirmed_http_cases(
        task,
        target="https://example.com",
        candidates=[candidate],
    )

    assert candidate.status == "NEEDS_REVIEW"
    assert candidate.evidence["independent_replay"]["status"] == "not_replayed"


def test_account_takeover_write_with_empty_body_is_matched() -> None:
    probe = PlannedProbe(
        method="PUT",
        path="/users/v1/admin/password",
        body={"password": "Aipentest-1-Pw"},
        content_type="application/json",
        purpose="验证低权限身份能否改写他人口令",
        semantic="account_takeover",
        auth_profile_id="profile_low",
        validation={
            "kind": "authorization_delta",
            "control": {
                "method": "PUT",
                "path": "/users/v1/admin/password",
                "body": {"password": "Aipentest-1-Pw"},
                "content_type": "application/json",
                "auth_profile_id": "profile_high",
            },
            "effect_probe": {
                "method": "POST",
                "path": "/users/v1/login",
                "body": {"username": "admin", "password": "Aipentest-1-Pw"},
                "expect_field": "auth_token",
                "expect_value": "",
            },
        },
    )
    case = materialize_probe_case("task_1", probe)
    control = _page(case.control, b"", status=204)
    test = _page(case.test, b"", status=204)

    candidates, evaluation = evaluate_probe_case(
        task_id="task_1",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=[
            (control, {"id": "traffic_control"}),
            (test, {"id": "traffic_test"}),
        ],
    )

    assert evaluation["verdict"] == "matched"
    assert candidates[0].severity == "CRITICAL"
    assert candidates[0].cwe == "CWE-639"
    assert "口令" in candidates[0].title


def test_generic_length_delta_with_sql_signal_does_not_confirm() -> None:
    probe = PlannedProbe(
        path="/search",
        query={"q": "1' OR 1=1--"},
        purpose="验证注入边界",
        validation={
            "kind": "length_delta",
            "control": {"path": "/search", "query": {"q": "normal"}},
        },
    )
    case = materialize_probe_case("task_len_delta", probe)
    control = _page(case.control, b"ok", content_type="text/html")
    test = _page(case.test, b"x" * 256, content_type="text/html")
    traffic = [(control, {"id": "t_c"}), (test, {"id": "t_t"})]

    candidates, evaluation = evaluate_probe_case(
        task_id="task_len_delta",
        target="https://example.com",
        probe=probe,
        pages=[control, test],
        traffic=traffic,
    )

    assert not any(
        c.severity in {"HIGH", "CRITICAL"}
        and c.evidence.get("proposed_status") == "CONFIRMED"
        for c in candidates
    )
    assert all(c.evidence.get("proposed_status") != "CONFIRMED" for c in candidates)
