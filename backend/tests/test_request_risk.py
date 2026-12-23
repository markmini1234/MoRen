import json

import pytest

from app.agent.orchestrator import (
    _request_action_level,
    _request_approval_reason,
    _request_audit_payload,
    _request_guard_payload,
    _request_risk_signals,
)
from app.agent.provider import PlannedProbe


def test_safe_read_remains_low_impact() -> None:
    request = PlannedProbe(
        path="/api/products",
        query={"category": "security"},
        purpose="读取商品分类",
    )

    assert _request_risk_signals(request) == []
    assert _request_action_level(request) == 1
    assert _request_approval_reason(request) == ""


@pytest.mark.parametrize(
    ("probe", "expected_signal"),
    [
        (
            PlannedProbe(
                path="/search",
                query={"q": "' OR 1=1 --"},
                purpose="验证 SQL 查询边界",
            ),
            "sql_injection",
        ),
        (
            PlannedProbe(
                path="/",
                query={"id": "1 AND 1=2"},
                purpose="验证布尔盲注差分",
            ),
            "sql_injection",
        ),
        (
            PlannedProbe(
                path="/search",
                query={"q": "%253Cscript%253Ealert(1)%253C/script%253E"},
                purpose="验证双重编码脚本载荷",
            ),
            "xss",
        ),
        (
            PlannedProbe(
                path="/search",
                query={"q": "&lt;img src=x onerror=alert(1)&gt;"},
                purpose="验证实体编码脚本载荷",
            ),
            "xss",
        ),
        (
            PlannedProbe(
                path="/api/search",
                query={"q": "$(id)"},
                purpose="验证命令注入边界",
            ),
            "command_injection",
        ),
        (
            PlannedProbe(
                path="/api/template",
                query={"name": "{{7*7}}"},
                purpose="验证模板表达式边界",
            ),
            "template_injection",
        ),
        (
            PlannedProbe(
                path="/download",
                query={"file": "../../etc/passwd"},
                purpose="验证路径遍历边界",
            ),
            "path_traversal",
        ),
        (
            PlannedProbe(
                path="/fetch",
                query={"url": "http://127.0.0.1:8000/admin"},
                purpose="验证服务端请求边界",
            ),
            "ssrf_probe",
        ),
        (
            PlannedProbe(
                method="POST",
                path="/api/login",
                body={"username": {"$ne": None}},
                purpose="验证 NoSQL 查询条件",
            ),
            "nosql_injection",
        ),
        (
            PlannedProbe(
                path="/api/items/1/delete",
                purpose="验证接口是否通过 GET 修改数据",
            ),
            "state_change:GET",
        ),
        (
            PlannedProbe(
                path="/api/items",
                query={"action": "delete", "id": "1"},
                purpose="验证查询参数是否触发数据删除",
            ),
            "state_change:GET",
        ),
        (
            PlannedProbe(
                path="/api/items/1",
                query={"_method": "DELETE"},
                purpose="验证方法覆盖参数",
            ),
            "state_change:GET",
        ),
        (
            PlannedProbe(
                path="/createdb",
                purpose="探测数据库初始化端点",
            ),
            "state_change:GET",
        ),
        (
            PlannedProbe(
                path="/api/admin/seed",
                purpose="探测数据种子端点",
            ),
            "state_change:GET",
        ),
    ],
)
def test_dirty_data_payloads_require_approval(
    probe: PlannedProbe,
    expected_signal: str,
) -> None:
    assert expected_signal in _request_risk_signals(probe)
    assert _request_action_level(probe) == 3
    assert "需人工确认" in _request_approval_reason(probe)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_state_changing_methods_require_approval(method: str) -> None:
    request = PlannedProbe(
        method=method,
        path="/api/items/1",
        body={"name": "security-check"} if method != "DELETE" else None,
        purpose="验证受控状态变更",
    )

    assert _request_risk_signals(request) == [f"state_change:{method}"]
    assert _request_action_level(request) == 3
    assert method in _request_approval_reason(request)


def test_authorization_header_is_not_treated_as_payload() -> None:
    request = PlannedProbe(
        path="/api/profile",
        headers={"Authorization": "Bearer javascript:alert(document.cookie)"},
        purpose="验证使用已登记认证身份",
    )

    assert _request_risk_signals(request) == []


def test_request_audit_records_risk_without_leaking_payload() -> None:
    request = PlannedProbe(
        path="/search",
        query={"q": "' OR 1=1 --"},
        purpose="验证 SQL 查询边界",
    )
    audit_payload = _request_audit_payload(request)
    guard_payload = _request_guard_payload(request)
    serialized = json.dumps(audit_payload, ensure_ascii=False)

    assert audit_payload["risk_signals"] == ["sql_injection"]
    assert "risk_signals" not in guard_payload
    assert "' OR 1=1" not in serialized
    assert audit_payload["query_keys"] == ["q"]
