from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app import traffic_store as traffic_module


async def test_traffic_snapshot_redacts_preview_and_binds_to_finding(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(traffic_module, "config", test_config)
    db_module.initialize_database()
    organization = store_module.get_organization("org_lab")
    assert organization is not None
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "检查环境配置暴露",
        "https://example.com/app",
        organization["scopes"],
    )
    other_task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "第二个任务",
        "https://example.com/app",
        organization["scopes"],
    )
    finding = store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="敏感配置暴露",
        severity="HIGH",
        status="CONFIRMED",
        category="sensitive-exposure",
        cwe="CWE-538",
        cve="",
        asset="https://example.com/app",
        endpoint="/.env",
        evidence={
            "method": "GET",
            "url": "https://example.com/app/.env",
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "verification": "响应包含多组环境变量键值",
        },
        impact="impact",
        remediation="remediation",
        source="Native Agent",
        fingerprint="traffic-fp",
    )
    exchange = traffic_module.record_traffic_exchange(
        task_id=task["id"],
        organization_id=organization["id"],
        tool_id="http-probe",
        method="GET",
        url="https://example.com/app/.env",
        response_status=200,
        response_headers={
            "content-type": "text/plain",
            "set-cookie": "session=secret",
        },
        response_body=b"API_KEY=super-secret-value\nDEBUG=true\n",
        response_truncated=False,
        duration_ms=123,
        content_type="text/plain",
    )

    assert exchange["response_headers"]["set-cookie"] == "<redacted>"
    assert "super-secret-value" not in exchange["response_preview"]
    assert "API_KEY=<redacted>" in exchange["response_preview"]
    snapshot = test_config.data_dir / exchange["response_body_path"]
    assert snapshot.is_file()
    assert snapshot.stat().st_mode & 0o777 == 0o600

    page, total = traffic_module.list_traffic_page(task_id=task["id"], query="DEBUG")
    assert total == 1
    assert page[0]["id"] == exchange["id"]

    bindings = traffic_module.bind_finding_traffic(
        finding["id"],
        [{"exchange_id": exchange["id"], "role": "proof", "note": "直接响应证据"}],
    )
    assert bindings is not None
    assert bindings[0]["role"] == "proof"
    assert bindings[0]["response_status"] == 200

    other_exchange = traffic_module.record_traffic_exchange(
        task_id=other_task["id"],
        organization_id=organization["id"],
        tool_id="http-probe",
        method="GET",
        url="https://example.com/app/.env",
        response_status=404,
        response_headers={},
        response_body=b"not found",
        response_truncated=False,
        duration_ms=10,
        content_type="text/plain",
    )
    with pytest.raises(ValueError, match="不属于同一任务"):
        traffic_module.bind_finding_traffic(
            finding["id"],
            [{"exchange_id": other_exchange["id"], "role": "supporting"}],
        )
