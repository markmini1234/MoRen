from dataclasses import replace

import pytest

from app import attachment_store as attachment_module
from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.report import (
    render_json_report,
    render_ledger_markdown_report,
    render_markdown_report,
)


PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(attachment_module, "config", test_config)
    db_module.initialize_database()
    return test_config


def _finding(organization, task, *, severity: str, fingerprint: str):
    return store_module.upsert_finding(
        task_id=task["id"],
        project_id="proj_default",
        organization_id=organization["id"],
        title="SQL 注入导致数据泄露",
        severity=severity,
        status="CONFIRMED",
        category="sql-injection",
        cwe="CWE-89",
        cve="",
        asset="https://example.com",
        endpoint="GET /search?q=1",
        evidence={
            "method": "GET",
            "url": "https://example.com/search?q=1",
            "status": 200,
            "headers": {},
            "verification": "布尔盲注差分已复现",
        },
        impact="可读取全库数据",
        remediation="参数化查询",
        source="worker",
        fingerprint=fingerprint,
    )


def test_high_severity_screenshot_is_stored_and_rendered(tmp_path, monkeypatch):
    test_config = _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default", "本地测试单位", "AUTH-101", ["https://example.com"]
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "截图测试",
        "https://example.com",
        ["https://example.com"],
    )
    finding = _finding(organization, task, severity="HIGH", fingerprint="shot-high")

    record = attachment_module.create_finding_attachment(
        finding_id=finding["id"],
        filename="poc.png",
        content_type="image/png",
        content=PNG_BYTES,
        caption="注入回显截图",
    )

    assert record["finding_id"] == finding["id"]
    assert record["size"] == len(PNG_BYTES)
    assert record["url"] == f"/api/attachments/{record['id']}/content"
    stored = test_config.data_dir / record["storage_path"]
    assert stored.is_file()
    assert stored.stat().st_mode & 0o777 == 0o600

    listed = attachment_module.list_finding_attachments(finding["id"])
    assert [item["id"] for item in listed] == [record["id"]]
    grouped = attachment_module.attachments_for_findings([finding["id"]])
    assert grouped[finding["id"]][0]["filename"] == "poc.png"
    assert attachment_module.read_attachment_bytes(record) == PNG_BYTES

    markdown = render_markdown_report(
        task,
        organization,
        [finding],
        attachments=grouped,
    )
    assert "**截图证据**" in markdown
    assert f"](/api/attachments/{record['id']}/content)" in markdown

    ledger = render_ledger_markdown_report(
        organization,
        [finding],
        tasks=[task],
        attachments=grouped,
    )
    assert "### 4.10 截图证据" in ledger
    assert record["id"] in ledger

    payload = render_json_report(task, organization, [finding], attachments=grouped)
    assert payload["attachments"][finding["id"]][0]["id"] == record["id"]

    assert attachment_module.delete_attachment(record["id"]) is True
    assert not stored.exists()
    assert attachment_module.list_finding_attachments(finding["id"]) == []


def test_screenshots_reject_low_severity_and_unsafe_content(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    organization = store_module.create_organization(
        "proj_default", "本地测试单位", "AUTH-102", ["https://example.com"]
    )
    task = store_module.create_task_record(
        "proj_default",
        organization["id"],
        "截图限制测试",
        "https://example.com",
        ["https://example.com"],
    )
    medium = _finding(organization, task, severity="MEDIUM", fingerprint="shot-medium")

    with pytest.raises(ValueError, match="仅高危/严重漏洞支持截图归档"):
        attachment_module.create_finding_attachment(
            finding_id=medium["id"],
            filename="poc.png",
            content_type="image/png",
            content=PNG_BYTES,
        )

    high = _finding(organization, task, severity="CRITICAL", fingerprint="shot-critical")
    with pytest.raises(ValueError, match="与声明的图片类型不一致"):
        attachment_module.create_finding_attachment(
            finding_id=high["id"],
            filename="poc.png",
            content_type="image/png",
            content=b"\xff\xd8\xffJPEGDATA",
        )
    with pytest.raises(ValueError, match="截图仅支持"):
        attachment_module.create_finding_attachment(
            finding_id=high["id"],
            filename="poc.svg",
            content_type="image/svg+xml",
            content=b"<svg/>",
        )

