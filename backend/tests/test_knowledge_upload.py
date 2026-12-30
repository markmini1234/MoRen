import base64
import io
import zipfile
from dataclasses import replace

import pytest

from app import config as config_module
from app import db as db_module
from app import knowledge_store as knowledge_module
from app import knowledge_upload
from app import store as store_module


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def test_upload_markdown_payload_becomes_active_and_faceted(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    markdown = (
        "# SQL 注入判定\n\n"
        "布尔盲注与报错注入的基础载荷。\n\n"
        "```sql\n' OR 1=1 --\n```\n\n"
        "## SSTI 模板注入\n\n"
        "验证模板表达式是否被执行。\n\n"
        "```\n{{7*7}}\n```\n"
    )
    result = knowledge_upload.import_uploaded_knowledge(
        kind="payload",
        filename="payloads.md",
        content_base64=_b64(markdown.encode()),
    )
    assert result["inserted"] == 2
    assert result["parsed"] == 2

    items, total = knowledge_module.list_knowledge_page(
        kind="payload", query="SSTI", status="active"
    )
    assert total == 1
    assert items[0]["status"] == "active"
    assert "{{7*7}}" in items[0]["payload"]["payloads"]

    facets = knowledge_module.knowledge_facets("payload")
    topics = {
        entry["value"]: entry["count"]
        for group in facets["groups"]
        if group["key"] == "topic"
        for entry in group["values"]
    }
    assert any("SQL" in topic for topic in topics)
    sources = {
        entry["value"]: entry["count"]
        for group in facets["groups"]
        if group["key"] == "source"
        for entry in group["values"]
    }
    assert sources["本地上传"] == 2

    repeated = knowledge_upload.import_uploaded_knowledge(
        kind="payload",
        filename="payloads.md",
        content_base64=_b64(markdown.encode()),
    )
    assert repeated["inserted"] == 0
    assert repeated["skipped"] == 2


def test_upload_zip_fingerprints_facets_filter_and_matchers(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "fingerprints/list.txt",
            "nginx\nshiro\n",
        )
        archive.writestr(
            "fingerprints/example.json",
            '[{"title": "Grafana", "kind": "web_app", '
            '"summary": "Grafana dashboard", "match": {"type": "fingers", '
            '"rule": [{"location": "body", "words": ["Grafana"]}]}}]',
        )
        archive.writestr("../escape.txt", "nginx\n")
    result = knowledge_upload.import_uploaded_knowledge(
        kind="fingerprint",
        filename="fingerprints.zip",
        content_base64=_b64(buffer.getvalue()),
    )
    assert result["inserted"] == 3
    assert result["skipped"] == 0

    facets = knowledge_module.knowledge_facets("fingerprint")
    kinds = {
        entry["value"]: entry["count"]
        for group in facets["groups"]
        if group["key"] == "fp_kind"
        for entry in group["values"]
    }
    assert kinds["custom"] == 2
    assert kinds["web_app"] == 1
    sources = {
        entry["value"]: entry["count"]
        for group in facets["groups"]
        if group["key"] == "fp_source"
        for entry in group["values"]
    }
    assert sources["本地上传"] == 3

    filtered, total = knowledge_module.list_knowledge_page(
        kind="fingerprint", fp_kind="web_app", status="active"
    )
    assert total == 1
    assert filtered[0]["title"] == "Grafana"

    matchers = db_module.fetch_all(
        "SELECT knowledge_item_id, engine FROM fingerprint_matchers"
    )
    assert any(row["engine"] == "fingers" for row in matchers)
    assert result["matchers"] >= 1


def test_upload_nuclei_template_indexes_http_matcher(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    template = (
        "id: grafana-detect\n"
        "info:\n"
        "  name: Grafana Detection\n"
        "  description: Grafana web interface\n"
        "  severity: info\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/login'\n"
        "    matchers:\n"
        "      - type: word\n"
        "        words:\n"
        "          - 'Grafana'\n"
    )
    result = knowledge_upload.import_uploaded_knowledge(
        kind="fingerprint",
        filename="grafana.yaml",
        content_base64=_b64(template.encode()),
    )
    assert result["inserted"] == 1
    assert result["matchers"] == 1
    row = db_module.fetch_one(
        "SELECT engine FROM fingerprint_matchers LIMIT 1"
    )
    assert row["engine"] == "nuclei-http"


def test_upload_rejects_invalid_payloads(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        knowledge_upload.import_uploaded_knowledge(
            kind="payload",
            filename="bad.md",
            content_base64="not-base64!!",
        )
    with pytest.raises(ValueError):
        knowledge_upload.import_uploaded_knowledge(
            kind="payload",
            filename="bad.exe",
            content_base64=_b64(b"binary"),
        )
    with pytest.raises(ValueError):
        knowledge_upload.import_uploaded_knowledge(
            kind="payload",
            filename="empty.md",
            content_base64=_b64(b"   \n\n"),
        )
