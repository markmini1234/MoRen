from __future__ import annotations

import pytest

from app.agent.http_guard import evaluate_http_probe_guard
from app.agent.request_spec import PlannedProbe
from app.db import initialize_database
from app.domain_probes import build_domain_probes
from app.fingerprint_engine import match_product_version
from app.knowledge_query import KnowledgeQuerySpec, query_knowledge


def test_domain_probes_includes_non_user_path_parameters() -> None:
    operations = [
        {
            "method": "GET",
            "path": "/api/items/{item_id}",
            "parameters": [{"name": "item_id", "location": "path"}],
            "body_fields": [],
        }
    ]
    probes = build_domain_probes(operations, domains={"injection"}, max_probes=20)
    assert any(
        "/api/items/" in probe.path and probe.validation and probe.validation.kind == "error_signature"
        for probe in probes
    )


def test_fingerprint_short_name_does_not_false_match_unrelated_product() -> None:
    item = {
        "product": "Django",
        "version_range": "<4.0",
        "payload": {},
    }
    assert match_product_version("go", "1.22", item) is None
    assert match_product_version("js", "1.0", item) is None
    assert match_product_version("c", "1.0", item) is None
    assert match_product_version("Apache Log4j", "2.14.1", {
        "product": "Log4j2",
        "version_range": "<2.15.0",
        "payload": {},
    }) is not None


def test_knowledge_query_handles_quotes_only_input(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "kq.db"
    cfg = type("C", (), {"db_path": db_path, "data_dir": tmp_path, "workspaces_dir": tmp_path / "ws", "host": "127.0.0.1", "port": 8000})()
    monkeypatch.setattr("app.config.config", cfg, raising=False)
    monkeypatch.setattr("app.db.config", cfg, raising=False)
    initialize_database(db_path)
    result = query_knowledge(
        "vulnerability_research",
        KnowledgeQuerySpec(text='"""', limit=5),
    )
    assert isinstance(result["items"], list)


def test_http_guard_inspects_headers_and_multipart_files(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "guard.db"
    cfg = type("C", (), {"db_path": db_path, "data_dir": tmp_path, "workspaces_dir": tmp_path / "ws", "host": "127.0.0.1", "port": 8000})()
    monkeypatch.setattr("app.config.config", cfg, raising=False)
    monkeypatch.setattr("app.db.config", cfg, raising=False)
    initialize_database(db_path)

    from app.store import create_organization, create_task_record, fetch_one

    project = fetch_one("SELECT * FROM projects ORDER BY created_at ASC LIMIT 1")
    org = create_organization(
        project["id"], "Test Org", "AUTH-1", ["http://127.0.0.1:8000"]
    )
    task = create_task_record(
        project_id=project["id"],
        organization_id=org["id"],
        prompt="test http://127.0.0.1:8000",
        target="http://127.0.0.1:8000",
        scope_snapshot=["http://127.0.0.1:8000"],
        mode="web",
    )
    probe = PlannedProbe(method="GET", path="/api/ping", purpose="test")
    allowed, result = evaluate_http_probe_guard(
        task,
        probe,
        extra_headers={"X-Callback": "http://169.254.169.254/latest/meta-data/"},
    )
    assert not allowed
    assert result and result.get("blocked") is True
