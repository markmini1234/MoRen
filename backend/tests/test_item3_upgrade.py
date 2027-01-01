import json
import os
import struct
import zipfile
from dataclasses import replace
from io import BytesIO
from pathlib import Path

from app import config as config_module
from app import connector_engine as connector_module
from app import db as db_module
from app import fingerprint_engine as fe
from app import scheduler as scheduler_module
from app import store as store_module
from app.agent import codex_mcp_server as mcp
from app.agent import sandbox_exec
from app.agent.sandbox_tools.analyze import analyze_artifact_bytes


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    for module in (
        db_module,
        store_module,
        connector_module,
        scheduler_module,
        sandbox_exec,
        mcp,
    ):
        monkeypatch.setattr(module, "config", test_config, raising=False)
    db_module.initialize_database()
    return test_config


def test_sca_strict_product_and_semver_ranges() -> None:
    assert fe.version_in_range("1.2.5", "^1.2.3") is True
    assert fe.version_in_range("2.0.0", "^1.2.3") is False
    assert fe.version_in_range("1.2.9", "~1.2.3") is True
    assert fe.version_in_range("1.3.0", "~1.2.3") is False
    assert fe.version_in_range("1.2.9", "1.2.x") is True
    assert fe.version_in_range("1.3.0", "1.2.x") is False
    assert fe.version_in_range("1.5.0", "1.0.0 - 2.0.0") is True
    assert fe.version_in_range("2.1.0", "1.0.0 - 2.0.0") is False

    fuzzy_item = {
        "product": "mongo-express",
        "version_range": "< 5.0.0",
        "payload": {
            "affected_products": [
                {
                    "product": "mongo-express",
                    "display_name": "mongo-express",
                    "version_range": "< 5.0.0",
                }
            ]
        },
    }
    exact_item = {
        "product": "express",
        "version_range": ">= 4.0.0, < 4.18.0",
        "payload": {
            "affected_products": [
                {
                    "product": "express",
                    "display_name": "express",
                    "version_range": ">= 4.0.0, < 4.18.0",
                }
            ]
        },
    }
    assert fe.match_product_version(
        "express", "4.17.1", fuzzy_item, strict_product=True
    ) is None
    matched = fe.match_product_version(
        "express", "4.17.1", exact_item, strict_product=True
    )
    assert matched is not None
    assert matched["version_match"] == "matched"
    assert matched["version_range"] == ">= 4.0.0, < 4.18.0"


def test_osv_and_github_advisory_parsers_convert_ranges() -> None:
    osv = connector_module._parse_osv(
        {
            "vulns": [
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "aliases": ["CVE-2021-23337"],
                    "summary": "lodash command injection",
                    "details": "Command injection in lodash.template",
                    "affected": [
                        {
                            "package": {"ecosystem": "npm", "name": "lodash"},
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [
                                        {"introduced": "0"},
                                        {"fixed": "4.17.21"},
                                    ],
                                }
                            ],
                        }
                    ],
                    "database_specific": {
                        "severity": "HIGH",
                        "cwe_ids": ["CWE-78"],
                    },
                }
            ]
        },
        "https://osv.dev",
    )
    assert osv[0]["external_id"] == "CVE-2021-23337"
    assert osv[0]["cwe"] == "CWE-78"
    product = osv[0]["payload"]["affected_products"][0]
    assert product["product"] == "lodash"
    assert product["version_range"] == "< 4.17.21"
    assert fe.version_in_range("4.17.15", product["version_range"]) is True
    assert fe.version_in_range("4.17.21", product["version_range"]) is False

    advisories = connector_module._parse_github_advisory(
        [
            {
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "cve_id": "CVE-2024-0001",
                "summary": "Example advisory",
                "description": "Example vulnerable package",
                "severity": "high",
                "cwes": ["CWE-79"],
                "vulnerabilities": [
                    {
                        "package": {
                            "ecosystem": "npm",
                            "name": "example-pkg",
                        },
                        "vulnerable_version_range": "< 2.0.0",
                        "first_patched_version": {"identifier": "2.0.0"},
                    }
                ],
            }
        ],
        "https://api.github.com/advisories",
    )
    assert advisories[0]["external_id"] == "CVE-2024-0001"
    assert advisories[0]["severity"] == "HIGH"
    assert advisories[0]["cwe"] == "CWE-79"
    assert (
        advisories[0]["payload"]["affected_products"][0]["product"]
        == "example-pkg"
    )


async def test_due_intel_connectors_auto_runs_enabled_once_per_interval(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    connector = connector_module.create_connector(
        name="OSV Auto",
        kind="osv",
        url="https://osv.example.test/vulns.json",
        trust_level=4,
        license_note="OSV",
        enabled=True,
    )
    disabled = connector_module.create_connector(
        name="Disabled Connector",
        kind="osv",
        url="https://osv.example.test/disabled.json",
        trust_level=4,
        license_note="OSV",
        enabled=False,
    )
    called: list[str] = []

    async def fake_run_connector(connector_id: str):
        called.append(connector_id)
        connector_module._mark_connector_run(
            connector_id, status="completed"
        )
        return {"connector": connector_module.get_connector(connector_id)}

    monkeypatch.setattr(scheduler_module, "run_connector", fake_run_connector)

    first = await scheduler_module.run_due_intel_connectors(360)
    second = await scheduler_module.run_due_intel_connectors(360)
    assert first == 1
    assert second == 0
    assert called == [connector["id"]]
    assert disabled["id"] not in called


def test_offline_analyzer_handles_zip_png_and_js() -> None:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("ok.txt", "hello")
        archive.writestr("../evil.txt", "escape")
    zip_result = analyze_artifact_bytes(
        buffer.getvalue(), filename="sample.zip"
    )
    assert zip_result["type"] == "zip"
    assert zip_result["details"]["zip_slip"] is True
    assert zip_result["details"]["entry_count"] == 2

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (
            len(payload).to_bytes(4, "big")
            + kind
            + payload
            + b"\x00\x00\x00\x00"
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 32, 8, 6, 0, 0, 0))
        + chunk(b"tEXt", b"Comment\x00probe")
        + chunk(b"IEND", b"")
    )
    png_result = analyze_artifact_bytes(png, filename="image.png")
    assert png_result["type"] == "png"
    assert png_result["details"]["width"] == 64
    assert png_result["details"]["height"] == 32
    assert png_result["details"]["metadata"]["Comment"] == "probe"

    import base64

    encoded = base64.b64encode(
        b"console.log('decoded payload from base64 candidate')"
    ).decode()
    js = f"eval(atob('{encoded}')); fetch('https://example.test/api/upload');"
    js_result = analyze_artifact_bytes(
        js.encode(), filename="bundle.js", mode="js"
    )
    assert js_result["type"] == "js"
    assert js_result["details"]["indicators"]["eval"] == 1
    assert js_result["details"]["base64_candidates"]
    assert "example.test" in js_result["details"]["urls"][0]


def test_sandbox_command_mounts_offline_tools(tmp_path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    command = sandbox_exec.build_sandbox_docker_command(
        docker="/usr/bin/docker",
        container_name="aipentest-sbx-tools",
        image="python:3.12-slim",
        workspace=workspace,
        command="python /opt/aipentest/analyze.py /workspace/a.bin",
    )
    assert (
        f"{sandbox_exec.SANDBOX_TOOLS_DIR.resolve()}:/opt/aipentest:ro"
        in command
    )


def test_run_artifact_analysis_uses_sandbox(tmp_path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "image" ]; then exit 0; fi\n'
        'if [ "$1" = "run" ]; then\n'
        "  printf '%s' '{\"ok\": true, \"type\": \"text\", \"size\": 5}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    result = sandbox_exec.run_artifact_analysis(
        task_id="task_artifact",
        artifact_bytes=b"hello",
        filename="probe.txt",
        mode="auto",
        runtime_root=tmp_path / "task",
        image="demo:latest",
    )
    assert result["status"] == "completed"
    assert result["analysis"]["type"] == "text"
    artifact = (
        tmp_path
        / "task"
        / "sandbox"
        / "workspace"
        / "artifacts"
        / "probe.txt"
    )
    assert artifact.read_bytes() == b"hello"


def test_sandbox_analyze_handler_uses_traffic_exchange(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "sandbox_status",
        lambda **kwargs: {
            "image_ready": True,
            "status": "ready",
            "image": "demo:latest",
            "detail": "stub",
        },
    )
    task = {
        "id": "task_a",
        "target": "http://example.test",
        "organization_id": "org",
        "scope_snapshot": ["http://example.test"],
        "task_config": {},
    }
    monkeypatch.setattr(
        mcp,
        "get_traffic_exchange",
        lambda exchange_id: {
            "id": exchange_id,
            "task_id": "task_a",
            "url": "http://example.test/download/sample.zip",
        },
    )
    monkeypatch.setattr(
        mcp, "read_traffic_exchange_body", lambda exchange: b"PK\x03\x04"
    )
    monkeypatch.setattr(
        mcp,
        "run_artifact_analysis",
        lambda **kwargs: {
            "status": "completed",
            "run_id": "sbx-1",
            "exit_code": 0,
            "duration_ms": 12,
            "image": "demo:latest",
            "output_path": "/tmp/sbx.json",
            "error": "",
            "analysis": {
                "type": "zip",
                "size": 4,
            },
        },
    )
    recorded: dict[str, object] = {}

    def fake_record(**kwargs):
        recorded.update(kwargs)
        return {"id": "tool_sandbox"}

    monkeypatch.setattr(mcp, "record_tool_execution", fake_record)
    monkeypatch.setattr(mcp, "add_event", lambda *args, **kwargs: None)
    result = mcp._sandbox_analyze(
        task, {"exchange_id": "traffic_1", "mode": "auto"}
    )
    assert result["analysis"]["type"] == "zip"
    assert result["tool_execution_id"] == "tool_sandbox"
    assert recorded["tool_id"] == "sandbox-analyze"
    assert recorded["status"] == "COMPLETED"


def test_sandbox_analyze_blocked_when_sandbox_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp,
        "sandbox_status",
        lambda **kwargs: {
            "image_ready": False,
            "status": "docker_unavailable",
            "image": "aipentest-sandbox:local",
            "detail": "Docker 守护进程不可用：未启动",
        },
    )
    touched: list[dict] = []
    monkeypatch.setattr(
        mcp, "run_artifact_analysis", lambda **kwargs: touched.append(kwargs)
    )

    result = mcp._sandbox_analyze(
        {"id": "task_a", "target": "http://example.test"}, {"path": "/source/a.js"}
    )

    assert result["blocked"] is True
    assert result["sandbox_unavailable"] is True
    assert "Docker 守护进程不可用" in result["reason"]
    assert touched == []
