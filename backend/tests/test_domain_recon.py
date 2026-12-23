from dataclasses import replace

import httpx
import pytest

from app import config as config_module
from app import db as db_module
from app import domain_recon as domain_recon_module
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


def test_certificate_names_are_normalized_and_bounded() -> None:
    payload = [
        {"name_value": "api.example.com\n*.example.com"},
        {"name_value": "outside.example.net"},
        {"name_value": "bad host"},
    ]

    names = domain_recon_module._parse_certificate_names(payload)

    assert names == [
        "api.example.com",
        "example.com",
        "outside.example.net",
    ]


async def test_domain_recon_filters_out_of_scope_hosts(
    monkeypatch,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[
                    {
                        "name_value": (
                            "api.example.com\n"
                            "admin.example.com\n"
                            "outside.example.net"
                        )
                    }
                ],
            )
        if request.url.host == "cloudflare-dns.com":
            host = request.url.params["name"]
            return httpx.Response(
                200,
                json={
                    "Answer": [
                        {
                            "type": 1,
                            "data": (
                                "203.0.113.10"
                                if host == "api.example.com"
                                else "203.0.113.11"
                            ),
                        }
                    ]
                },
            )
        raise AssertionError(f"unexpected request: {request.url}")

    transport = httpx.MockTransport(handler)
    original_client = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client(*args, **kwargs)

    monkeypatch.setattr(
        domain_recon_module.httpx,
        "AsyncClient",
        fake_client,
    )

    result = await domain_recon_module.discover_domain_surface(
        target="https://example.com",
        scopes=["*.example.com"],
        max_hosts=10,
    )

    assert result["status"] == "completed"
    assert {
        item["host"]
        for item in result["observations"]
    } == {
        "api.example.com",
        "admin.example.com",
    }
    assert all(item["in_scope"] for item in result["observations"])
    assert "outside.example.net" not in {
        item["host"] for item in result["observations"]
    }
    assert {
        address
        for item in result["observations"]
        for address in item["addresses"]
    } == {"203.0.113.10", "203.0.113.11"}
    assert requests


async def test_domain_recon_records_provider_failure_without_faking_success(
    monkeypatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="provider unavailable")

    transport = httpx.MockTransport(handler)
    original_client = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client(*args, **kwargs)

    monkeypatch.setattr(
        domain_recon_module.httpx,
        "AsyncClient",
        fake_client,
    )

    result = await domain_recon_module.discover_domain_surface(
        target="https://example.com",
        scopes=["example.com"],
        max_hosts=5,
    )

    assert result["status"] == "completed"
    assert result["limitations"]
    assert "证书透明查询失败" in result["limitations"][0]


async def test_domain_recon_skips_ip_only_scope() -> None:
    result = await domain_recon_module.discover_domain_surface(
        target="http://127.0.0.1:8000",
        scopes=["127.0.0.0/8"],
    )

    assert result["status"] == "skipped"
    assert result["observations"] == []


def test_task_model_defaults_domain_recon_for_web_and_disables_it_for_source() -> None:
    from app.models import TaskCreate

    web = TaskCreate(
        organization_id="org_lab",
        prompt="检查 https://example.com 的域名资产",
    )
    source = TaskCreate(
        organization_id="org_lab",
        prompt="审计源码快照中的安全问题",
        mode="source",
        source_id="source_1",
    )

    assert web.domain_recon_enabled is True
    assert source.domain_recon_enabled is False


def test_domain_assets_enter_task_graph(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    task = store_module.create_task_record(
        project_id="proj_default",
        organization_id="org_lab",
        prompt="检查域名资产图",
        target="https://example.com",
        scope_snapshot=["*.example.com"],
        mode="web",
    )
    store_module.update_task(
        task["id"],
        coverage={
            "domain_recon": {
                "enabled": True,
                "status": "completed",
                "observations": [
                    {
                        "host": "api.example.com",
                        "source": "certificate_transparency",
                        "detail": "证书透明日志",
                        "addresses": ["203.0.113.10"],
                        "in_scope": True,
                    }
                ],
                "limitations": [],
            }
        },
    )

    graph = store_module.build_task_graph(task["id"])

    assert any(
        asset["kind"] == "host"
        and asset["natural_key"] == "api.example.com"
        for asset in graph["assets"]
    )
    assert any(
        asset["kind"] == "ip"
        and asset["natural_key"] == "203.0.113.10"
        for asset in graph["assets"]
    )
