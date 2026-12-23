from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import knowledge_store as knowledge_module
from app import live_sources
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
    monkeypatch.setattr(live_sources, "config", test_config, raising=False)
    db_module.initialize_database()
    return test_config


def _source(name: str, category: str, collection: str) -> dict[str, str]:
    return {
        "name": name,
        "category": category,
        "url": f"https://example.test/{name}",
        "core_data": f"{name} data",
        "collection_method": collection,
        "priority": "P0",
        "agent_value": "test",
        "trust_level": 4,
        "license_note": "test",
    }


def test_live_sources_classify_queryable_mirror_and_api_key_sources(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    knowledge_module.import_knowledge_sources(
        [
            _source("NVD", "漏洞情报", "REST API"),
            _source("NVD CVE", "漏洞情报", "REST API"),
            _source("MITRE ATT&CK", "威胁情报 / 攻击技术", "STIX / TAXII"),
            _source("MalwareBazaar", "威胁情报 / 攻击技术", "API"),
            _source("CISA KEV", "漏洞情报", "JSON / CSV"),
        ]
    )

    catalog = live_sources.list_live_sources()
    by_id = {provider["id"]: provider for provider in catalog["providers"]}

    assert catalog["registered_sources"] >= 5
    assert catalog["queryable_providers"] >= 8
    assert by_id["nvd"]["queryable"] is True
    assert by_id["nvd"]["mode"] == "live"
    assert len(
        [provider for provider in catalog["providers"] if provider["id"] == "nvd"]
    ) == 1
    assert by_id["cisa_kev"]["supports"] == ["cve", "keyword"]
    assert by_id["zhishiku_mcp"]["mode"] == "mcp"

    attack = next(
        provider for provider in catalog["providers"] if provider["name"] == "MITRE ATT&CK"
    )
    assert attack["queryable"] is False
    assert attack["mode"] == "mirror"
    assert "同步" in attack["reason"]

    bazaar = next(
        provider for provider in catalog["providers"] if provider["name"] == "MalwareBazaar"
    )
    assert bazaar["mode"] == "api_key"
    assert bazaar["requires_auth"] is True


async def test_live_query_returns_partial_results_and_provider_errors(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(
        live_sources,
        "list_live_sources",
        lambda: {
            "registered_sources": 2,
            "queryable_providers": 2,
            "providers": [
                {
                    "id": "nvd",
                    "name": "NVD",
                    "mode": "live",
                    "queryable": True,
                    "ready": True,
                    "supports": ["cve", "keyword"],
                    "reason": "",
                },
                {
                    "id": "cisa_kev",
                    "name": "CISA KEV",
                    "mode": "live",
                    "queryable": True,
                    "ready": True,
                    "supports": ["cve", "keyword"],
                    "reason": "",
                },
            ],
        },
    )

    async def good_adapter(client, query, cve):
        return [
            live_sources._result(
                provider_id="nvd",
                source="NVD",
                external_id=cve or "",
                title="Example vulnerability",
                summary="Example summary",
                url="https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
                severity="HIGH",
                cvss=8.8,
            )
        ], True

    async def failing_adapter(client, query, cve):
        raise RuntimeError("upstream unavailable")

    monkeypatch.setitem(live_sources.LIVE_ADAPTERS, "nvd", good_adapter)
    monkeypatch.setitem(live_sources.LIVE_ADAPTERS, "cisa_kev", failing_adapter)

    result = await live_sources.query_live_sources(
        query="CVE-2024-1234",
        provider_ids=["nvd", "cisa_kev"],
    )

    assert result["status"] == "partial"
    assert result["normalized_cve"] == "CVE-2024-1234"
    assert result["results"][0]["external_id"] == "CVE-2024-1234"
    assert result["runs"][0]["status"] == "ok"
    assert result["runs"][0]["cached"] is True
    assert result["runs"][1]["status"] == "error"
    assert "upstream unavailable" in result["runs"][1]["error"]
    assert any("CISA KEV" in limitation for limitation in result["limitations"])


async def test_live_query_skips_keyword_for_cve_only_source(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(
        live_sources,
        "list_live_sources",
        lambda: {
            "registered_sources": 1,
            "queryable_providers": 1,
            "providers": [
                {
                    "id": "first_epss",
                    "name": "FIRST EPSS",
                    "mode": "live",
                    "queryable": True,
                    "ready": True,
                    "supports": ["cve"],
                    "reason": "",
                }
            ],
        },
    )

    result = await live_sources.query_live_sources(
        query="openssl",
        provider_ids=["first_epss"],
    )

    assert result["status"] == "empty"
    assert result["results"] == []
    assert result["runs"][0]["status"] == "skipped"
    assert "CVE" in result["runs"][0]["reason"]


def test_cve_project_url_uses_number_bucket() -> None:
    assert live_sources._cve_project_url("CVE-2021-44228").endswith(
        "/cves/2021/44xxx/CVE-2021-44228.json"
    )
