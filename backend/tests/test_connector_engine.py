import json
from dataclasses import replace

import httpx
import pytest

from app import config as config_module
from app import connector_engine as connector_module
from app import db as db_module
from app import knowledge_store as knowledge_module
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
    monkeypatch.setattr(connector_module, "config", test_config)
    db_module.initialize_database()
    return test_config


def _mock_kev(monkeypatch, *, status: int = 200):
    real_client = httpx.AsyncClient
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-CONNECTOR",
                "vendorProject": "Example",
                "product": "gateway",
                "vulnerabilityName": "Example Gateway Command Injection",
                "shortDescription": "Known exploited example vulnerability.",
                "dateAdded": "2026-12-01",
                "requiredAction": "Apply vendor update.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]
    }

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status,
                content=json.dumps(payload).encode(),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)


async def test_cisa_connector_stores_raw_document_and_draft_items(
    tmp_path, monkeypatch
) -> None:
    test_config = _configure(tmp_path, monkeypatch)
    _mock_kev(monkeypatch)
    connector = connector_module.create_connector(
        name="CISA KEV Test",
        kind="cisa_kev",
        url="https://feeds.example.test/kev.json",
        trust_level=4,
        license_note="public data",
        enabled=True,
    )

    result = await connector_module.run_connector(connector["id"])

    assert result is not None
    assert result["connector"]["last_status"] == "completed"
    assert result["imported"]["inserted"] == 1
    raw_path = test_config.data_dir / result["raw_document"]["storage_path"]
    assert raw_path.is_file()
    assert raw_path.stat().st_mode & 0o777 == 0o600
    items, total = knowledge_module.list_knowledge_page(
        query="CVE-2026-CONNECTOR",
        kind="vulnerability",
        status="draft",
    )
    assert total == 1
    assert items[0]["external_id"] == "CVE-2026-CONNECTOR"
    assert items[0]["payload"]["known_exploited"] is True

    second = await connector_module.run_connector(connector["id"])
    assert second is not None
    assert second["imported"]["inserted"] == 0
    assert second["imported"]["skipped"] == 1


async def test_json_feed_connector_imports_draft_vulnerabilities(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    real_client = httpx.AsyncClient
    payload = {
        "version": "https://jsonfeed.org/version/1.1",
        "title": "Example 0day Feed",
        "items": [
            {
                "id": "https://feed.example.test/blog/example-rce",
                "url": "https://feed.example.test/blog/example-rce",
                "title": "Example Gateway - Unauthenticated Command Injection RCE",
                "content_text": "The ping handler interpolates user input into a shell command.",
                "date_published": "2026-12-29T16:00:00.000Z",
                "tags": ["RCE", "Example", "CWE-78", "Unauthenticated"],
            }
        ],
    }

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=json.dumps(payload).encode(),
                headers={"content-type": "application/feed+json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)
    with pytest.raises(ValueError, match="自动发布"):
        connector_module.create_connector(
            name="Feed Auto Publish",
            kind="json_feed",
            url="https://feed.example.test/feed.json",
            trust_level=5,
            license_note="",
            auto_publish=True,
        )
    connector = connector_module.create_connector(
        name="Example 0day Feed",
        kind="json_feed",
        url="https://feed.example.test/feed.json",
        trust_level=3,
        license_note="public feed",
        enabled=True,
    )

    result = await connector_module.run_connector(connector["id"])

    assert result is not None
    assert result["connector"]["last_status"] == "completed"
    assert result["imported"]["inserted"] == 1
    items, total = knowledge_module.list_knowledge_page(
        query="Example Gateway",
        kind="vulnerability",
        status="draft",
    )
    assert total == 1
    assert items[0]["external_id"] == "https://feed.example.test/blog/example-rce"
    assert items[0]["cwe"] == "CWE-78"
    assert items[0]["payload"]["tags"][0] == "RCE"
    assert items[0]["payload"]["published_at"] == "2026-12-29T16:00:00.000Z"

    second = await connector_module.run_connector(connector["id"])
    assert second is not None
    assert second["imported"]["inserted"] == 0
    assert second["imported"]["skipped"] == 1


async def test_pocindex_connector_merges_poc_links_into_existing_vulnerability(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    existing = knowledge_module.create_knowledge_item(
        {
            "kind": "vulnerability",
            "external_id": "CVE-2024-0005",
            "title": "CVE-2024-0005 漏洞情报",
            "summary": "Command injection in storage product.",
            "version": "1.0.0",
            "confidence": 0.7,
            "payload": {
                "references": [
                    {
                        "url": "https://www.cve.org/CVERecord?id=CVE-2024-0005",
                        "source": "CVE Program",
                        "tags": ["official-record"],
                    }
                ]
            },
        }
    )
    untouched = knowledge_module.create_knowledge_item(
        {
            "kind": "vulnerability",
            "external_id": "CVE-2024-9999",
            "title": "CVE-2024-9999 漏洞情报",
            "summary": "No public PoC indexed.",
            "version": "1.0.0",
            "confidence": 0.7,
            "payload": {},
        }
    )
    listing = [
        {
            "name": "2024.json",
            "download_url": "https://raw.example.test/releases/2024.json",
            "size": 1024,
        }
    ]
    year_payload = {
        "version": 1,
        "entries": {
            "CVE-2024-0005 github:foo/bar": {
                "cve": "CVE-2024-0005",
                "url": "https://github.com/foo/bar",
                "section": "#### Github",
                "reference_verified": True,
            },
            "CVE-2024-0005 reference": {
                "cve": "CVE-2024-0005",
                "url": "https://example.test/writeup",
                "section": "#### Reference",
            },
            "CVE-2024-0005 duplicate": {
                "cve": "CVE-2024-0005",
                "url": "https://github.com/foo/bar",
                "section": "#### Github",
            },
            "invalid": {"cve": "not-a-cve", "url": "https://example.test/invalid"},
        },
    }
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            body = (
                listing
                if str(request.url).endswith("/listing.json")
                else year_payload
            )
            return httpx.Response(
                200,
                content=json.dumps(body).encode(),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)
    connector = connector_module.create_connector(
        name="PoC Index Test",
        kind="pocindex",
        url="https://api.example.test/listing.json",
        trust_level=3,
        license_note="MIT",
        enabled=True,
    )

    result = await connector_module.run_connector(connector["id"])

    assert result is not None
    assert result["connector"]["last_status"] == "completed"
    assert result["enrichment"] == {"matched": 1, "updated": 1, "links_added": 2}
    enriched = knowledge_module.get_knowledge_item(existing["id"])
    assert enriched is not None
    references = enriched["payload"]["references"]
    assert references[0]["url"] == "https://www.cve.org/CVERecord?id=CVE-2024-0005"
    poc_references = [ref for ref in references if ref.get("source") == "pocindex"]
    assert {ref["url"] for ref in poc_references} == {
        "https://github.com/foo/bar",
        "https://example.test/writeup",
    }
    github_ref = next(
        ref for ref in poc_references if ref["url"] == "https://github.com/foo/bar"
    )
    assert github_ref["tags"] == ["poc", "github", "verified"]
    untouched_item = knowledge_module.get_knowledge_item(untouched["id"])
    assert untouched_item is not None
    assert untouched_item["payload"].get("references") is None

    second = await connector_module.run_connector(connector["id"])
    assert second is not None
    assert second["enrichment"] == {"matched": 1, "updated": 0, "links_added": 0}


async def test_nvd_connector_uses_time_window_cursor_and_pagination(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    real_client = httpx.AsyncClient
    requested: list[dict[str, str]] = []

    def cve_entry(cve_id: str, published: str, modified: str) -> dict:
        return {
            "cve": {
                "id": cve_id,
                "sourceIdentifier": "cve@mitre.org",
                "published": published,
                "lastModified": modified,
                "vulnStatus": "Awaiting Analysis",
                "descriptions": [
                    {"lang": "en", "value": f"{cve_id} test vulnerability."}
                ],
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }

    pages = {
        "pubStartDate": [
            {
                "totalResults": 2,
                "vulnerabilities": [
                    cve_entry(
                        "CVE-2026-100001",
                        "2026-12-30T01:00:00.000",
                        "2026-12-30T01:00:00.000",
                    )
                ],
            },
            {
                "totalResults": 2,
                "vulnerabilities": [
                    cve_entry(
                        "CVE-2026-100002",
                        "2026-12-30T02:00:00.000",
                        "2026-12-30T02:00:00.000",
                    )
                ],
            },
        ],
        "lastModStartDate": [
            {
                "totalResults": 1,
                "vulnerabilities": [
                    cve_entry(
                        "CVE-2026-100003",
                        "2026-01-01T00:00:00.000",
                        "2026-12-30T03:00:00.000",
                    )
                ],
            }
        ],
    }

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            params = dict(request.url.params)
            requested.append(params)
            key = (
                "pubStartDate"
                if "pubStartDate" in params
                else "lastModStartDate"
            )
            page_index = int(params.get("startIndex") or 0)
            payload = pages[key][min(page_index, len(pages[key]) - 1)]
            return httpx.Response(
                200,
                content=json.dumps(payload).encode(),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    async def instant(_: float) -> None:
        return None

    monkeypatch.setattr("app.connector_engine.asyncio.sleep", instant)
    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)
    connector = connector_module.create_connector(
        name="NVD Window Test",
        kind="nvd",
        url="https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=100",
        trust_level=5,
        license_note="public data",
        enabled=True,
        auto_publish=True,
    )

    result = await connector_module.run_connector(connector["id"])

    assert result is not None
    assert result["connector"]["last_status"] == "completed"
    assert result["imported"]["inserted"] == 3
    cursor = result["connector"]["cursor"]
    assert cursor["last_synced_at"]
    pub_params = [params for params in requested if "pubStartDate" in params]
    mod_params = [
        params for params in requested if "lastModStartDate" in params
    ]
    assert len(pub_params) == 2
    assert len(mod_params) == 1
    assert pub_params[0]["resultsPerPage"] == "2000"
    assert pub_params[0]["startIndex"] == "0"
    assert pub_params[1]["startIndex"] == "1"
    assert pub_params[0]["pubStartDate"] == mod_params[0]["lastModStartDate"]
    assert pub_params[0]["pubEndDate"] == mod_params[0]["lastModEndDate"]
    items, total = knowledge_module.list_knowledge_page(
        query="CVE-2026-100001",
        kind="vulnerability",
        status="active",
    )
    assert total == 1
    assert items[0]["external_id"] == "CVE-2026-100001"

    requested.clear()
    second = await connector_module.run_connector(connector["id"])
    assert second is not None
    second_pub = [params for params in requested if "pubStartDate" in params][0]
    assert second_pub["pubStartDate"][:19] == cursor["last_synced_at"][:19]


async def test_connector_failure_is_persisted_explicitly(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    _mock_kev(monkeypatch, status=503)
    async def instant(_: float) -> None:
        return None

    monkeypatch.setattr("app.connector_engine.asyncio.sleep", instant)
    connector = connector_module.create_connector(
        name="Failing Connector",
        kind="cisa_kev",
        url="https://feeds.example.test/fail.json",
        trust_level=3,
        license_note="",
    )

    with pytest.raises(connector_module.ConnectorError, match="HTTP 503"):
        await connector_module.run_connector(connector["id"])

    failed = connector_module.get_connector(connector["id"])
    assert failed is not None
    assert failed["last_status"] == "failed"
    assert "HTTP 503" in failed["last_error"]


async def test_nvd_connector_enriches_products_cvss_and_auto_publishes_trusted_data(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    real_client = httpx.AsyncClient
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-1999-0077",
                    "sourceIdentifier": "cve@mitre.org",
                    "published": "1995-01-01T05:00:00.000",
                    "lastModified": "2026-06-16T21:47:31.603",
                    "vulnStatus": "Modified",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Predictable TCP sequence numbers allow spoofing.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV2": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "2.0",
                                    "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N",
                                    "baseScore": 5.0,
                                },
                                "baseSeverity": "MEDIUM",
                                "exploitabilityScore": 10.0,
                                "impactScore": 2.9,
                            }
                        ]
                    },
                    "weaknesses": [
                        {
                            "description": [
                                {"lang": "en", "value": "NVD-CWE-Other"}
                            ]
                        }
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:o:microsoft:windows_nt:4.0:*:*:*:*:*:*:*",
                                            "matchCriteriaId": "match-1",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [
                        {
                            "url": "https://example.test/advisory/139",
                            "source": "cve@mitre.org",
                            "tags": ["vendor"],
                        }
                    ],
                }
            }
        ]
    }

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=json.dumps(payload).encode(),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)
    connector = connector_module.create_connector(
        name="NVD Enriched",
        kind="nvd",
        url="https://services.example.test/cves",
        trust_level=5,
        license_note="public data",
        auto_publish=True,
    )

    result = await connector_module.run_connector(connector["id"])

    assert result is not None
    assert result["quality_gate"]["activated"] == 1
    items, total = knowledge_module.list_knowledge_page(
        query="CVE-1999-0077",
        kind="vulnerability",
        status="active",
    )
    assert total == 1
    item = items[0]
    assert item["title"] == "Predictable TCP sequence numbers allow spoofing"
    assert "windows nt" in item["product"].lower()
    assert item["version_range"] == "4.0"
    assert item["payload"]["cvss"]["base_score"] == 5.0
    assert item["payload"]["cvss"]["vector"].startswith("AV:N")
    assert item["payload"]["affected_products"][0]["cpe"].startswith("cpe:2.3:o:microsoft")
    assert item["payload"]["references"][0]["url"] == "https://example.test/advisory/139"
    assert item["payload"]["weaknesses"] == ["NVD-CWE-Other"]


async def test_official_connectors_merge_into_an_existing_active_cve(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    existing = knowledge_module.create_knowledge_item(
        {
            "kind": "vulnerability",
            "external_id": "CVE-1999-0077",
            "title": "CVE-1999-0077 漏洞情报",
            "summary": "Predictable TCP sequence numbers allow spoofing.",
            "version": "1.0.0",
            "confidence": 0.5,
            "payload": {
                "published": "1995-01-01T05:00:00.000",
                "vuln_status": "Modified",
            },
        }
    )
    knowledge_module.review_knowledge_item(
        existing["id"],
        decision="approve",
        reviewer="本地操作员",
        comment="人工审核",
    )
    knowledge_module.review_knowledge_item(
        existing["id"],
        decision="activate",
        reviewer="本地操作员",
        comment="启用旧条目",
    )

    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-1999-0077",
                "vendorProject": "Microsoft",
                "product": "Windows NT",
                "vulnerabilityName": "Windows NT TCP Spoofing",
                "shortDescription": "Known exploited TCP spoofing vulnerability.",
                "dateAdded": "2026-12-01",
                "requiredAction": "Apply vendor mitigations.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]
    }
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-1999-0077",
                    "sourceIdentifier": "cve@mitre.org",
                    "published": "1995-01-01T05:00:00.000",
                    "lastModified": "2026-06-16T21:47:31.603",
                    "vulnStatus": "Modified",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Predictable TCP sequence numbers allow spoofing.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV2": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "2.0",
                                    "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N",
                                    "baseScore": 5.0,
                                },
                                "baseSeverity": "MEDIUM",
                            }
                        ]
                    },
                    "weaknesses": [
                        {
                            "description": [
                                {"lang": "en", "value": "NVD-CWE-Other"}
                            ]
                        }
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:o:microsoft:windows_nt:4.0:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [
                        {
                            "url": "https://example.test/advisory/139",
                            "source": "cve@mitre.org",
                            "tags": ["vendor"],
                        }
                    ],
                }
            }
        ]
    }
    real_client = httpx.AsyncClient

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            payload = (
                kev_payload
                if "cisa.example.test" in str(request.url)
                else nvd_payload
            )
            return httpx.Response(
                200,
                content=json.dumps(payload).encode(),
                headers={"content-type": "application/json"},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.connector_engine.httpx.AsyncClient", client_factory)
    kev_connector = connector_module.create_connector(
        name="CISA Merge",
        kind="cisa_kev",
        url="https://cisa.example.test/kev.json",
        trust_level=5,
        license_note="public data",
        auto_publish=True,
    )
    nvd_connector = connector_module.create_connector(
        name="NVD Merge",
        kind="nvd",
        url="https://nvd.example.test/cves",
        trust_level=5,
        license_note="public data",
        auto_publish=True,
    )

    kev_result = await connector_module.run_connector(kev_connector["id"])
    nvd_result = await connector_module.run_connector(nvd_connector["id"])

    assert kev_result is not None and kev_result["imported"]["updated"] == 1
    assert nvd_result is not None and nvd_result["imported"]["updated"] == 1
    assert nvd_result["imported"]["conflicts"] == 0
    items, total = knowledge_module.list_knowledge_page(
        query="CVE-1999-0077",
        kind="vulnerability",
        status="active",
    )
    assert total == 1
    item = items[0]
    assert item["title"] == "Predictable TCP sequence numbers allow spoofing"
    assert item["product"] == "microsoft windows nt"
    assert item["version_range"] == "4.0"
    assert item["payload"]["cvss"]["base_score"] == 5.0
    assert item["payload"]["known_exploited"] is True
    assert item["payload"]["required_action"] == "Apply vendor mitigations."
    assert len(item["payload"]["provenance"]) == 2
    assert {
        reference["url"] for reference in item["payload"]["references"]
    } == {
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "https://example.test/advisory/139",
        "https://nvd.nist.gov/vuln/detail/CVE-1999-0077",
        "https://www.cve.org/CVERecord?id=CVE-1999-0077",
    }

    repeated = await connector_module.run_connector(nvd_connector["id"])
    assert repeated is not None
    assert repeated["imported"]["skipped"] == 1
    assert repeated["imported"]["updated"] == 0
