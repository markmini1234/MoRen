from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path

import pytest
import httpx

from app import config as config_module
from app import db as db_module
from app import knowledge_packs as kp
from app import store as store_module
from app.knowledge_store import knowledge_facets, list_knowledge_page


def _configure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(config_module, "config", test_config)
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(kp, "config", test_config)
    monkeypatch.setattr(db_module, "connect", lambda path=None: _connect(tmp_path / "test.db"))
    db_module.initialize_database(tmp_path / "test.db")


def _connect(path: Path):
    import sqlite3

    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _write_pack(tmp_path: Path, records: list[dict]) -> tuple[Path, str]:
    path = tmp_path / "sample.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _sample_records() -> list[dict]:
    return [
        {
            "kind": "payload",
            "external_id": "p-1",
            "title": "SQLi 报错注入",
            "summary": "报错注入示例",
            "status": "active",
            "version": "1.0.0",
            "payload": {"payloads": ["' AND extractvalue(1,concat(0x7e,version()))--"]},
            "_source": {
                "name": "测试 Payload 源",
                "kind": "external",
                "url": "https://example.com/payloads",
                "trust_level": 4,
                "license_note": "MIT",
            },
        },
        {
            "kind": "playbook",
            "external_id": "pb-1",
            "title": "SQL 注入验证流程",
            "summary": "先探测再验证",
            "status": "active",
            "version": "1.0.0",
            "payload": {"steps": ["baseline", "probe"]},
        },
    ]


def test_pack_manifest_and_install_roundtrip(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    records = _sample_records()
    data_path, sha = _write_pack(tmp_path, records)
    manifest_raw = {
        "schema_version": 1,
        "packs": [
            {
                "id": "core-pack",
                "name": "核心知识包",
                "version": "2026.12",
                "kind": "payload",
                "file": "core.jsonl.gz",
                "url": data_path.as_uri(),
                "sha256": sha,
                "size": data_path.stat().st_size,
                "item_count": len(records),
                "source_name": "测试核心包",
                "source_kind": "knowledge_pack",
            }
        ],
    }
    (tmp_path / "index.json").write_text(
        json.dumps(manifest_raw, ensure_ascii=False), encoding="utf-8"
    )

    manifest = kp.load_local_manifest(tmp_path / "index.json")
    pack = manifest["packs"][0]
    assert pack["url"].startswith("file://")

    packs_view = kp.list_packs(manifest)
    assert packs_view[0]["status"] == "missing"

    downloaded = asyncio.run(kp.download_pack(pack))
    assert downloaded == data_path

    result = kp.import_pack_file(pack, downloaded)
    assert result["inserted"] == 2
    assert result["skipped"] == 0

    # 原始来源被保留
    items, total = list_knowledge_page(kind="payload", query="报错注入")
    assert total == 1
    assert items[0]["status"] == "active"
    sources = {
        e["value"]
        for g in knowledge_facets("payload")["groups"]
        if g["key"] == "source"
        for e in g["values"]
    }
    assert "测试 Payload 源" in sources

    # 重复安装幂等：全部跳过
    second = kp.import_pack_file(pack, downloaded)
    assert second["inserted"] == 0
    assert second["skipped"] == 2

    # 安装记录已写入，状态变为 installed
    packs_view_after = kp.list_packs(manifest)
    assert packs_view_after[0]["status"] == "installed"
    assert packs_view_after[0]["installed_version"] == "2026.12"


def test_manifest_rejects_path_like_pack_id_and_file(tmp_path) -> None:
    raw = {
        "schema_version": 1,
        "packs": [
            {
                "id": "../../escape",
                "name": "坏包",
                "version": "1",
                "kind": "payload",
                "file": "index.json",
                "url": "https://example.com/pack.jsonl.gz",
                "sha256": "0" * 64,
                "size": 1,
                "item_count": 1,
            }
        ],
    }
    with pytest.raises(ValueError, match="id"):
        kp.parse_manifest(raw, manifest_url="https://example.com/index.json")

    raw["packs"][0]["id"] = "safe-pack"
    raw["packs"][0]["file"] = "../escape.jsonl.gz"
    with pytest.raises(ValueError, match="file"):
        kp.parse_manifest(raw, manifest_url="https://example.com/index.json")


def test_manifest_redirect_to_loopback_is_rejected(monkeypatch) -> None:
    real_client = kp.httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://127.0.0.1:1/evil"})

    def client_factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(kp.httpx, "AsyncClient", client_factory)
    with pytest.raises(ValueError, match="环回"):
        asyncio.run(kp.fetch_manifest("https://manifest.test/index.json"))


def test_pack_rejects_tampered_sha256(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    data_path, sha = _write_pack(tmp_path, _sample_records())
    pack = {
        "id": "bad",
        "name": "坏包",
        "version": "1",
        "kind": "payload",
        "file": data_path.name,
        "url": data_path.as_uri(),
        "mirrors": [],
        "sha256": "0" * 64,
        "size": data_path.stat().st_size,
        "item_count": 2,
        "source_name": "坏包",
        "source_kind": "pack",
        "source_url": "",
        "trust_level": 3,
        "license_note": "",
        "description": "",
    }
    with pytest.raises(ValueError, match="sha256"):
        kp.import_pack_file(pack, data_path)
    assert pack["sha256"] == "0" * 64

    # download_pack 对 URL 下载的大小/SHA 校验同样拒绝篡改包
    served = tmp_path / "served.jsonl.gz"
    served.write_bytes(data_path.read_bytes() + b"corrupt")
    bad_download_pack = dict(pack, sha256=sha, url=served.as_uri())
    with pytest.raises(ValueError, match="大小"):
        asyncio.run(kp.download_pack(bad_download_pack))


def test_pack_import_rejects_corrupt_json_line(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    path = tmp_path / "corrupt.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps(_sample_records()[0]) + "\n")
        handle.write("{not-json}\n")
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    pack = {
        "id": "corrupt",
        "name": "损坏包",
        "version": "1",
        "kind": "payload",
        "file": path.name,
        "url": path.as_uri(),
        "mirrors": [],
        "sha256": sha,
        "size": path.stat().st_size,
        "item_count": 2,
        "source_name": "损坏包",
        "source_kind": "pack",
        "source_url": "",
        "trust_level": 3,
        "license_note": "",
        "description": "",
    }
    with pytest.raises(ValueError, match="第 2 行"):
        kp.import_pack_file(pack, path)


def test_pack_install_background_job(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    records = _sample_records()
    data_path, sha = _write_pack(tmp_path, records)
    pack = kp.parse_manifest(
        {
            "packs": [
                {
                    "id": "job-pack",
                    "name": "后台包",
                    "version": "1",
                    "kind": "payload",
                    "url": data_path.as_uri(),
                    "sha256": sha,
                    "size": data_path.stat().st_size,
                    "item_count": len(records),
                }
            ]
        },
        manifest_url=data_path.as_uri(),
        allow_file_scheme=True,
    )[0]
    job = kp.start_pack_install(pack)
    assert job["status"] in {"queued", "running"}
    deadline = time.time() + 15
    final = job
    while time.time() < deadline:
        final = kp.get_pack_job(job["id"]) or {}
        if final.get("status") in {"completed", "failed"}:
            break
        time.sleep(0.05)
    assert final.get("status") == "completed", final.get("error")
    assert final["result"]["inserted"] == 2


def test_manifest_accepts_local_directory_and_mixed_kind(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    records = _sample_records()
    data_path, sha = _write_pack(tmp_path, records)
    manifest_raw = {
        "schema_version": 1,
        "packs": [
            {
                "id": "essentials-pack",
                "name": "核心知识包",
                "version": "2026.12",
                "kind": "mixed",
                "file": data_path.name,
                "url": data_path.as_uri(),
                "sha256": sha,
                "size": data_path.stat().st_size,
                "item_count": len(records),
            }
        ],
    }
    (tmp_path / "index.json").write_text(
        json.dumps(manifest_raw, ensure_ascii=False), encoding="utf-8"
    )

    manifest = asyncio.run(kp.fetch_manifest(str(tmp_path)))
    assert manifest["packs"][0]["id"] == "essentials-pack"
    assert manifest["packs"][0]["kind"] == "mixed"

    # 单条记录自带真实 kind，混合包按记录 kind 入库
    result = kp.import_pack_file(manifest["packs"][0], data_path)
    assert result["inserted"] == 2
    items, total = list_knowledge_page(kind="payload", query="报错注入")
    assert total == 1
    playbooks, playbook_total = list_knowledge_page(
        kind="playbook", query="SQL 注入验证流程"
    )
    assert playbook_total == 1
    assert items[0]["kind"] == "payload"
    assert playbooks[0]["kind"] == "playbook"


def test_save_manifest_url_rejects_missing_local_path(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    monkeypatch.delenv("AIPENTEST_KNOWLEDGE_PACK_URL", raising=False)
    with pytest.raises(ValueError, match="不存在"):
        kp.save_default_manifest_url(str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="不存在"):
        kp.save_default_manifest_url("file:///definitely/not/here/index.json")


def test_save_manifest_url_persists_and_reads_back(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    monkeypatch.delenv("AIPENTEST_KNOWLEDGE_PACK_URL", raising=False)
    data_path, sha = _write_pack(tmp_path, _sample_records())
    manifest_path = tmp_path / "index.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "packs": [
                    {
                        "id": "core-pack",
                        "name": "核心包",
                        "version": "1",
                        "kind": "mixed",
                        "file": data_path.name,
                        "url": data_path.as_uri(),
                        "sha256": sha,
                        "size": data_path.stat().st_size,
                        "item_count": 2,
                    }
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    kp.save_default_manifest_url(str(tmp_path))
    assert kp.default_manifest_url() == str(tmp_path)
    manifest = asyncio.run(kp.fetch_manifest())
    assert manifest["packs"][0]["url"].startswith("file://")


def test_save_manifest_url_refuses_env_override(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    monkeypatch.setenv("AIPENTEST_KNOWLEDGE_PACK_URL", "https://example.com/index.json")
    with pytest.raises(ValueError, match="环境变量"):
        kp.save_default_manifest_url(str(tmp_path))


def test_pack_install_recovers_missing_and_stale_fingerprint_matchers(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)

    def fingerprint_pack(marker: str) -> tuple[Path, dict]:
        records = [
            {
                "kind": "fingerprint",
                "external_id": "fp-1",
                "title": "Demo Fingerprint",
                "summary": marker,
                "status": "active",
                "version": "1.0.0",
                "payload": {
                    "match": {
                        "type": "fingers",
                        "rules": [{"regexps": {"body": [marker]}}],
                    }
                },
            }
        ]
        path, sha = _write_pack(tmp_path, records)
        pack = kp.parse_manifest(
            {
                "packs": [
                    {
                        "id": "fp-pack",
                        "name": "指纹包",
                        "version": "1",
                        "kind": "fingerprint",
                        "url": path.as_uri(),
                        "sha256": sha,
                        "size": path.stat().st_size,
                        "item_count": len(records),
                    }
                ]
            },
            manifest_url=path.as_uri(),
            allow_file_scheme=True,
        )[0]
        return path, pack

    first_path, first_pack = fingerprint_pack("old-marker")
    first = kp.import_pack_file(first_pack, first_path)
    assert first["inserted"] == 1
    assert first["matchers"] == 1

    rows = db_module.fetch_all("SELECT matcher_json FROM fingerprint_matchers")
    assert len(rows) == 1
    assert "old-marker" in rows[0]["matcher_json"]

    with db_module.transaction() as connection:
        connection.execute("DELETE FROM fingerprint_matcher_fts")
        connection.execute("DELETE FROM fingerprint_matchers")

    repeat = kp.import_pack_file(first_pack, first_path)
    assert repeat["skipped"] == 1
    assert repeat["matchers"] == 1
    assert (
        db_module.fetch_one("SELECT COUNT(*) AS count FROM fingerprint_matchers")[
            "count"
        ]
        == 1
    )

    changed_path, changed_pack = fingerprint_pack("new-marker")
    changed = kp.import_pack_file(changed_pack, changed_path)
    assert changed["updated"] == 1
    assert changed["matchers"] == 1
    rows = db_module.fetch_all("SELECT matcher_json FROM fingerprint_matchers")
    assert len(rows) == 1
    assert "new-marker" in rows[0]["matcher_json"]
    assert (
        db_module.fetch_one("SELECT COUNT(*) AS count FROM fingerprint_matcher_fts")[
            "count"
        ]
        == 1
    )


def test_pack_import_failure_rolls_back_flushed_batches(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)
    path = tmp_path / "partial.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        for index in range(kp.IMPORT_BATCH_SIZE + 1):
            handle.write(
                json.dumps(
                    {
                        "kind": "payload",
                        "external_id": f"bulk-{index}",
                        "title": f"Payload {index}",
                        "status": "active",
                        "version": "1.0.0",
                        "payload": {"payloads": [f"probe-{index}"]},
                    }
                )
                + "\n"
            )
        handle.write("{not-json}\n")
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    pack = {
        "id": "partial-pack",
        "name": "半成品包",
        "version": "1",
        "kind": "payload",
        "file": path.name,
        "url": path.as_uri(),
        "mirrors": [],
        "sha256": sha,
        "size": path.stat().st_size,
        "item_count": kp.IMPORT_BATCH_SIZE + 2,
        "source_name": "半成品包",
        "source_kind": "pack",
        "source_url": "",
        "trust_level": 3,
        "license_note": "",
        "description": "",
    }

    baseline_count = db_module.fetch_one(
        "SELECT COUNT(*) AS count FROM knowledge_items"
    )["count"]

    with pytest.raises(ValueError, match="第"):
        kp.import_pack_file(pack, path)

    assert (
        db_module.fetch_one("SELECT COUNT(*) AS count FROM knowledge_items")["count"]
        == baseline_count
    )
    assert (
        db_module.fetch_one(
            "SELECT COUNT(*) AS count FROM knowledge_items WHERE external_id LIKE 'bulk-%'"
        )["count"]
        == 0
    )
    assert (
        db_module.fetch_one(
            "SELECT COUNT(*) AS count FROM knowledge_documents "
            "WHERE parser_version = 'knowledge-pack-v1'"
        )["count"]
        == 0
    )
    triggers = db_module.fetch_all(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'trigger' AND tbl_name = 'knowledge_items'"
    )
    assert len(triggers) >= 2
