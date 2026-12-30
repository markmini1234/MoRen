"""可下载知识包：清单、校验、流式导入与安装状态。

包清单（index.json）由 `scripts/build_knowledge_packs.py` 生成并发布，结构：
{
  "schema_version": 1,
  "packs": [
    {
      "id": "fingerprint-pack",
      "name": "指纹库（全量）",
      "version": "2026.12",
      "kind": "fingerprint",
      "file": "fingerprint-pack-2026.12.jsonl.gz",
      "url": "https://...",
      "mirrors": ["https://..."],
      "sha256": "...",
      "size": 123,
      "item_count": 293038,
      "source_name": "zhishiku 指纹库（全量）",
      "source_kind": "fingerprint_pack",
      "source_url": "local://zhishiku/fingerprint_db",
      "trust_level": 3,
      "license_note": "...",
      "description": "..."
    }
  ]
}

安装是幂等的：按 (kind, external_id, version) 判断是否已存在；已存在且内容一致
跳过，内容变化则更新，不删除用户手工上传的条目。
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from .config import config
from .db import connect, fetch_all, now_iso
from .knowledge_store import ensure_connector_source
from .netguard import assert_safe_endpoint


MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_PACK_BYTES = 512 * 1024 * 1024
MAX_PACK_ITEMS = 1_000_000
IMPORT_BATCH_SIZE = 500
PACKS_DIR_NAME = "knowledge_packs"
INSTALL_STATE_FILE = "installed.json"
SUPPORTED_PACK_KINDS = frozenset(
    {
        "vulnerability",
        "cwe",
        "fingerprint",
        "payload",
        "playbook",
        "rule",
        "validator",
    }
)
SUPPORTED_MANIFEST_KINDS = SUPPORTED_PACK_KINDS | {"mixed"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")


def _packs_dir() -> Path:
    path = config.data_dir / PACKS_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def _state_path() -> Path:
    return _packs_dir() / INSTALL_STATE_FILE


def _read_install_state() -> dict[str, dict[str, Any]]:
    path = _state_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_install_state(state: dict[str, dict[str, Any]]) -> None:
    path = _state_path()
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    temporary.replace(path)


def default_manifest_url() -> str:
    env_url = os.environ.get("AIPENTEST_KNOWLEDGE_PACK_URL", "").strip()
    if env_url:
        return env_url
    config_path = _packs_dir() / "config.json"
    if config_path.is_file():
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return str(data.get("manifest_url") or "").strip()
        except (OSError, json.JSONDecodeError):
            pass
    return ""


def save_default_manifest_url(manifest_url: str) -> None:
    cleaned = manifest_url.strip()
    if cleaned:
        if os.environ.get("AIPENTEST_KNOWLEDGE_PACK_URL", "").strip():
            raise ValueError(
                "当前已通过环境变量 AIPENTEST_KNOWLEDGE_PACK_URL 指定清单地址，"
                "界面保存的地址不会生效；请先移除该环境变量。"
            )
        if cleaned.startswith(("http://", "https://")):
            assert_safe_endpoint(cleaned, allow_loopback=True)
        else:
            local_path = _local_manifest_path(cleaned)
            if not local_path.is_file():
                raise ValueError(f"本地知识包清单不存在：{local_path}")
    path = _packs_dir() / "config.json"
    path.write_text(
        json.dumps({"manifest_url": cleaned}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _local_manifest_path(raw: str) -> Path:
    text = raw.strip()
    if text.startswith("file://"):
        text = unquote(urlsplit(text).path)
    path = Path(text).expanduser().resolve()
    if path.is_dir():
        return path / "index.json"
    return path


def _validate_pack_entry(
    raw: Any, *, manifest_url: str, allow_file_scheme: bool = False
) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("知识包清单条目必须是对象")
    pack = dict(raw)
    pack_id = str(pack.get("id") or "").strip()
    name = str(pack.get("name") or "").strip()
    version = str(pack.get("version") or "").strip()
    kind = str(pack.get("kind") or "").strip()
    sha256 = str(pack.get("sha256") or "").strip().lower()
    if not pack_id or not name or not version or not kind:
        raise ValueError("知识包条目缺少 id/name/version/kind")
    if not _PACK_ID_RE.fullmatch(pack_id):
        raise ValueError(f"知识包 {pack_id} 的 id 只能包含字母、数字、点、下划线和短横线")
    if kind not in SUPPORTED_MANIFEST_KINDS:
        raise ValueError(f"知识包类型不受支持：{kind}")
    if not _SHA256_RE.fullmatch(sha256):
        raise ValueError(f"知识包 {pack_id} 的 sha256 无效")
    try:
        size = int(pack.get("size") or 0)
        item_count = int(pack.get("item_count") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"知识包 {pack_id} 的 size/item_count 无效") from exc
    if size <= 0 or size > MAX_PACK_BYTES:
        raise ValueError(f"知识包 {pack_id} 的 size 超出允许范围")
    if item_count <= 0 or item_count > MAX_PACK_ITEMS:
        raise ValueError(f"知识包 {pack_id} 的 item_count 超出允许范围")
    file_name = str(pack.get("file") or "").strip()
    if file_name and (
        len(file_name) > 200
        or "/" in file_name
        or "\\" in file_name
        or file_name in {".", ".."}
    ):
        raise ValueError(f"知识包 {pack_id} 的 file 必须是同一目录下的文件名")
    url = str(pack.get("url") or "").strip()
    if not url and file_name:
        url = urljoin(manifest_url, file_name)
    if not url:
        raise ValueError(f"知识包 {pack_id} 缺少 url")
    resolved_url = urljoin(manifest_url, url)
    if allow_file_scheme and resolved_url.startswith("file://"):
        pass
    else:
        assert_safe_endpoint(resolved_url, allow_loopback=True)
    mirrors_raw = pack.get("mirrors") or []
    if not isinstance(mirrors_raw, list):
        raise ValueError(f"知识包 {pack_id} 的 mirrors 必须是数组")
    mirrors: list[str] = []
    for mirror in mirrors_raw:
        if not isinstance(mirror, str) or not mirror.strip():
            continue
        mirror_url = urljoin(manifest_url, mirror.strip())
        if allow_file_scheme and mirror_url.startswith("file://"):
            mirrors.append(mirror_url)
            continue
        assert_safe_endpoint(mirror_url, allow_loopback=True)
        mirrors.append(mirror_url)
    try:
        trust_level = int(pack.get("trust_level") or 3)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"知识包 {pack_id} 的 trust_level 无效") from exc
    if not 1 <= trust_level <= 5:
        raise ValueError(f"知识包 {pack_id} 的 trust_level 超出范围")
    return {
        "id": pack_id[:120],
        "name": name[:200],
        "version": version[:120],
        "kind": kind,
        "file": file_name,
        "url": resolved_url,
        "mirrors": mirrors[:5],
        "sha256": sha256,
        "size": size,
        "item_count": item_count,
        "source_name": str(pack.get("source_name") or name)[:160],
        "source_kind": str(pack.get("source_kind") or "knowledge_pack")[:60],
        "source_url": str(pack.get("source_url") or resolved_url)[:1000],
        "trust_level": trust_level,
        "license_note": str(pack.get("license_note") or "")[:500],
        "description": str(pack.get("description") or "")[:1000],
        "min_app_version": str(pack.get("min_app_version") or "")[:40],
    }


def parse_manifest(
    raw: Any, *, manifest_url: str, allow_file_scheme: bool = False
) -> list[dict[str, Any]]:
    if not isinstance(raw, dict) or not isinstance(raw.get("packs"), list):
        raise ValueError("知识包清单格式无效：缺少 packs 数组")
    packs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in raw["packs"]:
        pack = _validate_pack_entry(
            entry, manifest_url=manifest_url, allow_file_scheme=allow_file_scheme
        )
        if pack["id"] in seen:
            raise ValueError(f"知识包清单存在重复 id：{pack['id']}")
        seen.add(pack["id"])
        packs.append(pack)
    return packs


def load_local_manifest(path: Path) -> dict[str, Any]:
    resolved = path.expanduser().resolve()
    raw = json.loads(resolved.read_text(encoding="utf-8"))
    manifest_url = resolved.as_uri()
    packs = parse_manifest(
        raw, manifest_url=manifest_url, allow_file_scheme=True
    )
    for pack in packs:
        local_file = resolved.parent / (pack["file"] or "")
        if pack["file"] and local_file.is_file():
            pack["url"] = local_file.as_uri()
            pack["mirrors"] = [
                mirror
                for mirror in pack["mirrors"]
                if mirror.startswith("file://")
            ]
    try:
        schema_version = int(raw.get("schema_version") or 1)
    except (TypeError, ValueError) as exc:
        raise ValueError("知识包清单 schema_version 无效") from exc
    return {
        "manifest_url": manifest_url,
        "schema_version": schema_version,
        "generated_at": str(raw.get("generated_at") or ""),
        "packs": packs,
    }


async def fetch_manifest(url: str | None = None) -> dict[str, Any]:
    manifest_url = (url or default_manifest_url() or "").strip()
    if not manifest_url:
        raise ValueError(
            "未配置知识包清单地址，请设置 AIPENTEST_KNOWLEDGE_PACK_URL 或先运行 "
            "scripts/install-knowledge-packs.sh --manifest-url <url>"
        )
    if not manifest_url.startswith(("http://", "https://")):
        return load_local_manifest(_local_manifest_path(manifest_url))
    assert_safe_endpoint(manifest_url, allow_loopback=True)
    allow_loopback = _is_loopback_endpoint(manifest_url)
    async with httpx.AsyncClient(
        timeout=30.0,
        follow_redirects=True,
        max_redirects=5,
        event_hooks={"request": [_safe_request_hook(allow_loopback)]},
    ) as client:
        response = await client.get(manifest_url)
        response.raise_for_status()
        if len(response.content) > MAX_MANIFEST_BYTES:
            raise ValueError("知识包清单超过 2MiB 上限")
        raw = response.json()
    packs = parse_manifest(raw, manifest_url=manifest_url)
    try:
        schema_version = int(raw.get("schema_version") or 1)
    except (TypeError, ValueError) as exc:
        raise ValueError("知识包清单 schema_version 无效") from exc
    return {
        "manifest_url": manifest_url,
        "schema_version": schema_version,
        "generated_at": str(raw.get("generated_at") or ""),
        "packs": packs,
    }


def list_packs(
    manifest: dict[str, Any] | None,
    *,
    manifest_error: str = "",
) -> list[dict[str, Any]]:
    state = _read_install_state()
    packs: list[dict[str, Any]] = []
    for pack in (manifest or {}).get("packs") or []:
        installed = state.get(pack["id"])
        if not isinstance(installed, dict):
            installed = {}
        installed_version = str(installed.get("version") or "")
        installed_sha = str(installed.get("sha256") or "")
        if not installed_version:
            status = "missing"
        elif installed_sha == pack["sha256"]:
            status = "installed"
        else:
            status = "update_available"
        packs.append(
            {
                **pack,
                "status": status,
                "installed_version": installed_version,
                "installed_at": str(installed.get("installed_at") or ""),
            }
        )
    # 本地已安装但清单里没有的（离线安装/清单已移除）也展示出来
    known = {pack["id"] for pack in packs}
    for pack_id, record in state.items():
        if pack_id in known or not isinstance(record, dict):
            continue
        packs.append(
            {
                "id": pack_id,
                "name": record.get("name") or pack_id,
                "version": record.get("version") or "",
                "kind": record.get("kind") or "",
                "file": record.get("file") or "",
                "url": record.get("url") or "",
                "mirrors": [],
                "sha256": record.get("sha256") or "",
                "size": int(record.get("size") or 0),
                "item_count": int(record.get("item_count") or 0),
                "source_name": record.get("source_name") or "",
                "source_kind": record.get("source_kind") or "",
                "source_url": record.get("source_url") or "",
                "trust_level": int(record.get("trust_level") or 3),
                "license_note": record.get("license_note") or "",
                "description": record.get("description") or "",
                "min_app_version": "",
                "status": "installed",
                "installed_version": str(record.get("version") or ""),
                "installed_at": str(record.get("installed_at") or ""),
            }
        )
    return packs


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_loopback_endpoint(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _safe_request_hook(allow_loopback: bool):
    async def _check(request: httpx.Request) -> None:
        assert_safe_endpoint(str(request.url), allow_loopback=allow_loopback)

    return _check


async def download_pack(pack: dict[str, Any]) -> Path:
    if str(pack["url"]).startswith("file://"):
        source = Path(unquote(urlsplit(str(pack["url"])).path)).resolve()
        if not source.is_file():
            raise ValueError(f"本地知识包不存在：{source}")
        if source.stat().st_size != pack["size"]:
            raise ValueError("知识包大小与清单不一致")
        if _sha256_file(source) != pack["sha256"]:
            raise ValueError("知识包 sha256 与清单不一致")
        return source
    targets = [pack["url"], *list(pack.get("mirrors") or [])]
    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", str(pack["id"]))[:120] or "pack"
    destination = _packs_dir() / f"{safe_id}-{pack['sha256'][:12]}.pack"
    if destination.is_file():
        if _sha256_file(destination) == pack["sha256"]:
            return destination
        destination.unlink()
    last_error: Exception | None = None
    for target in targets:
        assert_safe_endpoint(target, allow_loopback=True)
        allow_loopback = _is_loopback_endpoint(target)
        temporary = destination.with_suffix(".part")
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(60.0, connect=15.0),
                follow_redirects=True,
                max_redirects=5,
                event_hooks={"request": [_safe_request_hook(allow_loopback)]},
            ) as client:
                async with client.stream("GET", target) as response:
                    response.raise_for_status()
                    written = 0
                    with temporary.open("wb") as handle:
                        async for chunk in response.aiter_bytes(256 * 1024):
                            written += len(chunk)
                            if written > MAX_PACK_BYTES:
                                raise ValueError("知识包超过大小上限")
                            handle.write(chunk)
            if written != pack["size"]:
                raise ValueError(
                    f"知识包大小不一致：期望 {pack['size']} 收到 {written}"
                )
            actual_sha = _sha256_file(temporary)
            if actual_sha != pack["sha256"]:
                raise ValueError(
                    f"知识包 sha256 校验失败：期望 {pack['sha256']} 实际 {actual_sha}"
                )
            temporary.replace(destination)
            return destination
        except (httpx.HTTPError, OSError, ValueError) as exc:
            last_error = exc
            if temporary.exists():
                temporary.unlink()
            continue
    raise RuntimeError(
        f"知识包下载失败：{type(last_error).__name__}: {last_error!s}"
    )


def _iter_pack_items(path: Path) -> Iterator[dict[str, Any]]:
    """逐行读取 JSONL / JSONL.GZ 知识包，不把整个包读入内存。"""
    with path.open("rb") as probe:
        is_gzip = probe.read(2) == b"\x1f\x8b"
    opener = gzip.open if is_gzip else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"知识包第 {line_number} 行不是合法 JSON") from exc
            if not isinstance(item, dict):
                raise ValueError(f"知识包第 {line_number} 行不是对象")
            yield item


def _content_hash(item: dict[str, Any]) -> str:
    payload = json.dumps(
        {
            "kind": item["kind"],
            "external_id": item["external_id"],
            "title": item["title"],
            "summary": item.get("summary", ""),
            "payload": item.get("payload") or {},
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalize_pack_item(
    raw: dict[str, Any],
    *,
    pack: dict[str, Any],
    document_id: str,
    timestamp: str,
    source_resolver: Callable[[dict[str, Any]], str],
) -> dict[str, Any] | None:
    kind = str(raw.get("kind") or pack["kind"]).strip()
    external_id = str(raw.get("external_id") or "").strip()
    title = str(raw.get("title") or "").strip()
    if kind not in SUPPORTED_PACK_KINDS or not external_id or not title:
        return None
    payload = raw.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    original_source = raw.get("_source") if isinstance(raw.get("_source"), dict) else {}
    source_id = source_resolver(original_source) if original_source else source_resolver({})
    source_url = str(
        raw.get("source_url") or original_source.get("url") or pack["source_url"]
    )
    license_note = str(
        raw.get("license_note")
        or original_source.get("license_note")
        or pack["license_note"]
    )
    summary = str(raw.get("summary") or "")
    cwe = str(raw.get("cwe") or "").upper()
    item: dict[str, Any] = {
        "kind": kind,
        "external_id": external_id[:240],
        "title": title[:300],
        "summary": summary[:4000],
        "severity": str(raw.get("severity") or "").upper()[:40],
        "cwe": cwe[:80],
        "product": str(raw.get("product") or "")[:160],
        "version_range": str(raw.get("version_range") or "")[:120],
        "status": str(raw.get("status") or "active"),
        "version": str(raw.get("version") or "1.0.0")[:60],
        "confidence": float(raw.get("confidence") or 0.5),
        "source_id": source_id,
        "source_url": source_url[:1000],
        "document_id": document_id,
        "license_note": license_note[:500],
        "payload": payload,
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    item["content_hash"] = _content_hash(item)
    return item


def import_pack_file(
    pack: dict[str, Any],
    path: Path,
    *,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """把校验通过的包流式导入 knowledge_items。

    - 新条目：直接 INSERT（status 由包里给或 active）
    - 已存在且内容一致：跳过
    - 已存在且内容变化：更新（已有用户上传 active 条目被同 external_id 包覆盖时
      仍以包为准，因为包 external_id 命名空间由发布方控制）
    """
    if _sha256_file(path) != pack["sha256"]:
        raise ValueError("知识包 sha256 校验失败，拒绝导入")
    timestamp = now_iso()
    source_cache: dict[tuple[str, str], str] = {}

    def _resolve_source(original: dict[str, Any]) -> str:
        name = str(original.get("name") or pack["source_name"]).strip()[:160]
        key = (name, str(original.get("kind") or pack["source_kind"]))
        cached = source_cache.get(key)
        if cached:
            return cached
        source_id = ensure_connector_source(
            source_name=name,
            source_kind=str(original.get("kind") or pack["source_kind"])[:60],
            source_url=str(original.get("url") or pack["source_url"])[:1000],
            trust_level=max(
                1, min(5, int(original.get("trust_level") or pack["trust_level"]))
            ),
            license_note=str(
                original.get("license_note") or pack["license_note"]
            )[:500],
        )
        source_cache[key] = source_id
        return source_id

    document_id = f"kdoc_pack_{hashlib.sha1(pack['id'].encode()).hexdigest()[:16]}"
    # 只预载当前包实际涉及的 kind，避免混合包把无关的 30 万条全读进内存；
    # 先完整校验文件，再注册来源，避免坏包在数据库留下半成品来源/文档。
    present_kinds: set[str] = set()
    referenced_sources: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for raw_item in _iter_pack_items(path):
        if isinstance(raw_item, dict):
            kind = str(raw_item.get("kind") or pack["kind"]).strip()
            present_kinds.add(kind)
            original = raw_item.get("_source")
            if isinstance(original, dict) and original:
                source_key = (
                    str(original.get("name") or ""),
                    str(original.get("kind") or ""),
                    str(original.get("url") or ""),
                    str(original.get("trust_level") or ""),
                    str(original.get("license_note") or ""),
                )
                referenced_sources.setdefault(source_key, original)
    source_id = _resolve_source({})
    for original in referenced_sources.values():
        _resolve_source(original)
    # 重新流式读取（gzip 可重复打开），正式导入
    existing_map: dict[tuple[str, str, str], tuple[str, str]] = {}
    for kind in sorted(present_kinds & SUPPORTED_PACK_KINDS):
        for row in fetch_all(
            "SELECT id, external_id, version, content_hash FROM knowledge_items WHERE kind = ?",
            (kind,),
        ):
            existing_map[(kind, row["external_id"], row["version"])] = (
                row["id"],
                row["content_hash"],
            )
    inserted = 0
    updated = 0
    skipped = 0
    invalid = 0
    processed = 0
    fingerprint_changed: list[str] = []
    fingerprint_unchanged: list[str] = []
    batch: list[dict[str, Any]] = []

    def flush(connection) -> None:
        nonlocal inserted, updated, skipped
        to_insert: list[tuple[Any, ...]] = []
        to_update: list[tuple[Any, ...]] = []
        for item in batch:
            key = (item["kind"], item["external_id"], item["version"])
            existing = existing_map.get(key)
            payload_json = json.dumps(
                item["payload"], ensure_ascii=False, sort_keys=True
            )
            if existing:
                if existing[1] == item["content_hash"]:
                    skipped += 1
                    if item["kind"] == "fingerprint":
                        fingerprint_unchanged.append(existing[0])
                    continue
                to_update.append(
                    (
                        item["title"],
                        item["summary"],
                        item["severity"],
                        item["cwe"],
                        item["product"],
                        item["version_range"],
                        item["confidence"],
                        item["source_id"],
                        item["source_url"],
                        item["document_id"],
                        item["content_hash"],
                        item["license_note"],
                        payload_json,
                        item["updated_at"],
                        existing[0],
                    )
                )
                updated += 1
                if item["kind"] == "fingerprint":
                    fingerprint_changed.append(existing[0])
                continue
            item_id = f"knowledge_{hashlib.sha1((item['kind'] + ':' + item['external_id'] + ':' + item['version']).encode()).hexdigest()[:24]}"
            to_insert.append(
                (
                    item_id,
                    item["kind"],
                    item["external_id"],
                    item["title"],
                    item["summary"],
                    item["severity"],
                    item["cwe"],
                    item["product"],
                    item["version_range"],
                    item["status"],
                    item["version"],
                    item["confidence"],
                    item["source_id"],
                    item["source_url"],
                    item["document_id"],
                    item["content_hash"],
                    item["license_note"],
                    payload_json,
                    item["created_at"],
                    item["updated_at"],
                )
            )
            inserted += 1
            existing_map[key] = (item_id, item["content_hash"])
            if item["kind"] == "fingerprint":
                fingerprint_changed.append(item_id)
        if to_insert:
            connection.executemany(
                """
                INSERT INTO knowledge_items
                  (id, kind, external_id, title, summary, severity, cwe, product,
                   version_range, status, version, confidence, source_id,
                   source_url, document_id, content_hash, license_note,
                   payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                to_insert,
            )
        for row in to_update:
            connection.execute(
                """
                UPDATE knowledge_items
                SET title = ?, summary = ?, severity = ?, cwe = ?, product = ?,
                    version_range = ?, confidence = ?, source_id = ?,
                    source_url = ?, document_id = ?, content_hash = ?,
                    license_note = ?, payload_json = ?, updated_at = ?
                WHERE id = ?
                """,
                row,
            )
        batch.clear()

    started = time.monotonic()
    # 批量导入期间临时摘除 FTS 触发器，结束后一次性 rebuild，避免逐行维护 30 万行索引
    trigger_sql: list[tuple[str, str]] = []
    connection = connect()
    succeeded = False
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        for row in connection.execute(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'trigger' AND tbl_name = 'knowledge_items'"
        ):
            trigger_sql.append((str(row["name"]), str(row["sql"])))
        for name, _ in trigger_sql:
            connection.execute(f"DROP TRIGGER IF EXISTS {name}")
        connection.commit()
        connection.execute(
            """
            INSERT INTO knowledge_documents
              (id, source_id, title, url, content_hash, content_text, status,
               parser_version, imported_at)
            VALUES (?, ?, ?, ?, ?, ?, 'imported', 'knowledge-pack-v1', ?)
            ON CONFLICT(id) DO UPDATE SET
              source_id = excluded.source_id,
              title = excluded.title,
              url = excluded.url,
              content_hash = excluded.content_hash,
              content_text = excluded.content_text,
              status = 'imported',
              parser_version = 'knowledge-pack-v1',
              imported_at = excluded.imported_at
            """,
            (
                document_id,
                source_id,
                f"{pack['name']} {pack['version']}",
                pack["source_url"],
                pack["sha256"],
                json.dumps(
                    {
                        "pack_id": pack["id"],
                        "version": pack["version"],
                        "file": pack["file"],
                        "sha256": pack["sha256"],
                    },
                    ensure_ascii=False,
                ),
                timestamp,
            ),
        )
        for raw_item in _iter_pack_items(path):
            processed += 1
            if processed > MAX_PACK_ITEMS:
                raise ValueError("知识包条目数超过上限")
            item = _normalize_pack_item(
                raw_item,
                pack=pack,
                document_id=document_id,
                timestamp=timestamp,
                source_resolver=_resolve_source,
            )
            if item is None:
                invalid += 1
                continue
            batch.append(item)
            if len(batch) >= IMPORT_BATCH_SIZE:
                flush(connection)
                if progress is not None:
                    progress(
                        {
                            "processed": processed,
                            "inserted": inserted,
                            "updated": updated,
                            "skipped": skipped,
                            "item_count": pack["item_count"],
                        }
                    )
        if batch:
            flush(connection)
        connection.commit()
        succeeded = True
    finally:
        if not succeeded:
            connection.rollback()
            processed = 0
        for name, sql in trigger_sql:
            connection.execute(sql)
        connection.commit()
        if processed:
            connection.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES ('rebuild')")
            connection.execute("INSERT INTO knowledge_detail_fts(knowledge_detail_fts) VALUES ('rebuild')")
            connection.commit()
        connection.close()
    matcher_count = 0
    if fingerprint_changed or fingerprint_unchanged:
        from .fingerprint_engine import (
            ensure_fingerprint_matchers,
            replace_fingerprint_matchers,
        )

        for offset in range(0, len(fingerprint_changed), 2000):
            matcher_count += replace_fingerprint_matchers(
                fingerprint_changed[offset : offset + 2000]
            )
        for offset in range(0, len(fingerprint_unchanged), 2000):
            matcher_count += ensure_fingerprint_matchers(
                fingerprint_unchanged[offset : offset + 2000]
            )
    state = _read_install_state()
    state[pack["id"]] = {
        "id": pack["id"],
        "name": pack["name"],
        "version": pack["version"],
        "kind": pack["kind"],
        "file": pack["file"],
        "url": pack["url"],
        "sha256": pack["sha256"],
        "size": pack["size"],
        "item_count": pack["item_count"],
        "source_name": pack["source_name"],
        "source_kind": pack["source_kind"],
        "source_url": pack["source_url"],
        "trust_level": pack["trust_level"],
        "license_note": pack["license_note"],
        "description": pack["description"],
        "installed_at": now_iso(),
    }
    _write_install_state(state)
    return {
        "pack_id": pack["id"],
        "version": pack["version"],
        "processed": processed,
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "invalid": invalid,
        "matchers": matcher_count,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def pack_status() -> dict[str, Any]:
    state = _read_install_state()
    return {
        "installed": list(state.values()),
        "manifest_url": default_manifest_url(),
    }


@dataclass
class _PackJob:
    id: str
    pack_id: str
    version: str
    status: str = "queued"
    phase: str = "queued"
    processed: int = 0
    item_count: int = 0
    result: dict[str, Any] | None = None
    error: str = ""
    started_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "pack_id": self.pack_id,
            "version": self.version,
            "status": self.status,
            "phase": self.phase,
            "processed": self.processed,
            "item_count": self.item_count,
            "result": self.result,
            "error": self.error,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
        }


_JOBS: dict[str, _PackJob] = {}
_JOBS_LOCK = threading.Lock()
_ACTIVE_JOB: str | None = None


def get_pack_job(job_id: str) -> dict[str, Any] | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        return job.snapshot() if job else None


def list_pack_jobs(limit: int = 20) -> list[dict[str, Any]]:
    with _JOBS_LOCK:
        jobs = sorted(_JOBS.values(), key=lambda j: j.started_at, reverse=True)
        return [job.snapshot() for job in jobs[:limit]]


def start_pack_install(
    pack: dict[str, Any], *, progress_callback: Callable | None = None
) -> dict[str, Any]:
    """启动后台安装任务（下载 + 校验 + 导入）。返回任务快照。"""
    global _ACTIVE_JOB
    with _JOBS_LOCK:
        if _ACTIVE_JOB:
            active = _JOBS.get(_ACTIVE_JOB)
            if active and active.status in {"queued", "running"}:
                raise ValueError(
                    f"已有知识包任务正在执行：{active.pack_id}（{active.id}）"
                )
        job = _PackJob(
            id=f"packjob_{uuid.uuid4().hex[:12]}",
            pack_id=pack["id"],
            version=pack["version"],
            item_count=int(pack.get("item_count") or 0),
        )
        _JOBS[job.id] = job
        _ACTIVE_JOB = job.id

    def _run() -> None:
        global _ACTIVE_JOB
        try:
            with _JOBS_LOCK:
                job.status = "running"
                job.phase = "download"
                job.updated_at = time.time()
            path = asyncio.run(download_pack(pack))
            with _JOBS_LOCK:
                job.phase = "import"
                job.updated_at = time.time()

            def _on_progress(info: dict[str, Any]) -> None:
                with _JOBS_LOCK:
                    job.processed = int(info.get("processed") or 0)
                    job.updated_at = time.time()
                if progress_callback is not None:
                    progress_callback(job.id, job.snapshot())

            result = import_pack_file(pack, path, progress=_on_progress)
            with _JOBS_LOCK:
                job.status = "completed"
                job.phase = "done"
                job.processed = int(result.get("processed") or job.processed)
                job.result = result
                job.updated_at = time.time()
        except Exception as exc:  # job must end in a terminal state, surface error to API
            with _JOBS_LOCK:
                job.status = "failed"
                job.phase = "failed"
                job.error = str(exc)
                job.updated_at = time.time()
        finally:
            with _JOBS_LOCK:
                if _ACTIVE_JOB == job.id:
                    _ACTIVE_JOB = None

    threading.Thread(target=_run, name=f"pack-{job.id}", daemon=True).start()
    with _JOBS_LOCK:
        return job.snapshot()
