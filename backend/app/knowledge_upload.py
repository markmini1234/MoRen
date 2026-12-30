from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import yaml

from .knowledge_store import import_knowledge


MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_TOTAL_BYTES = 40 * 1024 * 1024
MAX_ENTRY_BYTES = 8 * 1024 * 1024
MAX_PARSED_ITEMS = 5000
SUPPORTED_KINDS = frozenset(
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
TEXT_SUFFIXES = frozenset(
    {".md", ".txt", ".json", ".jsonl", ".ndjson", ".csv", ".yaml", ".yml"}
)
HEADING_RE = re.compile(r"^#{1,4}\s+(.+)$")
CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)
RESERVED_FIELDS = frozenset(
    {
        "title",
        "name",
        "title_zh",
        "summary",
        "description",
        "details",
        "desc",
        "external_id",
        "id",
        "severity",
        "cwe",
        "product",
        "version_range",
        "version",
        "confidence",
        "source_url",
        "info",
        "payload",
        "kind",
    }
)


def _first_text(record: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def decode_upload(content_base64: str) -> bytes:
    try:
        raw = base64.b64decode(content_base64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("上传内容不是合法的 base64") from exc
    if not raw:
        raise ValueError("上传文件为空")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError("上传文件超过 20 MiB 上限")
    return raw


def _iter_zip_entries(raw: bytes):
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise ValueError("上传的 ZIP 无法解析") from exc
    with archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise ValueError("ZIP 内文件数量超过上限")
        total = 0
        for entry in entries:
            name = entry.filename
            if entry.is_dir():
                continue
            if name.startswith("__MACOSX/") or name.startswith(".") or "/." in name:
                continue
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            if Path(name).suffix.lower() not in TEXT_SUFFIXES:
                continue
            if entry.file_size > MAX_ENTRY_BYTES:
                continue
            total += entry.file_size
            if total > MAX_ZIP_TOTAL_BYTES:
                raise ValueError("ZIP 解压后内容超过上限")
            yield name, archive.read(entry)


def _records_from_document(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, list):
        return [
            item if isinstance(item, dict) else {"title": str(item)}
            for item in document
        ]
    if isinstance(document, dict):
        if isinstance(document.get("items"), list):
            return [
                item if isinstance(item, dict) else {"title": str(item)}
                for item in document["items"]
            ]
        return [document]
    if document is None:
        return []
    return [{"title": str(document)}]


def _records_from_text(text: str, kind: str) -> list[dict[str, Any]]:
    sections: list[tuple[str, str]] = []
    heading = ""
    buffer: list[str] = []
    for line in text.splitlines():
        match = HEADING_RE.match(line)
        if match:
            if heading or "".join(buffer).strip():
                sections.append((heading, "\n".join(buffer).strip()))
            heading = match.group(1).strip()
            buffer = []
        else:
            buffer.append(line)
    if heading or "".join(buffer).strip():
        sections.append((heading, "\n".join(buffer).strip()))
    if not any(title for title, _ in sections):
        if kind == "fingerprint":
            return [
                {"title": line.strip()[:200]}
                for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        blocks = [
            block.strip()
            for block in re.split(r"\n\s*\n", text)
            if block.strip()
        ]
        sections = [("", block) for block in blocks]
    records: list[dict[str, Any]] = []
    for title, body in sections:
        if not body and not title:
            continue
        code_blocks = re.findall(r"```[^\n]*\n(.*?)```", body, re.S)
        steps = [
            line.strip().lstrip("-*").strip()
            for line in body.splitlines()
            if line.strip().startswith(("-", "*"))
        ][:12]
        records.append(
            {
                "title": title or (body.splitlines()[0][:120] if body else ""),
                "summary": body[:1200],
                "payload": {
                    "steps": steps,
                    "payloads": [block.strip()[:400] for block in code_blocks[:8]],
                    "text": body[:4000],
                },
            }
        )
    return records


def _parse_file(kind: str, filename: str, raw: bytes) -> list[dict[str, Any]]:
    suffix = Path(filename).suffix.lower()
    if suffix not in TEXT_SUFFIXES:
        raise ValueError(f"不支持的文件格式：{suffix or '未知'}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"文件 {filename} 不是 UTF-8 文本") from exc
    if suffix == ".json":
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{filename} 不是合法 JSON：{exc.msg}") from exc
        return _records_from_document(document)
    if suffix in {".jsonl", ".ndjson"}:
        records: list[dict[str, Any]] = []
        for index, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                document = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{filename} 第 {index} 行不是合法 JSON：{exc.msg}"
                ) from exc
            records.extend(_records_from_document(document))
        return records
    if suffix in {".yaml", ".yml"}:
        try:
            document = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"{filename} 不是合法 YAML") from exc
        return _records_from_document(document)
    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        return [
            dict(row)
            for row in reader
            if any(str(value or "").strip() for value in row.values())
        ]
    return _records_from_text(text, kind)


def _normalize_record(
    kind: str,
    record: dict[str, Any],
    *,
    source_name: str,
    filename: str,
) -> dict[str, Any]:
    info = record.get("info") if isinstance(record.get("info"), dict) else {}
    title = (
        _first_text(record, ("title", "name", "title_zh"))
        or _first_text(info, ("name",))
        or _first_text(record, ("id", "external_id"))
        or f"{Path(filename).stem} 条目"
    )
    summary = (
        _first_text(record, ("summary", "description", "details", "desc"))
        or _first_text(info, ("description",))
    )
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    payload = dict(payload)
    if not payload:
        payload = {
            key: value
            for key, value in record.items()
            if key not in RESERVED_FIELDS and value not in (None, "")
        }
    if kind == "fingerprint":
        raw_kind = record.get("kind")
        payload.setdefault(
            "kind",
            raw_kind
            if isinstance(raw_kind, str)
            and raw_kind
            and raw_kind not in SUPPORTED_KINDS
            else "custom",
        )
        payload.setdefault("source", source_name)
        payload.setdefault("dataset", "upload")
        payload.setdefault("name", title)
        if isinstance(record.get("http"), list) or isinstance(record.get("info"), dict):
            payload.setdefault("template", record)
    cwe = _first_text(record, ("cwe",)).upper()
    if not cwe:
        match = CWE_RE.search(f"{title} {summary}")
        cwe = match.group(0).upper() if match else ""
    digest = hashlib.sha256(
        json.dumps(
            {"title": title, "summary": summary, "payload": payload},
            ensure_ascii=False,
            sort_keys=True,
        ).encode()
    ).hexdigest()
    external_id = _first_text(record, ("external_id",)) or f"upload:{digest[:16]}"
    return {
        "kind": kind,
        "external_id": external_id,
        "title": title[:200],
        "summary": summary[:1200],
        "severity": _first_text(record, ("severity",)).upper(),
        "cwe": cwe,
        "product": _first_text(record, ("product",)),
        "version_range": _first_text(record, ("version_range",)),
        "version": _first_text(record, ("version",)) or "1.0.0",
        "confidence": 0.6,
        "source_url": _first_text(record, ("source_url",)) or f"upload://{filename}",
        "payload": payload,
    }


def build_upload_items(
    kind: str,
    filename: str,
    raw: bytes,
    source_name: str,
) -> list[dict[str, Any]]:
    if kind not in SUPPORTED_KINDS:
        raise ValueError("不支持的知识类型")
    if Path(filename).suffix.lower() == ".zip":
        records: list[dict[str, Any]] = []
        for entry_name, entry_bytes in _iter_zip_entries(raw):
            records.extend(_parse_file(kind, entry_name, entry_bytes))
    else:
        records = _parse_file(kind, filename, raw)
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        item = _normalize_record(
            kind,
            record,
            source_name=source_name,
            filename=filename,
        )
        if item["external_id"] in seen:
            continue
        seen.add(item["external_id"])
        items.append(item)
        if len(items) >= MAX_PARSED_ITEMS:
            break
    return items


def import_uploaded_knowledge(
    *,
    kind: str,
    filename: str,
    content_base64: str,
    source_name: str = "",
) -> dict[str, Any]:
    raw = decode_upload(content_base64)
    source = source_name.strip() or "本地上传"
    items = build_upload_items(kind, filename, raw, source)
    if not items:
        raise ValueError("文件中没有解析出可导入的知识条目")
    result = import_knowledge(
        source_name=source,
        source_kind="upload",
        source_url=f"upload://{filename}",
        trust_level=4,
        license_note="操作员上传",
        items=items,
        collect_ids=True,
        initial_status="active",
    )
    matcher_count = 0
    if kind == "fingerprint":
        from .fingerprint_engine import ensure_fingerprint_matchers

        matcher_count = ensure_fingerprint_matchers(result.pop("item_ids", []))
    else:
        result.pop("item_ids", None)
    return {
        "kind": kind,
        "filename": filename,
        "source_name": source,
        "parsed": len(items),
        "inserted": result["inserted"],
        "updated": result["updated"],
        "skipped": result["skipped"],
        "conflicts": result["conflicts"],
        "matchers": matcher_count,
    }
