#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import io
import json
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any


MAX_READ_BYTES = 20 * 1024 * 1024
MAX_ZIP_ENTRIES = 300
MAX_METADATA_ITEMS = 40
MAX_PREVIEW = 4000


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _printable_strings(
    data: bytes,
    *,
    min_len: int = 4,
    max_items: int = 40,
) -> list[str]:
    strings = re.findall(rb"[ -~]{%d,}" % min_len, data)
    return [
        item.decode("ascii", errors="replace")[:160]
        for item in strings[:max_items]
    ]


def _detect_type(data: bytes, filename: str) -> str:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x00asm"):
        return "wasm"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    suffix = Path(filename).suffix.lower()
    if suffix in {".js", ".mjs", ".cjs"}:
        return "js"
    if suffix in {".json", ".txt", ".xml", ".html", ".css", ".md"}:
        return "text"
    sample = data[:2048]
    if sample and sum(byte in b"\r\n\t" or 32 <= byte < 127 for byte in sample) / len(sample) > 0.85:
        return "text"
    return "binary"


def _analyze_zip(data: bytes) -> dict[str, Any]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"ZIP 解析失败：{exc}"}
    entries: list[dict[str, Any]] = []
    zip_slip = False
    encrypted = False
    total_uncompressed = 0
    with archive:
        infos = archive.infolist()
        for info in infos[:MAX_ZIP_ENTRIES]:
            name = info.filename
            suspicious = (
                name.startswith(("/", "\\"))
                or ".." in Path(name.replace("\\", "/")).parts
                or "\\" in name
            )
            if suspicious:
                zip_slip = True
            is_encrypted = bool(info.flag_bits & 0x1)
            if is_encrypted:
                encrypted = True
            total_uncompressed += int(info.file_size or 0)
            entries.append(
                {
                    "name": name[:300],
                    "file_size": int(info.file_size or 0),
                    "compress_size": int(info.compress_size or 0),
                    "compress_type": int(info.compress_type or 0),
                    "is_dir": info.is_dir(),
                    "encrypted": is_encrypted,
                    "suspicious_path": suspicious,
                }
            )
    return {
        "entry_count": len(infos),
        "entries_truncated": len(infos) > MAX_ZIP_ENTRIES,
        "total_uncompressed_bytes": total_uncompressed,
        "zip_slip": zip_slip,
        "encrypted": encrypted,
        "entries": entries,
    }


def _analyze_png(data: bytes) -> dict[str, Any]:
    position = 8
    chunks: list[str] = []
    metadata: dict[str, str] = {}
    width = height = bit_depth = color_type = 0
    while position + 12 <= len(data) and len(chunks) < 300:
        length = int.from_bytes(data[position : position + 4], "big")
        chunk_type = data[position + 4 : position + 8].decode("latin1")
        payload = data[position + 8 : position + 8 + length]
        chunks.append(chunk_type)
        if chunk_type == "IHDR" and len(payload) >= 13:
            width, height, bit_depth, color_type = struct.unpack(
                ">IIBB", payload[:10]
            )
        elif chunk_type == "tEXt":
            key, _, value = payload.partition(b"\x00")
            if key:
                metadata[key.decode("latin1", errors="replace")[:80]] = (
                    value.decode("latin1", errors="replace")[:500]
                )
        elif chunk_type == "zTXt":
            key, _, rest = payload.partition(b"\x00")
            if key and len(rest) > 1:
                try:
                    value = zlib.decompress(rest[1:])[:500]
                    metadata[key.decode("latin1", errors="replace")[:80]] = (
                        value.decode("latin1", errors="replace")
                    )
                except zlib.error:
                    pass
        elif chunk_type == "iTXt":
            parts = payload.split(b"\x00", 4)
            if len(parts) >= 4 and parts[0]:
                metadata[parts[0].decode("latin1", errors="replace")[:80]] = (
                    parts[-1].decode("utf-8", errors="replace")[:500]
                )
        if chunk_type == "IEND":
            break
        position += 12 + length
    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "chunks": chunks[:120],
        "metadata": dict(list(metadata.items())[:MAX_METADATA_ITEMS]),
    }


def _analyze_jpeg(data: bytes) -> dict[str, Any]:
    position = 2
    width = height = components = 0
    strings: list[str] = []
    markers: list[str] = []
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while position + 4 <= len(data) and len(markers) < 200:
        if data[position] != 0xFF:
            position += 1
            continue
        marker = data[position + 1]
        if marker in {0xD8, 0xD9}:
            position += 2
            continue
        if marker == 0xDA:
            markers.append("SOS")
            break
        if position + 4 > len(data):
            break
        length = int.from_bytes(data[position + 2 : position + 4], "big")
        if length < 2 or position + 2 + length > len(data):
            break
        segment = data[position + 4 : position + 2 + length]
        markers.append(f"FF{marker:02X}")
        if marker in sof_markers and len(segment) >= 6:
            height = int.from_bytes(segment[1:3], "big")
            width = int.from_bytes(segment[3:5], "big")
            components = int(segment[5])
        elif marker in {0xE1, 0xED, 0xFE}:
            strings.extend(_printable_strings(segment, max_items=20))
        position += 2 + length
    return {
        "width": width,
        "height": height,
        "components": components,
        "markers": markers[:120],
        "metadata_strings": list(dict.fromkeys(strings))[:MAX_METADATA_ITEMS],
    }


def _analyze_pdf(data: bytes) -> dict[str, Any]:
    text = data[: 2 * 1024 * 1024].decode("latin1", errors="replace")
    metadata: dict[str, str] = {}
    for key in ("Title", "Author", "Creator", "Producer", "Subject"):
        match = re.search(rf"/{key}\s*\(([^)]{{0,300}})\)", text)
        if match:
            metadata[key] = match.group(1)[:300]
    return {
        "version": text[:8],
        "page_markers": len(re.findall(r"/Type\s*/Page\b", text)),
        "has_javascript": bool(re.search(r"/JavaScript\b|/JS\b", text)),
        "metadata": metadata,
        "strings": _printable_strings(data[:65536], max_items=20),
    }


def _analyze_js(text: str) -> dict[str, Any]:
    urls = list(
        dict.fromkeys(
            re.findall(r"https?://[^\s\"'`<>)\\]+", text)
        )
    )[:30]
    indicators = {
        "eval": len(re.findall(r"\beval\s*\(", text)),
        "function_constructor": len(re.findall(r"\bFunction\s*\(", text)),
        "atob": len(re.findall(r"\batob\s*\(", text)),
        "document_write": len(re.findall(r"document\.write\s*\(", text)),
        "innerHTML": len(re.findall(r"\.innerHTML\b", text)),
        "fetch": len(re.findall(r"\bfetch\s*\(", text)),
        "xhr": len(re.findall(r"XMLHttpRequest", text)),
        "websocket": len(re.findall(r"WebSocket", text)),
    }
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        if match in seen:
            continue
        seen.add(match)
        try:
            raw = base64.b64decode(match, validate=True)
        except (ValueError, binascii.Error):
            continue
        printable = sum(32 <= byte < 127 for byte in raw) / max(1, len(raw))
        if printable < 0.7:
            continue
        candidates.append(
            {
                "encoded_length": len(match),
                "decoded_preview": raw[:300].decode(
                    "utf-8", errors="replace"
                ),
            }
        )
        if len(candidates) >= 5:
            break
    stripped = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    stripped = re.sub(r"(?m)^\s*//.*$", "", stripped)
    normalized = re.sub(r"\s+", " ", stripped).strip()
    return {
        "length": len(text),
        "line_count": text.count("\n") + 1,
        "urls": urls,
        "indicators": indicators,
        "base64_candidates": candidates,
        "deobfuscated_preview": normalized[:MAX_PREVIEW],
    }


def analyze_artifact_bytes(
    data: bytes,
    *,
    filename: str = "",
    mode: str = "auto",
) -> dict[str, Any]:
    detected = _detect_type(data, filename)
    kind = detected if mode == "auto" else mode
    if kind == "image":
        kind = detected if detected in {"png", "jpeg", "gif"} else "binary"
    result: dict[str, Any] = {
        "ok": True,
        "filename": filename,
        "size": len(data),
        "sha256": _sha256(data),
        "detected_type": detected,
        "type": kind,
    }
    if kind == "zip":
        result["details"] = _analyze_zip(data)
    elif kind == "png":
        result["details"] = _analyze_png(data)
    elif kind == "jpeg":
        result["details"] = _analyze_jpeg(data)
    elif kind == "pdf":
        result["details"] = _analyze_pdf(data)
    elif kind == "js":
        result["details"] = _analyze_js(
            data.decode("utf-8", errors="replace")
        )
    elif kind == "text":
        text = data.decode("utf-8", errors="replace")
        result["details"] = {
            "line_count": text.count("\n") + 1,
            "preview": text[:MAX_PREVIEW],
        }
    else:
        result["details"] = {
            "magic_hex": data[:64].hex(),
            "strings": _printable_strings(data, max_items=30),
        }
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument(
        "--mode",
        choices=["auto", "binary", "zip", "image", "js", "pdf"],
        default="auto",
    )
    args = parser.parse_args()
    path = Path(args.path)
    if not path.is_file():
        print(
            json.dumps(
                {"ok": False, "error": f"分析目标不存在：{args.path}"},
                ensure_ascii=False,
            )
        )
        return 1
    size = path.stat().st_size
    with path.open("rb") as handle:
        data = handle.read(MAX_READ_BYTES)
    result = analyze_artifact_bytes(data, filename=path.name, mode=args.mode)
    result["truncated_input"] = size > len(data)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
