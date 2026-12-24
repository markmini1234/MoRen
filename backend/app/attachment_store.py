from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .config import config
from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso


SCREENSHOT_SEVERITIES = {"CRITICAL", "HIGH"}
ALLOWED_IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024
_UNSAFE_FILENAME = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_filename(filename: str) -> str:
    cleaned = _UNSAFE_FILENAME.sub("_", Path(filename).name).strip("._")
    return (cleaned or "screenshot.png")[:120]


def _matches_image_type(content: bytes, content_type: str) -> bool:
    if content_type == "image/png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if content_type == "image/jpeg":
        return content.startswith(b"\xff\xd8\xff")
    if content_type == "image/gif":
        return content.startswith(b"GIF8")
    if content_type == "image/webp":
        return content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    return False


def _decode_attachment(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["size"] = int(decoded.get("size") or 0)
    decoded["url"] = f"/api/attachments/{decoded['id']}/content"
    return decoded


def create_finding_attachment(
    *,
    finding_id: str,
    filename: str,
    content_type: str,
    content: bytes,
    caption: str = "",
    actor: str = "本地操作员",
) -> dict[str, Any]:
    finding = fetch_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
    if not finding:
        raise ValueError("发现不存在")
    severity = str(finding.get("severity") or "").upper()
    if severity not in SCREENSHOT_SEVERITIES:
        raise ValueError("仅高危/严重漏洞支持截图归档")
    normalized = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized not in ALLOWED_IMAGE_TYPES:
        raise ValueError("截图仅支持 PNG/JPEG/GIF/WebP")
    if not content:
        raise ValueError("截图内容为空")
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise ValueError("截图超过 8 MB 上限")
    if not _matches_image_type(content, normalized):
        raise ValueError("截图内容与声明的图片类型不一致")

    attachment_id = new_id("shot")
    safe_name = _safe_filename(filename)
    relative = (
        Path("attachments")
        / str(finding["organization_id"]).replace("/", "_")
        / str(finding["task_id"]).replace("/", "_")
        / f"{attachment_id}-{safe_name}"
    )
    absolute = config.data_dir / relative
    absolute.parent.mkdir(parents=True, exist_ok=True)
    absolute.parent.chmod(0o700)
    temporary = absolute.with_suffix(".tmp")
    temporary.write_bytes(content)
    temporary.chmod(0o600)
    temporary.replace(absolute)

    execute(
        """
        INSERT INTO finding_attachments
          (id, finding_id, task_id, organization_id, filename, content_type,
           size, sha256, storage_path, caption, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            attachment_id,
            finding_id,
            finding["task_id"],
            finding["organization_id"],
            safe_name,
            normalized,
            len(content),
            hashlib.sha256(content).hexdigest(),
            str(relative),
            caption.strip()[:300],
            now_iso(),
        ),
    )
    audit(
        finding["project_id"],
        actor,
        "finding.attachment_created",
        "finding",
        finding_id,
        {"attachment_id": attachment_id, "filename": safe_name, "size": len(content)},
    )
    record = get_attachment(attachment_id)
    if record is None:
        raise RuntimeError("截图归档写入后无法读取")
    return record


def get_attachment(attachment_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM finding_attachments WHERE id = ?",
        (attachment_id,),
    )
    return _decode_attachment(row) if row else None


def list_finding_attachments(finding_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM finding_attachments
        WHERE finding_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (finding_id,),
    )
    return [_decode_attachment(row) for row in rows]


def attachments_for_findings(
    finding_ids: list[str],
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    if not finding_ids:
        return grouped
    placeholders = ",".join("?" for _ in finding_ids)
    rows = fetch_all(
        f"""
        SELECT * FROM finding_attachments
        WHERE finding_id IN ({placeholders})
        ORDER BY created_at ASC, id ASC
        """,
        tuple(finding_ids),
    )
    for row in rows:
        record = _decode_attachment(row)
        grouped.setdefault(str(record["finding_id"]), []).append(record)
    return grouped


def read_attachment_bytes(attachment: dict[str, Any]) -> bytes:
    relative = Path(str(attachment.get("storage_path") or ""))
    if not str(relative) or relative.is_absolute():
        raise ValueError("截图存储路径无效")
    root = config.data_dir.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("截图文件不存在或越过数据目录")
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != str(attachment.get("sha256") or ""):
        raise ValueError("截图哈希与记录不一致")
    return content


def delete_attachment(attachment_id: str, *, actor: str = "本地操作员") -> bool:
    record = get_attachment(attachment_id)
    if record is None:
        return False
    relative = Path(str(record.get("storage_path") or ""))
    root = config.data_dir.resolve()
    path = (root / relative).resolve()
    if str(relative) and path.is_relative_to(root) and path.is_file():
        path.unlink()
    execute("DELETE FROM finding_attachments WHERE id = ?", (attachment_id,))
    finding = fetch_one(
        "SELECT project_id FROM findings WHERE id = ?",
        (record["finding_id"],),
    )
    audit(
        str(finding["project_id"]) if finding else "proj_default",
        actor,
        "finding.attachment_deleted",
        "finding",
        str(record["finding_id"]),
        {"attachment_id": attachment_id, "filename": record.get("filename") or ""},
    )
    return True
