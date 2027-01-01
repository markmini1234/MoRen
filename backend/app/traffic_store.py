from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import config
from .db import execute, fetch_all, fetch_one, new_id, now_iso, transaction


SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}
SAFE_RESPONSE_HEADERS = {
    "server",
    "content-type",
    "content-length",
    "x-powered-by",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "strict-transport-security",
    "location",
}
TEXT_CONTENT_TYPES = (
    "text/",
    "application/json",
    "application/javascript",
    "application/xml",
    "application/x-www-form-urlencoded",
)
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|TOTP|HOTP|OTP)[A-Z0-9_]*)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
SECRET_JSON_FIELD = re.compile(
    r'(?i)("(?:[^"]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|totp|hotp|otp)[^"]*)"\s*:\s*)'
    r'"(?:[^"\\]|\\.)*"'
)
BEARER_TOKEN = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+")


def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in SENSITIVE_HEADERS:
            safe[lowered] = "<redacted>"
        elif lowered in SAFE_RESPONSE_HEADERS:
            safe[lowered] = value[:2000]
    return safe


def _response_preview(body: bytes, content_type: str) -> str:
    normalized = content_type.lower()
    if not normalized.startswith(TEXT_CONTENT_TYPES):
        return f"<binary body: {len(body)} bytes>"
    text = body.decode("utf-8", errors="replace")
    return _redact_text(text)[:12_000]


def _redact_text(text: str) -> str:
    text = SECRET_JSON_FIELD.sub(r'\1"<redacted>"', text)
    text = SECRET_ASSIGNMENT.sub(r"\1\2<redacted>", text)
    text = BEARER_TOKEN.sub(r"\1<redacted>", text)
    return text


def _request_body_text(body: str | bytes | None, content_type: str) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        if not body:
            return ""
        try:
            body.decode("utf-8")
            is_text = b"\x00" not in body[:4096]
        except UnicodeDecodeError:
            is_text = False
        if not is_text:
            digest = hashlib.sha256(body).hexdigest()
            encoded = (
                base64.b64encode(body).decode("ascii")
                if len(body) <= 65536
                else ""
            )
            return (
                f"<binary body: {len(body)} bytes sha256={digest} "
                f"body_base64={encoded}>"
            )
        return _redact_text(body.decode("utf-8", errors="replace"))[:8_000]
    return _redact_text(body)[:8_000]


def _decode_exchange(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["request_headers"] = json.loads(decoded.get("request_headers") or "{}")
    decoded["response_headers"] = json.loads(decoded.get("response_headers") or "{}")
    decoded["response_truncated"] = bool(decoded.get("response_truncated"))
    return decoded


def record_traffic_exchange(
    *,
    task_id: str,
    organization_id: str,
    tool_id: str,
    method: str,
    url: str,
    response_status: int,
    response_headers: dict[str, str],
    response_body: bytes,
    response_truncated: bool,
    duration_ms: int,
    content_type: str = "",
    request_headers: dict[str, str] | None = None,
    request_body: str | bytes | None = None,
    worker_id: str | None = None,
) -> dict[str, Any]:
    exchange_id = new_id("traffic")
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    relative_path = (
        Path("traffic")
        / organization_id.replace("/", "_")
        / task_id.replace("/", "_")
        / f"{exchange_id}-response.bin"
    )
    absolute_path = config.data_dir / relative_path
    absolute_path.parent.mkdir(parents=True, exist_ok=True)
    absolute_path.parent.chmod(0o700)
    temporary = absolute_path.with_suffix(".tmp")
    temporary.write_bytes(response_body)
    temporary.chmod(0o600)
    temporary.replace(absolute_path)

    timestamp = now_iso()
    execute(
        """
        INSERT INTO traffic_exchanges
          (id, task_id, organization_id, tool_id, method, host, url, request_headers,
           request_body,
           response_status, response_headers, content_type, response_sha256,
           response_body_size, response_body_path, response_preview,
           response_truncated, duration_ms, worker_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            exchange_id,
            task_id,
            organization_id,
            tool_id,
            method.upper(),
            host,
            url,
            json.dumps(_safe_headers(request_headers or {}), ensure_ascii=False),
            _request_body_text(
                request_body,
                next(
                    (
                        str(value)
                        for key, value in (request_headers or {}).items()
                        if str(key).lower() == "content-type"
                    ),
                    "",
                ),
            ),
            response_status,
            json.dumps(_safe_headers(response_headers), ensure_ascii=False),
            content_type,
            hashlib.sha256(response_body).hexdigest(),
            len(response_body),
            str(relative_path),
            _response_preview(response_body, content_type),
            1 if response_truncated else 0,
            max(0, duration_ms),
            str(worker_id or ""),
            timestamp,
        ),
    )
    recorded = get_traffic_exchange(exchange_id)
    if recorded is None:
        raise RuntimeError("流量记录写入后无法读取")
    return recorded


def get_traffic_exchange(exchange_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM traffic_exchanges WHERE id = ?",
        (exchange_id,),
    )
    return _decode_exchange(row) if row else None


def read_traffic_exchange_body(exchange: dict[str, Any]) -> bytes:
    relative = Path(str(exchange.get("response_body_path") or ""))
    if relative.is_absolute() or not str(relative):
        raise ValueError("流量响应正文路径无效")
    root = config.data_dir.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("流量响应正文文件不存在或越过数据目录")
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    if digest != str(exchange.get("response_sha256") or ""):
        raise ValueError("流量响应正文哈希与记录不一致")
    return body


def list_traffic_page(
    *,
    task_id: str | None = None,
    host: str | None = None,
    query: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []
    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id)
    if host:
        clauses.append("host = ?")
        params.append(host.strip().lower())
    if query and query.strip():
        term = (
            query.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{term}%"
        clauses.append(
            "(url LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' "
            "OR response_preview LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern, pattern])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    count_row = fetch_one(
        f"SELECT COUNT(*) AS total FROM traffic_exchanges {where}",
        tuple(params),
    )
    total = int(count_row["total"]) if count_row else 0
    rows = fetch_all(
        f"""
        SELECT * FROM traffic_exchanges
        {where}
        ORDER BY created_at DESC, id DESC
        LIMIT ? OFFSET ?
        """,
        (*params, limit, offset),
    )
    return [_decode_exchange(row) for row in rows], total


def traffic_response_view(
    exchange: dict[str, Any],
    *,
    limit: int = 400_000,
) -> dict[str, Any]:
    body = read_traffic_exchange_body(exchange)
    content_type = str(exchange.get("content_type") or "")
    clipped = False
    if content_type.lower().startswith(TEXT_CONTENT_TYPES):
        text = _redact_text(body.decode("utf-8", errors="replace"))
        if len(text) > limit:
            text = text[:limit]
            clipped = True
        return {
            "exchange_id": exchange.get("id"),
            "content_type": content_type,
            "size": len(body),
            "truncated": bool(exchange.get("response_truncated")) or clipped,
            "binary": False,
            "text": text,
        }
    return {
        "exchange_id": exchange.get("id"),
        "content_type": content_type,
        "size": len(body),
        "truncated": bool(exchange.get("response_truncated")),
        "binary": True,
        "text": "",
    }


def bind_finding_traffic(
    finding_id: str,
    refs: list[dict[str, str]],
) -> list[dict[str, Any]] | None:
    finding = fetch_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
    if not finding:
        return None
    exchanges: list[dict[str, Any]] = []
    for ref in refs:
        exchange = fetch_one(
            "SELECT * FROM traffic_exchanges WHERE id = ?",
            (ref["exchange_id"],),
        )
        if not exchange:
            raise ValueError(f"流量证据不存在：{ref['exchange_id']}")
        if exchange["task_id"] != finding["task_id"]:
            raise ValueError("流量证据与发现不属于同一任务，不能绑定")
        exchanges.append((ref, exchange))
    with transaction() as connection:
        for ref, _ in exchanges:
            connection.execute(
                """
                INSERT INTO finding_traffic_bindings
                  (id, finding_id, exchange_id, role, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id, exchange_id, role) DO UPDATE SET
                  note = excluded.note
                """,
                (
                    new_id("binding"),
                    finding_id,
                    ref["exchange_id"],
                    ref["role"],
                    ref.get("note", "")[:500],
                    now_iso(),
                ),
            )
    return list_finding_traffic(finding_id)


def sync_finding_traffic_role(
    finding_id: str,
    *,
    confirmed: bool,
) -> None:
    from_role = "verification" if confirmed else "proof"
    to_role = "proof" if confirmed else "verification"
    with transaction() as connection:
        connection.execute(
            """
            DELETE FROM finding_traffic_bindings
            WHERE finding_id = ? AND role = ?
              AND EXISTS (
                SELECT 1 FROM finding_traffic_bindings target
                WHERE target.finding_id = finding_traffic_bindings.finding_id
                  AND target.exchange_id = finding_traffic_bindings.exchange_id
                  AND target.role = ?
              )
            """,
            (finding_id, from_role, to_role),
        )
        connection.execute(
            """
            UPDATE finding_traffic_bindings
            SET role = ?
            WHERE finding_id = ? AND role = ?
            """,
            (to_role, finding_id, from_role),
        )


def list_finding_traffic(finding_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT b.id AS binding_id, b.finding_id, b.exchange_id, b.role, b.note,
          b.created_at AS bound_at, t.*
        FROM finding_traffic_bindings b
        JOIN traffic_exchanges t ON t.id = b.exchange_id
        WHERE b.finding_id = ?
        ORDER BY b.created_at ASC
        """,
        (finding_id,),
    )
    return [_decode_exchange(row) for row in rows]
