from __future__ import annotations

import json
from typing import Any

from .db import (
    audit,
    decode_json_fields,
    execute,
    fetch_all,
    fetch_one,
    new_id,
    now_iso,
)


def create_source_record(
    *,
    source_id: str,
    project_id: str,
    organization_id: str,
    name: str,
    original_path: str,
    snapshot_path: str,
    kind: str,
    file_count: int,
    total_bytes: int,
    skipped_count: int,
) -> dict[str, Any]:
    timestamp = now_iso()
    execute(
        """
        INSERT INTO source_snapshots
          (id, project_id, organization_id, name, original_path, snapshot_path, kind,
           file_count, total_bytes, skipped_count, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_id,
            project_id,
            organization_id,
            name,
            original_path,
            snapshot_path,
            kind,
            file_count,
            total_bytes,
            skipped_count,
            timestamp,
        ),
    )
    record = get_source(source_id)
    if record is None:
        raise RuntimeError("源码快照登记后无法读取")
    audit(
        project_id,
        "本地操作员",
        "source.registered",
        "source",
        source_id,
        {
            "name": name,
            "organization_id": organization_id,
            "kind": kind,
            "file_count": file_count,
        },
    )
    return record


def list_sources(
    organization_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    if organization_id:
        return fetch_all(
            """
            SELECT * FROM source_snapshots
            WHERE organization_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (organization_id, limit),
        )
    return fetch_all(
        "SELECT * FROM source_snapshots ORDER BY created_at DESC LIMIT ?",
        (limit,),
    )


def get_source(source_id: str) -> dict[str, Any] | None:
    return fetch_one(
        "SELECT * FROM source_snapshots WHERE id = ?",
        (source_id,),
    )


def _public_auth_profile(row: dict[str, Any]) -> dict[str, Any]:
    decoded = decode_json_fields(row, ("secret_headers", "login_body_json"))
    decoded.pop("login_body_json", None)
    headers = decoded.pop("secret_headers")
    decoded["header_names"] = sorted(headers.keys())
    decoded["masked_headers"] = {
        name: (
            f"••••••••{value[-4:]}"
            if len(value) >= 4
            else "••••••••"
        )
        for name, value in headers.items()
    }
    return decoded


def create_auth_profile(
    *,
    project_id: str,
    organization_id: str,
    name: str,
    role: str,
    headers: dict[str, str],
    login_path: str = "",
    login_method: str = "POST",
    login_body: dict[str, Any] | None = None,
    login_content_type: str = "application/json",
) -> dict[str, Any]:
    profile_id = new_id("auth")
    timestamp = now_iso()
    execute(
        """
        INSERT INTO auth_profiles
          (id, project_id, organization_id, name, role, secret_headers,
           login_path, login_method, login_body_json, login_content_type,
           created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            profile_id,
            project_id,
            organization_id,
            name,
            role,
            json.dumps(headers, ensure_ascii=False),
            login_path,
            login_method,
            json.dumps(login_body or {}, ensure_ascii=False),
            login_content_type,
            timestamp,
            timestamp,
        ),
    )
    audit(
        project_id,
        "本地操作员",
        "auth_profile.created",
        "auth_profile",
        profile_id,
        {
            "name": name,
            "role": role,
            "header_names": sorted(headers.keys()),
        },
    )
    profile = get_auth_profile(profile_id)
    if profile is None:
        raise RuntimeError("认证身份创建后无法读取")
    return profile


def list_auth_profiles(
    organization_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    if organization_id:
        rows = fetch_all(
            """
            SELECT * FROM auth_profiles
            WHERE organization_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (organization_id, limit),
        )
    else:
        rows = fetch_all(
            "SELECT * FROM auth_profiles ORDER BY created_at DESC LIMIT ?",
            (limit,),
        )
    return [_public_auth_profile(row) for row in rows]


def get_auth_profile(profile_id: str) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM auth_profiles WHERE id = ?",
        (profile_id,),
    )
    return _public_auth_profile(row) if row else None


def get_auth_profile_secret(
    profile_id: str,
) -> dict[str, Any] | None:
    row = fetch_one(
        "SELECT * FROM auth_profiles WHERE id = ?",
        (profile_id,),
    )
    return (
        decode_json_fields(row, ("secret_headers", "login_body_json"))
        if row
        else None
    )


def delete_auth_profile(profile_id: str) -> bool:
    existing = get_auth_profile(profile_id)
    if not existing:
        return False
    execute(
        "DELETE FROM auth_profiles WHERE id = ?",
        (profile_id,),
    )
    audit(
        existing["project_id"],
        "本地操作员",
        "auth_profile.deleted",
        "auth_profile",
        profile_id,
        {
            "name": existing["name"],
            "role": existing["role"],
        },
    )
    return True
