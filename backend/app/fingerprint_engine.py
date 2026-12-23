from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .knowledge_store import get_knowledge_item, list_knowledge_relations
from .store import (
    build_task_graph,
    get_events,
    get_source,
    get_task,
    get_task_graph,
    list_tool_executions,
)


VERSION_PATTERN = re.compile(r"\d+(?:\.\d+){0,4}")
CONDITION_PATTERN = re.compile(r"(<=|>=|<|>|==|=)?\s*v?(\d+(?:\.\d+)*)")
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_DEPENDENCIES = 250


def _decode_observation(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["confidence"] = float(decoded.get("confidence") or 0)
    decoded["evidence"] = json.loads(decoded.pop("evidence_json") or "{}")
    return decoded


def _product_and_version(raw: str) -> tuple[str, str]:
    text = re.sub(
        r"^(?:server|x-powered-by|generator)\s*:\s*",
        "",
        raw.strip(),
        flags=re.IGNORECASE,
    )
    match = VERSION_PATTERN.search(text)
    if not match:
        return text.strip(), ""
    product = text[: match.start()].strip(" /-_:")
    if not product:
        product = text[: match.start()].strip() or text.strip()
    return product, match.group(0)


def _recon_candidates(task_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for event in get_events(task_id, limit=1000):
        payload = event.get("payload") or {}
        if payload.get("tool") != "http-recon":
            continue
        for fingerprint in payload.get("fingerprint") or []:
            if not isinstance(fingerprint, dict):
                continue
            kind = str(fingerprint.get("type") or "")
            name = str(fingerprint.get("name") or "")
            value = str(fingerprint.get("value") or "").strip()
            if not value:
                continue
            if kind == "header" and name.lower() == "server":
                for part in [item.strip() for item in value.split(",") if item.strip()]:
                    product, version = _product_and_version(part)
                    if not product:
                        continue
                    candidates.append(
                        {
                            "product": product[:120],
                            "version": version[:60],
                            "confidence": 0.55 if version else 0.45,
                            "source_tool": "http-recon",
                            "evidence": {
                                "kind": kind,
                                "name": name,
                                "value": part[:300],
                                "task_event_id": event["id"],
                            },
                        }
                    )
                continue
            elif kind == "header" and name.lower() == "x-powered-by":
                product, version = _product_and_version(value)
                confidence = 0.5 if version else 0.45
            elif kind == "html" and name.lower() == "generator":
                product, version = _product_and_version(value)
                confidence = 0.55 if version else 0.45
            elif kind == "signature":
                product, version = value, ""
                confidence = 0.45
            else:
                continue
            product = product.strip()
            if product:
                candidates.append(
                    {
                        "product": product[:120],
                        "version": version[:60],
                        "confidence": confidence,
                        "source_tool": "http-recon",
                        "evidence": {
                            "kind": kind,
                            "name": name,
                            "value": value[:300],
                            "task_event_id": event["id"],
                        },
                    }
                )
    return candidates


def _framework_candidates(task_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for execution in list_tool_executions(task_id):
        for framework in execution.get("coverage", {}).get("frameworks_detected") or []:
            if isinstance(framework, str) and framework.strip():
                candidates.append(
                    {
                        "product": framework.strip()[:120],
                        "version": "",
                        "confidence": 0.65,
                        "source_tool": str(execution["tool_id"]),
                        "evidence": {
                            "kind": "framework_detection",
                            "tool": execution["tool_name"],
                            "execution_id": execution["id"],
                        },
                    }
                )
    return candidates


def _declared_dependencies(task: dict[str, Any]) -> list[dict[str, Any]]:
    source_id = task.get("source_id")
    if not source_id:
        return []
    source = get_source(source_id)
    if not source:
        return []
    root = Path(source["snapshot_path"])
    if not root.is_dir():
        return []
    dependencies: list[tuple[str, str, str, float]] = []

    package_json = root / "package.json"
    if (
        package_json.is_file()
        and not package_json.is_symlink()
        and package_json.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        parsed = json.loads(package_json.read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies"):
            values = parsed.get(section)
            if not isinstance(values, dict):
                continue
            for name, constraint in values.items():
                if not isinstance(name, str) or not isinstance(constraint, str):
                    continue
                version_match = VERSION_PATTERN.search(constraint)
                version = version_match.group(0) if version_match else ""
                dependencies.append(
                    (
                        name,
                        version,
                        f"{section}:{constraint}",
                        0.7 if constraint.startswith(("=", "==")) else 0.55,
                    )
                )

    requirements = root / "requirements.txt"
    if (
        requirements.is_file()
        and not requirements.is_symlink()
        and requirements.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        for line in requirements.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            cleaned = line.split("#", 1)[0].strip()
            if not cleaned or cleaned.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", cleaned)
            if not match:
                continue
            name, constraint = match.groups()
            version_match = VERSION_PATTERN.search(constraint)
            version = version_match.group(0) if version_match else ""
            dependencies.append(
                (
                    name,
                    version,
                    constraint or "requirements.txt",
                    0.75 if constraint.startswith("==") else 0.55,
                )
            )

    pyproject = root / "pyproject.toml"
    if (
        pyproject.is_file()
        and not pyproject.is_symlink()
        and pyproject.stat().st_size <= MAX_MANIFEST_BYTES
    ):
        parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = parsed.get("project") or {}
        for dependency in project.get("dependencies") or []:
            if not isinstance(dependency, str):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", dependency.strip())
            if not match:
                continue
            name, constraint = match.groups()
            version_match = VERSION_PATTERN.search(constraint)
            version = version_match.group(0) if version_match else ""
            dependencies.append(
                (
                    name,
                    version,
                    constraint,
                    0.7 if "==" in constraint else 0.55,
                )
            )

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for name, version, constraint, confidence in dependencies[:MAX_DEPENDENCIES]:
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            {
                "product": name[:120],
                "version": version[:60],
                "confidence": confidence,
                "source_tool": "source-manifest",
                "evidence": {
                    "kind": "declared_dependency",
                    "manifest": "source snapshot",
                    "constraint": constraint[:200],
                },
            }
        )
    return candidates


def _target_asset_id(task_id: str) -> str | None:
    graph = get_task_graph(task_id)
    if not graph["assets"]:
        build_task_graph(task_id)
        graph = get_task_graph(task_id)
    for anchor in graph["anchors"]:
        if anchor["role"] == "target":
            return str(anchor["asset_id"])
    return None


def sync_task_fingerprints(task_id: str) -> list[dict[str, Any]]:
    task = get_task(task_id)
    if not task:
        return []
    asset_id = _target_asset_id(task_id)
    if not asset_id:
        return list_fingerprint_observations(task_id=task_id)
    candidates = [
        *_recon_candidates(task_id),
        *_framework_candidates(task_id),
        *_declared_dependencies(task),
    ]
    current_keys = {
        (candidate["product"], candidate["version"], candidate["source_tool"])
        for candidate in candidates
    }
    timestamp = now_iso()
    with transaction() as connection:
        for candidate in candidates:
            connection.execute(
                """
                INSERT INTO fingerprint_observations
                  (id, task_id, organization_id, asset_id, product, version,
                   confidence, status, source_tool, evidence_json, created_at,
                   updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?, ?, ?)
                ON CONFLICT(task_id, asset_id, product, version, source_tool)
                DO UPDATE SET
                  confidence = excluded.confidence,
                  evidence_json = excluded.evidence_json,
                  updated_at = excluded.updated_at
                """,
                (
                    new_id("fp"),
                    task_id,
                    task["organization_id"],
                    asset_id,
                    candidate["product"],
                    candidate["version"],
                    candidate["confidence"],
                    candidate["source_tool"],
                    json.dumps(candidate["evidence"], ensure_ascii=False),
                    timestamp,
                    timestamp,
                ),
            )
        generated_sources = sorted({candidate["source_tool"] for candidate in candidates})
        if generated_sources:
            placeholders = ",".join("?" for _ in generated_sources)
            existing = connection.execute(
                f"""
                SELECT id, product, version, source_tool
                FROM fingerprint_observations
                WHERE task_id = ? AND status = 'candidate'
                  AND source_tool IN ({placeholders})
                """,
                (task_id, *generated_sources),
            ).fetchall()
            for row in existing:
                key = (row["product"], row["version"], row["source_tool"])
                if key not in current_keys:
                    connection.execute(
                        "DELETE FROM fingerprint_observations WHERE id = ?",
                        (row["id"],),
                    )
    return list_fingerprint_observations(task_id=task_id)


def list_fingerprint_observations(
    *,
    task_id: str | None = None,
    organization_id: str | None = None,
    product: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if task_id:
        clauses.append("f.task_id = ?")
        params.append(task_id)
    if organization_id:
        clauses.append("f.organization_id = ?")
        params.append(organization_id)
    if product:
        clauses.append("lower(f.product) = lower(?)")
        params.append(product.strip())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = fetch_all(
        f"""
        SELECT f.*, a.label AS asset_label, a.kind AS asset_kind
        FROM fingerprint_observations f
        JOIN asset_nodes a ON a.id = f.asset_id
        {where}
        ORDER BY f.status = 'confirmed' DESC, f.confidence DESC, f.updated_at DESC
        """,
        tuple(params),
    )
    return [_decode_observation(row) for row in rows]


def review_fingerprint_observation(
    observation_id: str,
    *,
    status: str,
    reviewer: str,
) -> dict[str, Any] | None:
    if status not in {"candidate", "confirmed", "rejected"}:
        raise ValueError("不支持的指纹状态")
    existing = fetch_one(
        "SELECT * FROM fingerprint_observations WHERE id = ?",
        (observation_id,),
    )
    if not existing:
        return None
    timestamp = now_iso()
    execute(
        """
        UPDATE fingerprint_observations
        SET status = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, reviewer, timestamp, timestamp, observation_id),
    )
    audit(
        "proj_default",
        reviewer,
        "fingerprint.reviewed",
        "fingerprint_observation",
        observation_id,
        {
            "task_id": existing["task_id"],
            "product": existing["product"],
            "version": existing["version"],
            "from": existing["status"],
            "to": status,
        },
    )
    row = fetch_one(
        """
        SELECT f.*, a.label AS asset_label, a.kind AS asset_kind
        FROM fingerprint_observations f
        JOIN asset_nodes a ON a.id = f.asset_id
        WHERE f.id = ?
        """,
        (observation_id,),
    )
    return _decode_observation(row) if row else None


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = VERSION_PATTERN.search(value)
    if not match:
        return None
    numbers = [int(part) for part in match.group(0).split(".")]
    return tuple(numbers + [0] * (4 - len(numbers)))


def version_in_range(version: str, range_expression: str) -> bool | None:
    if not range_expression.strip():
        return None
    current = _version_tuple(version)
    if current is None:
        return None
    branches = [branch.strip() for branch in range_expression.split("||") if branch.strip()]
    matched_any = False
    for branch in branches:
        conditions = CONDITION_PATTERN.findall(branch)
        if not conditions:
            return None
        branch_matches = True
        for operator, raw_target in conditions:
            target = _version_tuple(raw_target)
            if target is None:
                return None
            if operator in {"", "=", "=="}:
                result = current == target
            elif operator == ">":
                result = current > target
            elif operator == ">=":
                result = current >= target
            elif operator == "<":
                result = current < target
            else:
                result = current <= target
            if not result:
                branch_matches = False
                break
        if branch_matches:
            matched_any = True
            break
    return matched_any


def _related_knowledge(item_id: str) -> list[dict[str, Any]]:
    relations = list_knowledge_relations(
        source_type="knowledge_item",
        source_id=item_id,
    )
    related: list[dict[str, Any]] = []
    for relation in relations:
        if relation["target_type"] != "knowledge_item":
            continue
        target = get_knowledge_item(relation["target_id"])
        if target:
            related.append(
                {
                    "relation": relation["relation"],
                    "item": {
                        "id": target["id"],
                        "kind": target["kind"],
                        "external_id": target["external_id"],
                        "title": target["title"],
                        "status": target["status"],
                    },
                }
            )
    return related


def match_product_version(
    observation_product: str,
    observation_version: str,
    item: dict[str, Any],
) -> dict[str, Any] | None:
    def normalize(value: str) -> str:
        return re.sub(r"[_\s-]+", " ", value.strip().lower()).strip()

    target = normalize(observation_product)
    candidates: list[tuple[str, str]] = []
    affected = (item.get("payload") or {}).get("affected_products")
    if isinstance(affected, list):
        for affected_product in affected:
            if not isinstance(affected_product, dict):
                continue
            names = {
                str(affected_product.get("product") or ""),
                str(affected_product.get("display_name") or ""),
                " ".join(
                    value
                    for value in (
                        str(affected_product.get("vendor") or ""),
                        str(affected_product.get("product") or ""),
                    )
                    if value
                ),
            }
            if target in {normalize(name) for name in names if name.strip()}:
                candidates.append(
                    (
                        str(affected_product.get("display_name") or ""),
                        str(affected_product.get("version_range") or ""),
                    )
                )
    if not candidates and normalize(str(item.get("product") or "")) == target:
        candidates.append(
            (
                str(item.get("product") or ""),
                str(item.get("version_range") or ""),
            )
        )
    for _, range_expression in candidates:
        version_result = version_in_range(
            observation_version,
            range_expression,
        )
        if version_result is False:
            continue
        match_basis = ["product_exact"]
        if version_result is True:
            match_basis.append("version_in_range")
            factor = 1.0
        elif version_result is None:
            unconstrained = not range_expression.strip()
            match_basis.append(
                "version_unconstrained" if unconstrained else "version_unknown"
            )
            factor = 0.55 if unconstrained else 0.3
        else:
            factor = 0.5
        return {
            "version_match": "matched" if version_result is True else "unknown",
            "match_basis": match_basis,
            "factor": factor,
        }
    return None


def match_knowledge_for_task(task_id: str) -> list[dict[str, Any]]:
    observations = sync_task_fingerprints(task_id)
    if not observations:
        return []
    knowledge_rows = fetch_all(
        """
        SELECT * FROM knowledge_items
        WHERE status = 'active' AND kind IN ('vulnerability', 'fingerprint')
        ORDER BY confidence DESC, updated_at DESC
        LIMIT 5000
        """
    )
    matches: list[dict[str, Any]] = []
    for observation in observations:
        for row in knowledge_rows:
            version_match = match_product_version(
                observation["product"],
                observation["version"],
                row,
            )
            if not version_match:
                continue
            item = get_knowledge_item(row["id"])
            if not item:
                continue
            matches.append(
                {
                    "observation": observation,
                    "knowledge_item": item,
                    "version_match": version_match["version_match"],
                    "match_basis": version_match["match_basis"],
                    "confidence": round(
                        observation["confidence"]
                        * item["confidence"]
                        * version_match["factor"],
                        4,
                    ),
                    "related": _related_knowledge(item["id"]),
                }
            )
    matches.sort(key=lambda item: item["confidence"], reverse=True)
    return matches[:100]
