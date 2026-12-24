from __future__ import annotations

import hashlib
import json
from typing import Any

from .db import audit, execute, fetch_all, fetch_one, new_id, now_iso, transaction
from .fingerprint_engine import match_knowledge_for_task
from .store import get_task


SEVERITY_IMPACT = {
    "CRITICAL": 1.0,
    "HIGH": 0.85,
    "MEDIUM": 0.65,
    "LOW": 0.45,
    "INFO": 0.25,
}
REACHABILITY_BY_ASSET = {
    "web_asset": 0.85,
    "endpoint": 0.85,
    "source_repository": 0.75,
    "source_file": 0.75,
    "host": 0.65,
}
ALLOWED_STATUSES = {"proposed", "accepted", "rejected", "tested"}
CWE_NUCLEI_TAGS = {
    "CWE-22": "lfi",
    "CWE-78": "rce",
    "CWE-79": "xss",
    "CWE-89": "sqli",
    "CWE-94": "rce",
    "CWE-200": "exposure",
    "CWE-284": "auth",
    "CWE-502": "deserialization",
    "CWE-538": "exposure",
    "CWE-611": "xxe",
    "CWE-918": "ssrf",
    "CWE-1336": "ssti",
}


def _decode_hypothesis(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["priority_score"] = float(decoded.get("priority_score") or 0)
    decoded["confidence"] = float(decoded.get("confidence") or 0)
    decoded["scoring"] = json.loads(decoded.pop("scoring_json") or "{}")
    decoded["supporting_evidence"] = json.loads(
        decoded.pop("supporting_evidence_json") or "[]"
    )
    decoded["counter_evidence"] = json.loads(
        decoded.pop("counter_evidence_json") or "[]"
    )
    decoded["next_steps"] = json.loads(decoded.pop("next_steps_json") or "[]")
    return decoded


def _next_steps(match: dict[str, Any]) -> list[str]:
    item = match["knowledge_item"]
    steps: list[str] = []
    payload = item.get("payload") or {}
    for key in ("steps", "check_steps", "required_fields"):
        values = payload.get(key)
        if isinstance(values, list):
            steps.extend(str(value) for value in values if str(value).strip())
    for related in match.get("related") or []:
        related_item = related.get("item") or {}
        if related_item.get("kind") == "playbook":
            steps.append(f"读取 Playbook：{related_item.get('title')}")
    steps.extend(
        [
            "确认目标实际版本与部署配置",
            "只读检查相关入口是否可达",
            "将测试结果绑定到原始流量或源码证据后再评审",
        ]
    )
    return list(dict.fromkeys(steps))[:6]


def _score(match: dict[str, Any]) -> tuple[float, float, dict[str, float]]:
    observation = match["observation"]
    item = match["knowledge_item"]
    evidence_score = min(1.0, max(0.0, observation["confidence"]))
    match_score = min(1.0, max(0.0, match["confidence"] * 2.5))
    impact_score = SEVERITY_IMPACT.get(item.get("severity", ""), 0.4)
    reachability = REACHABILITY_BY_ASSET.get(observation.get("asset_kind", ""), 0.55)
    has_guidance = bool(
        match.get("related")
        or (item.get("payload") or {}).get("steps")
        or (item.get("payload") or {}).get("check_steps")
    )
    verifiability = 0.85 if has_guidance else 0.55
    cost = 0.1 if observation.get("asset_kind", "").startswith("source_") else 0.2
    risk = 0.25 if item.get("severity") in {"CRITICAL", "HIGH"} else 0.1
    priority = (
        0.3 * match_score
        + 0.2 * evidence_score
        + 0.15 * reachability
        + 0.2 * impact_score
        + 0.15 * verifiability
        - cost
        - risk
    )
    priority = round(min(1.0, max(0.0, priority)), 4)
    confidence = round(
        min(1.0, observation["confidence"] * item["confidence"]),
        4,
    )
    return priority, confidence, {
        "match": round(match_score, 4),
        "evidence": round(evidence_score, 4),
        "reachability": round(reachability, 4),
        "impact": round(impact_score, 4),
        "verifiability": round(verifiability, 4),
        "cost": cost,
        "risk": risk,
    }


def _endpoint_hypotheses(
    task: dict[str, Any],
    coverage: dict[str, Any],
) -> list[dict[str, Any]]:
    operations = coverage.get("api_recon", {}).get("operations") or []
    if not isinstance(operations, list):
        return []
    asset_row = fetch_one(
        """
        SELECT id FROM asset_nodes
        WHERE organization_id = ? AND natural_key = ?
        LIMIT 1
        """,
        (task["organization_id"], str(task.get("target") or "")),
    )
    if not asset_row:
        asset_row = fetch_one(
            """
            SELECT id FROM asset_nodes
            WHERE organization_id = ?
            ORDER BY last_seen_at DESC
            LIMIT 1
            """,
            (task["organization_id"],),
        )
    if not asset_row:
        return []
    hypotheses: list[dict[str, Any]] = []
    seen: set[str] = set()
    for operation in operations[:120]:
        if not isinstance(operation, dict):
            continue
        method = str(operation.get("method") or "GET").upper()
        path = str(operation.get("path") or "").strip()
        if not path.startswith("/"):
            continue
        identity = f"{method} {path}"
        if identity in seen:
            continue
        seen.add(identity)
        lower_path = path.lower()
        body_fields = list(operation.get("body_fields") or [])
        parameters = list(operation.get("parameters") or [])
        path_parameters = [
            item
            for item in parameters
            if isinstance(item, dict)
            and str(item.get("location") or "").lower() == "path"
        ]
        if any(
            marker in lower_path
            for marker in ("debug", "admin", "internal", "actuator", "console")
        ):
            category = "sensitive_endpoint"
            title = f"验证敏感端点 {identity} 的访问控制与信息暴露"
            priority, confidence = 0.78, 0.62
        elif any(
            marker in lower_path
            for marker in ("login", "auth", "token", "session", "oauth", "jwt")
        ):
            category = "authentication"
            title = f"验证认证端点 {identity} 的认证绕过与会话边界"
            priority, confidence = 0.74, 0.6
        elif method not in {"GET", "HEAD", "OPTIONS"} or body_fields:
            category = "input_validation"
            title = f"验证写操作 {identity} 的输入校验与状态边界"
            priority, confidence = 0.68, 0.56
        elif path_parameters:
            category = "access_control"
            title = f"验证对象引用 {identity} 的对象级授权"
            priority, confidence = 0.64, 0.54
        elif parameters:
            category = "injection"
            title = f"验证参数入口 {identity} 的输入处理与注入边界"
            priority, confidence = 0.58, 0.5
        else:
            category = "surface"
            title = f"验证入口 {identity} 的访问控制与响应边界"
            priority, confidence = 0.48, 0.45
        supporting = [
            {
                "type": "openapi_operation",
                "method": method,
                "path": path,
                "parameters": parameters[:20],
                "body_fields": body_fields[:20],
                "source": operation.get("source") or "openapi",
                "document_url": operation.get("document_url") or "",
            }
        ]
        counter_evidence = [
            "OpenAPI 端点存在不等于漏洞成立，需要结合认证身份、参数和回包验证。",
            *(
                ["当前任务未绑定认证身份，认证/越权结论只能作为待验证线索。"]
                if category in {"authentication", "access_control"}
                else []
            ),
        ]
        next_steps = [
            f"构造最小 {method} {path} 请求并保留原始回包",
            "建立正常对照或负例请求",
            "确认认证上下文、参数边界和状态变化",
        ]
        hypotheses.append(
            {
                "asset_id": asset_row["id"],
                "title": title,
                "hypothesis_type": category,
                "description": (
                    f"OpenAPI 暴露 {method} {path}；该假设用于安排后续"
                    "受控验证，不代表漏洞已确认。"
                ),
                "priority_score": priority,
                "confidence": confidence,
                "scoring": {
                    "source": "openapi",
                    "category": category,
                    "has_body": bool(body_fields),
                    "parameter_count": len(parameters),
                },
                "supporting_evidence": supporting,
                "counter_evidence": counter_evidence,
                "next_steps": next_steps,
            }
        )
        if len(hypotheses) >= 24:
            break
    return hypotheses


def build_task_hypotheses(task_id: str) -> list[dict[str, Any]]:
    task = get_task(task_id)
    if not task:
        return []
    matches = match_knowledge_for_task(task_id, refresh=True)
    coverage = task.get("coverage") or {}
    timestamp = now_iso()
    with transaction() as connection:
        for match in matches:
            observation = match["observation"]
            item = match["knowledge_item"]
            priority, confidence, scoring = _score(match)
            title = (
                f"{observation['product']}"
                f"{(' ' + observation['version']) if observation['version'] else ''}"
                f" 可能受 {item['external_id']} 影响"
            )
            description = (
                f"目标指纹与知识条目 {item['external_id']} 的产品字段一致；"
                f"版本判断为 {match['version_match']}。该假设只用于安排后续验证，"
                "不代表漏洞已确认。"
            )
            supporting = [
                {
                    "type": "fingerprint",
                    "product": observation["product"],
                    "version": observation["version"],
                    "confidence": observation["confidence"],
                    "source": observation["source_tool"],
                    "evidence": observation["evidence"],
                },
                {
                    "type": "knowledge",
                    "id": item["id"],
                    "external_id": item["external_id"],
                    "title": item["title"],
                    "version": item["version"],
                    "match_basis": match["match_basis"],
                },
            ]
            supporting.extend(
                {
                    "type": "related_knowledge",
                    "relation": related["relation"],
                    "external_id": related["item"]["external_id"],
                    "title": related["item"]["title"],
                }
                for related in match.get("related") or []
            )
            counter_evidence: list[str] = []
            if match["version_match"] != "matched":
                counter_evidence.append("版本范围尚未确认，不能判断当前目标是否受影响。")
            if observation["status"] != "confirmed":
                counter_evidence.append("目标指纹仍是候选状态，尚未经过人工确认。")
            if not item.get("version_range"):
                counter_evidence.append("知识条目没有限定版本范围，需要人工核实适用条件。")
            connection.execute(
                """
                INSERT INTO hypotheses
                  (id, task_id, organization_id, asset_id, knowledge_item_id,
                   fingerprint_observation_id, title, hypothesis_type, description,
                   status, priority_score, confidence, scoring_json,
                   supporting_evidence_json, counter_evidence_json,
                   next_steps_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'vulnerability', ?, 'proposed',
                        ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, knowledge_item_id, fingerprint_observation_id)
                DO UPDATE SET
                  title = excluded.title,
                  description = excluded.description,
                  priority_score = excluded.priority_score,
                  confidence = excluded.confidence,
                  scoring_json = excluded.scoring_json,
                  supporting_evidence_json = excluded.supporting_evidence_json,
                  counter_evidence_json = excluded.counter_evidence_json,
                  next_steps_json = excluded.next_steps_json,
                  updated_at = excluded.updated_at
                """,
                (
                    new_id("hyp"),
                    task_id,
                    task["organization_id"],
                    observation["asset_id"],
                    item["id"],
                    observation["id"],
                    title,
                    description,
                    priority,
                    confidence,
                    json.dumps(scoring, ensure_ascii=False),
                    json.dumps(supporting, ensure_ascii=False),
                    json.dumps(counter_evidence, ensure_ascii=False),
                    json.dumps(_next_steps(match), ensure_ascii=False),
                    timestamp,
                    timestamp,
                ),
            )
        for hypothesis in _endpoint_hypotheses(task, coverage):
            existing = connection.execute(
                """
                SELECT id FROM hypotheses
                WHERE task_id = ?
                  AND knowledge_item_id IS NULL
                  AND fingerprint_observation_id IS NULL
                  AND title = ?
                LIMIT 1
                """,
                (task_id, hypothesis["title"]),
            ).fetchone()
            payload = (
                hypothesis["description"],
                hypothesis["priority_score"],
                hypothesis["confidence"],
                json.dumps(hypothesis["scoring"], ensure_ascii=False),
                json.dumps(
                    hypothesis["supporting_evidence"],
                    ensure_ascii=False,
                ),
                json.dumps(
                    hypothesis["counter_evidence"],
                    ensure_ascii=False,
                ),
                json.dumps(hypothesis["next_steps"], ensure_ascii=False),
                timestamp,
            )
            if existing:
                connection.execute(
                    """
                    UPDATE hypotheses
                    SET description = ?, priority_score = ?,
                        confidence = ?, scoring_json = ?,
                        supporting_evidence_json = ?,
                        counter_evidence_json = ?, next_steps_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (*payload, existing["id"]),
                )
            else:
                connection.execute(
                    """
                    INSERT INTO hypotheses
                      (id, task_id, organization_id, asset_id,
                       knowledge_item_id, fingerprint_observation_id,
                       title, hypothesis_type, description, status,
                       priority_score, confidence, scoring_json,
                       supporting_evidence_json, counter_evidence_json,
                       next_steps_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?, 'proposed',
                            ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_id("hyp"),
                        task_id,
                        task["organization_id"],
                        hypothesis["asset_id"],
                        hypothesis["title"],
                        hypothesis["hypothesis_type"],
                        hypothesis["description"],
                        hypothesis["priority_score"],
                        hypothesis["confidence"],
                        json.dumps(
                            hypothesis["scoring"],
                            ensure_ascii=False,
                        ),
                        json.dumps(
                            hypothesis["supporting_evidence"],
                            ensure_ascii=False,
                        ),
                        json.dumps(
                            hypothesis["counter_evidence"],
                            ensure_ascii=False,
                        ),
                        json.dumps(
                            hypothesis["next_steps"],
                            ensure_ascii=False,
                        ),
                        timestamp,
                        timestamp,
                    ),
                )
    return list_task_hypotheses(task_id)


def list_task_hypotheses(task_id: str) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM hypotheses
        WHERE task_id = ?
        ORDER BY priority_score DESC, confidence DESC, updated_at DESC
        LIMIT 200
        """,
        (task_id,),
    )
    return [_decode_hypothesis(row) for row in rows]


def hypothesis_nuclei_tags(
    hypotheses: list[dict[str, Any]],
) -> tuple[list[str], dict[str, list[str]]]:
    knowledge_ids = [
        str(hypothesis["knowledge_item_id"])
        for hypothesis in hypotheses[:30]
        if hypothesis.get("knowledge_item_id")
    ]
    if not knowledge_ids:
        return [], {}
    placeholders = ",".join("?" for _ in knowledge_ids)
    rows = fetch_all(
        f"""
        SELECT id, cwe
        FROM knowledge_items
        WHERE id IN ({placeholders})
        """,
        tuple(knowledge_ids),
    )
    cwe_by_id = {
        row["id"]: str(row["cwe"] or "").upper()
        for row in rows
    }
    tags_by_hypothesis: dict[str, list[str]] = {}
    hypothesis_ids_by_tag: dict[str, list[str]] = {}
    for hypothesis in hypotheses[:30]:
        cwe = cwe_by_id.get(str(hypothesis["knowledge_item_id"]), "")
        tag = CWE_NUCLEI_TAGS.get(cwe)
        if not tag:
            continue
        tags_by_hypothesis[hypothesis["id"]] = [tag]
        hypothesis_ids_by_tag.setdefault(tag, []).append(hypothesis["id"])
    return sorted(hypothesis_ids_by_tag)[:8], hypothesis_ids_by_tag


def record_hypothesis_action(
    hypothesis_id: str,
    *,
    action_kind: str,
    outcome: str,
    action_ref: str = "",
    finding_ids: list[str] | None = None,
    detail: str = "",
) -> dict[str, Any] | None:
    if outcome not in {
        "candidate",
        "executed",
        "failed",
        "matched",
        "not_matched",
        "tested",
    }:
        raise ValueError("不支持的假设动作结果")
    row = fetch_one(
        "SELECT * FROM hypotheses WHERE id = ?",
        (hypothesis_id,),
    )
    if not row:
        return None
    hypothesis = _decode_hypothesis(row)
    action_key = hashlib.sha256(
        f"{action_kind}|{action_ref}|{outcome}".encode("utf-8")
    ).hexdigest()[:20]
    action_record = {
        "type": "validation_action",
        "action_id": action_key,
        "action_kind": action_kind,
        "outcome": outcome,
        "action_ref": action_ref[:500],
        "finding_ids": list(finding_ids or [])[:20],
        "detail": detail[:1000],
        "recorded_at": now_iso(),
    }
    evidence = [
        item
        for item in hypothesis["supporting_evidence"]
        if not (
            isinstance(item, dict)
            and item.get("type") == "validation_action"
            and item.get("action_id") == action_key
        )
    ]
    evidence.append(action_record)
    next_status = hypothesis["status"]
    if next_status == "proposed" and outcome in {
        "matched",
        "not_matched",
        "candidate",
        "tested",
    }:
        next_status = "tested"
    execute(
        """
        UPDATE hypotheses
        SET status = ?, supporting_evidence_json = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            next_status,
            json.dumps(evidence, ensure_ascii=False),
            now_iso(),
            hypothesis_id,
        ),
    )
    updated = fetch_one(
        "SELECT * FROM hypotheses WHERE id = ?",
        (hypothesis_id,),
    )
    return _decode_hypothesis(updated) if updated else None


def update_hypothesis_status(
    hypothesis_id: str,
    *,
    status: str,
    reviewer: str,
) -> dict[str, Any] | None:
    if status not in ALLOWED_STATUSES:
        raise ValueError("不支持的假设状态")
    existing = fetch_one(
        "SELECT * FROM hypotheses WHERE id = ?",
        (hypothesis_id,),
    )
    if not existing:
        return None
    timestamp = now_iso()
    execute(
        """
        UPDATE hypotheses
        SET status = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, reviewer, timestamp, timestamp, hypothesis_id),
    )
    audit(
        "proj_default",
        reviewer,
        "hypothesis.status_changed",
        "hypothesis",
        hypothesis_id,
        {
            "task_id": existing["task_id"],
            "title": existing["title"],
            "from": existing["status"],
            "to": status,
        },
    )
    updated = fetch_one("SELECT * FROM hypotheses WHERE id = ?", (hypothesis_id,))
    return _decode_hypothesis(updated) if updated else None
