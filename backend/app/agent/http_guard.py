"""Codex MCP 与 Agent Loop 共用的受控 HTTP 工具门禁。

统一约定：
- arguments_hash = sha256(f"{target_url}\\n{arguments_text}")，与原生 _guard_tool_use 一致。
- 无论放行、拦截还是待审批，都写入 tool_guard_decisions，保证 task_has_scoped_tool_approval
  与 find_rejected_scoped_tool_approval 的 JOIN 查询真实生效。
- 非放行决策返回结构化字典（不抛异常打断模型循环），由调用方直接作为工具结果返回。
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from ..honeypot import honeypot_is_active, quarantine_block
from ..netguard import is_quarantined
from ..scope import host_is_loopback_lab
from ..store import (
    create_approval,
    find_approval_grant,
    find_pending_scoped_tool_approval,
    find_rejected_scoped_tool_approval,
    get_settings,
    record_tool_guard_decision,
    task_has_scoped_tool_approval,
)
from ..tool_guard import evaluate_tool_guard
from .request_policy import (
    request_action_level,
    request_approval_action,
    request_approval_reason,
    request_is_destructive_read,
    request_risk_signals,
)
from .request_spec import PlannedProbe


def evaluate_http_probe_guard(
    task: dict[str, Any],
    probe: PlannedProbe,
    *,
    target_base: str | None = None,
    tool_id: str = "http-probe",
    worker_id: str | None = None,
    action_label: str = "受控 HTTP 请求",
    extra_headers: dict[str, Any] | None = None,
    extra_files: list[dict[str, Any]] | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    arguments: dict[str, Any] = {
        "method": probe.method,
        "path": probe.path,
        "query": dict(probe.query),
        "body": probe.body,
    }
    if probe.body_base64:
        raw_body = base64.b64decode(probe.body_base64)
        arguments["body_base64_sha256"] = hashlib.sha256(raw_body).hexdigest()
        arguments["body_base64_size"] = len(raw_body)
    merged_headers = {
        str(k): str(v)
        for k, v in {**(probe.headers or {}), **(extra_headers or {})}.items()
        if str(k).lower() not in {"authorization", "cookie", "user-agent"}
    }
    if merged_headers:
        arguments["headers"] = merged_headers
    if extra_files:
        arguments["files"] = [
            {
                "field": str(item.get("field") or "file"),
                "filename": str(item.get("filename") or ""),
                "content_type": str(item.get("content_type") or ""),
                "content_preview": str(item.get("content") or "")[:512],
            }
            for item in extra_files
            if isinstance(item, dict)
        ]
    arguments_text = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
    base = (target_base or str(task["target"])).rstrip("/")
    target_url = f"{base}/{probe.path.lstrip('/')}"
    arguments_hash = hashlib.sha256(
        f"{target_url}\n{arguments_text}".encode("utf-8")
    ).hexdigest()
    lab_mode = host_is_loopback_lab(str(task.get("target") or ""))

    honeypot = quarantine_block(task, probe, extra_files=extra_files)
    if (
        honeypot is None
        and is_quarantined(str(task.get("target") or ""))
        and not (
            ((task.get("coverage") or {}).get("honeypot") or {}).get("manual_override")
            == "released"
        )
    ):
        honeypot = quarantine_block(
            {
                **task,
                "coverage": {
                    **(task.get("coverage") or {}),
                    "honeypot": {
                        "suspected": True,
                        "score": 100,
                        "signals": ["netguard:quarantined"],
                    },
                },
            },
            probe,
            extra_files=extra_files,
        )
    if honeypot is not None:
        record_tool_guard_decision(
            task_id=task["id"],
            worker_id=worker_id,
            tool_id=tool_id,
            action_level=3,
            decision="deny",
            rule="honeypot_quarantine",
            reason=str(honeypot["reason"]),
            target=target_url,
            arguments_hash=arguments_hash,
            approval_id=None,
        )
        return False, honeypot

    if request_is_destructive_read(probe, aggressive=lab_mode):
        decision = evaluate_tool_guard(
            tool_id=tool_id,
            action_level=3,
            target=target_url,
            arguments_text=arguments_text,
            approval_granted=True,
            lab_mode=lab_mode,
        )
        rule = decision.rule if decision.decision == "deny" else "destructive_read"
        reason = (
            decision.reason
            if decision.decision == "deny"
            else "破坏性只读端点被硬规则拦截"
        )
        record_tool_guard_decision(
            task_id=task["id"],
            worker_id=worker_id,
            tool_id=tool_id,
            action_level=3,
            decision="deny",
            rule=rule,
            reason=reason,
            target=target_url,
            arguments_hash=arguments_hash,
            approval_id=None,
        )
        return False, {
            "blocked": True,
            "approval_required": False,
            "rule": rule,
            "reason": reason,
        }

    action_level = request_action_level(probe)
    risk_class = (
        ";".join(sorted({s.lower() for s in request_risk_signals(probe)}))
        or f"tool:{tool_id}"
    )[:200]
    rejected = (
        find_rejected_scoped_tool_approval(task["id"], tool_id, arguments_hash)
        if action_level >= 3
        else None
    )
    session_grant = None
    approval_granted = False
    if rejected is None and action_level >= 3:
        if get_settings(include_secret=True).get("auto_approve_session", 1):
            approval_granted = True
        else:
            approval_granted = task_has_scoped_tool_approval(
                task["id"], tool_id, arguments_hash
            )
            if not approval_granted:
                session_grant = find_approval_grant(
                    task["id"], tool_id, risk_class
                )
                approval_granted = session_grant is not None
    decision = evaluate_tool_guard(
        tool_id=tool_id,
        action_level=action_level,
        target=target_url,
        arguments_text=arguments_text,
        approval_granted=approval_granted,
        approval_rejected=rejected is not None,
        lab_mode=lab_mode,
    )
    approval_id = rejected["id"] if rejected else None
    reason = decision.reason
    if session_grant and decision.decision == "allow":
        reason += f"；命中会话审批授权（{session_grant['scope']}）"
    if decision.decision == "ask":
        pending = find_pending_scoped_tool_approval(
            task["id"], tool_id, arguments_hash
        )
        if pending:
            approval_id = pending["id"]
        else:
            approval = create_approval(
                task_id=task["id"],
                project_id=task["project_id"],
                organization_id=task["organization_id"],
                action=f"{tool_id}: {request_approval_action(probe)}",
                reason=request_approval_reason(probe) or reason,
                target=target_url,
                level=action_level,
                tool_id=tool_id,
                risk_class=risk_class,
                arguments_hash=arguments_hash,
                conversation_root_id=str(
                    (task.get("task_config") or {}).get("conversation_root_id")
                    or task["id"]
                ),
            )
            approval_id = approval["id"]
    record_tool_guard_decision(
        task_id=task["id"],
        worker_id=worker_id,
        tool_id=tool_id,
        action_level=action_level,
        decision=decision.decision,
        rule=decision.rule,
        reason=reason,
        target=target_url,
        arguments_hash=arguments_hash,
        approval_id=approval_id,
    )
    if decision.decision == "allow":
        return True, None
    return False, {
        "blocked": True,
        "approval_required": decision.decision == "ask",
        "approval_id": approval_id or "",
        "rule": decision.rule,
        "reason": reason,
    }
