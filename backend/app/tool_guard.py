from __future__ import annotations

import sqlite3
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Literal


class ToolGuardError(PermissionError):
    pass


@dataclass(frozen=True)
class ToolGuardDecision:
    decision: Literal["allow", "ask", "deny"]
    tool_id: str
    action_level: int
    rule: str = ""
    reason: str = ""
    approval_required: bool = False
    approval_granted: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "tool_id": self.tool_id,
            "action_level": self.action_level,
            "rule": self.rule,
            "reason": self.reason,
            "approval_required": self.approval_required,
            "approval_granted": self.approval_granted,
        }


DENY_TARGET_MARKERS = (
    "169.254.169.254",
    "metadata.google.internal",
    "gopher://",
)
# file:// 在本地可丢弃靶场里是合法的文件上传/本地读取测试手段；仅在非靶场硬拒绝。
LAB_ALLOWED_TARGET_MARKERS = ("file://",)
DENY_DESTRUCTIVE_READ_MARKERS = (
    '"state_change:get"',
    "state_change:get",
)
DANGEROUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("recursive_delete", re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f\b")),
    ("filesystem_format", re.compile(r"(?i)\bmkfs(?:\.[a-z0-9]+)?\b")),
    ("raw_device_write", re.compile(r"(?i)\bdd\s+if=")),
    ("firewall_flush", re.compile(r"(?i)\biptables\s+-[a-z]*F\b")),
    ("host_power", re.compile(r"(?i)\b(?:shutdown|poweroff|reboot)\b")),
    ("fork_bomb", re.compile(r":\(\)\s*\{")),
    ("world_writable", re.compile(r"(?i)\bchmod\s+777\b")),
    ("privilege_escalation", re.compile(r"(?i)\bsudo\b")),
    ("remote_pipe_shell", re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b")),
    ("metadata_access", re.compile(r"(?i)\b(?:curl|wget)\b[^\n]*(?:169\.254\.169\.254|metadata)")),
)


_KIND_ORDER = {
    "deny_target": 0,
    "lab_allowed_target": 1,
    "dangerous_pattern": 2,
    "destructive_read": 3,
}


def _default_rules() -> tuple[dict[str, Any], ...]:
    rules: list[dict[str, Any]] = []
    for marker in DENY_TARGET_MARKERS:
        rules.append(
            {
                "kind": "deny_target",
                "pattern": marker,
                "rule": "forbidden_target_marker",
                "reason": f"工具调用被硬规则拒绝：目标或参数包含禁止标记 {marker}",
                "hint": "",
                "lab_only": 0,
            }
        )
    for marker in LAB_ALLOWED_TARGET_MARKERS:
        rules.append(
            {
                "kind": "lab_allowed_target",
                "pattern": marker,
                "rule": "forbidden_target_marker",
                "reason": f"工具调用被硬规则拒绝：目标或参数包含禁止标记 {marker}",
                "hint": "本地 loopback 靶场档可直接测试；其他目标请改用上传接口或 HTTP 读取。",
                "lab_only": 1,
            }
        )
    for rule, pattern in DANGEROUS_PATTERNS:
        rules.append(
            {
                "kind": "dangerous_pattern",
                "pattern": pattern.pattern,
                "rule": rule,
                "reason": f"工具调用被硬规则拒绝：命中危险动作规则 {rule}",
                "hint": "",
                "lab_only": 0,
            }
        )
    for marker in DENY_DESTRUCTIVE_READ_MARKERS:
        rules.append(
            {
                "kind": "destructive_read",
                "pattern": marker,
                "rule": "destructive_read",
                "reason": (
                    "工具调用被硬规则拒绝：只读方法可能触发破坏性副作用"
                    "（如初始化或清空数据）"
                ),
                "hint": (
                    "该端点可能属于状态变更路径：靶场档可直接改用 POST/参数确认；"
                    "非靶场请改用不会触发初始化/清空的只读端点，或先申请人工授权。"
                ),
                "lab_only": 1,
            }
        )
    return tuple(rules)


@lru_cache(maxsize=64)
def _compiled_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _load_guard_rules() -> list[dict[str, Any]]:
    try:
        from .store import list_guard_rules

        rows = list_guard_rules()
    except sqlite3.OperationalError:
        rows = []
    return rows or [dict(rule) for rule in _default_rules()]


def evaluate_tool_guard(
    *,
    tool_id: str,
    action_level: int,
    target: str = "",
    arguments_text: str = "",
    approval_granted: bool = False,
    approval_rejected: bool = False,
    lab_mode: bool = False,
) -> ToolGuardDecision:
    combined = f"{target}\n{arguments_text}".lower()
    rules = sorted(
        _load_guard_rules(),
        key=lambda rule: _KIND_ORDER.get(str(rule.get("kind") or ""), 9),
    )
    for rule in rules:
        pattern = str(rule.get("pattern") or "")
        if not pattern:
            continue
        if bool(rule.get("lab_only")) and lab_mode:
            continue
        if rule.get("kind") == "dangerous_pattern":
            matched = _compiled_pattern(pattern).search(combined) is not None
        else:
            matched = pattern.lower() in combined
        if not matched:
            continue
        reason = str(rule.get("reason") or "工具调用被硬规则拒绝")
        hint = str(rule.get("hint") or "").strip()
        if hint:
            reason = f"{reason}；{hint}"
        return ToolGuardDecision(
            decision="deny",
            tool_id=tool_id,
            action_level=action_level,
            rule=str(rule.get("rule") or "forbidden_target_marker"),
            reason=reason,
        )
    if action_level >= 3 and approval_rejected:
        return ToolGuardDecision(
            decision="deny",
            tool_id=tool_id,
            action_level=action_level,
            rule="manual_approval_rejected",
            reason="人工审批已拒绝当前动作，本次调用跳过，不发送请求或执行工具",
        )
    if action_level >= 3 and not approval_granted:
        return ToolGuardDecision(
            decision="ask",
            tool_id=tool_id,
            action_level=action_level,
            rule="manual_approval_required",
            reason=(
                f"工具 {tool_id} 属于 L{action_level}，"
                "必须存在已批准的人工审批记录"
            ),
            approval_required=True,
        )
    return ToolGuardDecision(
        decision="allow",
        tool_id=tool_id,
        action_level=action_level,
        approval_required=action_level >= 3,
        approval_granted=approval_granted,
    )


def enforce_tool_guard(
    *,
    tool_id: str,
    action_level: int,
    target: str = "",
    arguments_text: str = "",
    approval_granted: bool = False,
) -> dict[str, Any]:
    decision = evaluate_tool_guard(
        tool_id=tool_id,
        action_level=action_level,
        target=target,
        arguments_text=arguments_text,
        approval_granted=approval_granted,
    )
    if decision.decision != "allow":
        raise ToolGuardError(decision.reason)
    return decision.as_dict()
