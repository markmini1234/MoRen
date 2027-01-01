from __future__ import annotations

import re
from dataclasses import dataclass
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
    for marker in DENY_TARGET_MARKERS:
        if marker in combined:
            return ToolGuardDecision(
                decision="deny",
                tool_id=tool_id,
                action_level=action_level,
                rule="forbidden_target_marker",
                reason=f"工具调用被硬规则拒绝：目标或参数包含禁止标记 {marker}",
            )
    if not lab_mode:
        for marker in LAB_ALLOWED_TARGET_MARKERS:
            if marker in combined:
                return ToolGuardDecision(
                    decision="deny",
                    tool_id=tool_id,
                    action_level=action_level,
                    rule="forbidden_target_marker",
                    reason=f"工具调用被硬规则拒绝：目标或参数包含禁止标记 {marker}",
                )
    for rule, pattern in DANGEROUS_PATTERNS:
        if pattern.search(combined):
            return ToolGuardDecision(
                decision="deny",
                tool_id=tool_id,
                action_level=action_level,
                rule=rule,
                reason=f"工具调用被硬规则拒绝：命中危险动作规则 {rule}",
            )
    if not lab_mode and any(
        marker in combined for marker in DENY_DESTRUCTIVE_READ_MARKERS
    ):
        return ToolGuardDecision(
            decision="deny",
            tool_id=tool_id,
            action_level=action_level,
            rule="destructive_read",
            reason=(
                "工具调用被硬规则拒绝：只读方法可能触发破坏性副作用"
                "（如初始化或清空数据），人工审批也不放行"
            ),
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
