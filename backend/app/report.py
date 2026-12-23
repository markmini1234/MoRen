from __future__ import annotations

import json
from collections import Counter
from typing import Any

from .candidate_queue import reconcile_findings


def safe_code_fence(content: str) -> str:
    longest_run = 0
    current_run = 0
    for char in content:
        if char == "`":
            current_run += 1
            longest_run = max(longest_run, current_run)
        else:
            current_run = 0
    return "`" * max(3, longest_run + 1)


_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_SEVERITY_LABELS = {
    "CRITICAL": "严重",
    "HIGH": "高危",
    "MEDIUM": "中危",
    "LOW": "低危",
    "INFO": "信息",
}


def render_markdown_report(
    task: dict[str, Any],
    organization: dict[str, Any],
    findings: list[dict[str, Any]],
    tool_executions: list[dict[str, Any]] | None = None,
) -> str:
    gated = reconcile_findings(findings)
    confirmed = gated["confirmed"]
    unconfirmed = gated["unconfirmed"]
    all_findings = [*confirmed, *unconfirmed]
    severity_counts = Counter(finding["severity"] for finding in all_findings)
    executions = tool_executions or []
    scope_text = "、".join(f"`{scope}`" for scope in task["scope_snapshot"]) or "未记录"
    scope_paragraph = (
        f"本次测试目标为 `{task['target']}`（任务模式：{task.get('mode', 'web')}），"
        f"授权范围：{scope_text}；授权单位：{organization['name']}"
        f"（授权依据：{organization['authorization_ref']}）；"
        f"执行区间：{task['created_at']} 至 {task['finished_at'] or '未完成'}。"
    )
    severity_text = "、".join(
        f"{_SEVERITY_LABELS[severity]} {severity_counts.get(severity, 0)} 个"
        for severity in _SEVERITY_ORDER
    )
    if executions:
        tool_names = {str(item.get("tool_name") or "") for item in executions}
        completed = sum(
            1
            for item in executions
            if str(item.get("status") or "").upper() == "COMPLETED"
        )
        failed = sum(
            1
            for item in executions
            if str(item.get("status") or "").upper() == "FAILED"
        )
        tool_text = (
            f"本轮共使用 {len(tool_names)} 种工具/方法，执行 {len(executions)} 次，"
            f"成功 {completed} 次、失败 {failed} 次。"
        )
    else:
        tool_text = "本轮未记录工具/方法执行统计。"
    result_paragraph = (
        f"本轮共发现 {len(all_findings)} 个漏洞：{severity_text}；"
        f"其中经 PoC 门禁确认 {len(confirmed)} 个，待复核 {len(unconfirmed)} 个，"
        f"去重合并 {gated['duplicates_merged']} 条。{tool_text}"
    )
    lines = [
        "# AI 渗透测试报告",
        "",
        f"- 任务：`{task['id']}`",
        f"- 授权单位：{organization['name']}",
        f"- 授权依据：{organization['authorization_ref']}",
        f"- 目标：{task['target']}",
        f"- 任务模式：{task.get('mode', 'web')}",
        f"- 状态：{task['status']}",
        f"- 模型使用：{task['model_used'] or '本地确定性基线'}",
        f"- 创建时间：{task['created_at']}",
        f"- 完成时间：{task['finished_at'] or '未完成'}",
        "",
        "## 执行摘要",
        "",
        scope_paragraph,
        "",
        result_paragraph,
        "",
    ]
    if task["result_summary"]:
        lines.extend(
            [
                "> 模型补充说明（叙述性描述，结论以上方统计及下方「漏洞详情/待复核」为准）：",
                ">",
                f"> {task['result_summary']}",
                "",
            ]
        )
    lines.extend(
        [
            "## 漏洞详情（已确认，计入报告）",
            "",
        ]
    )
    if not confirmed:
        lines.extend(["本次受控检查未形成有证据支持的发现。未发现不等于不存在漏洞。", ""])
    for index, finding in enumerate(confirmed, start=1):
        evidence_json = json.dumps(finding["evidence"], ensure_ascii=False, indent=2)
        evidence_fence = safe_code_fence(evidence_json)
        lines.extend(
            [
                f"### {index}. {finding['title']}",
                "",
                f"- 编号：`{finding['id']}`",
                f"- 风险等级：{finding['severity']}",
                f"- 验证状态：{finding['status']}",
                f"- 分类：{finding['category']}",
                f"- CWE：{finding['cwe'] or '未映射'}",
                f"- 资产：{finding['asset']}",
                f"- 位置：`{finding['endpoint']}`",
                f"- 来源：{finding['source']}",
                "",
                "**影响分析**",
                "",
                finding["impact"],
                "",
                "**修复建议**",
                "",
                finding["remediation"],
                "",
                "**可复核证据**",
                "",
                f"{evidence_fence}json",
                evidence_json,
                evidence_fence,
                "",
            ]
        )
    lines.extend(
        [
            "## 待复核（未形成可复现 PoC，未计入确认）",
            "",
        ]
    )
    if not unconfirmed:
        lines.extend(["- 无。", ""])
    for finding in unconfirmed:
        lines.append(
            f"- {finding['title']}（{finding['severity']}，{finding['endpoint']}，状态 {finding['status']}）"
        )
    lines.extend(
        [
            "",
            "## 工具执行与覆盖边界",
            "",
        ]
    )
    if executions:
        for execution in executions:
            lines.append(
                f"- {execution['tool_name']}：{execution['status']}，"
                f"{execution['finding_count']} 条发现，{execution['duration_ms']} ms"
                + (f"，错误：{execution['error']}" if execution.get("error") else "")
            )
    else:
        lines.append("- 未记录外部工具执行，结果来自原生证据探针。")
    limitations = (task.get("coverage") or {}).get("limitations", [])
    if limitations:
        lines.extend(f"- 覆盖限制：{item}" for item in limitations)
    lines.extend(
        [
            "",
            "## 说明",
            "",
            "- **No exploit, no report**：只有经独立证据门禁复测为 `CONFIRMED` 的项才计入本报告的“漏洞详情/已确认”；",
            "- `NEEDS_REVIEW` 等未确认项单列于“待复核”，不视为已确认漏洞、不计入门禁结论。",
            "- 本报告仅覆盖任务实际执行且可复核的检查，不代表目标的完整安全状态。",
            "",
        ]
    )
    return "\n".join(lines)


def render_json_report(
    task: dict[str, Any],
    organization: dict[str, Any],
    findings: list[dict[str, Any]],
    tool_executions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    gated = reconcile_findings(findings)
    return {
        "schema_version": "1.0",
        "task": {
            "id": task["id"],
            "mode": task.get("mode", "web"),
            "status": task["status"],
            "target": task["target"],
            "prompt": task["prompt"],
            "scope_snapshot": task["scope_snapshot"],
            "result_summary": task["result_summary"],
            "model_used": task["model_used"],
            "coverage": task.get("coverage") or {},
            "created_at": task["created_at"],
            "finished_at": task["finished_at"],
        },
        "organization": {
            "id": organization["id"],
            "name": organization["name"],
            "authorization_ref": organization["authorization_ref"],
            "scopes": organization["scopes"],
        },
        "tool_executions": tool_executions or [],
        "findings": gated["confirmed"],
        "unconfirmed_findings": gated["unconfirmed"],
        "poc_gate": {
            "rule": "no_exploit_no_report",
            "confirmed": len(gated["confirmed"]),
            "unconfirmed": len(gated["unconfirmed"]),
            "duplicates_merged": gated["duplicates_merged"],
        },
    }


def render_sarif_report(
    task: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sarif_levels = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    for finding in reconcile_findings(findings)["confirmed"]:
        rule_id = finding["cwe"] or finding["category"]
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": finding["title"],
                "shortDescription": {"text": finding["category"]},
                "properties": {"tags": [finding["cwe"]] if finding["cwe"] else []},
            },
        )
        evidence = finding["evidence"]
        if evidence.get("evidence_kind") == "source":
            location = {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(evidence.get("file") or finding["endpoint"])},
                    "region": {"startLine": max(1, int(evidence.get("line") or 1))},
                }
            }
        else:
            endpoint = finding["endpoint"]
            uri = endpoint if endpoint.startswith(("http://", "https://")) else (
                f"{finding['asset'].rstrip('/')}/{endpoint.lstrip('/')}" if endpoint != "/" else finding["asset"]
            )
            location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_levels.get(finding["severity"], "note"),
                "message": {"text": f"{finding['title']}。{finding['impact']}"},
                "locations": [location],
                "properties": {
                    "finding_id": finding["id"],
                    "status": finding["status"],
                    "severity": finding["severity"],
                    "source": finding["source"],
                    "verification": evidence.get("verification", ""),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AIPentest Native Agent",
                        "version": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": task["id"]},
                "results": results,
            }
        ],
    }
