from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .candidate_queue import reconcile_findings
from .detection_engineering import (
    build_finding_detection_guidance,
    build_report_detection_engineering,
)
from .honeypot import honeypot_is_active
from .waf import waf_label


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
    attachments: dict[str, list[dict[str, Any]]] | None = None,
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
        shots = (attachments or {}).get(str(finding.get("id") or ""), [])
        if shots:
            lines.extend(["**截图证据**", ""])
            for shot in shots:
                caption = str(shot.get("caption") or shot.get("filename") or "截图证据")
                lines.extend(
                    [
                        f"![{caption}]({shot['url']})",
                        "",
                        f"- {caption}（{shot.get('content_type') or '图片'}，"
                        f"{shot.get('size') or 0} 字节）",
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
    waf = (task.get("coverage") or {}).get("waf") or {}
    if waf.get("present") or waf.get("blocked") or waf.get("probe_attempts"):
        state = (
            "已拦截"
            if waf.get("blocked")
            else "已识别"
            if waf.get("present")
            else "已探测"
        )
        lines.append(
            f"- WAF/防护{state}：{waf_label(str(waf.get('vendor') or 'unknown'))}"
            f"（置信度 {float(waf.get('confidence') or 0):.0%}，"
            f"类型 {waf.get('block_type') or 'none'}；"
            "变异探测工具 waf_probe）"
        )
    if waf.get("probe_attempts"):
        probe_result = (
            "已到达应用层"
            if waf.get("probe_bypassed")
            else "未绕过"
        )
        extra = ""
        if waf.get("probe_variants"):
            extra += f"，变异 {int(waf.get('probe_variants') or 0)} 次"
        if waf.get("probe_successful_variant"):
            variant_label = str(waf.get("probe_successful_variant"))
            variant_id = str(waf.get("probe_successful_variant_id") or "")
            extra += (
                f"，成功变异 {variant_label}"
                + (f"（{variant_id}）" if variant_id else "")
            )
        variant_ids = [
            str(item)
            for item in (waf.get("probe_variant_ids") or [])
            if str(item)
        ]
        if variant_ids:
            extra += f"，已尝试变异 ID {','.join(variant_ids[:8])}"
        if waf.get("probe_stopped_reason"):
            extra += f"，停止原因 {waf.get('probe_stopped_reason')}"
        lines.append(
            f"- WAF 变异探测：共 {int(waf.get('probe_attempts') or 0)} 次尝试，"
            f"结果 {probe_result}{extra}。"
        )
    honeypot = (task.get("coverage") or {}).get("honeypot") or {}
    if honeypot_is_active(task):
        quarantined_assets = [
            str(item)
            for item in (honeypot.get("quarantined_assets") or [])
            if str(item)
        ]
        policy = honeypot.get("policy") or {}
        policy_note = ""
        if policy:
            policy_note = (
                f"；策略：间隔 {int(policy.get('request_interval_ms') or 0)}ms、"
                f"连接超时 {float(policy.get('timeout_seconds') or 0):.1f}s、"
                f"下载物仅进沙箱不执行（{policy.get('download_mode') or 'sandbox_only'}）"
            )
        lines.append(
            f"- 蜜罐隔离：评分 {int(honeypot.get('score') or 0)}/100，"
            f"信号 {'、'.join(honeypot.get('signals') or []) or '未记录'}；"
            + (
                f"隔离清单 {'、'.join(quarantined_assets[:5])}；"
                if quarantined_assets
                else ""
            )
            + "已拒绝自动利用与状态变更探针，待人工复核目标真实性"
            + policy_note
            + "。"
        )
    detection_eng = build_report_detection_engineering(confirmed)
    if detection_eng["rules"]:
        lines.extend(
            [
                "",
                "## 防御与检测工程建议（ATT&CK / 日志排查 / Sigma 规则草稿）",
                "",
                "| ATT&CK 技术 | 战术 | 关联已确认发现数 |",
                "| --- | --- | --- |",
            ]
        )
        for tech in detection_eng["attack_coverage"]:
            lines.append(
                f"| `{tech['technique_id']}` {tech['technique_name']} | {tech['tactic']} | {len(tech['finding_ids'])} |"
            )
        lines.append("")
        for rule in detection_eng["rules"]:
            lines.extend(
                [
                    f"### {rule['title']}（`{rule['endpoint']}` · `{rule['attack']['technique_id']}`）",
                    "",
                    f"- **WAF / 防护建议**：{rule['waf_advice']}",
                    *(f"- **日志排查要点**：{sig}" for sig in rule["hunting_signals"]),
                    "",
                    "```yaml",
                    rule["sigma_rule_yaml"],
                    "```",
                    "",
                ]
            )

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


_SEV_LABEL = {
    "CRITICAL": "严重 Critical",
    "HIGH": "高危 High",
    "MEDIUM": "中危 Medium",
    "LOW": "低危 Low",
    "INFO": "信息 Info",
}
_STATUS_LABEL = {
    "CONFIRMED": "已验证",
    "NEEDS_REVIEW": "待人工确认",
    "FALSE_POSITIVE": "误报",
    "FIXED": "已修复",
}


def _sev_label(value: Any) -> str:
    key = str(value or "").upper()
    return _SEV_LABEL.get(key, str(value or "—"))


def _evidence_dict(finding: dict[str, Any]) -> dict[str, Any]:
    ev = finding.get("evidence")
    if isinstance(ev, dict):
        return ev
    try:
        decoded = json.loads(ev or "{}")
        return decoded if isinstance(decoded, dict) else {}
    except (TypeError, ValueError):
        return {}


def _trunc(value: Any, limit: int = 1400) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + " …"


def render_ledger_markdown_report(
    organization: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    filters: dict[str, Any] | None = None,
    tasks: list[dict[str, Any]] | None = None,
    assets: list[dict[str, Any]] | None = None,
    fingerprints: list[dict[str, Any]] | None = None,
    attachments: dict[str, list[dict[str, Any]]] | None = None,
) -> str:
    """组织级跨任务台账"总报告"，按《AI 渗透测试报告模板 v1.0》十节结构渲染。"""
    tasks = tasks or []
    assets = assets or []
    fingerprints = fingerprints or []
    attachments = attachments or {}
    gated = reconcile_findings(findings)
    confirmed = gated["confirmed"]
    unconfirmed = gated["unconfirmed"]
    closed = gated.get("closed") or []
    final_total = len(confirmed) + len(unconfirmed) + len(closed)
    merged = int(gated.get("duplicates_merged") or 0)
    now = datetime.now(timezone.utc).isoformat()
    severity_counts = Counter(
        str(f.get("severity") or "").upper() for f in (confirmed + unconfirmed)
    )
    confirmed_severity = Counter(
        str(f.get("severity") or "").upper() for f in confirmed
    )
    false_positives = sum(
        1 for f in findings if str(f.get("status") or "").upper() == "FALSE_POSITIVE"
    )
    scope = organization.get("scopes") or []
    engines = sorted({str(t.get("engine") or "") for t in tasks if t.get("engine")})
    stamps = [str(t.get("created_at") or "") for t in tasks if t.get("created_at")] + [
        str(t.get("finished_at") or "") for t in tasks if t.get("finished_at")
    ]
    time_range = f"{min(stamps)} ~ {max(stamps)}" if stamps else now
    L: list[str] = []

    # ---- 头部 ----
    L += [
        "# AI 渗透测试报告（总报告 · 组织级跨任务台账）",
        "",
        "**报告版本：** v1.0  ",
        f"**项目名称：** {organization.get('name', '—')}  ",
        f"**测试目标：** {'、'.join(scope) or '—'}  ",
        f"**测试时间：** {time_range}  ",
        "**测试类型：** AI 自动化渗透测试  ",
        f"**测试引擎：** {'、'.join(engines) or '—'}  ",
        "**主控 Agent：** 主控 Agent（多引擎编排）  ",
        f"**报告生成时间：** {now}  ",
        "**报告密级：** 内部  ",
        "",
        "---",
        "",
    ]
    if filters:
        active = {k: v for k, v in filters.items() if v}
        if active:
            L += [f"> 筛选条件：{json.dumps(active, ensure_ascii=False)}", ""]
    L += [
        f"> 口径：组织级跨任务去重台账 {len(findings)} 条；按端点+问题桶再合并 {merged} 条后 "
        f"**{final_total}** 条（**已验证 {len(confirmed)}**／**待人工确认 {len(unconfirmed)}**）。"
        "未经验证的漏洞不计入已确认结论。",
        "",
    ]

    # ---- 一、执行摘要 ----
    L += ["# 一、执行摘要（Executive Summary）", "", "## 1.1 测试概述", ""]
    L.append(
        f"本次对 `{organization.get('name', '—')}` 授权范围内目标（{'、'.join(scope) or '—'}）"
        f"执行了 {len(tasks)} 个任务的 AI 自动化渗透测试（引擎：{'、'.join(engines) or '—'}）。"
        f"台账跨任务去重后保留 {final_total} 条候选，其中经 PoC 门禁确认 {len(confirmed)} 条、"
        f"待人工确认 {len(unconfirmed)} 条。"
    )
    L += ["", "## 1.2 风险统计", "", "| 风险等级 | 数量 |", "|---|---:|"]
    for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        L.append(f"| {_SEV_LABEL[key]} | {severity_counts.get(key, 0)} |")
    L.append(f"| 合计 | {final_total} |")
    L += ["", "## 1.3 核心发现（已确认，经 PoC 门禁）", ""]
    if confirmed:
        L += ["| 编号 | 漏洞名称 | 资产 | 风险等级 | 验证状态 |", "|---|---|---|---|---|"]
        for i, f in enumerate(confirmed, 1):
            L.append(
                f"| VUL-{i:03d} | {str(f.get('title') or '')[:80]} | {f.get('asset') or '—'} | "
                f"{_sev_label(f.get('severity'))} | {_STATUS_LABEL.get(str(f.get('status')).upper(), '已验证')} |"
            )
    else:
        L.append("- 本次台账无经 PoC 门禁确认的漏洞。")
    if unconfirmed:
        L += ["", "### 待人工确认（未验证，未计入已确认结论）", "",
              "| 编号 | 漏洞名称 | 资产 | 风险等级 | 验证状态 |", "|---|---|---|---|---|"]
        for i, f in enumerate(unconfirmed, 1):
            L.append(
                f"| U-{i:03d} | {str(f.get('title') or '')[:80]} | {f.get('asset') or '—'} | "
                f"{_sev_label(f.get('severity'))} | 待人工确认 |"
            )
    L += ["", "## 1.4 总体安全评价", ""]
    crit = confirmed_severity.get("CRITICAL", 0)
    high = confirmed_severity.get("HIGH", 0)
    if confirmed:
        L.append(
            f"已确认 {len(confirmed)} 个漏洞（严重 {crit}、高危 {high}）；"
            + ("存在严重/高危风险，建议立即处置。" if (crit or high) else "整体风险为中低，建议按期整改并复测。")
        )
    else:
        L.append("本次未确认到可利用漏洞；待人工确认项尚未形成复现证据，不能视为安全。")
    L.append("")

    # ---- 二、测试范围与规则 ----
    L += ["# 二、测试范围与规则", "", "## 2.1 授权信息", "",
          f"- 授权单位：{organization.get('name', '—')}",
          f"- 授权人：—",
          f"- 授权时间：—",
          f"- 授权证明：{organization.get('authorization_ref', '—')}",
          "", "## 2.2 测试范围", "",
          "| 资产 | 类型 | 是否授权 | 测试状态 |", "|---|---|---|---|"]
    for item in scope:
        L.append(f"| {item} | Web | 是 | {'已完成' if tasks else '—'} |")
    L += ["", "## 2.3 测试限制", "",
          "- 禁止攻击未授权资产",
          "- 禁止未经批准的数据破坏",
          "- 禁止影响生产业务稳定性",
          "- 敏感数据必须脱敏",
          "- 高风险操作需要人工审批",
          ""]

    # ---- 三、资产发现与攻击面分析 ----
    L += ["# 三、资产发现与攻击面分析", "", "## 3.1 资产清单", "",
          "| 资产 | 类型 | 端口 | 服务 | 状态 |", "|---|---|---|---|---|"]
    if assets:
        for a in assets[:200]:
            attrs = a.get("attributes") or {}
            L.append(
                f"| {a.get('natural_key') or a.get('label') or '—'} | {a.get('kind') or '—'} | "
                f"{attrs.get('port', '—') if isinstance(attrs, dict) else '—'} | "
                f"{attrs.get('service', '—') if isinstance(attrs, dict) else '—'} | 已发现 |"
            )
    else:
        for f in findings[:200]:
            L.append(f"| {f.get('asset') or '—'} | — | — | — | 已发现 |")
    L += ["", "## 3.2 技术指纹", "",
          "| 类型 | 识别结果 | 版本 | 可信度 |", "|---|---|---|---|"]
    if fingerprints:
        for fp in fingerprints[:100]:
            L.append(
                f"| {fp.get('kind') or fp.get('category') or '—'} | {fp.get('product') or fp.get('value') or '—'} | "
                f"{fp.get('version') or '—'} | {fp.get('confidence') or '—'} |"
            )
    else:
        L.append("| — | 未采集 | — | — |")
    endpoints = sorted({str(f.get("endpoint") or "") for f in findings if f.get("endpoint")})
    L += ["", "## 3.3 攻击面", "",
          f"- 已发现端点/入口：{len(endpoints)} 个"]
    L += [f"  - {e}" for e in endpoints[:30]]
    L.append("")

    # ---- 四、漏洞发现与分析 ----
    L += ["# 四、漏洞发现与分析", ""]
    if not confirmed:
        L += ["本次台账无经 PoC 门禁确认的漏洞。", ""]
    for i, f in enumerate(confirmed, 1):
        ev = _evidence_dict(f)
        vid = f"VUL-{i:03d}"
        L += [
            f"## {vid}：{f.get('title') or '未命名漏洞'}",
            "",
            "### 4.1 基本信息",
            "",
            "| 字段 | 内容 |",
            "|---|---|",
            f"| 漏洞编号 | {vid} |",
            f"| 漏洞名称 | {f.get('title') or '—'} |",
            f"| CVE | {f.get('cve') or 'N/A'} |",
            f"| CWE | {f.get('cwe') or '—'} |",
            f"| CVSS | {ev.get('cvss') or ev.get('cvss_score') or '—'} |",
            f"| 风险等级 | {_sev_label(f.get('severity'))} |",
            f"| 影响资产 | {f.get('asset') or '—'} |",
            f"| 漏洞类型 | {f.get('category') or '—'} |",
            f"| 验证状态 | {_STATUS_LABEL.get(str(f.get('status')).upper(), '—')} |",
            "",
            "### 4.2 漏洞描述",
            "",
            _trunc(f.get("impact") or f.get("summary") or "—", 1200),
            "",
            "### 4.3 漏洞位置",
            "",
            f"- URL：{ev.get('url') or f.get('endpoint') or '—'}",
            f"- HTTP Method：{ev.get('method') or '—'}",
            f"- 参数：{ev.get('param') or ev.get('parameter') or '—'}",
            f"- 受影响组件：{ev.get('component') or '—'}",
            f"- 相关代码位置：{ev.get('file') or '—'}{(':' + str(ev.get('line'))) if ev.get('line') else ''}",
            "",
            "### 4.4 发现过程",
            "",
            f"- 信息来源：{f.get('source') or '—'}",
            f"- 使用的检测规则：{ev.get('rule') or ev.get('validator') or '—'}",
            f"- 关联知识库：{ev.get('knowledge') or '—'}",
            f"- 使用的工具：{ev.get('tool') or ev.get('engine') or f.get('source') or '—'}",
            f"- 关键判断依据：{_trunc(ev.get('verification') or ev.get('reason') or '—', 600)}",
            "",
        ]
        reproduction = f.get("reproduction")
        if isinstance(reproduction, dict) and reproduction.get("steps"):
            L += [
                "### 4.5 复现步骤",
                "",
                f"- 入口点：{reproduction.get('entry_point') or ev.get('url') or f.get('endpoint') or '—'}",
            ]
            prerequisites = reproduction.get("prerequisites") or []
            if isinstance(prerequisites, list) and prerequisites:
                L += ["- 前置条件：", *[f"  - {item}" for item in prerequisites[:20]]]
            for index, step in enumerate(reproduction.get("steps") or [], 1):
                if not isinstance(step, dict):
                    continue
                L += [
                    "",
                    f"#### 步骤 {index}",
                    "",
                    "**请求（Request）：**",
                    "",
                    "```http",
                    _trunc(step.get("request") or "—", 12000),
                    "```",
                    "",
                    "**响应（Response）：**",
                    "",
                    "```http",
                    _trunc(step.get("response") or "—", 12000),
                    "```",
                    "",
                    f"- 预期：{_trunc(step.get('expected') or '—', 1200)}",
                    f"- 证明：{_trunc(step.get('proves') or '—', 1200)}",
                ]
                if step.get("exchange_id"):
                    L.append(f"- 流量包：{step['exchange_id']}")
            if reproduction.get("provenance"):
                L += ["", f"- 来源链：{_trunc(reproduction['provenance'], 2000)}"]
        else:
            L += [
                "### 4.5 验证证据",
                "",
                "**请求（Request）：**",
                "",
                "```http",
                _trunc(ev.get("request") or ev.get("request_excerpt") or f"{ev.get('method') or ''} {ev.get('url') or f.get('endpoint') or ''}".strip() or '—'),
                "```",
                "",
                "**响应（Response）：**",
                "",
                "```http",
                _trunc(ev.get("response") or ev.get("response_excerpt") or _trunc(json.dumps(ev, ensure_ascii=False))),
                "```",
                "",
                "**验证结果：**",
                "",
                _trunc(ev.get("verification") or ev.get("reason") or "—", 800),
                "",
                "### 4.6 PoC 证明",
                "",
                "```text",
                _trunc(ev.get("poc") or ev.get("verification") or ev.get("evidence") or "—", 1200),
                "```",
            ]
        L += [
            "",
            "### 4.7 漏洞影响",
            "",
            f"- {_trunc(f.get('impact') or '—', 600)}",
            "",
            "### 4.8 修复建议",
            "",
            _trunc(f.get("remediation") or "—", 1000),
            "",
            "### 4.9 参考资料",
            "",
        ]
        refs = ev.get("references")
        if isinstance(refs, list) and refs:
            L += [f"- {r}" for r in refs[:8]]
        else:
            L.append(f"- CWE：{f.get('cwe') or '—'}；CVE：{f.get('cve') or 'N/A'}")
        shots = attachments.get(str(f.get("id") or ""), [])
        if shots:
            L += ["", "### 4.10 截图证据", ""]
            for shot in shots:
                caption = str(shot.get("caption") or shot.get("filename") or "截图证据")
                L += [
                    f"![{caption}]({shot['url']})",
                    "",
                    f"- 说明：{caption}",
                    f"- 文件：{shot.get('filename') or '—'}（{shot.get('content_type') or '—'}，{shot.get('size') or 0} 字节）",
                    f"- 附件 ID：{shot.get('id') or '—'}",
                    "",
                ]
        L.append("")
    if unconfirmed:
        L += ["## 待人工确认记录（未验证，不计入已确认漏洞）", "",
              "| 编号 | 漏洞名称 | 资产 | 风险等级 | 状态 |", "|---|---|---|---|---|"]
        for i, f in enumerate(unconfirmed, 1):
            L.append(
                f"| U-{i:03d} | {str(f.get('title') or '')[:80]} | {f.get('asset') or '—'} | "
                f"{_sev_label(f.get('severity'))} | 待人工确认 |"
            )
        L.append("")

    # ---- 五、攻击路径分析 ----
    L += ["# 五、攻击路径分析", "", "## 5.1 攻击链", "",
          "本次台账未自动生成跨漏洞攻击链；以下按资产关联已确认漏洞：", ""]
    by_asset: dict[str, list[str]] = {}
    for i, f in enumerate(confirmed, 1):
        by_asset.setdefault(str(f.get("asset") or "—"), []).append(f"VUL-{i:03d} {f.get('title')}")
    if by_asset:
        for asset, items in by_asset.items():
            L.append(f"- {asset}：{'；'.join(items)}")
    L += ["", "## 5.2 攻击路径清单", "",
          "| 路径 | 起点 | 关键漏洞 | 潜在影响 | 验证状态 |", "|---|---|---|---|---|",
          "| — | — | — | — | — |",
          "", "## 5.3 横向关联分析", "",
          "未进行自动化横向关联分析（需人工结合多漏洞组合评估）。", ""]

    # ---- 六、AI Agent 执行记录 ----
    L += ["# 六、AI Agent 执行记录", "", "## 6.1 Agent 分工", "",
          "| Agent | 任务 | 执行状态 |", "|---|---|---|",
          "| Main Agent | 任务规划与调度 | " + ("完成" if tasks else "—") + " |",
          "| Recon Agent | 资产发现 | " + ("完成" if tasks else "—") + " |",
          "| Fingerprint Agent | 指纹识别 | — |",
          "| Vulnerability Agent | 漏洞发现 | " + ("完成" if tasks else "—") + " |",
          "| Exploit Agent | 漏洞验证 | " + ("完成" if tasks else "—") + " |",
          "| Analyst Agent | 证据分析 | " + ("完成" if tasks else "—") + " |",
          "", "## 6.2 执行统计", "", "| 指标 | 数量 |", "|---|---:|",
          f"| 扫描资产 | {len(assets) or len({f.get('asset') for f in findings})} |",
          "| 识别服务 | — |",
          f"| 检测接口 | {len(endpoints)} |",
          "| 检查漏洞规则 | — |",
          f"| 发现漏洞 | {final_total} |",
          f"| 确认漏洞 | {len(confirmed)} |",
          f"| 误报 | {false_positives} |",
          f"| 待人工确认 | {len(unconfirmed)} |"]
    kb_hypotheses = 0
    kb_rules = 0
    kb_fingerprints = 0
    kb_skills = 0
    kb_queries = 0
    task_ids = [str(t.get("id") or "") for t in tasks if t.get("id")]
    for t in tasks:
        cov = t.get("coverage") or {}
        if isinstance(cov.get("hypotheses"), dict):
            kb_hypotheses += int(cov["hypotheses"].get("count") or 0)
        if isinstance(cov.get("fingerprints"), dict):
            kb_fingerprints += int(cov["fingerprints"].get("count") or 0)
        if isinstance(cov.get("capabilities"), dict):
            kb_skills += int(
                cov["capabilities"].get("count")
                or len(cov["capabilities"].get("items") or [])
            )
        if isinstance(cov.get("knowledge"), dict):
            kb_queries += int(cov["knowledge"].get("query_count") or cov["knowledge"].get("items_returned") or 0)
        for tool in cov.get("tools") or []:
            if isinstance(tool, dict):
                kb_rules += len(tool.get("rule_registry") or [])

    if kb_fingerprints == 0 and fingerprints:
        kb_fingerprints = len(fingerprints)

    if task_ids:
        try:
            from .db import fetch_one

            placeholders = ",".join("?" for _ in task_ids)
            if kb_rules == 0:
                row = fetch_one(
                    f"SELECT COUNT(*) AS c FROM tool_executions WHERE task_id IN ({placeholders})",
                    tuple(task_ids),
                )
                kb_rules = int(row["c"]) if row else 0
            if kb_queries == 0:
                row = fetch_one(
                    f"""
                    SELECT COUNT(*) AS c FROM task_events
                    WHERE task_id IN ({placeholders})
                      AND (title LIKE '%知识%' OR detail LIKE '%knowledge_query%' OR payload LIKE '%knowledge_query%')
                    """,
                    tuple(task_ids),
                )
                kb_queries = int(row["c"]) if row else 0
            if kb_skills == 0:
                row = fetch_one(
                    f"""
                    SELECT COUNT(*) AS c FROM task_events
                    WHERE task_id IN ({placeholders})
                      AND (title LIKE '%能力%' OR title LIKE '%技能%' OR payload LIKE '%capabilities%')
                    """,
                    tuple(task_ids),
                )
                kb_skills = int(row["c"]) if row else 0
        except Exception:
            pass

    L += ["", "## 6.3 知识库使用情况", "", "| 知识来源 | 使用数量 |", "|---|---:|",
          f"| CVE / 漏洞假设匹配 | {kb_hypotheses} |",
          f"| 激活漏洞规则绑定 | {kb_rules} |",
          f"| 指纹观测命中 | {kb_fingerprints} |",
          f"| 知识中枢查询命中 | {kb_queries} |",
          f"| 注入技能 / 提示词 | {kb_skills} |",
          "",
          "## 6.4 AI 可靠性评估", "",
          f"- AI 判断是否有充分证据：已确认 {len(confirmed)} 条均经 PoC 门禁复测；",
          f"- 是否存在误报：见状态=误报项（当前 {sum(1 for f in findings if str(f.get('status')).upper()=='FALSE_POSITIVE')}）；",
          f"- 是否存在重复漏洞：台账跨任务去重，另合并 {merged} 条同签名项；",
          f"- 是否存在未完成验证：{len(unconfirmed)} 条待人工确认；",
          f"- 是否需要人工复核：{'是' if unconfirmed else '否'}。",
          ""]

    # ---- 七、修复优先级与整改计划 ----
    L += ["# 七、修复优先级与整改计划", "",
          "| 优先级 | 漏洞等级 | 建议整改时间 | 整改状态 |", "|---|---|---|---|",
          f"| P0 | 严重 Critical（{confirmed_severity.get('CRITICAL', 0)}） | 立即 | 待处理 |",
          f"| P1 | 高危 High（{confirmed_severity.get('HIGH', 0)}） | 尽快 | 待处理 |",
          f"| P2 | 中危 Medium（{confirmed_severity.get('MEDIUM', 0)}） | 计划修复 | 待处理 |",
          f"| P3 | 低危 Low（{confirmed_severity.get('LOW', 0)}） | 按计划 | 待处理 |",
          ""]

    # ---- 八、复测结果 ----
    fixed = [f for f in findings if str(f.get("status")).upper() == "FIXED"]
    L += ["# 八、复测结果", "", "| 漏洞编号 | 原始风险 | 复测结果 | 当前状态 |", "|---|---|---|---|"]
    if fixed:
        for i, f in enumerate(fixed, 1):
            L.append(f"| FIX-{i:03d} | {_sev_label(f.get('severity'))} | 已复测 | 已修复 |")
    else:
        L.append("| — | — | 本轮台账未记录复测 | — |")
    L += ["", "复测说明：", "", "—", ""]

    # ---- 九、测试结论 ----
    L += ["# 九、测试结论", "", "## 9.1 总体结论", "",
          (f"共确认 {len(confirmed)} 个可利用漏洞（严重 {crit}、高危 {high}）；"
           f"另有 {len(unconfirmed)} 条待人工确认，尚不能视为漏洞结论。"
           if confirmed else
           f"本次未确认可利用漏洞；{len(unconfirmed)} 条待人工确认，不能视为安全。"),
          "", "## 9.2 遗留风险", ""]
    if unconfirmed:
        L.append(f"- {len(unconfirmed)} 条待人工确认项未形成可复现 PoC，存在潜在风险；")
    L.append("- 未覆盖资产/业务逻辑的深层组合利用可能未被发现，未发现不等于安全。")
    L += ["", "## 9.3 后续建议", "",
          "- 优先修复严重/高危项并复测；",
          "- 对待人工确认项补充验证证据；",
          "- 扩大资产/接口覆盖并持续监控。",
          ""]

    ledger_detection = build_report_detection_engineering(confirmed)
    if ledger_detection["rules"]:
        L += [
            "# 九（附）、防御与检测工程建议（ATT&CK / Sigma 草稿）",
            "",
            "| ATT&CK 技术 | 战术 | 关联已确认发现数 |",
            "| --- | --- | --- |",
        ]
        for tech in ledger_detection["attack_coverage"]:
            L.append(
                f"| `{tech['technique_id']}` {tech['technique_name']} | {tech['tactic']} | {len(tech['finding_ids'])} |"
            )
        L.append("")
        for rule in ledger_detection["rules"][:12]:
            L += [
                f"## {rule['title']}（`{rule['endpoint']}` · `{rule['attack']['technique_id']}`）",
                "",
                f"- **WAF / 防护建议**：{rule['waf_advice']}",
                *(f"- **日志排查要点**：{sig}" for sig in rule["hunting_signals"]),
                "",
                "```yaml",
                rule["sigma_rule_yaml"],
                "```",
                "",
            ]

    # ---- 十、附录 ----
    L += ["# 十、附录", "",
          "- A. 完整资产清单：见 3.1；",
          f"- B. 原始扫描记录：见各任务事件流（共 {len(tasks)} 个任务）；",
          "- C. HTTP 请求与响应证据：见各漏洞 4.5；",
          "- D. 漏洞 PoC：见各漏洞 4.6；",
          "- E. CVE / CWE 参考资料：见各漏洞 4.9；",
          "- F. 工具与规则版本：—；",
          "- G. Agent 执行日志：见任务事件流；",
          "- H. 测试范围及免责说明：仅限授权范围内使用。",
          "",
          "---",
          "",
          "**报告结束**",
          "",
          "> 本报告中的漏洞结论以可复核证据为依据。AI 推断、规则命中与实际验证结果明确区分；未经验证的漏洞不得标记为已确认。",
          ""]
    return "\n".join(L)


def render_json_report(
    task: dict[str, Any],
    organization: dict[str, Any],
    findings: list[dict[str, Any]],
    tool_executions: list[dict[str, Any]] | None = None,
    attachments: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    gated = reconcile_findings(findings)
    shots = attachments or {}
    confirmed_with_detection = [
        {
            **finding,
            "detection_guidance": build_finding_detection_guidance(finding),
        }
        for finding in gated["confirmed"]
    ]
    detection_engineering = build_report_detection_engineering(gated["confirmed"])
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
        "findings": confirmed_with_detection,
        "unconfirmed_findings": gated["unconfirmed"],
        "detection_engineering": detection_engineering,
        "attachments": {
            str(finding["id"]): shots[str(finding["id"])]
            for finding in gated["confirmed"]
            if str(finding["id"]) in shots
        },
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
        guidance = build_finding_detection_guidance(finding)
        rule_tags = list(
            dict.fromkeys(
                [
                    *([finding["cwe"]] if finding["cwe"] else []),
                    *guidance["attack"]["tags"],
                ]
            )
        )
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": finding["title"],
                "shortDescription": {"text": finding["category"]},
                "properties": {"tags": rule_tags},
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
