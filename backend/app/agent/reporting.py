from __future__ import annotations

from typing import Any


def deterministic_summary(
    findings: list[dict[str, Any]],
    mode: str = "web",
) -> str:
    if not findings:
        if mode in {"zap", "strix", "shannon", "pentagi"}:
            return "外部 Runner 已完成执行，但没有形成可归档的结构化发现。"
        if mode == "access":
            return (
                "本次 L2 跨身份访问对比未形成满足条件的越权候选；"
                "低权限身份未获得与高权限身份相同的成功响应，"
                "或任务未要求判定拒绝策略。"
            )
        if mode == "source":
            return (
                "本次任务完成了只读源码快照扫描，但没有形成有证据支持的发现。"
                "静态规则未命中不代表代码不存在漏洞，仍需结合运行时与数据流复核。"
            )
        return (
            "本次任务完成了授权范围内的受控检查，但没有形成有证据支持的漏洞发现。"
            "这仅代表当前检查面，不代表目标不存在其他风险。"
        )
    confirmed = sum(
        1
        for finding in findings
        if finding["status"] == "CONFIRMED"
    )
    high = sum(
        1
        for finding in findings
        if finding["severity"] in {"CRITICAL", "HIGH"}
    )
    if mode == "source":
        return (
            f"本次源码审计形成 {len(findings)} 条结构化发现，其中 "
            f"{confirmed} 条具备直接证据并确认，{high} 条为高危或严重级别。"
            "建议优先轮换已确认凭证，再沿调用链复核需要上下文判断的规则命中。"
        )
    if mode == "access":
        return (
            f"本次 L2 访问对比形成 {len(findings)} 条待复核候选，"
            "低权限身份与高权限身份均获得了成功响应。"
            "结论仍需结合该路径的业务权限矩阵人工确认。"
        )
    if mode in {"zap", "strix", "shannon", "pentagi"}:
        return (
            f"外部 Runner 形成 {len(findings)} 条结构化候选，"
            "均已保留来源与执行记录，并进入待人工复核状态。"
        )
    return (
        f"本次任务形成 {len(findings)} 条结构化发现，其中 "
        f"{confirmed} 条具备直接证据并确认，{high} 条为高危或严重级别。"
        "建议优先处理可被直接读取的敏感文件，并对其余配置项进行人工复核。"
    )
