"""防御与检测工程输出模块：为已验证漏洞生成 MITRE ATT&CK 映射、日志/WAF 排查建议与 Sigma 规则草稿。

严格位于防御与蓝队运营边界内：不生成任何攻击或后渗透载荷，仅输出检测规则与防护建议。
"""

from __future__ import annotations

import uuid
from typing import Any


_SIGMA_NAMESPACE = uuid.UUID("7f3b8c92-5d4a-4b11-9e6a-0c8e7f4a9b21")


_RULE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "match_cwe": {"CWE-89"},
        "match_cat": ("sql", "sqli"),
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "attack_tags": ["attack.initial_access", "attack.t1190"],
        "log_source": "webserver",
        "waf_advice": "对目标路径参数启用严格类型校验与参数化查询；在 WAF 层拦截 SQL 联合查询、布尔盲注及数据库报错关键字外泄。",
        "hunting_signals": [
            "访问日志中目标 URI 的查询串/请求体出现异常单引号、注释符（-- / /*）或 UNION/SELECT 关键词",
            "应用日志或 5xx 响应体中出现 SQL 语法错误、数据库驱动异常堆栈",
        ],
        "sigma_keywords": ["UNION SELECT", "' OR '1'='1", "SQL syntax", "pg_sleep", "WAITFOR DELAY"],
    },
    {
        "match_cwe": {"CWE-79"},
        "match_cat": ("xss", "dom-xss"),
        "tactic": "Execution",
        "technique_id": "T1059.007",
        "technique_name": "Command and Scripting Interpreter: JavaScript",
        "attack_tags": ["attack.execution", "attack.t1059.007", "attack.initial_access", "attack.t1189"],
        "log_source": "webserver",
        "waf_advice": "启用严格 Content-Security-Policy（禁止 unsafe-inline），并对反射参数实施上下文 HTML/JS 编码；WAF 拦截脚本标签与事件处理器属性。",
        "hunting_signals": [
            "访问日志中目标 URI 参数包含 <script、onerror=、onload=、javascript: 等编码或明文片段",
            "CSP violation 报告端点（report-uri / report-to）突发针对该路径的脚本拦截告警",
        ],
        "sigma_keywords": ["<script", "onerror=", "onload=", "javascript:", "%3Cscript"],
    },
    {
        "match_cwe": {"CWE-918"},
        "match_cat": ("ssrf",),
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (SSRF)",
        "attack_tags": ["attack.initial_access", "attack.t1190", "attack.discovery", "attack.t1595"],
        "log_source": "webserver",
        "waf_advice": "对出站请求实行域名白名单与解析后 IP 校验，阻断 169.254.169.254、回环及 RFC1918 内网段并禁用非必要重定向。",
        "hunting_signals": [
            "目标接口参数出现 http://169.254.169.254、127.0.0.1、[::1]、file:// 或 gopher://",
            "出站代理/防火墙日志中应用进程主动访问云元数据或内网管理端口",
        ],
        "sigma_keywords": ["169.254.169.254", "metadata.google.internal", "127.0.0.1", "file://", "gopher://"],
    },
    {
        "match_cwe": {"CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-306"},
        "match_cat": ("access", "idor", "bola", "bfla", "unauth", "auth"),
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts / Missing Authorization",
        "attack_tags": ["attack.initial_access", "attack.t1078", "attack.collection", "attack.t1213"],
        "log_source": "webserver",
        "waf_advice": "在服务端强制执行对象级所有权校验与功能级 RBAC 鉴权；对敏感接口启用速率限制与异常跨账号对象遍历告警。",
        "hunting_signals": [
            "无 Authorization/Cookie 凭据的请求对受保护路径持续返回 HTTP 200",
            "单一账号/会话在短时间内顺序枚举大量不同对象 ID 且均返回 200",
        ],
        "sigma_keywords": [],
    },
    {
        "match_cwe": {"CWE-915"},
        "match_cat": ("mass-assignment", "mass_assignment"),
        "tactic": "Persistence",
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "attack_tags": ["attack.persistence", "attack.t1098", "attack.privilege_escalation"],
        "log_source": "webserver",
        "waf_advice": "反序列化请求体时使用显式 DTO 白名单，禁止直接绑定 role/is_admin/permissions 等特权字段。",
        "hunting_signals": [
            "注册或资料更新接口的 JSON 请求体包含 admin、is_admin、role、permissions、verified 等非预期特权字段",
            "审计日志中普通用户角色或权限在非管理接口调用后发生变更",
        ],
        "sigma_keywords": ["\"is_admin\"", "\"admin\":true", "\"role\":\"admin\"", "\"permissions\""],
    },
    {
        "match_cwe": {"CWE-22", "CWE-23"},
        "match_cat": ("path-traversal", "lfi", "file"),
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (Path Traversal)",
        "attack_tags": ["attack.initial_access", "attack.t1190", "attack.discovery", "attack.t1083"],
        "log_source": "webserver",
        "waf_advice": "禁止直接使用用户输入拼接文件系统路径，采用规范化路径前缀校验与白名单文件 ID 映射。",
        "hunting_signals": [
            "访问日志 URI 或参数出现 ../、%2e%2e%2f、..%5c、/etc/passwd、win.ini 等特征",
        ],
        "sigma_keywords": ["../", "%2e%2e%2f", "..%2f", "/etc/passwd", "win.ini"],
    },
    {
        "match_cwe": {"CWE-78", "CWE-94", "CWE-95", "CWE-1336"},
        "match_cat": ("command", "code-execution", "rce", "ssti"),
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "attack_tags": ["attack.execution", "attack.t1059", "attack.initial_access", "attack.t1190"],
        "log_source": "webserver",
        "waf_advice": "移除动态求值与 shell=True 调用，模板引擎禁用危险上下文对象；WAF 拦截模板表达式与命令分隔符。",
        "hunting_signals": [
            "目标路径参数出现 {{、${、#{ 模板表达式或命令连接符（;、|、$(、反引号）",
            "EDR/主机日志中 Web 服务进程（nginx/gunicorn/node/java）异常派生 sh/bash/python 子进程",
        ],
        "sigma_keywords": ["{{", "${", "__class__", "__mro__", "/bin/sh", "cmd.exe"],
    },
    {
        "match_cwe": {"CWE-538", "CWE-200", "CWE-526", "CWE-798"},
        "match_cat": ("sensitive-exposure", "source-exposure", "debug-exposure", "backup-exposure", "information-disclosure", "secret"),
        "tactic": "Credential Access",
        "technique_id": "T1552.001",
        "technique_name": "Unsecured Credentials: Credentials In Files",
        "attack_tags": ["attack.credential_access", "attack.t1552.001", "attack.reconnaissance", "attack.t1592"],
        "log_source": "webserver",
        "waf_advice": "在反向代理层统一拒绝 /.env、/.git、/debug、备份归档等敏感路径访问，并立即轮换已暴露凭证。",
        "hunting_signals": [
            "Web 访问日志中对 /.env、/.git/config、/debug、/backup.zip、/openapi.json 等路径返回 HTTP 200",
            "异常来源 IP 批量探测点文件与调试端点",
        ],
        "sigma_keywords": ["/.env", "/.git/config", "/debug", "/backup.zip"],
    },
)

_DEFAULT_RULE: dict[str, Any] = {
    "tactic": "Initial Access",
    "technique_id": "T1190",
    "technique_name": "Exploit Public-Facing Application",
    "attack_tags": ["attack.initial_access", "attack.t1190"],
    "log_source": "webserver",
    "waf_advice": "加强目标端点的输入校验、最小权限与安全响应头配置，并在日志侧监控异常状态码与高频扫描行为。",
    "hunting_signals": [
        "监控目标端点的异常高频请求、非预期 HTTP 方法及 4xx/5xx 突发峰值",
    ],
    "sigma_keywords": [],
}


def _select_rule_template(finding: dict[str, Any]) -> dict[str, Any]:
    cwe = str(finding.get("cwe") or "").strip().upper()
    category = str(finding.get("category") or "").strip().lower()
    title = str(finding.get("title") or "").strip().lower()
    for entry in _RULE_CATALOG:
        if cwe and cwe in entry["match_cwe"]:
            return entry
    for entry in _RULE_CATALOG:
        if any(marker in category or marker in title for marker in entry["match_cat"]):
            return entry
    return _DEFAULT_RULE


def _sigma_level(severity: str) -> str:
    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "INFO": "informational",
    }.get(str(severity or "").upper(), "medium")


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _render_sigma_yaml(
    *,
    finding: dict[str, Any],
    template: dict[str, Any],
) -> str:
    endpoint = str(finding.get("endpoint") or "/").split("?", 1)[0] or "/"
    cwe = str(finding.get("cwe") or "CWE-0")
    title = f"AIPentest Detection Draft - {cwe} on {endpoint}"
    rule_id = str(
        uuid.uuid5(_SIGMA_NAMESPACE, f"{cwe}|{finding.get('category')}|{endpoint}")
    )
    level = _sigma_level(str(finding.get("severity") or "MEDIUM"))
    keywords = list(template.get("sigma_keywords") or [])
    if endpoint not in {"/", ""} and endpoint.startswith("/.") and endpoint not in keywords:
        keywords.insert(0, endpoint)

    lines = [
        f"title: {_yaml_quote(title)}",
        f"id: {rule_id}",
        "status: experimental",
        f"description: {_yaml_quote('基于授权验证发现自动生成的蓝队检测草稿：' + str(finding.get('title') or ''))}",
        "author: AIPentest Detection Engineering",
        "logsource:",
        f"    category: {template['log_source']}",
        "detection:",
        "    selection_uri:",
        f"        cs-uri-stem|contains: {_yaml_quote(endpoint)}",
    ]
    if keywords:
        lines.append("    selection_indicators:")
        lines.append("        cs-uri-query|contains:")
        for kw in keywords[:6]:
            lines.append(f"            - {_yaml_quote(kw)}")
        lines.append("    condition: selection_uri and selection_indicators")
    else:
        lines.append("    selection_status:")
        lines.append("        sc-status: 200")
        lines.append("    condition: selection_uri and selection_status")
    lines.extend(
        [
            "falsepositives:",
            "    - 授权安全扫描或正常运维健康检查（请结合来源 IP 与认证上下文调优）",
            f"level: {level}",
            "tags:",
        ]
    )
    for tag in template["attack_tags"]:
        lines.append(f"    - {tag}")
    return "\n".join(lines)


def build_finding_detection_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """为单条漏洞发现生成 ATT&CK 映射、排查建议与 Sigma 规则草稿。"""
    template = _select_rule_template(finding)
    return {
        "attack": {
            "tactic": template["tactic"],
            "technique_id": template["technique_id"],
            "technique_name": template["technique_name"],
            "tags": list(template["attack_tags"]),
        },
        "waf_advice": template["waf_advice"],
        "hunting_signals": list(template["hunting_signals"]),
        "sigma_rule_yaml": _render_sigma_yaml(finding=finding, template=template),
    }


def build_report_detection_engineering(
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """汇总整份报告的 ATT&CK 覆盖与 Sigma 规则草稿清单。"""
    techniques: dict[str, dict[str, Any]] = {}
    rules: list[dict[str, Any]] = []
    for finding in findings:
        guidance = build_finding_detection_guidance(finding)
        attack = guidance["attack"]
        tech_id = attack["technique_id"]
        entry = techniques.setdefault(
            tech_id,
            {
                "technique_id": tech_id,
                "technique_name": attack["technique_name"],
                "tactic": attack["tactic"],
                "finding_ids": [],
            },
        )
        fid = str(finding.get("id") or "")
        if fid and fid not in entry["finding_ids"]:
            entry["finding_ids"].append(fid)
        rules.append(
            {
                "finding_id": fid,
                "title": str(finding.get("title") or ""),
                "endpoint": str(finding.get("endpoint") or "/"),
                "cwe": str(finding.get("cwe") or ""),
                "severity": str(finding.get("severity") or ""),
                **guidance,
            }
        )
    return {
        "attack_coverage": sorted(
            techniques.values(), key=lambda item: item["technique_id"]
        ),
        "rules": rules,
    }
