"""双语漏洞命名规范化器（中文/英文自适应）。

规范约定：
- 中文模式（zh）：`{标准中文漏洞类型} — {触发点/成因简述}`
- 英文模式（en）：`{Standard Vulnerability Type} — {Cause/Vector}`
- 标题中不重复拼接端点路径/域名（端点在「位置」列单独展示）。
- 原始标题保留于 raw_title 供审计追溯。
"""

from __future__ import annotations

import os
import re
from typing import Any


_VULN_RULES: tuple[dict[str, Any], ...] = (
    {
        "cwes": {"CWE-347", "CWE-287"},
        "keywords": ("jwt", "alg=none", "forged token", "token forgery", "signature bypass"),
        "zh": "JWT 认证绕过",
        "en": "JWT Authentication Bypass",
    },
    {
        "cwes": {"CWE-434"},
        "keywords": ("arbitrary file write", "file upload", "unrestricted upload", "webshell"),
        "zh": "任意文件写入",
        "en": "Arbitrary File Write",
    },
    {
        "cwes": {"CWE-22", "CWE-23"},
        "keywords": ("path traversal", "directory traversal", "local file read", "lfi", "路径穿越"),
        "zh": "路径穿越",
        "en": "Path Traversal",
    },
    {
        "cwes": {"CWE-89"},
        "keywords": ("sql injection", "sqli", "sql 注入", "sql 查询"),
        "zh": "SQL 注入",
        "en": "SQL Injection",
    },
    {
        "cwes": {"CWE-943"},
        "keywords": ("nosql",),
        "zh": "NoSQL 注入",
        "en": "NoSQL Injection",
    },
    {
        "cwes": {"CWE-79"},
        "keywords": ("dom xss", "dom-xss", "cross-site scripting", "xss", "跨站脚本"),
        "zh": "跨站脚本（XSS）",
        "en": "Cross-Site Scripting (XSS)",
    },
    {
        "cwes": {"CWE-918"},
        "keywords": ("ssrf", "server-side request forgery", "服务端请求伪造"),
        "zh": "服务端请求伪造（SSRF）",
        "en": "Server-Side Request Forgery (SSRF)",
    },
    {
        "cwes": {"CWE-1336"},
        "keywords": ("ssti", "template injection", "模板注入"),
        "zh": "服务端模板注入（SSTI）",
        "en": "Server-Side Template Injection (SSTI)",
    },
    {
        "cwes": {"CWE-78", "CWE-77"},
        "keywords": ("command injection", "os command", "命令注入", "shell 命令"),
        "zh": "命令注入",
        "en": "Command Injection",
    },
    {
        "cwes": {"CWE-94", "CWE-95"},
        "keywords": ("code execution", "rce", "eval", "代码执行"),
        "zh": "远程代码执行（RCE）",
        "en": "Remote Code Execution (RCE)",
    },
    {
        "cwes": {"CWE-915"},
        "keywords": ("mass assignment", "privilege escalation via registration", "admin registration", "批量赋值"),
        "zh": "批量赋值越权",
        "en": "Mass Assignment Privilege Escalation",
    },
    {
        "cwes": {"CWE-639"},
        "keywords": ("idor", "bola", "object level", "对象越权", "水平越权"),
        "zh": "对象级越权（IDOR）",
        "en": "Insecure Direct Object Reference (IDOR)",
    },
    {
        "cwes": {"CWE-862", "CWE-863", "CWE-284"},
        "keywords": ("bfla", "broken access", "missing authorization", "越权", "缺少授权"),
        "zh": "功能级越权",
        "en": "Broken Function Level Authorization",
    },
    {
        "cwes": {"CWE-538", "CWE-798"},
        "keywords": ("password hash", "credential", "api key", ".env", "hardcoded secret", "敏感环境", "密钥"),
        "zh": "敏感凭据泄露",
        "en": "Sensitive Credential Exposure",
    },
    {
        "cwes": {"CWE-306"},
        "keywords": ("unauthenticated", "missing authentication", "未授权"),
        "zh": "未授权访问",
        "en": "Unauthenticated Access",
    },
    {
        "cwes": {"CWE-530"},
        "keywords": ("backup", ".bak", "archive", "备份"),
        "zh": "备份文件泄露",
        "en": "Backup File Exposure",
    },
    {
        "cwes": {"CWE-200"},
        "keywords": ("debug", "information disclosure", "leak", "openapi", "swagger", "stack trace", "调试", "泄露", "信息"),
        "zh": "敏感信息泄露",
        "en": "Sensitive Information Disclosure",
    },
    {
        "cwes": {"CWE-611"},
        "keywords": ("xxe", "xml external entity"),
        "zh": "XML 外部实体注入（XXE）",
        "en": "XML External Entity Injection (XXE)",
    },
    {
        "cwes": {"CWE-502"},
        "keywords": ("deserialization", "反序列化"),
        "zh": "不安全反序列化",
        "en": "Insecure Deserialization",
    },
    {
        "cwes": {"CWE-601"},
        "keywords": ("open redirect", "开放重定向"),
        "zh": "开放重定向",
        "en": "Open Redirect",
    },
    {
        "cwes": {"CWE-1021"},
        "keywords": ("clickjacking", "x-frame-options", "frame-ancestors", "点击劫持"),
        "zh": "防点击劫持缺失",
        "en": "Missing Clickjacking Protection",
    },
    {
        "cwes": {"CWE-614", "CWE-693", "CWE-16"},
        "keywords": ("security header", "cookie", "cors", "misconfiguration", "响应头", "安全配置"),
        "zh": "安全配置缺陷",
        "en": "Security Misconfiguration",
    },
)

_EN_TO_ZH_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bforged\s+jwt\s+with\s+alg=none\s+accepted\b", re.I), "接受 alg=none 伪造令牌"),
    (re.compile(r"\balg=none\b", re.I), "接受 alg=none 签名绕过"),
    (re.compile(r"\bpath\s+traversal\s+in\s+(\w+)\b", re.I), r"\1 参数存在路径穿越"),
    (re.compile(r"\bpassword\s+hash(?:es)?\s+leak(?:ed)?\b", re.I), "暴露用户密码哈希"),
    (re.compile(r"\bunauthenticated\s+access\b", re.I), "无需认证即可访问"),
    (re.compile(r"\bunauthenticated\b", re.I), "未授权访问"),
    (re.compile(r"\badmin\s+registration\b", re.I), "注册接口可伪造管理员角色"),
    (re.compile(r"\bpassword\s+reset\b", re.I), "密码重置流程可被绕过"),
    (re.compile(r"\baccount\s+takeover\b", re.I), "可导致账号接管"),
    (re.compile(r"\bsql\s+syntax\s+error\b", re.I), "触发数据库语法报错"),
    (re.compile(r"\bboolean[- ]based\b", re.I), "布尔差分响应异常"),
    (re.compile(r"\btime[- ]based\b", re.I), "时间盲注延迟异常"),
    (re.compile(r"\breflected\s+xss\b", re.I), "参数内容未转义反射"),
    (re.compile(r"\bdom\s+xss\b", re.I), "前端 DOM 未转义执行"),
    (re.compile(r"\bdirectory\s+listing\b", re.I), "开启目录索引暴露文件列表"),
    (re.compile(r"\bhardcoded\s+(?:secret|credential|api\s*key)\b", re.I), "前端或源码硬编码密钥"),
)

_URL_OR_PATH_RE = re.compile(
    r"(?:\b(?:via|in|on|at|to|from)\s+)?(?:https?://[^\s,;)）]+|(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]{2,}))",
    re.IGNORECASE,
)


def default_system_language() -> str:
    raw = os.environ.get("AIPENTEST_LANGUAGE", "zh").strip().lower()
    return "en" if raw.startswith("en") else "zh"


def _has_cjk(text: str) -> bool:
    return bool(re.search(r"[\u4e00-\u9fff]", text))


def _strip_endpoint_from_title(title: str, endpoint: str) -> str:
    cleaned = title.strip()
    ep = (endpoint or "").strip().split("?", 1)[0]
    if ep and len(ep) > 1:
        cleaned = re.sub(
            rf"(?:\b(?:via|in|on|at|to|from)\s+)?{re.escape(ep)}",
            "",
            cleaned,
            flags=re.IGNORECASE,
        )
    # 清理残留的路径片段与孤立介词
    cleaned = _URL_OR_PATH_RE.sub("", cleaned)
    cleaned = re.sub(r"\b(?:via|in|on|at|to|from)\s*$", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\(\s*\)", "", cleaned)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip(" -—:：,，;；")
    return cleaned


def _detect_type(title: str, cwe: str, category: str) -> tuple[str, str]:
    cwe_upper = (cwe or "").strip().upper()
    haystack = f"{title} {category}".lower()
    # 先按标题/分类里的强关键词匹配（比宽泛 CWE 更精确，如 alg=none 优先于一般 287）
    for rule in _VULN_RULES:
        if any(kw in haystack for kw in rule["keywords"]):
            return rule["zh"], rule["en"]
    for rule in _VULN_RULES:
        if cwe_upper and cwe_upper in rule["cwes"]:
            return rule["zh"], rule["en"]
    return "安全风险", "Security Finding"


def _translate_cause_zh(cause: str, type_zh: str) -> str:
    text = cause.strip()
    if not text:
        return ""
    if _has_cjk(text):
        # 如果已包含标准类型前缀或「同义类别 — 具体成因」双段结构，去掉重复前缀
        for sep in ("—", " - ", "：", ":"):
            if sep in text:
                head, tail = text.split(sep, 1)
                head_clean = head.strip()
                tail_clean = tail.strip()
                if head_clean == type_zh:
                    return tail_clean[:36]
                # 当原始标题已经自带短类别前缀（2~12字）且后面有清晰成因时，直接保留具体成因，避免双破折号重复
                if 2 <= len(head_clean) <= 12 and len(tail_clean) >= 4:
                    return tail_clean[:36]
        if text == type_zh:
            return ""
        return text[:36]
    # 英文成因按短语表转为简洁中文
    translated = text
    for pattern, repl in _EN_TO_ZH_PHRASES:
        translated = pattern.sub(repl, translated)
    # 剥离多余的英文类型词与括号
    translated = re.sub(
        r"\b(?:arbitrary file write|sql injection|xss|ssrf|ssti|idor|bola|bfla|mass assignment|via|restful-continue)\b",
        "",
        translated,
        flags=re.IGNORECASE,
    )
    translated = re.sub(r"[()]", " ", translated)
    translated = re.sub(r"\s{2,}", " ", translated).strip(" -—:：,，")
    if translated and _has_cjk(translated):
        return translated[:36]
    return translated[:36]


def _format_cause_en(cause: str, type_en: str) -> str:
    text = cause.strip()
    if not text or _has_cjk(text):
        return ""
    if text.lower() == type_en.lower():
        return ""
    # 去掉与标准英文类型完全重复的前缀
    stripped = re.sub(
        rf"^{re.escape(type_en)}\s*(?:—|-|:|via|in)?\s*",
        "",
        text,
        flags=re.IGNORECASE,
    ).strip(" -—:")
    return stripped[:64]


def normalize_finding_titles(
    title: str,
    *,
    cwe: str = "",
    category: str = "",
    endpoint: str = "",
) -> dict[str, str]:
    """生成符合双语规范的中文/英文标题与标准类型。"""
    raw = str(title or "").strip()
    type_zh, type_en = _detect_type(raw, cwe, category)
    stripped = _strip_endpoint_from_title(raw, endpoint)

    cause_zh = _translate_cause_zh(stripped, type_zh)
    if cause_zh and cause_zh != type_zh and not cause_zh.startswith(type_zh):
        title_zh = f"{type_zh} — {cause_zh}"
    elif _has_cjk(stripped) and len(stripped) <= 36:
        title_zh = stripped
    else:
        title_zh = type_zh

    cause_en = _format_cause_en(stripped, type_en)
    title_en = f"{type_en} — {cause_en}" if cause_en else type_en

    lang = default_system_language()
    return {
        "title": title_en if lang == "en" else title_zh,
        "title_zh": title_zh,
        "title_en": title_en,
        "type_zh": type_zh,
        "type_en": type_en,
        "raw_title": raw,
    }
