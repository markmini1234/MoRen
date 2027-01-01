"""PAT（pattern）打标：按标题/摘要/载荷文本给知识条目补齐 CWE。

知识中枢按 `UPPER(cwe) = ?` 精确召回，未打标的条目不参与任何 CWE 定向召回。
规则表按“最具体优先”排序，命中第一条即返回，不做多标签。
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from typing import Any

from .db import execute, fetch_all, now_iso


PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("CWE-502", ("deserializ", "unserial", "反序列化", "pickle.loads", "ysoserial", "readobject")),
    ("CWE-1333", ("redos", "regular expression denial", "正则拒绝服务")),
    ("CWE-1321", ("prototype pollution", "原型链污染", "__proto__")),
    ("CWE-943", ("nosql injection", "nosql 注入")),
    ("CWE-643", ("xpath injection", "xpath 注入")),
    ("CWE-611", ("xxe", "xml external entity", "外部实体注入")),
    ("CWE-444", ("request smuggling", "请求走私")),
    ("CWE-918", ("ssrf", "server-side request forgery", "服务端请求伪造")),
    ("CWE-89", ("sql inject", "sqli", "sql 注入", "union select", "盲注")),
    ("CWE-79", ("xss", "cross-site scripting", "跨站脚本")),
    ("CWE-78", ("command inject", "os command inject", "命令注入", "shell 注入")),
    ("CWE-94", ("code inject", "代码注入", "ssti", "template inject", "模板注入")),
    ("CWE-90", ("ldap inject", "ldap 注入")),
    ("CWE-22", ("path traversal", "directory traversal", "路径穿越", "路径遍历")),
    ("CWE-434", ("unrestricted upload", "arbitrary file upload", "任意文件上传", "文件上传漏洞")),
    ("CWE-601", ("open redirect", "开放重定向")),
    ("CWE-639", ("idor", "insecure direct object", "越权访问", "水平越权", "对象级授权")),
    ("CWE-352", ("csrf", "跨站请求伪造")),
    ("CWE-384", ("session fixation", "会话固定")),
    ("CWE-287", ("authentication bypass", "auth bypass", "认证绕过")),
    ("CWE-862", ("missing authorization", "未授权访问", "缺少授权校验")),
    ("CWE-863", ("incorrect authorization", "授权不当")),
    (
        "CWE-798",
        ("hardcoded credential", "default credential", "硬编码口令", "默认口令", "默认密码"),
    ),
    ("CWE-521", ("weak password", "weak credential", "弱口令", "口令策略", "密码策略")),
    ("CWE-200", ("information disclosure", "sensitive data exposure", "信息泄露", "敏感信息暴露")),
    ("CWE-113", ("http response splitting", "crlf inject", "响应拆分")),
    ("CWE-1021", ("clickjack", "点击劫持")),
    ("CWE-16", ("security misconfiguration", "配置错误", "默认配置")),
)


def infer_cwe(*texts: str) -> str:
    blob = " ".join(str(text or "") for text in texts).lower()
    if not blob.strip():
        return ""
    for cwe, patterns in PATTERNS:
        if any(pattern in blob for pattern in patterns):
            return cwe
    return ""


def backfill_knowledge_cwe(*, dry_run: bool = False) -> dict[str, Any]:
    rows = fetch_all(
        """
        SELECT id, title, summary, payload_json FROM knowledge_items
        WHERE status = 'active' AND TRIM(cwe) = ''
        """
    )
    tagged: Counter[str] = Counter()
    timestamp = now_iso()
    for row in rows:
        cwe = infer_cwe(row["title"], row["summary"], row["payload_json"])
        if not cwe:
            continue
        tagged[cwe] += 1
        if dry_run:
            continue
        execute(
            "UPDATE knowledge_items SET cwe = ?, updated_at = ? WHERE id = ?",
            (cwe, timestamp, row["id"]),
        )
    return {
        "scanned": len(rows),
        "tagged": 0 if dry_run else sum(tagged.values()),
        "would_tag": sum(tagged.values()),
        "by_cwe": dict(sorted(tagged.items(), key=lambda item: -item[1])),
        "dry_run": dry_run,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="按 PAT 规则给知识条目补齐 CWE")
    parser.add_argument("--dry-run", action="store_true", help="只统计不写库")
    args = parser.parse_args()
    result = backfill_knowledge_cwe(dry_run=args.dry_run)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
