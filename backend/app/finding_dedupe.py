"""跨语言归一化的发现去重工具，gateway 与 orchestrator 共用。

同一问题（同端点路径 + 同类问题）无论中英文措辞如何，都归一到同一签名，
供 fingerprint 去重使用。
"""

from __future__ import annotations

import re

_PATH_TOKEN = re.compile(r"/[^\s，,、和]+")

ISSUE_BUCKETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("xss", ("xss", "跨站", "cross-site scripting", "html injection")),
    ("sqli", ("sql injection", "sql 注入", "sql注入", "sqli")),
    ("nosqli", ("nosql",)),
    ("xxe", ("xxe", "xml external", "外部实体")),
    ("takeover", ("接管", "takeover", "password reset", "重置密码", "reset-password", "账号接管")),
    ("massassign", ("mass assignment", "批量赋值", "质量赋值", "特权字段", "role field", "privilege escalation", "提权")),
    ("bfla", ("bfla", "功能级", "list all users", "枚举全部用户", "broken function",
              "product tampering", "modify products", "篡改商品", "篡改他人", "create products", "建商品")),
    ("bola", ("bola", "idor", "对象级", "横向", "read other", "other users", "他人", "越权读取", "越权调用")),
    ("weakcred", ("弱口令", "默认口令", "default admin", "weak admin", "admin credentials", "default credentials")),
    ("fileread", ("ftp", "path traversal", "null-byte", "null byte", "路径穿越", "空字节", "穿越",
                  "文件读取", "目录列表", "directory listing", "file disclosure", "任意文件",
                  "acquisitions", "backup", "备份", "读取受限")),
    ("config", ("application-config", "application configuration", "应用配置",
                "配置泄露", "config disclosure", "clientid")),
    ("jwt", ("jwt", "载荷", "口令哈希", "hash leak", "token leak", "password hash", "alg=none", "未签名")),
    ("stack", ("stack trace", "verbose error", "堆栈", "绝对路径", "absolute path")),
    ("enum", ("enumeration", "枚举", "security-question", "密保")),
    ("metrics", ("metrics", "access log", "日志泄露", "log disclosure", "audit log", "审计日志")),
    ("captcha", ("captcha", "验证码", "明文返回答案")),
    ("b2b", ("b2b", "legacy", "废弃", "遗留", "xml 接口")),
    ("feedback", ("feedback", "反馈")),
    ("bizlogic", ("negative", "负数", "quantity", "数量", "order", "订单", "payment", "deluxe",
                  "升级", "price", "价格", "改价", "篡改", "coupon", "优惠", "业务逻辑", "payback")),
)


def title_bigrams(text: str) -> set[str]:
    compact = re.sub(r"\s+", "", str(text or "").lower())
    compact = re.sub(r"[，。、；;,:：\.\|/（）()【】\[\]]", "", compact)
    if len(compact) < 2:
        return {compact} if compact else set()
    return {compact[index : index + 2] for index in range(len(compact) - 1)}


def title_core(text: str) -> str:
    return re.split(r"[（(：:，,]", str(text or ""), 1)[0].strip()


def titles_similar(left: str, right: str, threshold: float = 0.55) -> bool:
    left_core = re.sub(r"\s+", "", title_core(left).lower())
    right_core = re.sub(r"\s+", "", title_core(right).lower())
    if left_core and left_core == right_core:
        return True
    a = title_bigrams(left)
    b = title_bigrams(right)
    if not a or not b:
        return str(left).strip() == str(right).strip()
    return len(a & b) / len(a | b) >= threshold


def issue_bucket(title: str) -> str:
    text = str(title or "").lower()
    for bucket, markers in ISSUE_BUCKETS:
        if any(marker in text for marker in markers):
            return bucket
    return title_core(title)


def finding_signature(title: str, endpoint: str) -> tuple[str, str]:
    token = _PATH_TOKEN.search(str(endpoint or ""))
    path = (token.group(0) if token else str(endpoint or "")).strip().lower()
    path = re.sub(r"[，,、。].*$", "", path)
    path = re.sub(r"\d+", "{n}", path)
    return path, issue_bucket(title)
