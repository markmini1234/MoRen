"""跨语言归一化的发现去重工具，gateway 与 orchestrator 共用。

同一问题（同端点路径 + 同类问题）无论中英文措辞如何，都归一到同一签名，
供 fingerprint 去重使用。
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

_PATH_TOKEN = re.compile(r"/[^\s，,、和]+")
_METHOD_PREFIX = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", re.IGNORECASE)
_TRAILING_NOISE = re.compile(r"[，,、。；;'\"`）)\]】].*$")
_PLACEHOLDER = re.compile(r"^\{.*\}$|^<.+>$|^:.+$")
_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_ID = re.compile(r"^[0-9a-f]{6,}$", re.IGNORECASE)
_VERSION_TAG = re.compile(r"^v\d+$", re.IGNORECASE)
_HEX_SUFFIX = re.compile(r"-[0-9a-f]{4,}$", re.IGNORECASE)
_USER_RESOURCES = {"user", "users"}
_USER_INSTANCE_WORDS = {
    "admin",
    "administrator",
    "root",
    "guest",
    "test",
    "demo",
    "alice",
    "bob",
    "username",
    "userid",
    "user_id",
}

ISSUE_BUCKETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "ssrf",
        (
            "ssrf",
            "服务端请求伪造",
            "server-side request forgery",
            "server side request forgery",
        ),
    ),
    ("xss", ("xss", "跨站", "cross-site scripting", "html injection")),
    ("nosqli", ("nosql",)),
    ("ssti", ("ssti", "模板注入", "template injection", "服务端模板")),
    ("path_traversal", ("path traversal", "路径穿越", "目录穿越", "任意文件")),
    ("sqli", ("sql injection", "sql 注入", "sql注入", "sqli")),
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

_DEDUPE_BUCKET_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("csrf", ("csrf", "跨站请求伪造", "cross-site request forgery", "anti-csrf")),
    ("xss", ("xss", "跨站脚本", "跨站攻击", "cross-site scripting", "html injection")),
    ("nosqli", ("nosql",)),
    ("sqli", (
        "sql injection", "sql 注入", "sql注入", "sqli",
        "数据库语法错误", "database syntax error", "union 注入", "union注入",
        "union select", "union-based", "盲注", "报错注入", "error-based",
        "boolean-based", "布尔盲注", "时间盲注", "time-based",
    )),
    ("xxe", ("xxe", "xml external", "外部实体")),
    ("captcha", ("captcha", "验证码")),
    ("jwt-alg-none", (
        "alg=none", "alg: none", "未签名", "unsigned token", "unsigned jwt",
        "forged jwt", "algorithm confusion", "签名绕过",
    )),
    ("pwd-hash", (
        "口令哈希", "密码哈希", "password hash", "password_hash",
        "hash leak", "token leak",
    )),
    ("coupon", ("coupon", "优惠券", "折扣码")),
    ("nft-web3", ("nft", "web3", "blockchain", "wallet depletion", "honey pot")),
    ("deprecated-api", ("deprecated", "b2b/v2", "废弃接口")),
    ("jwt", ("jwt",)),
    ("forgery", ("伪造", "forged", "impersonation", "冒充")),
    ("weakcred", (
        "弱口令", "默认口令", "默认密码", "弱密码", "weak password policy",
        "口令强度策略", "default admin", "weak admin", "admin credentials",
        "default credentials", "weak/default admin", "weak default",
        "default administrator", "泄露口令直接登录", "口令直接登录",
    )),
    ("massassign", (
        "mass assignment", "mass-assignment", "批量赋值", "质量赋值", "特权字段",
        "role field", "privilege escalation", "提权", "admin=true", "admin privilege",
        "admin registration", "管理员注册", "角色字段可赋值", "角色可赋值", "角色字段被赋值",
    )),
    ("stack", (
        "stack trace", "verbose error", "堆栈", "绝对路径", "absolute path", "werkzeug",
    )),
    ("metrics", (
        "metrics", "prometheus", "访问日志", "日志泄露", "access log", "access-log",
        "audit log", "审计日志", "log disclosure", "监控指标", "指标端点", "logs", "日志",
    )),
    ("dir-listing", (
        "目录列表", "目录浏览", "目录清单", "目录暴露", "directory listing",
    )),
    ("fileread", (
        "ftp", "path traversal", "null-byte", "null byte", "路径穿越", "空字节", "穿越",
        "文件读取", "文件下载", "未授权下载", "机密文件", "机密文档", "confidential document",
        "目录列表", "目录清单", "目录浏览", "directory listing", "file disclosure", "任意文件",
        "acquisitions", "backup", "备份", "读取受限", "文件泄露", "文件暴露",
    )),
    ("headers", ("安全响应头", "security header", "response header", "missing header")),
    ("info", ("版本信息", "版本接口", "版本与", "指纹", "version disclosure", "version exposure", "fingerprint", "banner")),
    ("api-doc", ("接口文档", "openapi", "swagger", "api docs", "api documentation")),
    ("network", ("开放端口", "open port", "open tcp")),
    ("access", (
        "idor", "bola", "bfla", "broken object", "broken function", "broken access",
        "access control", "missing authorization", "missing authentication",
        "authorization", "unauthorized", "unauthenticated", "未授权", "未认证",
        "未鉴权", "越权", "横向", "纵向", "对象级", "功能级", "角色校验",
        "他人", "read other", "other users", "cross-user", "same protected response",
        "受保护响应", "受保护内容", "受保护路径", "可跨用户写入", "忽略路径用户名",
        "枚举", "enumeration", "enumerate", "密保", "安全问题", "security question",
        "security-question", "用户列表", "用户目录", "user list", "user emails",
        "user directory", "discloses all user", "列表未授权访问", "泄露全部用户名",
        "图书目录", "book catalog", "明文", "plaintext", "cleartext", "credential",
        "凭据", "密码泄露", "password leak", "data exposure", "过度数据暴露",
        "敏感数据", "敏感信息", "身份证", "wallet", "助记词",
    )),
)

_LEGACY_BUCKET_ALIASES = {
    "bola": "access",
    "bfla": "access",
    "enum": "access",
    "config": "access",
}

FINGERPRINT_PREFIX = "web"


def _normalize_asset(asset: str) -> str:
    return str(asset or "").strip().rstrip("/").lower()


def _normalize_path(endpoint: str) -> str:
    """把端点归一化到稳定的路径模板，保留资源名与版本段。"""
    text = str(endpoint or "").strip()
    if not text:
        return ""
    # 先剥离全角/半角括号备注（如 "/api/Users（Authorization: alg=none）" 或 "GET /api/Users (Bearer ...)"）
    text = re.sub(r"[（(][^）)]*[）)]", "", text).strip()
    text = _METHOD_PREFIX.sub("", text)
    if "://" in text:
        path = urlsplit(text).path or "/"
    elif text.startswith("/"):
        token = _PATH_TOKEN.search(text)
        path = token.group(0) if token else text
    else:
        head = re.match(r"^[^\s，,、和]+", text)
        path = head.group(0) if head else text
    path = path.split("?", 1)[0].split("#", 1)[0]
    # 剥离空字节绕过后缀（如 /ftp/coupons_2013.md.bak%2500.pdf -> /ftp/coupons_2013.md.bak）
    path = re.sub(r"(?:%2500|%00).*$", "", path, flags=re.IGNORECASE)
    path = _TRAILING_NOISE.sub("", path).strip()
    if not path.startswith("/"):
        # 主机:端口/协议 这类非 HTTP 路径（Nmap 端口发现）保持原样。
        return path.lower()
    segments = path.split("/")
    under_user_resource = any(
        segment.lower() in _USER_RESOURCES for segment in segments[:-1]
    )
    normalized: list[str] = []
    for index, segment in enumerate(segments):
        low = segment.lower()
        if not low:
            normalized.append("")
            continue
        if _PLACEHOLDER.match(low):
            normalized.append("{id}")
        elif _VERSION_TAG.match(low):
            normalized.append(low)
        elif low.isdigit() or _UUID.match(low):
            normalized.append("{id}")
        elif _HEX_ID.match(low) and any(char.isdigit() for char in low):
            normalized.append("{id}")
        elif "." not in low and "-" not in low and any(char.isdigit() for char in low):
            normalized.append("{id}")
        elif _HEX_SUFFIX.search(low):
            normalized.append("{id}")
        elif under_user_resource and index >= 2 and low in _USER_INSTANCE_WORDS:
            normalized.append("{id}")
        else:
            normalized.append(low)
    if len(normalized) > 1 and normalized[-1] == "":
        normalized = normalized[:-1]
    return "/".join(normalized)


_TAKEOVER_CORE_MARKERS = ("接管", "takeover", "password reset", "重置密码", "reset-password")
_TAKEOVER_ACTION_PATTERNS = (
    re.compile(r"(修改|重置|改写|更改|更换|改密).{0,14}(密码|口令)"),
    re.compile(r"(密码|口令).{0,10}(修改|重置|改写)"),
    re.compile(r"password\s+(reset|change)", re.IGNORECASE),
    re.compile(r"account\s+takeover", re.IGNORECASE),
)


def _is_takeover_title(title: str) -> bool:
    core = title_core(title).lower()
    if any(marker in core for marker in _TAKEOVER_CORE_MARKERS):
        return True
    return any(pattern.search(str(title or "")) for pattern in _TAKEOVER_ACTION_PATTERNS)


_GENERIC_DIFFERENTIAL_TITLES = (
    "受控输入导致归一化响应变化",
    "响应差异",
    "differential response",
)
_SQLI_EVIDENCE_MARKERS = (
    "' or ",
    "%27+or",
    "%27 or",
    "or+1%3d1",
    "or 1=1",
    "union+select",
    "union select",
    "sleep(",
    "waitfor delay",
    "'--",
    "%27--",
)


def dedupe_bucket(title: str, evidence_hint: str = "") -> str:
    """面向去重的保守问题分类：命中已知同义词返回统一桶名，否则退回原标题核心词。"""
    text = str(title or "").lower()
    for bucket, markers in _DEDUPE_BUCKET_RULES:
        if bucket == "access" and _is_takeover_title(title):
            return "takeover"
        if any(marker in text for marker in markers):
            return bucket
    if evidence_hint and any(marker in text for marker in _GENERIC_DIFFERENTIAL_TITLES):
        hint = str(evidence_hint).lower()
        if any(marker in hint for marker in _SQLI_EVIDENCE_MARKERS):
            return "sqli"
    legacy = issue_bucket(title)
    return _LEGACY_BUCKET_ALIASES.get(legacy, legacy)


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


_GLOBAL_ASSET_BUCKETS = frozenset({"jwt-alg-none", "headers"})


def finding_signature(
    title: str, endpoint: str, evidence_hint: str = ""
) -> tuple[str, str]:
    bucket = dedupe_bucket(title, evidence_hint)
    if bucket in _GLOBAL_ASSET_BUCKETS:
        return "*", bucket
    path = _normalize_path(endpoint)
    return path, bucket


def canonical_finding_fingerprint(
    asset: str, title: str, endpoint: str, evidence_hint: str = ""
) -> str:
    """跨来源统一的 Web 发现指纹：资产 + 归一化路径 + 去重问题桶。"""
    path, bucket = finding_signature(title, endpoint, evidence_hint)
    material = f"{FINGERPRINT_PREFIX}|{_normalize_asset(asset)}|{path}|{bucket}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
