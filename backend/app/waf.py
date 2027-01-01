"""WAF 指纹识别与有界请求变异。

只根据真实响应做分类；变异请求仍交给现有受控探针执行器发送，
以复用 scope 校验、工具门禁和流量证据链。
"""

from __future__ import annotations

import html
import json
import re
from copy import deepcopy
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlencode

from .agent.request_spec import PlannedProbe
from .scope import validate_safe_path


WAF_BLOCK_STATUSES = frozenset({403, 406, 429, 503})
RATE_LIMIT_STATUSES = frozenset({429, 503})
PROTOCOL_REJECT_STATUSES = frozenset({400, 404, 405, 415})
MAX_BODY_SCAN = 65536
DEFAULT_VARIANTS = 8
MAX_VARIANTS = 10
MAX_QUERY_VALUE_LENGTH = 2000
MAX_QUERY_ENCODED_LENGTH = 8192
MAX_BODY_BYTES = 16 * 1024

VENDOR_LABELS = {
    "cloudflare": "Cloudflare",
    "aws_waf": "AWS WAF",
    "akamai": "Akamai",
    "imperva": "Imperva/Incapsula",
    "sucuri": "Sucuri",
    "f5": "F5 BIG-IP",
    "modsecurity": "ModSecurity/CRS",
    "safeline": "SafeLine 雷池",
    "aliyun_waf": "阿里云 WAF",
    "tencent_waf": "腾讯云 WAF",
    "huawei_waf": "华为云 WAF",
    "nsfocus": "绿盟 NSFOCUS",
    "waf_360": "360 网站卫士",
    "generic_waf": "通用 WAF",
    "unknown": "未知/疑似防护",
    "none": "未识别",
}

CRAWLER_UA = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; "
    "+http://www.google.com/bot.html)"
)
SPOOFED_CLIENT_IP = "127.0.0.1"

VENDOR_PREFERRED_NAMES: dict[str, tuple[str, ...]] = {
    "modsecurity": ("sql_comment", "sql_inline_comment", "sql_whitespace"),
    "safeline": ("sql_inline_comment", "xff_spoof"),
    "f5": ("xff_spoof",),
    "aliyun_waf": ("sql_inline_comment", "double_url_encode"),
    "cloudflare": ("double_url_encode", "html_entity", "param_pollution"),
    "aws_waf": ("double_url_encode", "param_pollution"),
    "imperva": ("double_url_encode", "html_entity"),
    "unknown": ("xff_spoof", "double_url_encode"),
    "generic_waf": ("xff_spoof", "double_url_encode"),
}

PAYLOAD_PREFERRED_NAMES: dict[str, tuple[str, ...]] = {
    "sql": ("sql_comment", "sql_inline_comment", "sql_whitespace"),
    "cmd": ("cmd_ifs",),
    "xss": ("html_entity",),
}

# 基础顺序：越小越先试。厂商/载荷偏好只做有限度的前置，
# 不允许把 Header、路径类变异挤到载荷编码之前。
VARIANT_RANK = {
    "double_url_encode": 0,
    "case_swap": 1,
    "sql_comment": 2,
    "cmd_ifs": 2,
    "sql_inline_comment": 3,
    "sql_whitespace": 4,
    "html_entity": 5,
    "whitespace_swap": 6,
    "semicolon_traversal": 7,
    "null_byte_traversal": 8,
    "xff_spoof": 9,
    "content_type_form": 10,
    "content_type_json": 10,
    "param_pollution": 11,
    "ua_crawler": 12,
    "forwarded_chain": 13,
    "path_case_swap": 14,
    "path_normalization": 15,
    "path_trailing_slash": 16,
}

RISK_TO_PAYLOAD_CLASS = {
    "sql_injection": "sql",
    "command_injection": "cmd",
    "template_injection": "ssti",
    "xss": "xss",
}

BLOCK_PAGE_MARKERS = (
    "access denied",
    "request blocked",
    "attention required",
    "just a moment",
    "forbidden",
    "blocked",
)

CAPTCHA_MARKERS = (
    "g-recaptcha",
    "hcaptcha",
    "cf-turnstile",
    "turnstile",
    "captcha challenge",
    "verify you are human",
    "请输入验证码",
    "人机验证",
)

def waf_label(vendor: str) -> str:
    return VENDOR_LABELS.get(vendor, vendor or "未识别")


@dataclass(frozen=True, slots=True)
class WafDetection:
    vendor: str
    confidence: float
    present: bool
    blocked: bool
    block_type: str
    status: int
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "label": waf_label(self.vendor),
            "confidence": round(self.confidence, 2),
            "present": self.present,
            "blocked": self.blocked,
            "block_type": self.block_type,
            "status": self.status,
            "evidence": list(self.evidence),
        }


def _headers_lower(headers: Mapping[str, Any]) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in headers.items()}


def _cookie_names(headers: Mapping[str, str]) -> set[str]:
    names: set[str] = set()
    for name, value in headers.items():
        if name not in {"cookie", "set-cookie"}:
            continue
        for part in re.split(r"[;,]", str(value)):
            if "=" not in part:
                continue
            cookie_name = part.split("=", 1)[0].strip().lower()
            if cookie_name:
                names.add(cookie_name)
    return names


def detect_waf(
    status: int,
    headers: Mapping[str, Any],
    body: Any,
) -> WafDetection:
    normalized = _headers_lower(headers)
    if isinstance(body, bytes):
        text = body[:MAX_BODY_SCAN].decode("utf-8", errors="replace")
    else:
        text = str(body or "")[:MAX_BODY_SCAN]
    lowered = text.lower()
    server = normalized.get("server", "").lower()
    cookies = _cookie_names(normalized)
    candidates: dict[str, tuple[float, list[str]]] = {}

    def add(vendor: str, weight: float, signal: str) -> None:
        score, signals = candidates.get(vendor, (0.0, []))
        candidates[vendor] = (
            min(0.98, max(score, weight) + 0.06),
            [*signals, signal],
        )

    if "cf-ray" in normalized:
        add("cloudflare", 0.55, "header:cf-ray")
    if "cloudflare" in server:
        add("cloudflare", 0.45, "header:server=cloudflare")
    mitigated = normalized.get("cf-mitigated", "").lower()
    if mitigated:
        add("cloudflare", 0.95, f"header:cf-mitigated={mitigated[:40]}")
    for marker in (
        "attention required! | cloudflare",
        "just a moment...",
        "cf-chl",
        "cf_chl_opt",
    ):
        if marker in lowered:
            add("cloudflare", 0.85, f"body:{marker[:40]}")
    if "challenges.cloudflare.com" in lowered:
        add("cloudflare", 0.6, "body:challenges.cloudflare.com")
    for cookie_name in ("__cf_bm", "cf_clearance", "__cfduid"):
        if cookie_name in cookies:
            add("cloudflare", 0.6, f"cookie:{cookie_name}")

    err_type = normalized.get("x-amzn-errortype", "").lower()
    if "waf" in err_type:
        add("aws_waf", 0.9, f"header:x-amzn-errortype={err_type[:40]}")
    waf_action = normalized.get("x-amzn-waf-action", "").lower()
    if waf_action:
        add("aws_waf", 0.9, f"header:x-amzn-waf-action={waf_action[:40]}")
    if "aws-waf-token" in cookies:
        add("aws_waf", 0.75, "cookie:aws-waf-token")
    if "request blocked" in lowered and (
        "aws" in lowered or "waf" in lowered
    ):
        add("aws_waf", 0.75, "body:request blocked/aws")

    if "akamaighost" in server:
        add("akamai", 0.85, "header:server=AkamaiGHost")
    if "akamai-grn" in normalized:
        add("akamai", 0.85, "header:akamai-grn")
    if "x-akamai-transformed" in normalized:
        add("akamai", 0.65, "header:x-akamai-transformed")
    for cookie_name in ("_abck", "bm_sz", "ak_bmsc", "aka_alx_accesstoken"):
        if cookie_name in cookies:
            add("akamai", 0.55, f"cookie:{cookie_name}")
    if "reference #" in lowered and "access denied" in lowered:
        add("akamai", 0.75, "body:access denied/reference #")

    if "x-iinfo" in normalized:
        add("imperva", 0.85, "header:x-iinfo")
    if "imperva" in normalized.get("x-cdn", "").lower():
        add("imperva", 0.85, "header:x-cdn=imperva")
    if any(
        name.startswith(("visid_incap_", "incap_ses_", "nlbi_"))
        for name in cookies
    ):
        add("imperva", 0.7, "cookie:incapsula")
    if (
        "incapsula incident id" in lowered
        or "request unsuccessful. incapsula" in lowered
    ):
        add("imperva", 0.95, "body:incapsula")

    if "x-sucuri-id" in normalized or "x-sucuri-block" in normalized:
        add("sucuri", 0.9, "header:x-sucuri")
    if "sucuri" in server:
        add("sucuri", 0.65, "header:server=Sucuri")
    if "sucuri website firewall" in lowered:
        add("sucuri", 0.95, "body:sucuri website firewall")

    if "x-wa-info" in normalized:
        add("f5", 0.85, "header:x-wa-info")
    if any(name.startswith("bigipserver") for name in cookies):
        add("f5", 0.55, "cookie:BIGipServer")
    if "the requested url was rejected" in lowered and "support id" in lowered:
        add("f5", 0.85, "body:requested url was rejected/support id")

    if (
        "modsecurity" in lowered
        or "mod_security" in lowered
        or "modsecurity" in server
        or "mod_security" in server
    ):
        add("modsecurity", 0.9, "body:modsecurity")
    elif "rule id" in lowered and "access denied" in lowered:
        add("modsecurity", 0.6, "body:rule id/access denied")
    elif "not acceptable" in lowered and "mod_security" in str(normalized):
        add("modsecurity", 0.7, "body:not acceptable/mod_security")

    if (
        any(name.startswith("x-safeline") for name in normalized)
        or "safeline" in lowered
        or "雷池" in text
    ):
        add("safeline", 0.85, "safeline")

    # 国产 WAF 的拦截页以品牌文案为主，限定在拦截状态码上识别，
    # 避免把正常页面页脚的云厂商名字当成防护指纹。
    if status in WAF_BLOCK_STATUSES:
        if "腾讯云" in text or "tencent cloud waf" in lowered:
            add("tencent_waf", 0.7, "body:腾讯云")
        if "华为云" in text or "huawei cloud waf" in lowered:
            add("huawei_waf", 0.7, "body:华为云")
        if "nsfocus" in lowered or "绿盟" in text:
            add("nsfocus", 0.75, "body:nsfocus")
        if "网站卫士" in text or "360waf" in lowered:
            add("waf_360", 0.7, "body:360")

    for header_name in ("x-waf-status", "x-waf-request-id", "x-waf-uuid"):
        if header_name in normalized:
            add("aliyun_waf", 0.65, f"header:{header_name}")
    if any(
        marker in lowered
        for marker in (
            "aliyun_waf",
            "aliyun waf",
            "waf.aliyun.com",
            "errors.aliyun.com",
        )
    ):
        add("aliyun_waf", 0.85, "body:aliyun waf")
    if (
        any(name.startswith("x-waf-") for name in normalized)
        and "aliyun_waf" not in candidates
    ):
        add("generic_waf", 0.55, "header:x-waf-*")

    challenge = (
        mitigated == "challenge"
        or (bool(waf_action) and "challenge" in waf_action)
        or any(
            marker in lowered
            for marker in (
                "just a moment...",
                "attention required! | cloudflare",
                "cf-chl",
                "challenge-platform",
                "verify you are human",
            )
        )
    )
    captcha = any(marker in lowered for marker in CAPTCHA_MARKERS) and (
        status in WAF_BLOCK_STATUSES or challenge
    )
    blocked = challenge or captcha or status in WAF_BLOCK_STATUSES
    if candidates:
        vendor, (confidence, evidence) = max(
            candidates.items(),
            key=lambda item: item[1][0],
        )
        present = True
    elif blocked:
        vendor = "unknown"
        confidence = 0.25
        evidence = [f"status:{status}"]
        present = False
    else:
        return WafDetection(
            vendor="none",
            confidence=0.0,
            present=False,
            blocked=False,
            block_type="none",
            status=status,
        )
    if not blocked:
        block_type = "none"
    elif captcha:
        block_type = "captcha"
    elif challenge:
        block_type = "challenge"
    elif status == 429:
        block_type = "rate_limit"
    else:
        block_type = "block"
    return WafDetection(
        vendor=vendor,
        confidence=round(confidence, 2),
        present=present,
        blocked=blocked,
        block_type=block_type,
        status=status,
        evidence=tuple(dict.fromkeys(evidence)),
    )


def _normalized_body(body: Any) -> str:
    if isinstance(body, bytes):
        text = body.decode("utf-8", errors="replace")
    else:
        text = str(body or "")
    return re.sub(r"\s+", " ", text).strip().lower()[:MAX_BODY_SCAN]


def _same_block_page(base_text: str, text: str) -> bool:
    if not base_text or not text:
        return False
    if base_text == text:
        return True
    ratio = len(text) / max(1, len(base_text))
    if not 0.8 <= ratio <= 1.2:
        return False
    return any(
        marker in base_text and marker in text
        for marker in BLOCK_PAGE_MARKERS
    )


def evaluate_waf_attempt(
    *,
    base_body: Any,
    status: int,
    headers: Mapping[str, Any],
    body: Any,
) -> tuple[WafDetection, dict[str, Any]]:
    """区分 WAF 拦截、协议/格式拒绝、拦截页复现与真正到达应用层。"""

    detection = detect_waf(status, headers, body)
    reached_origin = status > 0 and not detection.blocked
    protocol_rejected = status in PROTOCOL_REJECT_STATUSES
    block_page_match = _same_block_page(
        _normalized_body(base_body),
        _normalized_body(body),
    )
    bypassed = (
        reached_origin
        and not protocol_rejected
        and not block_page_match
    )
    if status <= 0:
        outcome = "request_failed"
    elif detection.blocked:
        outcome = "waf_blocked"
    elif protocol_rejected:
        outcome = "protocol_rejected"
    elif block_page_match:
        outcome = "block_page_match"
    else:
        outcome = "reached_application"
    return detection, {
        "reached_origin": reached_origin,
        "reached_application": bypassed,
        "protocol_rejected": protocol_rejected,
        "block_page_match": block_page_match,
        "bypassed": bypassed,
        "outcome": outcome,
    }


@dataclass(frozen=True, slots=True)
class ProbeVariant:
    name: str
    description: str
    probe: PlannedProbe
    variant_id: str = ""
    original_payload: dict[str, Any] = field(default_factory=dict)


def _map_strings(value: Any, transform: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return transform(value)
    if isinstance(value, dict):
        return {
            key: _map_strings(item, transform)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_map_strings(item, transform) for item in value]
    return value


def _query_fits(query: Mapping[str, Any]) -> bool:
    normalized: dict[str, str] = {}
    for key, value in query.items():
        text = str(value).strip()
        if len(text) > MAX_QUERY_VALUE_LENGTH:
            return False
        normalized[str(key)] = text
    return len(urlencode(normalized)) <= MAX_QUERY_ENCODED_LENGTH


def _body_fits(body: Any, content_type: str | None) -> bool:
    if body is None:
        return True
    if isinstance(body, str):
        raw = body.encode("utf-8")
    elif content_type == "application/x-www-form-urlencoded":
        raw = urlencode(body, doseq=True).encode("utf-8")
    else:
        raw = json.dumps(
            body,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    serialized = json.dumps(body, ensure_ascii=False).encode("utf-8")
    return len(raw) <= MAX_BODY_BYTES and len(serialized) <= MAX_BODY_BYTES


def _payload_class(probe: PlannedProbe) -> str:
    signals = probe.risk_signals
    for risk, payload_class in RISK_TO_PAYLOAD_CLASS.items():
        if risk in signals:
            return payload_class
    return "generic"


def _scope_safe_path(path: str) -> bool:
    try:
        validate_safe_path(path)
    except ValueError:
        return False
    return True


def _path_case_variant(path: str) -> str:
    segments = str(path or "").split("/")
    for index in range(len(segments) - 1, 0, -1):
        segment = segments[index]
        swapped = segment.swapcase()
        if swapped != segment:
            segments[index] = swapped
            return "/".join(segments)
    return path


def _path_trailing_slash_variant(path: str) -> str:
    text = str(path or "")
    if not text or text.endswith("/"):
        return text
    return f"{text}/"


def build_probe_variants(
    probe: PlannedProbe,
    *,
    max_variants: int = DEFAULT_VARIANTS,
    vendor: str = "",
    payload_class: str = "",
) -> list[ProbeVariant]:
    """按 WAF 厂商与载荷类型排序候选变异，取前 N 个执行。

    `//`、`../` 一类路径变形由 validate_safe_path 硬性拒绝，
    这里同样不生成，避免变异请求跳出授权范围。
    """

    limit = max(1, min(int(max_variants), MAX_VARIANTS))
    resolved_class = payload_class or _payload_class(probe)
    vendor_names = set(VENDOR_PREFERRED_NAMES.get(vendor, ()))
    class_names = set(PAYLOAD_PREFERRED_NAMES.get(resolved_class, ()))
    scored: list[tuple[int, ProbeVariant]] = []
    original_payload = {
        "method": probe.method,
        "path": probe.path,
        "query": dict(probe.query),
        "body": deepcopy(probe.body),
        "content_type": probe.content_type,
    }

    def add(
        name: str,
        description: str,
        query: dict[str, Any],
        body: Any,
        content_type: str | None,
        path: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        target_path = path if path is not None else probe.path
        target_headers = (
            dict(headers) if headers is not None else dict(probe.headers)
        )
        if (
            target_path == probe.path
            and
            query == probe.query
            and body == probe.body
            and content_type == probe.content_type
            and target_headers == probe.headers
        ):
            return
        if not _query_fits(query) or not _body_fits(body, content_type):
            return
        score = VARIANT_RANK.get(name, 50)
        if name in vendor_names:
            score -= 2
        if name in class_names:
            score -= 2
        scored.append(
            (
                score,
                ProbeVariant(
                    name=name,
                    description=description,
                    probe=PlannedProbe(
                        method=probe.method,
                        path=target_path,
                        query=query,
                        headers=target_headers,
                        body=body,
                        content_type=content_type,
                        auth_profile_id=probe.auth_profile_id,
                        purpose=f"WAF 变异[{name}]：{probe.purpose}"[:240],
                        hypothesis_id=probe.hypothesis_id,
                        semantic=probe.semantic,
                    ),
                    original_payload=deepcopy(original_payload),
                ),
            )
        )

    transforms: tuple[
        tuple[str, str, Callable[[str], str], str],
        ...,
    ] = (
        (
            "double_url_encode",
            "URL 双编码，覆盖仅单次解码的规则匹配",
            lambda value: quote(value, safe=""),
            "",
        ),
        (
            "case_swap",
            "大小写变换，绕过大小写敏感的关键字规则",
            str.swapcase,
            "",
        ),
        (
            "sql_comment",
            "空白替换为 SQL 注释，绕过空格归一化规则",
            lambda value: re.sub(r"\s+", "/**/", value),
            "sql",
        ),
        (
            "sql_inline_comment",
            "关键字包裹 MySQL 版本化内联注释，测试 WAF 注释剥离差异",
            lambda value: re.sub(
                r"(?i)\b(union|select|and|or|where|order|by|from)\b",
                r"/*!50000\1*/",
                value,
            ),
            "sql",
        ),
        (
            "sql_whitespace",
            "空格替换为垂直制表符，测试 WAF 空白字符集判定",
            lambda value: value.replace(" ", "\x0b"),
            "sql",
        ),
        (
            "cmd_ifs",
            "空格替换为 ${IFS}，测试命令注入关键字与空格规则",
            lambda value: value.replace(" ", "${IFS}"),
            "cmd",
        ),
        (
            "html_entity",
            "HTML 实体编码，绕过标签与引号关键字匹配",
            html.escape,
            "",
        ),
        (
            "whitespace_swap",
            "空白替换为制表符，测试 WAF 与后端空白归一化差异",
            lambda value: value.replace(" ", "\t"),
            "",
        ),
        (
            "semicolon_traversal",
            "目录回溯 ../ 替换为 ..;/，测试 WAF 与后端分号路径参数归一化差异",
            lambda value: value.replace("../", "..;/"),
            "",
        ),
        (
            "null_byte_traversal",
            "目录回溯 .. 两点之间插入空字节（%00），测试 WAF 与后端空字节处理差异",
            lambda value: value.replace("../", ".\x00./"),
            "",
        ),
    )
    for name, description, transform, required_class in transforms:
        if required_class and required_class != resolved_class:
            continue
        add(
            name,
            description,
            _map_strings(probe.query, transform) if probe.query else {},
            _map_strings(probe.body, transform)
            if probe.body is not None
            else None,
            probe.content_type,
        )

    add(
        "xff_spoof",
        "伪造 X-Forwarded-For 为回环地址，测试 WAF 是否信任客户端来源 IP",
        dict(probe.query),
        deepcopy(probe.body),
        probe.content_type,
        headers={**probe.headers, "x-forwarded-for": SPOOFED_CLIENT_IP},
    )
    add(
        "forwarded_chain",
        "X-Forwarded-For 多值 + X-Real-IP，测试代理链取值顺序差异",
        dict(probe.query),
        deepcopy(probe.body),
        probe.content_type,
        headers={
            **probe.headers,
            "x-forwarded-for": f"{SPOOFED_CLIENT_IP}, 10.0.0.1",
            "x-real-ip": SPOOFED_CLIENT_IP,
        },
    )
    add(
        "ua_crawler",
        "User-Agent 伪装为搜索引擎爬虫，测试 UA 白名单规则",
        dict(probe.query),
        deepcopy(probe.body),
        probe.content_type,
        headers={**probe.headers, "user-agent": CRAWLER_UA},
    )

    body = probe.body
    if (
        isinstance(body, dict)
        and body
        and all(
            isinstance(key, str)
            and key.strip()
            and isinstance(value, (str, int, float, bool))
            for key, value in body.items()
        )
    ):
        if probe.content_type == "application/json":
            form_body = {
                key: (
                    "true"
                    if value is True
                    else "false"
                    if value is False
                    else str(value)
                )
                for key, value in body.items()
            }
            add(
                "content_type_form",
                "JSON 请求体切换为表单编码",
                dict(probe.query),
                form_body,
                "application/x-www-form-urlencoded",
            )
        elif probe.content_type == "application/x-www-form-urlencoded":
            add(
                "content_type_json",
                "表单请求体切换为 JSON 编码",
                dict(probe.query),
                dict(body),
                "application/json",
            )
    if (
        isinstance(body, dict)
        and body
        and probe.content_type == "application/x-www-form-urlencoded"
    ):
        polluted: dict[str, Any] = {}
        replaced = False
        for key, value in body.items():
            if (
                not replaced
                and isinstance(key, str)
                and isinstance(value, (str, int, float, bool))
            ):
                text = (
                    "true"
                    if value is True
                    else "false"
                    if value is False
                    else str(value)
                )
                polluted[key] = ["1", text] if text != "1" else ["0", text]
                replaced = True
            else:
                polluted[key] = value
        if replaced:
            add(
                "param_pollution",
                "同名参数重复（HPP），测试 WAF 与后端参数解析差异",
                dict(probe.query),
                polluted,
                probe.content_type,
            )
    normalized_path = _normalized_path_variant(probe.path)
    for name, description, candidate in (
        (
            "path_case_swap",
            "路径段大小写变换，测试 WAF 路径规则与后端路由的大小写差异",
            _path_case_variant(probe.path),
        ),
        (
            "path_normalization",
            "路径段首字符百分号编码，测试 WAF 与后端路径归一化差异",
            normalized_path,
        ),
        (
            "path_trailing_slash",
            "追加尾斜杠，测试以 $ 锚定的路径规则",
            _path_trailing_slash_variant(probe.path),
        ),
    ):
        if candidate == probe.path or not _scope_safe_path(candidate):
            continue
        add(
            name,
            description,
            dict(probe.query),
            deepcopy(probe.body),
            probe.content_type,
            path=candidate,
        )

    scored.sort(key=lambda item: item[0])
    selected = [variant for _, variant in scored[:limit]]
    return [
        replace(variant, variant_id=f"wafv_{index:02d}")
        for index, variant in enumerate(selected, 1)
    ]


def _normalized_path_variant(path: str) -> str:
    segments = str(path or "").split("/")
    for index in range(len(segments) - 1, 0, -1):
        segment = segments[index]
        if segment and segment[0].isalnum():
            segments[index] = f"%{ord(segment[0]):02X}" + segment[1:]
            return "/".join(segments)
    return path
