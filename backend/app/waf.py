"""WAF 指纹识别与有界请求变异。

只根据真实响应做分类；变异请求仍交给现有受控探针执行器发送，
以复用 scope 校验、工具门禁和流量证据链。
"""

from __future__ import annotations

import html
import json
import re
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlencode

from .agent.request_spec import PlannedProbe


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
    "generic_waf": "通用 WAF",
    "unknown": "未知/疑似防护",
    "none": "未识别",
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


def build_probe_variants(
    probe: PlannedProbe,
    *,
    max_variants: int = DEFAULT_VARIANTS,
) -> list[ProbeVariant]:
    limit = max(1, min(int(max_variants), MAX_VARIANTS))
    variants: list[ProbeVariant] = []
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
    ) -> None:
        if len(variants) >= limit:
            return
        target_path = path if path is not None else probe.path
        if (
            target_path == probe.path
            and
            query == probe.query
            and body == probe.body
            and content_type == probe.content_type
        ):
            return
        if not _query_fits(query) or not _body_fits(body, content_type):
            return
        variants.append(
            ProbeVariant(
                name=name,
                description=description,
                probe=PlannedProbe(
                    method=probe.method,
                    path=target_path,
                    query=query,
                    headers=dict(probe.headers),
                    body=body,
                    content_type=content_type,
                    auth_profile_id=probe.auth_profile_id,
                    purpose=f"WAF 变异[{name}]：{probe.purpose}"[:240],
                    hypothesis_id=probe.hypothesis_id,
                    semantic=probe.semantic,
                ),
                variant_id=f"wafv_{len(variants) + 1:02d}",
                original_payload=deepcopy(original_payload),
            )
        )

    transforms: tuple[
        tuple[str, str, Callable[[str], str]],
        ...,
    ] = (
        (
            "double_url_encode",
            "URL 双编码，覆盖仅单次解码的规则匹配",
            lambda value: quote(value, safe=""),
        ),
        (
            "case_swap",
            "大小写变换，绕过大小写敏感的关键字规则",
            str.swapcase,
        ),
        (
            "sql_comment",
            "空白替换为 SQL 注释，绕过空格归一化规则",
            lambda value: re.sub(r"\s+", "/**/", value),
        ),
        (
            "html_entity",
            "HTML 实体编码，绕过标签与引号关键字匹配",
            html.escape,
        ),
        (
            "whitespace_swap",
            "空白替换为制表符，测试 WAF 与后端空白归一化差异",
            lambda value: value.replace(" ", "\t"),
        ),
        (
            "semicolon_traversal",
            "目录回溯 ../ 替换为 ..;/，测试 WAF 与后端分号路径参数归一化差异",
            lambda value: value.replace("../", "..;/"),
        ),
        (
            "null_byte_traversal",
            "目录回溯 .. 两点之间插入空字节（%00），测试 WAF 与后端空字节处理差异",
            lambda value: value.replace("../", ".\x00./"),
        ),
    )
    for name, description, transform in transforms:
        add(
            name,
            description,
            _map_strings(probe.query, transform) if probe.query else {},
            _map_strings(probe.body, transform)
            if probe.body is not None
            else None,
            probe.content_type,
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
    if normalized_path != probe.path:
        add(
            "path_normalization",
            "路径段首字符百分号编码，测试 WAF 与后端路径归一化差异",
            dict(probe.query),
            deepcopy(probe.body),
            probe.content_type,
            path=normalized_path,
        )
    return variants


def _normalized_path_variant(path: str) -> str:
    segments = str(path or "").split("/")
    for index in range(len(segments) - 1, 0, -1):
        segment = segments[index]
        if segment and segment[0].isalnum():
            segments[index] = f"%{ord(segment[0]):02X}" + segment[1:]
            return "/".join(segments)
    return path
