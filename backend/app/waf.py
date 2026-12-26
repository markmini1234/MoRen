"""WAF 指纹识别与有界请求变异。

只根据真实响应做分类；变异请求仍交给现有受控探针执行器发送，
以复用 scope 校验、工具门禁和流量证据链。
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlencode

from .agent.request_spec import PlannedProbe


WAF_BLOCK_STATUSES = frozenset({403, 406, 429, 503})
RATE_LIMIT_STATUSES = frozenset({429, 503})
PROTOCOL_REJECT_STATUSES = frozenset({400, 404, 405, 415})
MAX_BODY_SCAN = 65536
DEFAULT_VARIANTS = 6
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

    err_type = normalized.get("x-amzn-errortype", "").lower()
    if "waf" in err_type:
        add("aws_waf", 0.9, f"header:x-amzn-errortype={err_type[:40]}")
    waf_action = normalized.get("x-amzn-waf-action", "").lower()
    if waf_action:
        add("aws_waf", 0.9, f"header:x-amzn-waf-action={waf_action[:40]}")
    if "request blocked" in lowered and "aws" in lowered:
        add("aws_waf", 0.75, "body:request blocked/aws")

    if "akamaighost" in server:
        add("akamai", 0.85, "header:server=AkamaiGHost")
    if "akamai-grn" in normalized:
        add("akamai", 0.85, "header:akamai-grn")
    if "reference #" in lowered and "access denied" in lowered:
        add("akamai", 0.75, "body:access denied/reference #")

    if "x-iinfo" in normalized:
        add("imperva", 0.85, "header:x-iinfo")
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
    if "the requested url was rejected" in lowered and "support id" in lowered:
        add("f5", 0.85, "body:requested url was rejected/support id")

    if "modsecurity" in lowered or "mod_security" in lowered:
        add("modsecurity", 0.9, "body:modsecurity")
    elif "rule id" in lowered and "access denied" in lowered:
        add("modsecurity", 0.6, "body:rule id/access denied")

    if (
        "x-safeline" in " ".join(normalized)
        or "safeline" in lowered
        or "雷池" in text
    ):
        add("safeline", 0.85, "safeline")

    if "x-waf-status" in normalized or "x-waf-request-id" in normalized:
        add("aliyun_waf", 0.6, "header:x-waf-status")
    if "aliyun_waf" in lowered or "aliyun waf" in lowered:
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
    blocked = challenge or status in WAF_BLOCK_STATUSES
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

    def add(
        name: str,
        description: str,
        query: dict[str, Any],
        body: Any,
        content_type: str | None,
    ) -> None:
        if len(variants) >= limit:
            return
        if (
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
                    path=probe.path,
                    query=query,
                    headers=dict(probe.headers),
                    body=body,
                    content_type=content_type,
                    auth_profile_id=probe.auth_profile_id,
                    purpose=f"WAF 变异[{name}]：{probe.purpose}"[:240],
                    hypothesis_id=probe.hypothesis_id,
                    semantic=probe.semantic,
                ),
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
    return variants
