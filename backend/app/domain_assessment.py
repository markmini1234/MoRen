"""按目标攻击面评估问题域是否适用，用于把"未测"转成"不适用/待复核"。

只做**适用性判定与记账**，不做破坏性利用；对需要专项用例的域标记为
partial（待复核），对确无攻击面的域标记为 not_applicable（不适用）。
"""

from __future__ import annotations

import re
from typing import Any

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_URL_MARKERS = ("url", "uri", "link", "redirect", "callback", "webhook", "next", "target", "fetch", "proxy")
_FILE_MARKERS = ("file", "upload", "attachment", "document", "path", "filename")
_BIZ_MARKERS = ("quantity", "amount", "price", "balance", "coupon", "order", "limit", "status", "count")
_CLOUD_MARKERS = (
    "169.254.169.254",
    "metadata.google",
    "metadata.azure",
    "amazonaws",
    "s3.",
    "storage.googleapis",
    "blob.core",
    "kubernetes",
    "/var/run/secrets",
    "iam",
)


def assess_domain_surface(
    operations: list[dict[str, Any]],
    *,
    has_cookie_auth: bool | None = None,
    cloud_hints: list[str] | None = None,
) -> list[dict[str, str]]:
    field_names: set[str] = set()
    for op in operations:
        if not isinstance(op, dict):
            continue
        for field in op.get("body_fields") or []:
            field_names.add(str(field).lower())
        for match in re.findall(r"\{([^{}]+)\}", str(op.get("path") or "")):
            field_names.add(match.lower())

    def _has(markers: tuple[str, ...]) -> bool:
        return any(
            any(marker in name for marker in markers)
            for name in field_names
        )

    methods = {
        str(op.get("method") or "").upper()
        for op in operations
        if isinstance(op, dict)
    }
    state_changing = bool(methods & _STATE_METHODS)
    has_post = "POST" in methods
    results: list[dict[str, str]] = []

    if not state_changing:
        results.append(
            {
                "domain": "csrf",
                "outcome": "not_applicable",
                "limitation": "无状态变更接口，不适用 CSRF",
            }
        )
    elif has_cookie_auth is False:
        results.append(
            {
                "domain": "csrf",
                "outcome": "not_applicable",
                "limitation": "会话不依赖 Cookie（Bearer/JSON），无浏览器 CSRF 面",
            }
        )
    elif has_cookie_auth is None:
        results.append(
            {
                "domain": "csrf",
                "outcome": "partial",
                "limitation": "存在状态变更，但尚未确认会话是否依赖 Cookie，CSRF 继续待测",
            }
        )
    else:
        results.append(
            {
                "domain": "csrf",
                "outcome": "partial",
                "limitation": (
                    "存在 Cookie 会话与状态变更，需专项 CSRF（Origin 对照）用例，"
                    "尚未自动执行"
                ),
            }
        )

    if has_post:
        results.append(
            {
                "domain": "race_condition",
                "outcome": "partial",
                "limitation": "存在创建类 POST，未执行并发压测",
            }
        )
    else:
        results.append(
            {
                "domain": "race_condition",
                "outcome": "not_applicable",
                "limitation": "无创建类 POST，不适用竞态",
            }
        )

    results.append(
        {
            "domain": "supply_chain",
            "outcome": "partial",
            "limitation": "未采集依赖清单/版本比对，需组件漏洞库",
        }
    )

    if _has(_URL_MARKERS):
        results.append(
            {
                "domain": "ssrf",
                "outcome": "partial",
                "limitation": "存在可控 URL 字段，需专项出站/回连用例",
            }
        )
    else:
        results.append(
            {
                "domain": "ssrf",
                "outcome": "not_applicable",
                "limitation": "无可控出站 URL 字段，不适用 SSRF",
            }
        )

    if _has(_FILE_MARKERS):
        results.append(
            {
                "domain": "file_deserialization",
                "outcome": "partial",
                "limitation": "存在文件/路径字段，需专项上传/穿越/反序列化用例",
            }
        )
    else:
        results.append(
            {
                "domain": "file_deserialization",
                "outcome": "not_applicable",
                "limitation": "无文件/路径/上传字段，不适用",
            }
        )

    if _has(_BIZ_MARKERS):
        results.append(
            {
                "domain": "business_logic",
                "outcome": "partial",
                "limitation": "存在业务字段，需专项业务规则用例",
            }
        )
    else:
        results.append(
            {
                "domain": "business_logic",
                "outcome": "not_applicable",
                "limitation": "无数量/价格/状态等业务字段，不适用",
            }
        )

    if cloud_hints is None:
        cloud_haystack = " ".join(
            str(op.get(key) or "")
            for op in operations
            if isinstance(op, dict)
            for key in ("path", "description", "summary", "server", "host")
        ).lower()
        cloud_hints = [
            marker for marker in _CLOUD_MARKERS if marker in cloud_haystack
        ]

    if cloud_hints:
        results.append(
            {
                "domain": "cloud_config",
                "outcome": "partial",
                "limitation": "发现云相关引用，需人工核对配置暴露",
            }
        )
    else:
        results.append(
            {
                "domain": "cloud_config",
                "outcome": "not_applicable",
                "limitation": "未发现云元数据/对象存储入口",
            }
        )
    return results
