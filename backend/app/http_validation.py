from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .agent.request_spec import (
    PROBE_NONCE_PLACEHOLDER,
    HttpRequestSpec,
    PlannedProbe,
)
from .agent.scanner import FindingCandidate
from .finding_dedupe import canonical_finding_fingerprint
from .traffic_store import (
    get_traffic_exchange,
    read_traffic_exchange_body,
)
from .waf import build_probe_variants, detect_waf, waf_label


COMPARATOR_VERSION = "http-differential-v1"
SENSITIVE_IDENTITY_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
}
IDEMPOTENT_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
MIN_LENGTH_DELTA_BYTES = 32
ERROR_SIGNATURES = {
    "sql_syntax_error": re.compile(
        r"(?i)(sql syntax|syntax error near|unterminated quoted string|"
        r"SQLSTATE\[|ORA-\d{4,5}|mysql_fetch|pg_query|"
        r"sqlalchemy\.exc\.\w*Error|unrecognized token|"
        r"OperationalError|psycopg2\.|sqlite3\.\w*Error|"
        r"SequelizeDatabaseError|ER_PARSE_ERROR|SQLITE_ERROR)"
    ),
    "server_stack_trace": re.compile(
        r"(?i)(traceback \(most recent call last\)|NullPointerException|"
        r"\bat [\w.$]+\([^)]*\.java:\d+\)|\bpanic:)"
    ),
    "template_error": re.compile(
        r"(?i)(TemplateSyntaxError|freemarker\.core|velocity|jinja2|"
        r"twig\\error|ognl\.OgnlException)"
    ),
    "deserialization_error": re.compile(
        r"(?i)(unserialize\(\)|ObjectInputStream|pickle\.loads|"
        r"yaml\.loader|readObject)"
    ),
}
VALIDATION_KINDS = {
    "authorization_delta",
    "body_hash_delta",
    "error_signature",
    "length_delta",
    "response_marker",
    "status_delta",
}

# 依据请求本身命中的风险特征（注入/SSTI/XSS 等）对差分结论做语义归类。
# 只有“请求确实带有该类攻击载荷”且“服务端出现可复现差分”时才升级定级，
# 避免把普通参数变化误判成漏洞。
PAYLOAD_DOMAIN_RULES: tuple[
    tuple[str, tuple[str, ...], str, str, str], ...
] = (
    (
        "mass_assignment",
        ("mass_assignment",),
        "批量赋值导致权限提升",
        "CWE-915",
        "HIGH",
    ),
    (
        "sql_injection",
        ("sql_injection",),
        "SQL 注入（布尔/时间差分）",
        "CWE-89",
        "HIGH",
    ),
    (
        "template_injection",
        ("template_injection",),
        "服务端模板注入（SSTI）",
        "CWE-1336",
        "HIGH",
    ),
    (
        "xss",
        ("xss",),
        "跨站脚本（反射型 XSS）",
        "CWE-79",
        "MEDIUM",
    ),
    (
        "command_injection",
        ("command_injection",),
        "命令注入",
        "CWE-78",
        "CRITICAL",
    ),
    (
        "path_traversal",
        ("path_traversal",),
        "路径穿越",
        "CWE-22",
        "HIGH",
    ),
    (
        "ssrf_probe",
        ("ssrf_probe",),
        "服务端请求伪造（SSRF）",
        "CWE-918",
        "HIGH",
    ),
    (
        "nosql_injection",
        ("nosql_injection",),
        "NoSQL 注入",
        "CWE-943",
        "HIGH",
    ),
)


def _error_signature(text: str) -> str:
    for signature, pattern in ERROR_SIGNATURES.items():
        if pattern.search(text):
            return signature
    return ""


def _classify_payload_domain(probe: PlannedProbe) -> tuple[str, str, str] | None:
    if probe.semantic == "mass_assignment":
        return (
            "批量赋值导致权限提升",
            "CWE-915",
            "HIGH",
        )
    signals = set(probe.risk_signals)
    if probe.validation is not None:
        signals.update(probe.validation.control.risk_signals)
    for signal, matched_signals, title, cwe, severity in PAYLOAD_DOMAIN_RULES:
        if any(matched in signals for matched in matched_signals):
            return title, cwe, severity
    return None


def _reflected_raw_payload(
    probe: PlannedProbe,
    test: Any,
    marker: str,
) -> str:
    candidates: list[str] = []
    for value in probe.query.values():
        candidates.append(str(value))
    if isinstance(probe.body, dict):
        candidates.extend(str(item) for item in probe.body.values())
    elif isinstance(probe.body, list):
        candidates.extend(str(item) for item in probe.body)
    elif isinstance(probe.body, str):
        candidates.append(probe.body)
    for candidate in candidates:
        if marker and marker in candidate and candidate in test.text:
            return candidate
    return ""


def _payload_domain_upgrade(
    *,
    probe: PlannedProbe,
    kind: str,
    test: Any,
    control: Any,
    materialized: MaterializedProbeCase,
) -> dict[str, Any] | None:
    domain = _classify_payload_domain(probe)
    if kind == "error_signature":
        signature = _error_signature(test.text)
        if signature == "sql_syntax_error":
            return {
                "title": "SQL 注入：输入触发数据库语法错误",
                "severity": "HIGH",
                "cwe": "CWE-89",
                "category": "injection",
                "impact": (
                    "受控输入被拼接到数据库查询中，服务端返回数据库语法错误，"
                    "证明输入进入了 SQL 解析路径；攻击者可据此进一步做联合查询"
                    "或盲注。"
                ),
                "remediation": (
                    "使用参数化查询或预编译语句，禁止字符串拼接用户输入，"
                    "并关闭生产环境的详细数据库错误回显。"
                ),
                "evidence": {
                    "error_signature": signature,
                    "payload_domain": "sql_injection",
                },
            }
        if signature == "server_stack_trace":
            return {
                "title": "异常输入触发服务端堆栈回显",
                "severity": "MEDIUM",
                "cwe": "CWE-209",
                "category": "information-disclosure",
                "impact": (
                    "服务端把完整堆栈返回给客户端，暴露框架、路径和内部实现，"
                    "可用于进一步构造攻击。"
                ),
                "remediation": "生产环境关闭调试模式，统一错误页并记录到服务端日志。",
                "evidence": {
                    "error_signature": signature,
                    "payload_domain": "error_disclosure",
                },
            }
    if domain is None:
        return None
    domain_title, domain_cwe, domain_severity = domain
    control_text = ""
    if kind in {"length_delta", "body_hash_delta", "status_delta"} and control is not None:
        control_text = control.text or ""
    if domain_cwe == "CWE-89" and kind in {"length_delta", "body_hash_delta"}:
        def _bool_values(req: Any) -> list[str]:
            values = [str(v) for v in req.query.values()]
            if isinstance(req.body, dict):
                values.extend(str(v) for v in req.body.values())
            return values

        test_vals = _bool_values(materialized.test)
        ctrl_vals = _bool_values(materialized.control)
        true_pair = any(
            re.search(r"(?i)(?:and\s+1\s*=\s*1|'1'\s*=\s*'1'|or\s+1\s*=\s*1)", tv)
            for tv in test_vals
        )
        false_pair = any(
            re.search(r"(?i)(?:and\s+1\s*=\s*2|'1'\s*=\s*'2'|or\s+1\s*=\s*2)", cv)
            for cv in ctrl_vals
        )
        test_error = _error_signature(test.text or "")
        control_error = _error_signature(control.text or "")
        # 真条件返回正常内容、假条件返回不同内容且无 SQL 错误页污染，属于布尔盲注差分证据
        if true_pair and false_pair and not test_error and not control_error:
            return {
                "title": f"{domain_title}：真假布尔条件产生稳定差分",
                "severity": "HIGH",
                "cwe": "CWE-89",
                "category": "injection",
                "impact": "真条件与假条件返回显著不同的业务内容，输入影响 SQL 查询逻辑；仍需独立重放复核。",
                "remediation": "使用参数化查询绑定所有外部输入，禁止字符串拼接 SQL。",
                "evidence": {
                    "payload_domain": domain_title,
                    "differential_kind": kind,
                    "boolean_pair": True,
                },
            }
    if kind == "response_marker":
        reflected = _reflected_raw_payload(materialized.test, test, materialized.marker)
        if not reflected:
            return None
        # 原样反射只能直接证明反射点存在。XSS 可凭 HTML/JS 可执行上下文确认；
        # 命令注入、SQLi、SSRF 等仅凭回显命令字符串不能确认服务端执行。
        is_xss = domain_cwe == "CWE-79"
        html_response = "html" in str(test.content_type or "").lower()
        if not is_xss or not html_response:
            return None
        return {
            "title": "跨站脚本（XSS）：原始 HTML/脚本载荷未编码回显",
            "severity": domain_severity,
            "cwe": domain_cwe,
            "category": "response-reflection",
            "impact": (
                f"测试载荷 {reflected[:120]} 未经编码原样出现在响应中，"
                "浏览器会按原上下文解析执行；已由对照流量确认仅测试请求引入。"
            ),
            "remediation": "对输出执行与上下文匹配的编码，并校验输入白名单。",
            "evidence": {
                "payload_reflected_raw": reflected[:240],
                "payload_domain": domain_title,
            },
        }
    # 普通长度/状态码/哈希差分只说明“输入改变了处理路径”，不能单独证明
    # 注入、SSRF、命令执行或批量赋值成立。只有下面有特殊效果断言时才确认。
    if kind in {"length_delta", "body_hash_delta", "status_delta"}:
        if domain_cwe == "CWE-1336" and kind == "body_hash_delta":
            test_text = test.text or ""
            sent_payloads = [
                str(v) for v in materialized.test.query.values()
            ] + (
                [str(v) for v in materialized.test.body.values()]
                if isinstance(materialized.test.body, dict)
                else []
            )
            sent_expr = any("7*7" in value for value in sent_payloads)
            if (
                sent_expr
                and re.search(r"(?<!\d)49(?!\d)", test_text)
                and not re.search(r"(?<!\d)49(?!\d)", control_text)
            ):
                return {
                    "title": "服务端模板注入（SSTI）：表达式 7*7 被服务端求值为 49",
                    "severity": "HIGH",
                    "cwe": "CWE-1336",
                    "category": "injection",
                    "impact": "输入模板表达式被服务端求值，说明存在服务端模板渲染注入，可进一步尝试沙箱逃逸。",
                    "remediation": "禁止用户输入进入模板源码编译，使用纯数据绑定与沙箱隔离。",
                    "evidence": {
                        "payload_domain": domain_title,
                        "differential_kind": kind,
                        "evaluated_expression": "7*7",
                    },
                }
    return None
VOLATILE_KEY = re.compile(
    r"(?i)(?:^|[_-])(?:csrf|token|nonce|timestamp|request[_-]?id|trace[_-]?id|date)$"
)
VOLATILE_TEXT = (
    re.compile(r"(?i)(csrf|token|nonce|request[_-]?id|timestamp)[\"']?\s*[:=]\s*[\"'][^\"']+[\"']"),
    re.compile(
        r"(?i)(csrf|token|nonce|request[_-]?id|timestamp)"
        r"[\"']?\s*[:=]\s*[A-Za-z0-9._~+/=-]+"
    ),
)


@dataclass(frozen=True, slots=True)
class MaterializedProbeCase:
    source: PlannedProbe
    control: PlannedProbe | None
    test: PlannedProbe
    marker: str

    @property
    def execution_requests(self) -> tuple[PlannedProbe, ...]:
        if self.control is None:
            return (self.test,)
        return (self.control, self.test)


def probe_http_cost(probe: PlannedProbe) -> int:
    return 2 if probe.validation is not None else 1


def _case_marker(task_id: str, probe: PlannedProbe) -> str:
    if probe.validation is None or probe.validation.kind != "response_marker":
        return ""
    material = "|".join(
        (
            task_id,
            probe.canonical_key,
            probe.validation.kind,
            probe.validation.control.canonical_key,
        )
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    return f"PROBE-{digest}"


def _replace_placeholder(value: Any, marker: str) -> Any:
    if isinstance(value, str):
        return value.replace(PROBE_NONCE_PLACEHOLDER, marker)
    if isinstance(value, dict):
        return {
            str(key): _replace_placeholder(item, marker)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_placeholder(item, marker) for item in value]
    return value


def _materialized_probe(
    source: PlannedProbe,
    *,
    purpose: str,
    marker: str,
) -> PlannedProbe:
    return source.model_copy(
        update={
            "path": _replace_placeholder(source.path, marker),
            "query": _replace_placeholder(source.query, marker),
            "headers": _replace_placeholder(source.headers, marker),
            "body": _replace_placeholder(source.body, marker),
            "purpose": purpose,
            "validation": None,
        }
    )


def _planned_from_spec(
    spec: HttpRequestSpec,
    *,
    purpose: str,
) -> PlannedProbe:
    return PlannedProbe.model_construct(
        **spec.model_dump(mode="python"),
        purpose=purpose,
        validation=None,
    )


def materialize_probe_case(
    task_id: str,
    probe: PlannedProbe,
) -> MaterializedProbeCase:
    marker = _case_marker(task_id, probe)
    if probe.validation is None:
        return MaterializedProbeCase(
            source=probe,
            control=None,
            test=probe,
            marker="",
        )
    control = _planned_from_spec(
        probe.validation.control,
        purpose=f"正常对照：{probe.purpose}"[:240],
    )
    test = _materialized_probe(
        probe,
        purpose=probe.purpose,
        marker=marker,
    )
    return MaterializedProbeCase(
        source=probe,
        control=control,
        test=test,
        marker=marker,
    )


def _normalize_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _normalize_json(item)
            for key, item in sorted(value.items())
            if not VOLATILE_KEY.search(str(key))
        }
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    return value


def _response_signature(body: bytes, content_type: str) -> tuple[str, str]:
    normalized_type = content_type.lower()
    text = body.decode("utf-8", errors="replace").strip()
    if normalized_type.startswith("application/json"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            canonical = json.dumps(
                _normalize_json(parsed),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            if len(canonical) < 3:
                return "", ""
            return "json", canonical
    for pattern in VOLATILE_TEXT:
        text = pattern.sub(r"\1=<volatile>", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) < 24:
        return "", ""
    return f"text:{normalized_type}", text


def _page_evidence(page: Any, exchange_id: str) -> dict[str, Any]:
    return {
        "traffic_exchange_id": exchange_id,
        "method": page.method,
        "url": page.url,
        "status": page.status,
        "content_type": page.content_type,
        "response_sha256": page.sha256,
        "response_size": len(page.body),
        "response_truncated": page.truncated,
        "request_key": page.request_key,
    }


def _replay_contract(probe: PlannedProbe) -> dict[str, Any]:
    headers = {
        name for name in probe.headers if "<redacted>" not in probe.headers[name]
    }
    if probe.validation is not None:
        headers.update(
            name
            for name, value in probe.validation.control.headers.items()
            if "<redacted>" not in value
        )
    sensitive = sorted(
        name.lower()
        for name in headers
        if name.lower() in SENSITIVE_IDENTITY_HEADERS
    )
    if sensitive:
        return {
            "safe": False,
            "reason": (
                "案例使用敏感身份头，禁止自动重放："
                + "、".join(sensitive)
            ),
            "spec": None,
        }
    if probe.session_id:
        return {
            "safe": True,
            "reason": "案例使用任务内登录会话重放，Cookie/Authorization 由会话表注入。",
            "spec": probe.model_dump(mode="json"),
        }
    if probe.method not in IDEMPOTENT_READ_METHODS:
        # 非幂等请求不允许 Verifier 无条件自动重放；但仍保留可重放定义，
        # 由重放阶段要求存在已批准的人工会话授权后才执行。
        return {
            "safe": False,
            "reason": "非幂等请求需已批准的人工会话授权后才允许重放。",
            "spec": probe.model_dump(mode="json"),
        }
    return {
        "safe": True,
        "reason": "无敏感身份头的幂等读取案例，可由 Verifier 重放对照和测试请求。",
        "spec": probe.model_dump(mode="json"),
    }


def _inconclusive(
    reason: str,
    *,
    control: Any = None,
    test: Any = None,
    waf: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = {
        "comparator_version": COMPARATOR_VERSION,
        "verdict": "inconclusive",
        "reason": reason,
        "control": control or {},
        "test": test or {},
    }
    if waf:
        result["waf"] = waf
    return result


def _not_matched(
    reason: str,
    *,
    control: Any = None,
    test: Any = None,
    waf: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = {
        "comparator_version": COMPARATOR_VERSION,
        "verdict": "not_matched",
        "reason": reason,
        "control": control or {},
        "test": test or {},
    }
    if waf:
        result["waf"] = waf
    return result


def evaluate_probe_case(
    *,
    task_id: str,
    target: str,
    probe: PlannedProbe,
    pages: list[Any],
    traffic: list[tuple[Any, dict[str, Any]]],
) -> tuple[list[FindingCandidate], dict[str, Any]]:
    if probe.validation is None:
        return [], {}
    materialized = materialize_probe_case(task_id, probe)
    pages_by_key = {
        page.request_key or page.display_key: page
        for page in pages
    }
    traffic_by_key = {
        page.request_key or page.display_key: exchange
        for page, exchange in traffic
    }
    control = pages_by_key.get(
        materialized.control.canonical_key
        if materialized.control
        else ""
    )
    test = pages_by_key.get(materialized.test.canonical_key)
    control_exchange = (
        traffic_by_key.get(materialized.control.canonical_key)
        if materialized.control
        else None
    )
    test_exchange = traffic_by_key.get(materialized.test.canonical_key)
    control_ref = (
        _page_evidence(control, str(control_exchange["id"]))
        if control and control_exchange
        else {}
    )
    test_ref = (
        _page_evidence(test, str(test_exchange["id"]))
        if test and test_exchange
        else {}
    )
    control_waf = (
        detect_waf(control.status, control.headers, control.text)
        if control is not None
        else None
    )
    test_waf = (
        detect_waf(test.status, test.headers, test.text)
        if test is not None
        else None
    )
    control_waf_info = (
        control_waf.to_dict()
        if control_waf and (control_waf.present or control_waf.blocked)
        else {}
    )
    test_waf_info = (
        test_waf.to_dict()
        if test_waf and (test_waf.present or test_waf.blocked)
        else {}
    )
    if not control or not test or not control_exchange or not test_exchange:
        return [], _inconclusive(
            "缺少完整对照或测试流量，未生成候选",
            control=control_ref,
            test=test_ref,
            waf=control_waf_info or test_waf_info or None,
        )
    if not (200 <= control.status < 300):
        control_credentialed = bool(
            {
                name.lower()
                for name in probe.validation.control.headers
            }
            & SENSITIVE_IDENTITY_HEADERS
        )
        if control_waf and control_waf.present and control_waf.blocked:
            reason = (
                f"对照请求被 {waf_label(control_waf.vendor)} 拦截"
                f"（HTTP {control.status}），无法判断测试结果；"
                "可用 waf_probe 做有界变异重试"
            )
        elif control.status == 401 and control_credentialed:
            reason = (
                "对照请求虽携带认证凭据仍被拒绝（HTTP 401），"
                "可能是会话失效或权限不足，无法判断测试结果"
            )
        elif control.status in {401, 403}:
            reason = (
                f"对照请求被目标拒绝（HTTP {control.status}），认证或会话未生效，"
                "无法判断测试结果"
            )
        elif control.status in {404, 405}:
            reason = (
                f"对照请求未命中有效接口（HTTP {control.status}），"
                "无法判断测试结果"
            )
        elif control.status >= 500:
            reason = (
                f"对照请求触发服务端错误（HTTP {control.status}），"
                "无法判断测试结果"
            )
        else:
            reason = (
                f"对照请求未得到成功响应（HTTP {control.status}），"
                "无法判断测试结果"
            )
        return [], _inconclusive(
            reason,
            control=control_ref,
            test=test_ref,
            waf=control_waf_info or None,
        )
    if test_waf and test_waf.present and test_waf.blocked:
        variants = build_probe_variants(
            materialized.test,
            max_variants=4,
            vendor=test_waf.vendor,
        )
        evaluation = _inconclusive(
            f"测试请求被 {waf_label(test_waf.vendor)} 拦截"
            f"（HTTP {test.status}），无法判断测试结果；"
            "可用 waf_probe 做有界变异重试",
            control=control_ref,
            test=test_ref,
            waf=test_waf_info,
        )
        evaluation["suggested_tool"] = "waf_probe"
        evaluation["waf_mutation"] = {
            "layer": "bounded_payload_mutator",
            "variant_count": len(variants),
            "variants": [
                {
                    "variant_id": variant.variant_id,
                    "name": variant.name,
                    "description": variant.description,
                    "original_payload": variant.original_payload,
                    "mutated": {
                        "method": variant.probe.method,
                        "path": variant.probe.path,
                        "query": dict(variant.probe.query),
                        "body": variant.probe.body,
                        "content_type": variant.probe.content_type,
                    },
                }
                for variant in variants
            ],
        }
        return [], evaluation

    kind = probe.validation.kind
    content = test.text
    if kind == "response_marker":
        marker = materialized.marker
        control_contains = marker in control.text
        test_contains = marker in content
        if control_contains:
            return [], _inconclusive(
                "对照响应意外包含服务端标记",
                control=control_ref,
                test=test_ref,
            )
        if not test_contains:
            if test.truncated:
                return [], _inconclusive(
                    "测试响应已被截断，未观察到标记，不能判断是否回显",
                    control=control_ref,
                    test=test_ref,
                )
            return [], _not_matched(
                "测试响应未包含服务端标记",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        reason = (
            "测试响应包含仅由测试请求注入的服务端标记，对照响应不包含。"
        )
        title = "受控输入在响应中被反射"
        severity = "LOW"
        category = "response-reflection"
        cwe = ""
        impact = (
            "响应反射证明输入进入了输出内容；是否形成 XSS 或其他注入"
            "仍需结合"
            "解析器、编码上下文和实际执行影响复核。"
        )
        remediation = (
            "按输出上下文执行编码或转义，并检查模板、日志、回调和错误页"
            "是否同样反射输入。"
        )
        validation_evidence: dict[str, Any] = {
            "marker": marker,
        }
    elif kind == "authorization_delta":
        if not (200 <= test.status < 300):
            return [], _not_matched(
                "测试身份未获得成功响应，授权边界已拒绝",
                control=control_ref,
                test=test_ref,
            )
        if (
            probe.semantic in {"object_ownership", "account_takeover"}
            and 200 <= control.status < 300
        ):
            verdict = "matched"
            if probe.semantic == "account_takeover":
                reason = (
                    f"低权限身份改写他人口令返回成功（HTTP {test.status}），"
                    "与高权限身份的对照一致，提示缺少对象归属校验。"
                )
                title = "可跨用户改写他人口令"
                severity = "CRITICAL"
            else:
                reason = (
                    f"低权限身份对属于他人的对象执行写入返回成功"
                    f"（HTTP {test.status}），与高权限身份的对照一致，"
                    "提示缺少对象归属校验。"
                )
                title = "可跨用户写入他人对象"
                severity = "HIGH"
            category = "access-control"
            cwe = "CWE-639"
            impact = (
                "低权限身份可以修改不属于自己的对象，通常可直接导致"
                "账号接管或数据篡改。"
            )
            remediation = (
                "在对象级操作上校验主体身份与对象归属，禁止按路径参数"
                "直接写入他人对象。"
            )
            validation_evidence = {
                "control_status": control.status,
                "test_status": test.status,
            }
            candidate = FindingCandidate(
                title=title,
                severity=severity,
                status="NEEDS_REVIEW",
                category=category,
                cwe=cwe,
                endpoint=test.path,
                evidence={
                    "evidence_kind": "web",
                    "method": test.method,
                    "url": test.url,
                    "status": test.status,
                    "verification": reason,
                    "proposed_status": "NEEDS_REVIEW",
                    "request": test.display_key,
                    "request_key": materialized.test.canonical_key,
                    "hypothesis_id": probe.hypothesis_id,
                    "http_validation": {
                        "comparator_version": COMPARATOR_VERSION,
                        "kind": kind,
                        "verdict": verdict,
                        "reason": reason,
                        "control": control_ref,
                        "test": test_ref,
                        "traffic_bindings": [
                            {
                                "exchange_id": control_exchange["id"],
                                "role": "control",
                            },
                            {
                                "exchange_id": test_exchange["id"],
                                "role": "verification",
                            },
                        ],
                        "replay": _replay_contract(probe),
                        **validation_evidence,
                    },
                },
                impact=impact,
                remediation=remediation,
                fingerprint=canonical_finding_fingerprint(target, title, test.path),
            )
            return [candidate], {
                "comparator_version": COMPARATOR_VERSION,
                "verdict": verdict,
                "reason": reason,
                "control": control_ref,
                "test": test_ref,
                **validation_evidence,
            }
        control_type, control_signature = _response_signature(
            control.body,
            control.content_type,
        )
        test_type, test_signature = _response_signature(
            test.body,
            test.content_type,
        )
        if not control_signature or not test_signature:
            return [], _inconclusive(
                "对照或测试响应正文没有可比较内容",
                control=control_ref,
                test=test_ref,
            )
        if (
            control_type != test_type
            or control_signature != test_signature
        ):
            return [], _not_matched(
                "对照与测试身份返回了不同内容，未复现越权",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        control_authenticated = bool(
            {
                name.lower()
                for name in probe.validation.control.headers
            }
            & SENSITIVE_IDENTITY_HEADERS
        )
        test_authenticated = bool(
            {name.lower() for name in probe.headers}
            & SENSITIVE_IDENTITY_HEADERS
        )
        if control_authenticated and not test_authenticated:
            reason = (
                "未携带认证凭据的请求与合法身份返回了归一化后一致的业务内容，"
                "提示该接口缺少认证校验。"
            )
            title = "未认证请求可读取受保护内容"
            cwe = "CWE-306"
            impact = (
                "未携带任何认证凭据仍能获得业务内容，提示接口缺少认证校验；"
                "仍需人工确认该响应是否本应公开。"
            )
        elif test_authenticated:
            reason = (
                "对照身份得到成功响应，变更身份头后的测试请求返回了归一化后"
                "一致的非空响应。"
            )
            if probe.semantic == "object_ownership":
                reason = (
                    "低权限身份对属于他人的对象执行写入并获得成功响应，"
                    "与高权限身份的对照响应一致，提示缺少对象归属校验。"
                )
                title = "可跨用户写入他人对象"
                cwe = "CWE-639"
                impact = (
                    "低权限身份可以修改不属于自己的对象，通常可直接导致"
                    "账号接管或数据篡改。"
                )
            else:
                title = "不同身份可复现同一受保护响应"
                cwe = "CWE-284"
                impact = (
                    "不同身份返回同一业务内容，提示可能存在授权缺失；仍需确认"
                    "两条身份的真实权限等级以及响应是否属于公开资源。"
                )
        else:
            reason = (
                "未携带认证凭据的请求与合法身份返回了归一化后一致的业务内容，"
                "提示该接口缺少认证校验。"
            )
            title = "未认证请求可读取受保护内容"
            cwe = "CWE-306"
            impact = (
                "未携带任何认证凭据仍能获得业务内容，提示接口缺少认证校验；"
                "仍需人工确认该响应是否本应公开。"
            )
        severity = "HIGH"
        category = "access-control"
        remediation = (
            "在每个对象和服务端操作上校验主体身份、对象归属及角色权限，"
            "并补充"
            "未授权访问回归测试。"
        )
        validation_evidence = {
            "response_signature": "match",
            "test_authenticated": test_authenticated,
        }
    elif kind == "status_delta":
        mass_assignment = (
            probe.semantic == "mass_assignment"
            and 200 <= control.status < 300
            and 200 <= test.status < 300
        )
        if mass_assignment:
            verdict = "matched"
            reason = (
                f"对照与测试均返回 2xx（HTTP {control.status}），"
                "仅作为状态回读验证的候选信号，未确认特权字段生效。"
            )
            title = "疑似批量赋值（待状态回读确认）"
            severity = "MEDIUM"
            category = "access-control"
            cwe = "CWE-915"
            impact = "需通过状态接口或回读确认特权字段确实写入后才能确认权限提升。"
            remediation = "使用字段白名单绑定请求体，禁止客户端写入角色与权限字段。"
            validation_evidence = {
                "control_status": control.status,
                "test_status": test.status,
                "pending_effect_validation": True,
            }
            candidate = FindingCandidate(
                title=title,
                severity=severity,
                status="NEEDS_REVIEW",
                category=category,
                cwe=cwe,
                endpoint=test.path,
                evidence={
                    "evidence_kind": "web",
                    "method": test.method,
                    "url": test.url,
                    "status": test.status,
                    "headers": test.headers,
                    "verification": reason,
                    "proposed_status": "NEEDS_REVIEW",
                    "request": test.display_key,
                    "request_key": materialized.test.canonical_key,
                    "http_validation": {
                        "comparator_version": COMPARATOR_VERSION,
                        "kind": kind,
                        "verdict": verdict,
                        "reason": reason,
                        "control": control_ref,
                        "test": test_ref,
                        "replay": _replay_contract(probe),
                        **validation_evidence,
                    },
                },
                impact=impact,
                remediation=remediation,
                fingerprint=canonical_finding_fingerprint(target, title, test.path),
            )
            return [candidate], {
                "comparator_version": COMPARATOR_VERSION,
                "kind": kind,
                "verdict": verdict,
                "reason": reason,
                "fingerprint": candidate.fingerprint,
                "control": control_ref,
                "test": test_ref,
            }
        elif test.status == control.status:
            return [], _not_matched(
                "测试与对照响应状态码一致",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        reason = (
            f"对照状态码为 {control.status}，受控输入后变为 "
            f"{test.status}。"
        )
        title = "受控输入导致响应状态变化"
        severity = "LOW"
        category = "response-delta"
        cwe = ""
        impact = (
            "状态码差分说明输入影响了服务端处理路径，但仅凭状态变化"
            "不能判断是否为安全缺陷。"
        )
        remediation = (
            "结合服务端处理语义和错误内容确认变化原因，并检查是否泄露"
            "权限、解析器或业务状态信息。"
        )
        validation_evidence = {
            "control_status": control.status,
            "test_status": test.status,
        }
    elif kind == "length_delta":
        control_length = len(control.body)
        test_length = len(test.body)
        delta = abs(test_length - control_length)
        if delta < MIN_LENGTH_DELTA_BYTES:
            return [], _not_matched(
                f"响应长度差 {delta} 字节，未达到固定判定阈值",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        reason = (
            f"对照响应为 {control_length} 字节，测试响应为 "
            f"{test_length} 字节，差值 {delta} 字节。"
        )
        title = "受控输入导致响应长度变化"
        severity = "INFO"
        category = "response-delta"
        cwe = ""
        impact = "长度差分只能作为进一步比较的线索，不能单独证明漏洞。"
        remediation = "复核差异内容和处理路径，并补充语义更明确的断言。"
        validation_evidence = {
            "control_length": control_length,
            "test_length": test_length,
        }
    elif kind == "body_hash_delta":
        control_type, control_signature = _response_signature(
            control.body,
            control.content_type,
        )
        test_type, test_signature = _response_signature(
            test.body,
            test.content_type,
        )
        if not control_signature or not test_signature:
            return [], _inconclusive(
                "对照或测试响应正文没有可比较内容",
                control=control_ref,
                test=test_ref,
            )
        if (
            control_type == test_type
            and control_signature == test_signature
        ):
            return [], _not_matched(
                "归一化后的对照与测试响应一致",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        reason = "去除已知动态字段后，测试响应的归一化正文与对照不同。"
        title = "受控输入导致归一化响应变化"
        severity = "INFO"
        category = "response-delta"
        cwe = ""
        impact = (
            "正交差分说明输入改变了响应内容，但仍可能由正常业务逻辑"
            "或未归一化动态字段导致。"
        )
        remediation = "人工复核具体差异字段，并用更具体的断言验证安全影响。"
        validation_evidence = {
            "control_signature_sha256": hashlib.sha256(
                control_signature.encode("utf-8")
            ).hexdigest(),
            "test_signature_sha256": hashlib.sha256(
                test_signature.encode("utf-8")
            ).hexdigest(),
        }
    else:
        signature = _error_signature(test.text)
        control_signature = _error_signature(control.text)
        if control_signature:
            return [], _inconclusive(
                "测试响应未出现对照中不存在的已知错误特征",
                control=control_ref,
                test=test_ref,
            )
        if not signature:
            return [], _not_matched(
                "测试响应未出现已知错误特征",
                control=control_ref,
                test=test_ref,
            )
        verdict = "matched"
        reason = (
            f"对照未出现已知错误特征，测试响应命中 {signature}。"
        )
        title = "受控输入触发服务端错误特征"
        severity = "MEDIUM"
        category = "error-signature"
        cwe = ""
        impact = (
            "错误特征证明输入到达了异常处理路径，可能暴露解析器、"
            "模板或框架边界，但不能单独确认可利用漏洞。"
        )
        remediation = (
            "关闭生产环境详细错误输出，并沿触发输入复核解析、转义和"
            "异常处理边界。"
        )
        validation_evidence = {
            "signature": signature,
        }

    upgrade = _payload_domain_upgrade(
        probe=probe,
        kind=kind,
        test=test,
        control=control,
        materialized=materialized,
    )
    proposed_status = "NEEDS_REVIEW"
    upgrade_evidence: dict[str, Any] = {}
    if upgrade is not None:
        title = str(upgrade["title"])
        severity = str(upgrade["severity"])
        cwe = str(upgrade["cwe"])
        category = str(upgrade["category"])
        impact = str(upgrade["impact"])
        remediation = str(upgrade["remediation"])
        validation_evidence.update(upgrade["evidence"])
        upgrade_evidence = dict(upgrade["evidence"])
        proposed_status = "CONFIRMED"

    evidence = {
        "evidence_kind": "web",
        "method": test.method,
        "url": test.url,
        "status": test.status,
        "headers": test.headers,
        "verification": reason,
        "proposed_status": proposed_status,
        **upgrade_evidence,
        "request": test.display_key,
        "request_key": materialized.test.canonical_key,
        "hypothesis_id": probe.hypothesis_id,
        "http_validation": {
            "comparator_version": COMPARATOR_VERSION,
            "kind": kind,
            "verdict": verdict,
            "reason": reason,
            "control": control_ref,
            "test": test_ref,
            "traffic_bindings": [
                {"exchange_id": control_exchange["id"], "role": "control"},
                {"exchange_id": test_exchange["id"], "role": "verification"},
            ],
            "replay": _replay_contract(probe),
            **validation_evidence,
        },
    }
    candidate = FindingCandidate(
        title=title,
        severity=severity,
        status=(
            "CONFIRMED"
            if proposed_status == "CONFIRMED"
            else "NEEDS_REVIEW"
        ),
        category=category,
        cwe=cwe,
        endpoint=test.path,
        evidence=evidence,
        impact=impact,
        remediation=remediation,
        fingerprint=canonical_finding_fingerprint(target, title, test.path),
    )
    return [candidate], {
        "comparator_version": COMPARATOR_VERSION,
        "kind": kind,
        "verdict": verdict,
        "reason": reason,
        "fingerprint": candidate.fingerprint,
        "control": control_ref,
        "test": test_ref,
    }


def evaluate_planned_probe_cases(
    *,
    task_id: str,
    target: str,
    probes: list[PlannedProbe],
    pages: list[Any],
    traffic: list[tuple[Any, dict[str, Any]]],
) -> tuple[list[FindingCandidate], list[dict[str, Any]]]:
    candidates: list[FindingCandidate] = []
    evaluations: list[dict[str, Any]] = []
    for probe in probes:
        if probe.validation is None:
            continue
        found, evaluation = evaluate_probe_case(
            task_id=task_id,
            target=target,
            probe=probe,
            pages=pages,
            traffic=traffic,
        )
        candidates.extend(found)
        if evaluation:
            evaluations.append(
                {
                    "request": probe.display_key,
                    "assertion": probe.validation.kind,
                    "hypothesis_id": probe.hypothesis_id,
                    **evaluation,
                }
            )
    return candidates, evaluations


def build_effect_probe(probe: PlannedProbe) -> PlannedProbe | None:
    if probe.validation is None:
        return None
    effect = probe.validation.effect_probe
    if not effect:
        return None
    return PlannedProbe(
        method=str(effect.get("method") or "GET"),
        path=str(effect["path"]),
        body=effect.get("body") or None,
        content_type=(
            "application/json"
            if effect.get("body")
            else None
        ),
        purpose=f"验证 {probe.semantic or '受控写入'} 是否真正生效",
        auth_profile_id=probe.auth_profile_id,
        session_id=probe.session_id,
    )


def evaluate_effect_probe(
    *,
    probe: PlannedProbe,
    effect_page: Any,
) -> dict[str, Any] | None:
    if probe.validation is None:
        return None
    effect = probe.validation.effect_probe
    if not effect:
        return None
    expect_field = str(effect.get("expect_field") or "")
    expect_value = str(effect.get("expect_value") or "")
    if not expect_field or effect_page.status != 200:
        return {
            "matched": False,
            "reason": "效果验证请求未成功，无法确认写入是否生效",
        }
    try:
        parsed = json.loads(effect_page.text)
    except json.JSONDecodeError:
        return {
            "matched": False,
            "reason": "效果验证响应不是 JSON，无法确认字段值",
        }
    found: Any = None
    stack = [parsed]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current = json.loads(current)
            except json.JSONDecodeError:
                continue
        if isinstance(current, dict):
            if expect_field in current:
                found = current[expect_field]
                break
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    if found is None:
        return {
            "matched": False,
            "reason": f"效果验证响应缺少字段 {expect_field}",
        }
    if expect_value:
        matched = str(found).strip().lower() == expect_value.strip().lower()
    else:
        matched = bool(found) and str(found).lower() not in {
            "false",
            "0",
            "none",
            "null",
        }
    return {
        "matched": matched,
        "field": expect_field,
        "observed": str(found)[:80],
        "reason": (
            f"效果验证字段 {expect_field}={found}，与期望一致"
            if matched
            else f"效果验证字段 {expect_field}={found}，与期望不一致"
        ),
    }


def verify_http_validation_evidence(
    evidence: dict[str, Any],
) -> dict[str, Any]:
    validation = evidence.get("http_validation")
    if not isinstance(validation, dict):
        return {
            "applicable": False,
            "allowed": True,
            "error": "",
            "comparator_version": "",
        }
    version = str(validation.get("comparator_version") or "")
    kind = str(validation.get("kind") or "")
    control_ref = validation.get("control")
    test_ref = validation.get("test")
    if (
        version != COMPARATOR_VERSION
        or kind not in VALIDATION_KINDS
        or not isinstance(control_ref, dict)
        or not isinstance(test_ref, dict)
    ):
        return {
            "applicable": True,
            "allowed": False,
            "error": "HTTP 差分证据的比较器版本或结构无效。",
            "comparator_version": version,
        }
    control = get_traffic_exchange(str(control_ref.get("traffic_exchange_id") or ""))
    test = get_traffic_exchange(str(test_ref.get("traffic_exchange_id") or ""))
    if not control or not test:
        return {
            "applicable": True,
            "allowed": False,
            "error": "HTTP 差分证据缺少可读取的原始流量。",
            "comparator_version": version,
        }
    if control["task_id"] != test["task_id"]:
        return {
            "applicable": True,
            "allowed": False,
            "error": "HTTP 差分证据来自不同任务。",
            "comparator_version": version,
        }
    control_url = urlsplit(str(control["url"]))
    test_url = urlsplit(str(test["url"]))
    same_request_target = (
        str(control["method"]).upper() == str(test["method"]).upper()
        and control_url.scheme == test_url.scheme
        and control_url.netloc == test_url.netloc
        and control_url.path.rstrip("/") == test_url.path.rstrip("/")
    )
    if kind == "authorization_delta":
        same_request_target = (
            same_request_target
            and control_url.query == test_url.query
        )
    if not same_request_target:
        return {
            "applicable": True,
            "allowed": False,
            "error": "对照与测试流量不是同一请求目标和 HTTP 方法。",
            "comparator_version": version,
        }
    control_body = read_traffic_exchange_body(control)
    test_body = read_traffic_exchange_body(test)
    control_status = int(control["response_status"])
    test_status = int(test["response_status"])
    if not (200 <= control_status < 300):
        return {
            "applicable": True,
            "allowed": False,
            "error": "原始对照流量不是成功响应。",
            "comparator_version": version,
        }

    if kind == "response_marker":
        marker = str(validation.get("marker") or "")
        if not re.fullmatch(r"PROBE-[0-9a-f]{24}", marker):
            return {
                "applicable": True,
                "allowed": False,
                "error": "响应标记格式无效。",
                "comparator_version": version,
            }
        marker_bytes = marker.encode("utf-8")
        matched = (
            marker_bytes in test_body
            and marker_bytes not in control_body
        )
        error = "" if matched else "原始流量未复现预期的响应标记差异。"
    elif kind == "authorization_delta":
        matched = False
        if validation.get("effect_verified"):
            matched = (
                200 <= control_status < 300
                and 200 <= test_status < 300
            )
        elif 200 <= test_status < 300:
            control_type, control_signature = _response_signature(
                control_body,
                str(control.get("content_type") or ""),
            )
            test_type, test_signature = _response_signature(
                test_body,
                str(test.get("content_type") or ""),
            )
            matched = (
                bool(control_signature)
                and control_type == test_type
                and control_signature == test_signature
            )
        error = "" if matched else "原始流量未复现一致的成功响应。"
    elif kind == "status_delta":
        if validation.get("effect_verified") or validation.get("accepted_privilege_field"):
            matched = 200 <= control_status < 300 and 200 <= test_status < 300
        else:
            matched = test_status != control_status
        error = (
            ""
            if matched
            else "原始流量未复现响应状态码差异。"
        )
    elif kind == "length_delta":
        matched = (
            abs(len(test_body) - len(control_body))
            >= MIN_LENGTH_DELTA_BYTES
        )
        error = (
            ""
            if matched
            else "原始流量未复现达到阈值的响应长度差异。"
        )
    elif kind == "body_hash_delta":
        control_type, control_signature = _response_signature(
            control_body,
            str(control.get("content_type") or ""),
        )
        test_type, test_signature = _response_signature(
            test_body,
            str(test.get("content_type") or ""),
        )
        matched = (
            bool(control_signature)
            and bool(test_signature)
            and (
                control_type != test_type
                or control_signature != test_signature
            )
        )
        error = (
            ""
            if matched
            else "原始流量未复现归一化响应差异。"
        )
    else:
        test_signature = _error_signature(
            test_body.decode("utf-8", errors="replace")
        )
        control_signature = _error_signature(
            control_body.decode("utf-8", errors="replace")
        )
        matched = bool(test_signature) and not control_signature
        error = (
            ""
            if matched
            else "原始流量未复现对照中不存在的已知错误特征。"
        )
    return {
        "applicable": True,
        "allowed": matched,
        "error": error,
        "comparator_version": version,
        "kind": kind,
    }
