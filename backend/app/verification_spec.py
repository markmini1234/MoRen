"""声明式最小影响验证规约引擎（Phase 1）。

设计目标：
- 用结构化的「对照组（baseline）+ 最小影响实验组（probe）+ 可选写后回读（follow_up_read）+ 客观机检断言（assertions）」
  替代为每种漏洞手写硬编码复测分支。
- 所有请求强制经过 scope 与 guard_fn 校验；失败时返回具体反证（failed_assertions），供 Agent 迭代修正假设。
- 严格遵守最小影响边界：仅证明权限/输入/配置边界失守，不执行批量数据导出或后渗透操作。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Any, Callable, Literal
from urllib.parse import urlencode

from pydantic import BaseModel, Field, field_validator, model_validator

from .agent.request_spec import (
    HttpMethod,
    PlannedProbe,
    decode_upload_files,
    summarize_upload_files,
)
from .scope import target_base_url, target_is_authorized, validate_safe_path


AssertionOp = Literal[
    "status_in",
    "status_diff_from_baseline",
    "json_field_equals",
    "json_field_present",
    "body_equals_baseline",
    "body_diff_from_baseline",
    "body_contains",
    "header_contains",
    "follow_up_changed",
]


class SpecRequest(BaseModel):
    method: HttpMethod = "GET"
    path: str = Field(min_length=1, max_length=300)
    port: int | None = Field(default=None, ge=1, le=65535)
    scheme: str | None = None
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | str | None = None
    body_base64: str = ""
    workspace_path: str = Field(default="", max_length=240)
    content_type: str | None = None
    files: list[dict[str, Any]] = Field(default_factory=list, max_length=10)
    session: str = Field(default="", max_length=120)
    extract: dict[str, str] = Field(default_factory=dict)

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        if "://" in cleaned or "?" in cleaned or "#" in cleaned:
            raise ValueError("path 不能包含协议、查询串或片段，请将参数放入 query")
        # 允许 {{var}} 模板占位符在执行阶段渲染后再做最终路径校验
        probe_path = re.sub(r"\{\{[A-Za-z_][A-Za-z0-9_]*\}\}", "placeholder", cleaned)
        validate_safe_path(probe_path)
        return cleaned

    @field_validator("scheme")
    @classmethod
    def _check_scheme(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = str(value).strip().lower()
        if normalized not in {"http", "https"}:
            raise ValueError("scheme 只能是 http 或 https")
        return normalized

    @field_validator("files")
    @classmethod
    def _check_files(
        cls, value: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        if value:
            decode_upload_files(value)
        return value

    @field_validator("content_type", mode="before")
    @classmethod
    def _normalize_content_type(cls, value: object) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip()
        normalized = cleaned.split(";", 1)[0].strip().lower()
        if not normalized:
            return None
        if (
            len(cleaned) > 200
            or any(ord(char) < 32 or ord(char) > 126 for char in cleaned)
            or not re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", normalized)
        ):
            raise ValueError("Content-Type 无效")
        return cleaned

    @model_validator(mode="after")
    def _check_upload_combination(self) -> SpecRequest:
        if self.body is not None and self.body_base64:
            raise ValueError("body 与 body_base64 不能同时提供")
        if self.body_base64 and self.workspace_path:
            raise ValueError("body_base64 与 workspace_path 不能同时提供")
        if (self.body_base64 or self.workspace_path) and self.files:
            raise ValueError("files 模式下不能同时提供 body_base64 / workspace_path")
        if self.body is not None and self.workspace_path:
            raise ValueError("body 与 workspace_path 不能同时提供")
        if self.workspace_path:
            from .agent.sandbox_exec import _resolve_workspace_relative

            _resolve_workspace_relative(self.workspace_path)
        if self.body_base64:
            compact = "".join(self.body_base64.split())
            try:
                raw = base64.b64decode(compact, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ValueError("body_base64 不是合法 Base64") from exc
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("body_base64 超过 2MiB 上限")
            self.body_base64 = compact
        if (self.body_base64 or self.workspace_path) and self.method in {"GET", "HEAD", "OPTIONS"}:
            raise ValueError(f"{self.method} 请求不能携带请求体")
        if self.files:
            if self.method in {"GET", "HEAD", "OPTIONS"}:
                raise ValueError("files 仅支持 POST/PUT/PATCH 等可携带请求体的方法")
            if self.body is not None and not isinstance(self.body, dict):
                raise ValueError("files 模式下 body 必须是表单字段对象或为空")
        if (
            self.content_type
            and self.content_type.split(";", 1)[0].strip().lower()
            == "multipart/form-data"
            and not self.files
        ):
            raise ValueError("multipart/form-data 需要提供 files")
        return self

    def to_planned_probe(self, purpose: str) -> PlannedProbe:
        kwargs: dict[str, Any] = {
            "method": self.method,
            "path": self.path,
            "query": dict(self.query),
            "headers": dict(self.headers),
            "body": self.body,
            "purpose": purpose[:240],
        }
        if self.files:
            kwargs["body"] = (
                dict(self.body) if isinstance(self.body, dict) and self.body else None
            )
            return PlannedProbe(**kwargs)
        if self.body_base64:
            kwargs["body_base64"] = self.body_base64
            header_ct = next(
                (v for k, v in self.headers.items() if k.lower() == "content-type"),
                None,
            )
            kwargs["content_type"] = self.content_type or header_ct or "application/octet-stream"
            return PlannedProbe(**kwargs)
        if self.workspace_path:
            return PlannedProbe(**kwargs)
        if self.body is not None:
            kwargs["content_type"] = self.content_type or (
                "application/json" if isinstance(self.body, dict) else "text/plain"
            )
        return PlannedProbe(**kwargs)


class SpecAssertion(BaseModel):
    op: AssertionOp
    target: Literal["probe", "baseline", "follow_up"] = "probe"
    field: str = Field(default="", max_length=160)
    expected: Any = None
    description: str = Field(default="", max_length=240)


class VerificationSpec(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    cwe: str = Field(default="", max_length=40)
    category: str = Field(default="verification-spec", max_length=80)
    hypothesis_id: str = Field(default="", max_length=120)
    baseline: SpecRequest | None = None
    probe: SpecRequest
    follow_up_read: SpecRequest | None = None
    assertions: list[SpecAssertion] = Field(min_length=1, max_length=10)


class SpecResponse(BaseModel):
    method: str
    url: str
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body_text: str = ""
    exchange_id: str = ""


def _resolve_json_path(payload: Any, path: str) -> tuple[bool, Any]:
    if not path:
        return False, None
    current = payload
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return False, None
        else:
            return False, None
    return True, current


def _parse_json_safe(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


_TEMPLATE_VAR_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


def _render_string(text: str, variables: dict[str, str]) -> str:
    if not variables or "{{" not in text:
        return text
    return _TEMPLATE_VAR_RE.sub(
        lambda m: variables.get(m.group(1), m.group(0)),
        text,
    )


def _render_value(value: Any, variables: dict[str, str]) -> Any:
    if not variables:
        return value
    if isinstance(value, str):
        return _render_string(value, variables)
    if isinstance(value, dict):
        return {
            _render_string(str(k), variables): _render_value(v, variables)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_render_value(item, variables) for item in value]
    return value


def _extract_variables(resp: SpecResponse, rules: dict[str, str]) -> dict[str, str]:
    extracted: dict[str, str] = {}
    if not rules:
        return extracted
    parsed_json = _parse_json_safe(resp.body_text)
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    for var_name, expr in rules.items():
        name = str(var_name or "").strip()
        spec_expr = str(expr or "").strip()
        if not name or not spec_expr:
            continue
        val: Any = None
        if spec_expr.startswith("header:"):
            val = headers_lower.get(spec_expr[7:].strip().lower())
        elif spec_expr.startswith("regex:"):
            try:
                m = re.search(spec_expr[6:], resp.body_text)
            except re.error:
                m = None
            if m:
                val = m.group(1) if m.groups() else m.group(0)
        else:
            jpath = spec_expr[5:].strip() if spec_expr.startswith("json:") else spec_expr
            ok, found = _resolve_json_path(parsed_json, jpath)
            if ok:
                val = found
        if val is not None and str(val).strip():
            extracted[name] = str(val).strip()
    return extracted


def evaluate_spec_rigor(
    spec: VerificationSpec,
    *,
    baseline_resp: SpecResponse | None,
    probe_resp: SpecResponse,
    follow_up_resp: SpecResponse | None,
    extracted_vars: dict[str, str] | None = None,
    used_extracted_vars: bool = False,
) -> dict[str, Any]:
    """评估验证规约是否达到可自动晋升 CONFIRMED 的严谨证据门槛（不影响发现保留）。"""
    ops = {a.op for a in spec.assertions}
    targets = {a.target for a in spec.assertions}
    content_ops = {"json_field_equals", "json_field_present", "body_contains", "header_contains"}
    diff_ops = {"status_diff_from_baseline", "body_diff_from_baseline", "body_equals_baseline"}

    if follow_up_resp is not None and ("follow_up_changed" in ops or "follow_up" in targets):
        return {
            "rigorous": True,
            "rigor_tier": "state_mutation",
            "reason": "包含写后状态回读验证（baseline -> probe -> follow_up_read）",
        }
    if used_extracted_vars and extracted_vars:
        return {
            "rigorous": True,
            "rigor_tier": "multi_step_chain",
            "reason": f"包含多步变量传递因果验证（已提取并复用 {', '.join(sorted(extracted_vars))}）",
        }
    if baseline_resp is not None and (bool(ops & diff_ops) or "baseline" in targets):
        return {
            "rigorous": True,
            "rigor_tier": "differential",
            "reason": "包含对照组与实验组客观差分验证",
        }
    if bool(ops & content_ops) and probe_resp.status not in {0, 404, 410}:
        return {
            "rigorous": True,
            "rigor_tier": "strong_content_evidence",
            "reason": "包含明确响应内容/字段/响应头客观断言",
        }
    return {
        "rigorous": False,
        "rigor_tier": "weak_status_only",
        "reason": (
            "仅包含状态码断言，缺少对照组差分、写后回读、多步变量验证或响应内容特征断言；"
            "发现仍可作为待复核保留，补强断言后方可自动确认。"
        ),
    }


def evaluate_spec_assertions(
    spec: VerificationSpec,
    *,
    baseline_resp: SpecResponse | None,
    probe_resp: SpecResponse,
    follow_up_resp: SpecResponse | None = None,
) -> dict[str, Any]:
    """根据客观响应计算全部断言是否成立，失败项作为结构化反证返回。"""
    resp_map: dict[str, SpecResponse | None] = {
        "baseline": baseline_resp,
        "probe": probe_resp,
        "follow_up": follow_up_resp,
    }
    passed_list: list[dict[str, Any]] = []
    failed_list: list[dict[str, Any]] = []

    for assertion in spec.assertions:
        resp = resp_map.get(assertion.target)
        ok = False
        detail = ""
        if resp is None:
            detail = f"缺少目标响应 {assertion.target}"
        elif assertion.op == "status_in":
            allowed = assertion.expected if isinstance(assertion.expected, list) else [assertion.expected]
            allowed_ints = {int(x) for x in allowed if str(x).isdigit()}
            ok = resp.status in allowed_ints
            detail = f"实际状态码 {resp.status}，期望 {sorted(allowed_ints)}"
        elif assertion.op == "status_diff_from_baseline":
            if baseline_resp is None:
                detail = "缺少 baseline 响应，无法比对状态差分"
            else:
                ok = resp.status != baseline_resp.status
                detail = f"probe={resp.status} vs baseline={baseline_resp.status}"
        elif assertion.op == "json_field_present":
            parsed = _parse_json_safe(resp.body_text)
            exists, val = _resolve_json_path(parsed, assertion.field)
            ok = exists and val not in (None, "", [], {})
            detail = f"字段 {assertion.field} {'存在且非空' if ok else '缺失或为空'}"
        elif assertion.op == "json_field_equals":
            parsed = _parse_json_safe(resp.body_text)
            exists, val = _resolve_json_path(parsed, assertion.field)
            ok = exists and val == assertion.expected
            detail = f"字段 {assertion.field} 实际={val!r}，期望={assertion.expected!r}"
        elif assertion.op == "body_equals_baseline":
            if baseline_resp is None:
                detail = "缺少 baseline 响应，无法比对正文一致性"
            else:
                ok = (
                    200 <= resp.status < 300
                    and 200 <= baseline_resp.status < 300
                    and len(resp.body_text.strip()) >= 8
                    and resp.body_text.strip() == baseline_resp.body_text.strip()
                )
                detail = (
                    f"probe({resp.status}, {len(resp.body_text)}B) 与 "
                    f"baseline({baseline_resp.status}, {len(baseline_resp.body_text)}B) 正文{'一致' if ok else '不一致'}"
                )
        elif assertion.op == "body_diff_from_baseline":
            if baseline_resp is None:
                detail = "缺少 baseline 响应，无法比对正文差分"
            else:
                ok = resp.body_text.strip() != baseline_resp.body_text.strip()
                detail = f"正文{'存在差异' if ok else '完全相同'}"
        elif assertion.op == "body_contains":
            needle = str(assertion.expected or "")
            ok = bool(needle) and needle in resp.body_text
            detail = f"正文中{'命中' if ok else '未命中'}特征 {needle[:60]!r}"
        elif assertion.op == "header_contains":
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            hdr_val = headers_lower.get(assertion.field.lower(), "")
            needle = str(assertion.expected or "")
            ok = bool(needle) and needle.lower() in hdr_val.lower()
            detail = f"响应头 {assertion.field}={'<empty>' if not hdr_val else hdr_val[:80]}"
        elif assertion.op == "follow_up_changed":
            if follow_up_resp is None or baseline_resp is None:
                detail = "缺少 baseline 或 follow_up 响应，无法验证写后状态变化"
            elif assertion.field:
                b_ok, b_val = _resolve_json_path(_parse_json_safe(baseline_resp.body_text), assertion.field)
                f_ok, f_val = _resolve_json_path(_parse_json_safe(follow_up_resp.body_text), assertion.field)
                if assertion.expected is not None:
                    ok = f_ok and f_val == assertion.expected and (not b_ok or b_val != f_val)
                else:
                    ok = f_ok and (not b_ok or b_val != f_val)
                detail = f"回读字段 {assertion.field}: baseline={b_val!r} -> follow_up={f_val!r}"
            else:
                ok = follow_up_resp.body_text.strip() != baseline_resp.body_text.strip()
                detail = f"写后回读正文{'已变更' if ok else '无变化'}"

        record = {
            "op": assertion.op,
            "target": assertion.target,
            "field": assertion.field,
            "description": assertion.description,
            "detail": detail,
        }
        (passed_list if ok else failed_list).append(record)

    return {
        "passed": len(failed_list) == 0 and len(passed_list) > 0,
        "passed_assertions": passed_list,
        "failed_assertions": failed_list,
        "counter_evidence": [item["detail"] for item in failed_list],
    }


def _evidence_spec_dump(spec: VerificationSpec) -> dict[str, Any]:
    data = spec.model_dump()
    for section in ("baseline", "probe", "follow_up_read"):
        request = data.get(section)
        if isinstance(request, dict) and request.get("files"):
            request["files"] = summarize_upload_files(request["files"])
        if isinstance(request, dict) and request.get("body_base64"):
            raw = base64.b64decode(request["body_base64"])
            request["body_base64"] = (
                f"<{len(raw)} bytes sha256={hashlib.sha256(raw).hexdigest()[:16]}>"
            )
    return data


async def execute_verification_spec(
    spec: VerificationSpec,
    *,
    target: str,
    scopes: list[str],
    client: Any,
    session_resolver: Callable[[str], dict[str, Any] | None] | None = None,
    workspace_reader: Callable[[str], bytes] | None = None,
    guard_fn: Callable[
        [PlannedProbe, dict[str, str], list[dict[str, Any]] | None, str],
        tuple[bool, dict[str, Any] | None],
    ] | None = None,
    record_fn: Callable[[SpecRequest, SpecResponse], str] | None = None,
) -> dict[str, Any]:
    """受控执行声明式验证规约（所有请求先过 scope 与 guard_fn 门禁）。"""

    async def _send(req: SpecRequest, label: str) -> tuple[SpecResponse | None, dict[str, Any] | None]:
        base = target_base_url(target, port=req.port, scheme=req.scheme)
        path = req.path if req.path.startswith("/") else f"/{req.path}"
        url = f"{base}{path}"
        if req.query:
            url = f"{url}?{urlencode(req.query)}"
        if not target_is_authorized(url, scopes):
            return None, {"blocked": True, "reason": f"{label} 请求超出授权范围：{req.path}"}
        try:
            upload_files = decode_upload_files(req.files)
        except ValueError as exc:
            return None, {"blocked": True, "reason": f"验证规约文件参数无效：{exc}"}
        headers = dict(req.headers)
        cookies: dict[str, str] = {}
        if req.session and session_resolver is not None:
            session = session_resolver(req.session)
            if not session:
                return None, {"blocked": True, "reason": f"未知会话 {req.session}"}
            headers = {**(session.get("headers") or {}), **headers}
            cookies.update(session.get("cookies") or {})
        if upload_files:
            headers = {
                key: value
                for key, value in headers.items()
                if key.lower() != "content-type"
            }
        header_ct = next(
            (value for key, value in headers.items() if key.lower() == "content-type"),
            None,
        )
        if req.workspace_path:
            if workspace_reader is None:
                return None, {
                    "blocked": True,
                    "reason": f"{label} 当前环境不支持读取沙箱 workspace 文件",
                }
            try:
                workspace_bytes = workspace_reader(req.workspace_path)
            except (ValueError, OSError) as exc:
                return None, {"blocked": True, "reason": str(exc)}
            req = req.model_copy(
                update={
                    "body_base64": base64.b64encode(workspace_bytes).decode("ascii"),
                    "content_type": req.content_type or header_ct or "application/octet-stream",
                }
            )
            header_ct = None
        elif req.body_base64:
            req = req.model_copy(
                update={
                    "content_type": req.content_type or header_ct or "application/octet-stream",
                }
            )
        planned = req.to_planned_probe(f"verification-spec:{label}")
        if guard_fn is not None:
            allowed, block_info = guard_fn(
                planned, headers, req.files or None, base
            )
            if not allowed:
                return None, block_info or {"blocked": True, "reason": f"{label} 被安全门禁拦截"}
        kwargs: dict[str, Any] = {
            "headers": headers,
            "cookies": cookies or None,
        }
        if upload_files:
            kwargs["files"] = upload_files
            if isinstance(req.body, dict) and req.body:
                kwargs["data"] = {
                    str(key): str(value) for key, value in req.body.items()
                }
        elif req.body is not None and req.method not in {"GET", "HEAD", "OPTIONS"}:
            body_content_type = (
                (req.content_type or "application/json")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if isinstance(req.body, dict) and body_content_type == "application/json":
                kwargs["json"] = req.body
            elif isinstance(req.body, dict):
                kwargs["data"] = req.body
            else:
                kwargs["content"] = str(req.body).encode("utf-8")
            if req.content_type and not any(
                key.lower() == "content-type" for key in headers
            ):
                headers["Content-Type"] = req.content_type
                kwargs["headers"] = headers
        elif req.body_base64 and req.method not in {"GET", "HEAD", "OPTIONS"}:
            kwargs["content"] = base64.b64decode(req.body_base64)
            if req.content_type and not any(
                key.lower() == "content-type" for key in headers
            ):
                headers["Content-Type"] = req.content_type
                kwargs["headers"] = headers
        resp = await client.request(req.method, url, **kwargs)
        spec_resp = SpecResponse(
            method=req.method,
            url=url,
            status=int(resp.status_code),
            headers={str(k): str(v) for k, v in resp.headers.items()},
            body_text=resp.text[:200_000],
        )
        if record_fn is not None:
            effective_req = req.model_copy(update={"headers": headers})
            spec_resp.exchange_id = record_fn(effective_req, spec_resp)
        return spec_resp, None

    extracted_vars: dict[str, str] = {}
    used_extracted_vars = False

    def _materialize(req: SpecRequest) -> SpecRequest:
        nonlocal used_extracted_vars
        if not extracted_vars:
            return req
        raw_dump = json.dumps(req.model_dump(exclude={"extract"}), ensure_ascii=False)
        if "{{" in raw_dump:
            for key in extracted_vars:
                if f"{{{{{key}}}}}" in raw_dump:
                    used_extracted_vars = True
                    break
        rendered_path = _render_string(req.path, extracted_vars)
        validate_safe_path(rendered_path)
        return req.model_copy(
            update={
                "path": rendered_path,
                "query": _render_value(req.query, extracted_vars),
                "headers": _render_value(req.headers, extracted_vars),
                "body": _render_value(req.body, extracted_vars),
                "body_base64": _render_string(req.body_base64, extracted_vars),
                "files": _render_value(req.files, extracted_vars),
            }
        )

    baseline_resp: SpecResponse | None = None
    if spec.baseline is not None:
        baseline_resp, blocked = await _send(spec.baseline, "baseline")
        if blocked is not None:
            return {"verified": False, "blocked": True, **blocked}
        if baseline_resp is not None and spec.baseline.extract:
            extracted_vars.update(_extract_variables(baseline_resp, spec.baseline.extract))

    probe_req = _materialize(spec.probe)
    probe_resp, blocked = await _send(probe_req, "probe")
    if blocked is not None or probe_resp is None:
        return {"verified": False, "blocked": True, **(blocked or {"reason": "probe 执行失败"})}
    if spec.probe.extract:
        extracted_vars.update(_extract_variables(probe_resp, spec.probe.extract))

    follow_up_resp: SpecResponse | None = None
    if spec.follow_up_read is not None:
        follow_req = _materialize(spec.follow_up_read)
        follow_up_resp, blocked = await _send(follow_req, "follow_up")
        if blocked is not None:
            return {"verified": False, "blocked": True, **blocked}

    evaluation = evaluate_spec_assertions(
        spec,
        baseline_resp=baseline_resp,
        probe_resp=probe_resp,
        follow_up_resp=follow_up_resp,
    )
    rigor = evaluate_spec_rigor(
        spec,
        baseline_resp=baseline_resp,
        probe_resp=probe_resp,
        follow_up_resp=follow_up_resp,
        extracted_vars=extracted_vars,
        used_extracted_vars=used_extracted_vars,
    )
    evaluation["rigorous"] = rigor["rigorous"]
    evaluation["rigor_tier"] = rigor["rigor_tier"]
    evaluation["rigor_reason"] = rigor["reason"]
    evaluation["extracted_keys"] = sorted(extracted_vars.keys())
    passed_summary = "；".join(item["detail"] for item in evaluation["passed_assertions"])
    evidence = {
        "evidence_kind": "web",
        "method": probe_resp.method,
        "url": probe_resp.url,
        "status": probe_resp.status,
        "headers": probe_resp.headers,
        "traffic_exchange_id": probe_resp.exchange_id,
        "verification": (
            f"声明式验证规约全部 {len(evaluation['passed_assertions'])} 项断言通过（{rigor['rigor_tier']}）：{passed_summary}"
            if evaluation["passed"]
            else f"声明式验证规约未通过：{'；'.join(evaluation['counter_evidence'])}"
        ),
        "verification_spec": _evidence_spec_dump(spec),
        "assertion_results": evaluation,
        "baseline_exchange_id": baseline_resp.exchange_id if baseline_resp else "",
        "follow_up_exchange_id": follow_up_resp.exchange_id if follow_up_resp else "",
    }
    return {
        "verified": evaluation["passed"],
        "rigorous": rigor["rigorous"],
        "rigor_tier": rigor["rigor_tier"],
        "rigor_reason": rigor["reason"],
        "extracted_keys": sorted(extracted_vars.keys()),
        "blocked": False,
        "probe_status": probe_resp.status,
        "baseline_status": baseline_resp.status if baseline_resp else None,
        "follow_up_status": follow_up_resp.status if follow_up_resp else None,
        "exchange_id": probe_resp.exchange_id,
        "assertion_results": evaluation,
        "evidence": evidence,
    }
