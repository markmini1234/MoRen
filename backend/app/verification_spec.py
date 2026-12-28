"""声明式最小影响验证规约引擎（Phase 1）。

设计目标：
- 用结构化的「对照组（baseline）+ 最小影响实验组（probe）+ 可选写后回读（follow_up_read）+ 客观机检断言（assertions）」
  替代为每种漏洞手写硬编码复测分支。
- 所有请求强制经过 scope 与 guard_fn 校验；失败时返回具体反证（failed_assertions），供 Agent 迭代修正假设。
- 严格遵守最小影响边界：仅证明权限/输入/配置边界失守，不执行批量数据导出或后渗透操作。
"""

from __future__ import annotations

import json
from typing import Any, Callable, Literal
from urllib.parse import urlencode

from pydantic import BaseModel, Field, field_validator

from .agent.request_spec import HttpMethod, PlannedProbe
from .scope import target_is_authorized, validate_safe_path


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
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | str | None = None
    content_type: Literal[
        "application/json",
        "application/x-www-form-urlencoded",
        "text/plain",
    ] | None = None
    session: str = Field(default="", max_length=120)

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        if "://" in cleaned or "?" in cleaned or "#" in cleaned:
            raise ValueError("path 不能包含协议、查询串或片段，请将参数放入 query")
        validate_safe_path(cleaned)
        return cleaned

    def to_planned_probe(self, purpose: str) -> PlannedProbe:
        kwargs: dict[str, Any] = {
            "method": self.method,
            "path": self.path,
            "query": dict(self.query),
            "headers": dict(self.headers),
            "body": self.body,
            "purpose": purpose[:240],
        }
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


def _build_url(target: str, req: SpecRequest) -> str:
    base = target.rstrip("/")
    path = req.path if req.path.startswith("/") else f"/{req.path}"
    url = f"{base}{path}"
    if req.query:
        url = f"{url}?{urlencode(req.query)}"
    return url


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


async def execute_verification_spec(
    spec: VerificationSpec,
    *,
    target: str,
    scopes: list[str],
    client: Any,
    session_resolver: Callable[[str], dict[str, Any] | None] | None = None,
    guard_fn: Callable[[PlannedProbe, dict[str, str]], tuple[bool, dict[str, Any] | None]] | None = None,
    record_fn: Callable[[SpecRequest, SpecResponse], str] | None = None,
) -> dict[str, Any]:
    """受控执行声明式验证规约（所有请求先过 scope 与 guard_fn 门禁）。"""

    async def _send(req: SpecRequest, label: str) -> tuple[SpecResponse | None, dict[str, Any] | None]:
        url = _build_url(target, req)
        if not target_is_authorized(url, scopes):
            return None, {"blocked": True, "reason": f"{label} 请求超出授权范围：{req.path}"}
        headers = dict(req.headers)
        cookies: dict[str, str] = {}
        if req.session and session_resolver is not None:
            session = session_resolver(req.session)
            if not session:
                return None, {"blocked": True, "reason": f"未知会话 {req.session}"}
            headers = {**(session.get("headers") or {}), **headers}
            cookies.update(session.get("cookies") or {})
        planned = req.to_planned_probe(f"verification-spec:{label}")
        if guard_fn is not None:
            allowed, block_info = guard_fn(planned, headers)
            if not allowed:
                return None, block_info or {"blocked": True, "reason": f"{label} 被安全门禁拦截"}
        kwargs: dict[str, Any] = {
            "headers": headers,
            "cookies": cookies or None,
        }
        if req.body is not None and req.method not in {"GET", "HEAD", "OPTIONS"}:
            if isinstance(req.body, dict) and (req.content_type or "application/json") == "application/json":
                kwargs["json"] = req.body
            elif isinstance(req.body, dict):
                kwargs["data"] = req.body
            else:
                kwargs["content"] = str(req.body).encode("utf-8")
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

    baseline_resp: SpecResponse | None = None
    if spec.baseline is not None:
        baseline_resp, blocked = await _send(spec.baseline, "baseline")
        if blocked is not None:
            return {"verified": False, "blocked": True, **blocked}

    probe_resp, blocked = await _send(spec.probe, "probe")
    if blocked is not None or probe_resp is None:
        return {"verified": False, "blocked": True, **(blocked or {"reason": "probe 执行失败"})}

    follow_up_resp: SpecResponse | None = None
    if spec.follow_up_read is not None:
        follow_up_resp, blocked = await _send(spec.follow_up_read, "follow_up")
        if blocked is not None:
            return {"verified": False, "blocked": True, **blocked}

    evaluation = evaluate_spec_assertions(
        spec,
        baseline_resp=baseline_resp,
        probe_resp=probe_resp,
        follow_up_resp=follow_up_resp,
    )
    passed_summary = "；".join(item["detail"] for item in evaluation["passed_assertions"])
    evidence = {
        "evidence_kind": "web",
        "method": probe_resp.method,
        "url": probe_resp.url,
        "status": probe_resp.status,
        "headers": probe_resp.headers,
        "traffic_exchange_id": probe_resp.exchange_id,
        "verification": (
            f"声明式验证规约全部 {len(evaluation['passed_assertions'])} 项断言通过：{passed_summary}"
            if evaluation["passed"]
            else f"声明式验证规约未通过：{'；'.join(evaluation['counter_evidence'])}"
        ),
        "verification_spec": spec.model_dump(),
        "assertion_results": evaluation,
        "baseline_exchange_id": baseline_resp.exchange_id if baseline_resp else "",
        "follow_up_exchange_id": follow_up_resp.exchange_id if follow_up_resp else "",
    }
    return {
        "verified": evaluation["passed"],
        "blocked": False,
        "probe_status": probe_resp.status,
        "baseline_status": baseline_resp.status if baseline_resp else None,
        "follow_up_status": follow_up_resp.status if follow_up_resp else None,
        "exchange_id": probe_resp.exchange_id,
        "assertion_results": evaluation,
        "evidence": evidence,
    }
