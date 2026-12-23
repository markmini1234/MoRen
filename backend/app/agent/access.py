from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any

import httpx

from ..scope import target_is_authorized, validate_safe_path
from ..finding_dedupe import canonical_finding_fingerprint
from .tooling import ToolFinding, ToolRunResult


MAX_ACCESS_RESPONSE_BYTES = 256 * 1024
ACCESS_TIMEOUT_SECONDS = 8.0


@dataclass(frozen=True)
class AccessResponse:
    role: str
    status: int
    content_type: str
    content_length: int
    body_sha256: str


def _access_url(target: str, path: str) -> str:
    validate_safe_path(path)
    base = target.rstrip("/")
    return base if path == "/" else f"{base}/{path.lstrip('/')}"


async def _fetch_identity(
    client: httpx.AsyncClient,
    *,
    url: str,
    role: str,
    headers: dict[str, str],
) -> AccessResponse:
    request_headers = {
        "User-Agent": "AIPentest-AccessCompare/0.1 (authorized comparison)",
        "Accept": "*/*",
        **headers,
    }
    try:
        async with client.stream("GET", url, headers=request_headers) as response:
            body = bytearray()
            async for chunk in response.aiter_bytes():
                remaining = MAX_ACCESS_RESPONSE_BYTES - len(body)
                if remaining <= 0:
                    break
                body.extend(chunk[:remaining])
                if len(chunk) >= remaining:
                    break
            digest = hashlib.sha256(bytes(body)).hexdigest()
            return AccessResponse(
                role=role,
                status=response.status_code,
                content_type=response.headers.get("content-type", "").split(";", 1)[0],
                content_length=len(body),
                body_sha256=digest,
            )
    except httpx.InvalidURL as exc:
        raise ValueError(f"请求 URL 无效：{url}") from exc


async def compare_identity_access(
    *,
    target: str,
    path: str,
    scopes: list[str],
    high_profile: dict[str, Any],
    low_profile: dict[str, Any],
    expect_low_denied: bool,
) -> ToolRunResult:
    started = time.monotonic()
    url = _access_url(target, path)
    if not target_is_authorized(url, scopes):
        raise ValueError("越权对比路径不在任务授权范围内")
    timeout = httpx.Timeout(ACCESS_TIMEOUT_SECONDS, connect=5.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        high = await _fetch_identity(
            client,
            url=url,
            role=str(high_profile["role"]),
            headers=high_profile["secret_headers"],
        )
        low = await _fetch_identity(
            client,
            url=url,
            role=str(low_profile["role"]),
            headers=low_profile["secret_headers"],
        )
    if not 200 <= high.status < 300:
        raise ValueError(
            f"高权限基线 {high_profile['name']} 未获得成功响应（HTTP {high.status}），无法进行越权对比"
        )
    findings: list[ToolFinding] = []
    suspicious = expect_low_denied and 200 <= low.status < 300
    if suspicious:
        findings.append(
            ToolFinding(
                rule_id="identity-access-parity",
                title="低权限身份可能访问受保护路径",
                severity="HIGH",
                status="NEEDS_REVIEW",
                category="broken-access-control",
                cwe="CWE-639",
                asset=target,
                endpoint=path,
                evidence={
                    "evidence_kind": "tool",
                    "method": "GET",
                    "url": url,
                    "high_profile": {
                        "role": high.role,
                        "status": high.status,
                        "content_type": high.content_type,
                        "content_length": high.content_length,
                        "body_sha256": high.body_sha256,
                    },
                    "low_profile": {
                        "role": low.role,
                        "status": low.status,
                        "content_type": low.content_type,
                        "content_length": low.content_length,
                        "body_sha256": low.body_sha256,
                    },
                    "same_body": high.body_sha256 == low.body_sha256,
                    "expect_low_denied": True,
                    "verification": (
                        "高权限身份成功访问且低权限身份同样获得 2xx 响应；"
                        "未保存响应体或凭证，需按业务权限矩阵人工确认。"
                    ),
                },
                impact="若该路径的业务策略确实禁止低权限身份访问，攻击者可直接获得越权数据或操作入口。",
                remediation="在服务端统一执行对象级与功能级授权校验，并为高低权限身份补充回归测试。",
                source="L2 Access Compare",
                fingerprint=canonical_finding_fingerprint(
                    target, "低权限身份可能访问受保护路径", path
                ),
            )
        )
    duration_ms = int((time.monotonic() - started) * 1000)
    return ToolRunResult(
        tool_id="access-compare",
        tool_name="L2 Access Compare",
        action_level=2,
        status="COMPLETED",
        exit_code=0,
        output_path="",
        findings=findings,
        coverage={
            "requests": 2,
            "redirects_followed": False,
            "high_profile": {"role": high.role, "status": high.status},
            "low_profile": {"role": low.role, "status": low.status},
            "expect_low_denied": expect_low_denied,
            "suspicious_parity": suspicious,
        },
        duration_ms=duration_ms,
    )
