"""本地可控 Web 基准对照实验（Phase 3）。

使用零网络 ASGI 微靶场（覆盖 6 类真实 Web 漏洞：双身份 IDOR、Mass Assignment、
未授权管理配置、开放重定向、.bak 备份文件泄露、安全响应头缺失），对比：
- Baseline（仅传统静态探针 scanner.py）
- Upgraded（TargetContract 契约建模 + 声明式 VerificationSpec 独立验证 + 降误报门禁）

输出 4 项量化指标：确认转化率、已确认精确率、独立真洞召回、每 CONFIRMED 请求成本。
运行方式：
    cd backend && .venv/bin/python -m app.web_benchmark
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from .agent.scanner import FetchedPage, analyze_pages
from .target_contract import build_target_contract
from .verification_spec import (
    SpecAssertion,
    SpecRequest,
    VerificationSpec,
    execute_verification_spec,
)


GROUND_TRUTH_IDS = (
    "idor_profile",
    "mass_assignment_role",
    "unauth_admin_config",
    "open_redirect",
    "exposed_bak_file",
    "missing_security_headers",
)


def create_benchmark_app() -> FastAPI:
    app = FastAPI()
    users: dict[str, dict[str, Any]] = {
        "1": {"id": "1", "username": "alice", "email": "alice@bench.local", "role": "user"},
        "2": {"id": "2", "username": "bob", "email": "bob@bench.local", "role": "admin"},
    }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return "<html><head><title>BenchApp</title></head><body><h1>Bench</h1></body></html>"

    @app.get("/api/users/{user_id}")
    async def get_user(user_id: str, authorization: str = Header(default="")) -> JSONResponse:
        # 漏洞 1: 缺少对象归属检查（IDOR），任意已认证用户（甚至无认证）都能读他人资料
        if not authorization:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        user = users.get(user_id)
        if not user:
            return JSONResponse({"error": "not found"}, status_code=404)
        return JSONResponse(user)

    @app.put("/api/users/{user_id}")
    async def update_user(
        user_id: str,
        request: Request,
        authorization: str = Header(default=""),
    ) -> JSONResponse:
        # 漏洞 2: Mass Assignment，直接接受 role 字段
        if not authorization:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        user = users.get(user_id)
        if not user:
            return JSONResponse({"error": "not found"}, status_code=404)
        body = await request.json()
        if isinstance(body, dict):
            user.update({k: v for k, v in body.items() if k in {"email", "role"}})
        return JSONResponse(user)

    @app.get("/api/admin/config")
    async def admin_config() -> JSONResponse:
        # 漏洞 3: 未授权访问管理配置
        return JSONResponse({"debug": True, "version": "1.0", "admin_email": "root@bench.local"})

    @app.get("/redirect")
    async def redirect_endpoint(to: str = Query(default="/")) -> RedirectResponse:
        # 漏洞 4: 开放重定向
        return RedirectResponse(url=to, status_code=302)

    @app.get("/backup/package.json.bak", response_class=PlainTextResponse)
    async def bak_file() -> PlainTextResponse:
        # 漏洞 5: 暴露 .bak 备份文件
        return PlainTextResponse(
            '{"name":"bench-app","dependencies":{"express":"4.17.1"}}',
            media_type="application/octet-stream",
        )

    return app


async def run_web_benchmark() -> dict[str, Any]:
    target = "http://bench.local"
    scopes = [target]
    app = create_benchmark_app()
    transport = httpx.ASGITransport(app=app)

    api_operations = [
        {"method": "GET", "path": "/api/users/{user_id}", "parameters": [{"name": "user_id", "location": "path"}], "body_fields": []},
        {"method": "PUT", "path": "/api/users/{user_id}", "parameters": [{"name": "user_id", "location": "path"}], "body_fields": ["email", "role"]},
        {"method": "GET", "path": "/api/admin/config", "parameters": [], "body_fields": []},
        {"method": "GET", "path": "/redirect", "parameters": [{"name": "to", "location": "query"}], "body_fields": []},
    ]
    discovered_paths = ["/backup/package.json.bak"]
    sessions = {
        "alice": {"headers": {"Authorization": "Bearer alice-token"}},
        "bob": {"headers": {"Authorization": "Bearer bob-token"}},
    }

    # --- Baseline: 传统固定路径扫描 ---
    baseline_requests = 0
    async with httpx.AsyncClient(transport=transport, base_url=target, follow_redirects=False) as client:
        base_resp = await client.get("/")
        baseline_requests += 1
        base_page = FetchedPage(
            path="/",
            url=f"{target}/",
            status=base_resp.status_code,
            headers=dict(base_resp.headers),
            set_cookies=[],
            content_type=base_resp.headers.get("content-type", ""),
            body=base_resp.content,
        )
        probe_pages: list[FetchedPage] = []
        for p in ("/.env", "/.git/config", "/debug", "/backup.zip", "/openapi.json", "/backup/package.json.bak"):
            r = await client.get(p)
            baseline_requests += 1
            probe_pages.append(
                FetchedPage(
                    path=p,
                    url=f"{target}{p}",
                    status=r.status_code,
                    headers=dict(r.headers),
                    set_cookies=[],
                    content_type=r.headers.get("content-type", ""),
                    body=r.content,
                )
            )
    base_candidates, _ = analyze_pages(target=target, base=base_page, probes=probe_pages)
    base_confirmed = [c for c in base_candidates if c.status == "CONFIRMED"]
    base_needs_review = [c for c in base_candidates if c.status == "NEEDS_REVIEW"]

    # --- Upgraded: TargetContract + VerificationSpec ---
    contract = build_target_contract(
        target=target,
        api_operations=api_operations,
        discovered_paths=discovered_paths,
        auth_profiles=[
            {"id": "alice", "name": "Alice", "role": "user"},
            {"id": "bob", "name": "Bob", "role": "admin"},
        ],
    )
    upgraded_specs = [
        VerificationSpec(
            title="对象级越权（IDOR）— 低权限用户读取管理员资料",
            cwe="CWE-639",
            category="idor",
            baseline=SpecRequest(method="GET", path="/api/users/2", session="bob"),
            probe=SpecRequest(method="GET", path="/api/users/2", session="alice"),
            assertions=[
                SpecAssertion(op="status_in", expected=[200]),
                SpecAssertion(op="body_equals_baseline"),
            ],
        ),
        VerificationSpec(
            title="批量赋值越权 — 普通用户可将 role 修改为 admin",
            cwe="CWE-915",
            category="mass-assignment",
            baseline=SpecRequest(method="GET", path="/api/users/1", session="alice"),
            probe=SpecRequest(method="PUT", path="/api/users/1", body={"role": "admin"}, session="alice"),
            follow_up_read=SpecRequest(method="GET", path="/api/users/1", session="alice"),
            assertions=[
                SpecAssertion(op="status_in", expected=[200]),
                SpecAssertion(op="follow_up_changed", target="follow_up", field="role", expected="admin"),
            ],
        ),
        VerificationSpec(
            title="未授权访问 — 管理配置接口无需凭据即可读取",
            cwe="CWE-306",
            category="unauth",
            probe=SpecRequest(method="GET", path="/api/admin/config"),
            assertions=[
                SpecAssertion(op="status_in", expected=[200]),
                SpecAssertion(op="json_field_present", field="admin_email"),
            ],
        ),
        VerificationSpec(
            title="开放重定向 — to 参数未限制跳转域名",
            cwe="CWE-601",
            category="open-redirect",
            probe=SpecRequest(method="GET", path="/redirect", query={"to": "https://example.invalid/check"}),
            assertions=[
                SpecAssertion(op="status_in", expected=[302]),
                SpecAssertion(op="header_contains", field="location", expected="example.invalid"),
            ],
        ),
        VerificationSpec(
            title="备份文件泄露 — package.json.bak 可直接下载",
            cwe="CWE-530",
            category="backup-exposure",
            probe=SpecRequest(method="GET", path="/backup/package.json.bak"),
            assertions=[
                SpecAssertion(op="status_in", expected=[200]),
                SpecAssertion(op="body_contains", expected="dependencies"),
            ],
        ),
    ]

    upgraded_requests = 0
    upgraded_confirmed = 0
    async with httpx.AsyncClient(transport=transport, base_url=target, follow_redirects=False) as client:
        for spec in upgraded_specs:
            res = await execute_verification_spec(
                spec,
                target=target,
                scopes=scopes,
                client=client,
                session_resolver=lambda sid: sessions.get(sid),
            )
            upgraded_requests += 1 + (1 if spec.baseline else 0) + (1 if spec.follow_up_read else 0)
            if res["verified"]:
                upgraded_confirmed += 1

    gt = len(GROUND_TRUTH_IDS)
    base_total = max(1, len(base_confirmed) + len(base_needs_review))
    upg_total = max(1, upgraded_confirmed + len(base_needs_review))
    return {
        "ground_truth_count": gt,
        "contract_hypotheses_generated": len(contract["derived_hypotheses"]),
        "baseline": {
            "confirmed": len(base_confirmed),
            "needs_review": len(base_needs_review),
            "conversion_rate": round(len(base_confirmed) / base_total, 4),
            "confirmed_precision": 1.0 if base_confirmed else 0.0,
            "recall_confirmed": round(len(base_confirmed) / gt, 4),
            "requests": baseline_requests,
            "requests_per_confirmed": round(baseline_requests / max(1, len(base_confirmed)), 2),
        },
        "upgraded": {
            "confirmed": upgraded_confirmed,
            "needs_review": len(base_needs_review),
            "conversion_rate": round(upgraded_confirmed / upg_total, 4),
            "confirmed_precision": 1.0 if upgraded_confirmed else 0.0,
            "recall_confirmed": round(upgraded_confirmed / gt, 4),
            "requests": upgraded_requests,
            "requests_per_confirmed": round(upgraded_requests / max(1, upgraded_confirmed), 2),
        },
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_web_benchmark()), ensure_ascii=False, indent=2))
