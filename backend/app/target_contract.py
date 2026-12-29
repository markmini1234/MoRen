"""目标契约模型与假设驱动迭代队列（Phase 2）。

从侦察产物（OpenAPI 操作、JS 路由、Playwright 运行时 XHR、已配置认证身份、源码发现）
抽取结构化的接口与权限契约，并按风险优先级自动派生可验证假设（零硬编码靶场路径）。
"""

from __future__ import annotations

import re
from typing import Any


_PATH_PARAM_RE = re.compile(r"\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*")
_PRIVILEGE_FIELD_HINTS = {"role", "is_admin", "isadmin", "admin", "permissions", "scope", "tier", "deluxe"}
_REDIRECT_PARAM_HINTS = {"to", "url", "next", "redirect", "return", "return_url", "callback", "target"}
_SENSITIVE_PATH_HINTS = ("admin", "config", "debug", "metrics", "users", "user", "account", "order", "basket", "payment", "profile")


def build_target_contract(
    *,
    target: str,
    api_operations: list[dict[str, Any]] | None = None,
    discovered_paths: list[str] | None = None,
    browser_endpoints: list[str] | None = None,
    auth_profiles: list[dict[str, Any]] | None = None,
    upload_forms: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """构建结构化的目标接口/角色/对象契约，并派生优先级测试假设。"""
    endpoints: list[dict[str, Any]] = []
    seen_ep: set[tuple[str, str]] = set()
    object_resources: list[dict[str, Any]] = []
    write_operations: list[dict[str, Any]] = []
    redirect_candidates: list[dict[str, Any]] = []

    for op in api_operations or []:
        if not isinstance(op, dict):
            continue
        method = str(op.get("method") or "GET").upper()
        path = str(op.get("path") or "").strip()
        if not path.startswith("/"):
            continue
        key = (method, path)
        if key in seen_ep:
            continue
        seen_ep.add(key)
        params = [
            {
                "name": str(p.get("name") or ""),
                "location": str(p.get("location") or "query").lower(),
            }
            for p in (op.get("parameters") or [])
            if isinstance(p, dict) and p.get("name")
        ]
        body_fields = [str(f) for f in (op.get("body_fields") or []) if f]
        upload_fields = [
            dict(field)
            for field in (op.get("upload_fields") or [])
            if isinstance(field, dict) and str(field.get("name") or "").strip()
        ]
        has_path_param = bool(_PATH_PARAM_RE.search(path)) or any(
            p["location"] == "path" for p in params
        )
        entry = {
            "method": method,
            "path": path,
            "params": params,
            "body_fields": body_fields,
            "has_path_param": has_path_param,
            "upload_fields": upload_fields,
            "enctype": str(op.get("enctype") or ""),
        }
        endpoints.append(entry)
        if has_path_param:
            object_resources.append(entry)
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            write_operations.append(entry)
        if any(p["name"].lower() in _REDIRECT_PARAM_HINTS for p in params):
            redirect_candidates.append(entry)

    def merge_upload_fields(
        endpoint: dict[str, Any],
        file_fields: list[dict[str, Any]],
        enctype: str,
    ) -> None:
        existing = endpoint.setdefault("upload_fields", [])
        names = {
            str(item.get("name") or "")
            for item in existing
            if isinstance(item, dict)
        }
        for field in file_fields:
            name = str(field.get("name") or "").strip()
            if not name or name in names:
                continue
            existing.append(dict(field))
            names.add(name)
        if enctype and not endpoint.get("enctype"):
            endpoint["enctype"] = enctype
        if existing:
            endpoint["body_fields"] = list(
                dict.fromkeys(
                    [
                        *(endpoint.get("body_fields") or []),
                        *[
                            str(item.get("name") or "")
                            for item in existing
                            if isinstance(item, dict) and item.get("name")
                        ],
                    ]
                )
            )

    normalized_forms: list[dict[str, Any]] = []
    unscoped_forms: list[dict[str, Any]] = []
    for form in upload_forms or []:
        if not isinstance(form, dict):
            continue
        action = str(form.get("action") or "").strip().split("?", 1)[0]
        method = str(form.get("method") or "POST").upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            method = "POST"
        file_fields = [
            dict(field)
            for field in (form.get("file_fields") or [])
            if isinstance(field, dict) and str(field.get("name") or "").strip()
        ]
        enctype = str(
            form.get("enctype")
            or ("multipart/form-data" if file_fields else "")
        ).strip().lower()
        if not file_fields and enctype != "multipart/form-data":
            continue
        normalized = {
            "action": action if action.startswith("/") else "",
            "method": method,
            "enctype": enctype or "multipart/form-data",
            "file_fields": file_fields,
            "fields": [
                dict(field)
                for field in (form.get("fields") or [])
                if isinstance(field, dict) and str(field.get("name") or "").strip()
            ],
            "source": str(form.get("source") or "html-form"),
        }
        normalized_forms.append(normalized)
        if not normalized["action"]:
            unscoped_forms.append(normalized)
            continue
        key = (method, normalized["action"])
        endpoint = next(
            (
                item
                for item in endpoints
                if item["method"] == method and item["path"] == normalized["action"]
            ),
            None,
        )
        if endpoint is None:
            has_path_param = bool(
                _PATH_PARAM_RE.search(normalized["action"])
            )
            endpoint = {
                "method": method,
                "path": normalized["action"],
                "params": [],
                "body_fields": [
                    str(field.get("name") or "")
                    for field in file_fields
                    if field.get("name")
                ],
                "has_path_param": has_path_param,
                "upload_fields": [],
                "enctype": enctype,
            }
            endpoints.append(endpoint)
            seen_ep.add(key)
            if has_path_param:
                object_resources.append(endpoint)
            if method not in {"GET", "HEAD", "OPTIONS"}:
                write_operations.append(endpoint)
        merge_upload_fields(
            endpoint,
            file_fields,
            normalized["enctype"],
        )

    for raw_path in [*(discovered_paths or []), *(browser_endpoints or [])]:
        path = str(raw_path or "").strip()
        if not path.startswith("/"):
            continue
        key = ("GET", path)
        if key in seen_ep:
            continue
        seen_ep.add(key)
        entry = {
            "method": "GET",
            "path": path,
            "params": [],
            "body_fields": [],
            "has_path_param": bool(_PATH_PARAM_RE.search(path)),
        }
        endpoints.append(entry)
        if entry["has_path_param"]:
            object_resources.append(entry)

    if unscoped_forms:
        upload_path_hints = (
            "upload",
            "file",
            "image",
            "avatar",
            "photo",
            "media",
            "attachment",
            "document",
            "profile",
        )
        for endpoint in endpoints:
            lower_path = str(endpoint.get("path") or "").lower()
            if not any(hint in lower_path for hint in upload_path_hints):
                continue
            for form in unscoped_forms:
                merge_upload_fields(
                    endpoint,
                    form["file_fields"],
                    form["enctype"],
                )

    roles = [
        {
            "id": str(p.get("id") or ""),
            "name": str(p.get("name") or ""),
            "role": str(p.get("role") or ""),
        }
        for p in (auth_profiles or [])
        if isinstance(p, dict)
    ]

    hypotheses: list[dict[str, Any]] = []
    seen_hyp: set[tuple[str, str]] = set()

    def _add_hyp(kind: str, priority: int, method: str, path: str, rationale: str, suggested_assertions: list[str]) -> None:
        hkey = (kind, f"{method} {path}")
        if hkey in seen_hyp or len(hypotheses) >= 40:
            return
        seen_hyp.add(hkey)
        hypotheses.append(
            {
                "id": f"chyp_{len(hypotheses) + 1:02d}",
                "kind": kind,
                "priority": priority,
                "method": method,
                "path": path,
                "status": "untested",
                "rationale": rationale,
                "suggested_assertions": suggested_assertions,
            }
        )

    # 1. 对象级越权（IDOR/BOLA）：带路径参数的对象端点
    for obj in object_resources[:12]:
        _add_hyp(
            "idor_bola",
            90 if len(roles) >= 2 else 75,
            obj["method"],
            obj["path"],
            f"对象资源端点 {obj['method']} {obj['path']} 包含实例标识参数，需验证跨账号/低权限隔离边界",
            ["status_in", "body_equals_baseline"],
        )

    # 2. 批量赋值（Mass Assignment）：含用户/资料/注册类写接口
    for wop in write_operations[:12]:
        fields_lower = {f.lower() for f in wop["body_fields"]}
        path_lower = wop["path"].lower()
        if fields_lower & _PRIVILEGE_FIELD_HINTS or any(k in path_lower for k in ("user", "register", "profile", "account")):
            _add_hyp(
                "mass_assignment",
                88,
                wop["method"],
                wop["path"],
                f"写接口 {wop['method']} {wop['path']} 涉及账号/角色字段，需验证是否接受非预期特权属性赋值",
                ["status_in", "json_field_equals", "follow_up_changed"],
            )

    for endpoint in endpoints:
        upload_fields = endpoint.get("upload_fields") or []
        if not upload_fields:
            continue
        field_names = ", ".join(
            str(field.get("name") or "")
            for field in upload_fields
            if isinstance(field, dict) and field.get("name")
        )
        _add_hyp(
            "file_upload",
            86,
            str(endpoint.get("method") or "POST"),
            str(endpoint.get("path") or ""),
            (
                f"上传接口 {endpoint.get('method')} {endpoint.get('path')} "
                f"使用 {endpoint.get('enctype') or 'multipart/form-data'}，"
                f"文件字段 {field_names or '未命名'}，需验证认证/类型/扩展名/大小边界"
            ),
            ["status_in", "json_field_present", "body_contains", "follow_up_changed"],
        )

    # 3. 敏感端点未授权访问（BFLA / Unauth）
    for ep in endpoints[:30]:
        if any(hint in ep["path"].lower() for hint in _SENSITIVE_PATH_HINTS):
            _add_hyp(
                "unauth_or_bfla",
                85,
                ep["method"],
                ep["path"],
                f"敏感语义路径 {ep['method']} {ep['path']} 需验证无凭据/低权限访问是否被拒绝",
                ["status_in", "json_field_present", "body_equals_baseline"],
            )

    # 4. 开放重定向参数校验
    for rop in redirect_candidates[:6]:
        _add_hyp(
            "open_redirect",
            72,
            rop["method"],
            rop["path"],
            f"端点 {rop['path']} 接收跳转类查询参数，需验证 Location 白名单边界",
            ["status_in", "header_contains"],
        )

    hypotheses.sort(key=lambda item: item["priority"], reverse=True)
    return {
        "target": target,
        "endpoint_count": len(endpoints),
        "object_resource_count": len(object_resources),
        "write_operation_count": len(write_operations),
        "role_count": len(roles),
        "roles": roles,
        "endpoints": endpoints[:60],
        "derived_hypotheses": hypotheses,
        "upload_forms": normalized_forms[:80],
    }


_COVERAGE_DOMAINS: tuple[dict[str, Any], ...] = (
    {
        "id": "auth_session",
        "label": "认证与会话（登录/JWT/口令重置/2FA）",
        "path_hints": ("login", "auth", "token", "jwt", "session", "password", "reset", "whoami", "2fa", "totp", "oauth"),
        "finding_hints": ("jwt", "auth", "login", "password", "弱口令", "认证", "会话", "重置", "2fa"),
        "suggested_next": "测试登录绕过、弱口令、JWT alg=none/签名校验、口令重置与会话固定",
    },
    {
        "id": "access_control",
        "label": "越权与访问控制（IDOR/BOLA/BFLA）",
        "path_hints": ("admin", "user", "users", "account", "profile", "order", "basket", "cart", "address", "card", "wallet"),
        "finding_hints": ("idor", "bola", "bfla", "越权", "未授权", "access control"),
        "suggested_next": "对比匿名/低权/高权会话对对象资源与管理端点的访问隔离",
    },
    {
        "id": "injection",
        "label": "注入类（SQLi/NoSQL/SSTi/XXE/路径穿越）",
        "path_hints": ("search", "query", "filter", "sort", "report", "template", "xml", "file", "download", "export"),
        "finding_hints": ("sql", "nosql", "ssti", "xxe", "injection", "traversal", "注入", "穿越"),
        "suggested_next": "对搜索/过滤/JSON/XML 入口做 SQLi、NoSQL 操作符($ne/$gt)、SSTi、XXE 最小影响差分测试",
    },
    {
        "id": "file_backup_exposure",
        "label": "文件暴露、备份与上传校验",
        "path_hints": (
            ".bak",
            ".old",
            ".sql",
            ".env",
            ".git",
            "backup",
            "upload",
            "complaint",
            "ftp",
            "assets",
            "static",
            "files",
            "file",
            "image",
            "avatar",
            "media",
            "attachment",
            "document",
        ),
        "finding_hints": ("backup", "directory", "upload", "file", "备份", "目录", "上传", "文件"),
        "suggested_next": "检查目录列表、备份文件后缀、空字节/双编码绕过及文件上传类型/大小/XML/ZIP 校验",
    },
    {
        "id": "business_logic",
        "label": "业务逻辑、批量赋值与反自动化",
        "path_hints": ("register", "coupon", "discount", "checkout", "order", "quantity", "price", "feedback", "captcha", "like", "review"),
        "finding_hints": ("mass assignment", "business", "coupon", "captcha", "rate", "quantity", "批量赋值", "业务", "优惠券", "验证码", "负数"),
        "suggested_next": "验证注册/更新批量赋值、负数/零价/越界数量、优惠券伪造/过期与验证码/限流绕过",
    },
    {
        "id": "client_frontend",
        "label": "前端路由、JS 源码、XSS 与开放重定向",
        "path_hints": ("redirect", "next=", "callback=", "main.js", "vendor.js", ".js.map", "score-board"),
        "finding_hints": ("xss", "csp", "cors", "redirect", "dom", "source map", "跨站", "重定向"),
        "suggested_next": "调用 browser_recon 发现 SPA 路由与隐藏接口，排查反射/存储/DOM XSS、CSP 与开放重定向",
    },
    {
        "id": "dependency_config",
        "label": "依赖供应链（SCA）、配置与报错堆栈",
        "path_hints": ("package.json", "metrics", "swagger", "openapi", "application-configuration", "actuator"),
        "finding_hints": ("cve", "dependency", "library", "stack", "header", "config", "依赖", "堆栈", "配置", "响应头"),
        "suggested_next": "提取 package.json/JS 库版本调用 dependency_audit 排查已知 CVE，检查调试配置与异常堆栈",
    },
    {
        "id": "ai_modern_api",
        "label": "AI/Chatbot、GraphQL 与废弃/现代接口",
        "path_hints": ("chatbot", "chat", "bot", "llm", "prompt", "graphql", "web3", "b2b", "deprecated", "restfull"),
        "finding_hints": ("prompt", "chatbot", "llm", "graphql", "deprecated", "web3", "废弃"),
        "suggested_next": "检查对话/AI 接口提示词注入与越权、GraphQL 内省、废弃版本接口及弱防护 API",
    },
)

_EXPOSED_FILE_RE = re.compile(
    r"""(?i)\b([a-z0-9_.\-/]{2,80}\.(?:bak|old|orig|sql|md|json|ya?ml|env|conf|cfg|log|zip|tar|gz|kdbx|xml|csv|txt))\b"""
)


_HYPOTHESIS_DOMAIN_KINDS: dict[str, tuple[str, ...]] = {
    "idor_bola": ("access_control",),
    "unauth_or_bfla": ("access_control", "auth_session"),
    "mass_assignment": ("business_logic",),
    "open_redirect": ("client_frontend",),
    "file_upload": ("file_backup_exposure",),
}


def domain_contract_slice(
    contract: dict[str, Any] | None,
    domain_ids: tuple[str, ...] | list[str],
) -> dict[str, Any]:
    """从完整 TargetContract 切出指定安全域的端点、假设与角色，供专职 Worker 使用。"""
    contract = contract or {}
    wanted = [str(domain_id) for domain_id in domain_ids]
    specs = [spec for spec in _COVERAGE_DOMAINS if spec["id"] in wanted]
    hints = tuple(
        str(hint).lower() for spec in specs for hint in spec["path_hints"]
    )
    endpoints = [
        endpoint
        for endpoint in (contract.get("endpoints") or [])
        if isinstance(endpoint, dict)
        and any(hint in str(endpoint.get("path") or "").lower() for hint in hints)
    ]
    if len(endpoints) < 8:
        seen = {
            (str(endpoint.get("method") or ""), str(endpoint.get("path") or ""))
            for endpoint in endpoints
        }
        for endpoint in contract.get("endpoints") or []:
            if not isinstance(endpoint, dict):
                continue
            key = (
                str(endpoint.get("method") or ""),
                str(endpoint.get("path") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(endpoint)
            if len(endpoints) >= 12:
                break
    hypotheses = [
        hypothesis
        for hypothesis in (contract.get("derived_hypotheses") or [])
        if isinstance(hypothesis, dict)
        and set(
            _HYPOTHESIS_DOMAIN_KINDS.get(str(hypothesis.get("kind") or ""), ())
        )
        & set(wanted)
    ]
    return {
        "target": str(contract.get("target") or ""),
        "domains": [
            {
                "id": spec["id"],
                "label": spec["label"],
                "suggested_next": spec["suggested_next"],
            }
            for spec in specs
        ],
        "endpoints": endpoints[:24],
        "derived_hypotheses": hypotheses[:12],
        "roles": contract.get("roles") or [],
        "endpoint_count": len(endpoints),
    }


def compute_domain_coverage_ledger(
    *,
    contract: dict[str, Any] | None,
    traffic_rows: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    tool_executions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """按 8 个通用 Web 安全域统计实时覆盖账本，驱动 Agent 逐域清账。"""
    tool_ids = {
        str(ex.get("tool_id") or "")
        for ex in (tool_executions or [])
        if str(ex.get("status") or "").upper() == "COMPLETED"
    }
    traffic_urls = [
        f"{str(r.get('method') or 'GET').upper()} {str(r.get('url') or '').lower()}"
        for r in traffic_rows
        if int(r.get("response_status") or 0) > 0
        and int(r.get("response_status") or 0) not in {404, 410}
    ]
    finding_blobs = [
        f"{str(f.get('title') or '')} {str(f.get('endpoint') or '')} {str(f.get('category') or '')}".lower()
        for f in findings
    ]
    contract_paths = [
        str(ep.get("path") or "").lower()
        for ep in ((contract or {}).get("endpoints") or [])
        if isinstance(ep, dict)
    ]

    domains_out: list[dict[str, Any]] = []
    untouched: list[str] = []
    partial: list[str] = []
    for spec in _COVERAGE_DOMAINS:
        did = spec["id"]
        p_hints = spec["path_hints"]
        f_hints = spec["finding_hints"]

        t_hits = sum(1 for u in traffic_urls if any(h in u for h in p_hints))
        f_hits = sum(1 for b in finding_blobs if any(h in b for h in f_hints))
        c_hits = sum(1 for p in contract_paths if any(h in p for h in p_hints))

        if did == "client_frontend" and ("browser-verify" in tool_ids or "browser-recon" in tool_ids):
            t_hits += 4
        if did == "dependency_config" and "dependency-audit" in tool_ids:
            t_hits += 6

        if did == "client_frontend" and "browser-verify" not in tool_ids and f_hits == 0:
            status = "untouched" if t_hits == 0 else "partial"
            (untouched if status == "untouched" else partial).append(did)
        elif did == "dependency_config" and "dependency-audit" not in tool_ids and f_hits == 0:
            status = "untouched" if t_hits == 0 else "partial"
            (untouched if status == "untouched" else partial).append(did)
        elif f_hits >= 2 or (f_hits >= 1 and t_hits >= 12) or t_hits >= 20:
            status = "covered"
        elif t_hits >= 1 or f_hits >= 1:
            status = "partial"
            partial.append(did)
        else:
            status = "untouched"
            untouched.append(did)

        domains_out.append(
            {
                "id": did,
                "label": spec["label"],
                "status": status,
                "traffic_hits": t_hits,
                "finding_count": f_hits,
                "contract_endpoints": c_hits,
                "suggested_next": spec["suggested_next"],
            }
        )

    return {
        "domains": domains_out,
        "untouched_domains": untouched,
        "partial_domains": partial,
        "covered_count": sum(1 for d in domains_out if d["status"] == "covered"),
        "total_domains": len(domains_out),
    }


def derive_follow_up_leads(
    *,
    traffic_rows: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    tool_executions: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """根据已有真实响应自动提取“顺藤摸瓜”链式深挖线索（零硬编码靶场路径）。"""
    leads: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    kind_counts: dict[str, int] = {}
    tool_ids = {
        str(ex.get("tool_id") or "")
        for ex in (tool_executions or [])
        if str(ex.get("status") or "").upper() == "COMPLETED"
    }

    def _add(kind: str, target_hint: str, action: str, priority: int) -> None:
        key = (kind, target_hint)
        if key in seen or kind_counts.get(kind, 0) >= 3 or len(leads) >= 12:
            return
        seen.add(key)
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        leads.append(
            {
                "kind": kind,
                "target": target_hint,
                "priority": priority,
                "action": action,
            }
        )

    # 1. 从目录列表 / 静态响应中发现暴露文件 -> 拉取并解析（含 dependency_audit）
    fetched_urls = {str(r.get("url") or "") for r in traffic_rows}
    for row in traffic_rows[-200:]:
        status = int(row.get("response_status") or 0)
        if status <= 0:
            continue
        url = str(row.get("url") or "")
        preview = str(row.get("response_preview") or "")
        if not preview:
            continue
        lower_preview = preview.lower()
        if status == 200 and ("index of" in lower_preview or "listing directory" in lower_preview or ".bak" in lower_preview):
            for match in _EXPOSED_FILE_RE.findall(preview)[:6]:
                filename = match.lstrip("/")
                if not any(filename in u for u in fetched_urls):
                    hint = f"{url.rstrip('/')}/{filename}"
                    extra = "，若含依赖清单请调用 dependency_audit 排查 CVE" if "package" in filename.lower() else ""
                    _add(
                        "exposed_file_fetch",
                        hint,
                        f"在 {url} 响应中发现暴露文件 {filename}，建议拉取内容（若遇后缀拦截可测试空字节/双编码绕过）提取密钥/配置/依赖{extra}",
                        92,
                    )
        # 2. 发现 500 堆栈/数据库报错（排除纯路由不存在的 Unexpected path）-> 深挖同端点及同类参数注入
        if (
            status >= 500
            and "unexpected path" not in lower_preview
            and any(k in lower_preview for k in ("sql", "sequelize", "sqlite", "syntax error", "traceback", "mongo"))
        ):
            _add(
                "error_driven_injection",
                url,
                f"端点 {url} 返回 500 数据库/解析报错特征，建议用 probe_batch/verify_spec 做布尔/报错差分注入验证",
                88,
            )

    # 3. 尚未执行 browser_recon 或 dependency_audit -> 提示补齐前端与依赖感知
    if "browser-recon" not in tool_ids:
        _add(
            "browser_surface",
            "/",
            "尚未调用 browser_recon，建议执行一次受控浏览器侦察以发现 SPA 隐藏路由、XHR 接口与前端脚本",
            85,
        )
    if "dependency-audit" not in tool_ids:
        _add(
            "dependency_sca",
            "dependencies",
            "尚未调用 dependency_audit，建议将侦察到的前端 JS 或 package.json 交给 dependency_audit 匹配已知 CVE",
            80,
        )

    # 4. 已有高危/严重待复核发现且尚未跑 verify_spec -> 提示补严谨对照验证
    for f in findings:
        if str(f.get("status") or "").upper() != "NEEDS_REVIEW":
            continue
        if str(f.get("severity") or "").upper() not in {"CRITICAL", "HIGH"}:
            continue
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        if not isinstance(ev.get("verification_spec"), dict):
            ep = str(f.get("endpoint") or "")
            _add(
                "verify_high_value_finding",
                ep,
                f"高危待复核发现「{str(f.get('title') or '')[:40]}」尚未跑声明式对照验证，建议调用 verify_spec（baseline+probe 或多步 extract）取铁证",
                86,
            )

    leads.sort(key=lambda item: item["priority"], reverse=True)
    return leads
