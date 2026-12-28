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
        has_path_param = bool(_PATH_PARAM_RE.search(path)) or any(
            p["location"] == "path" for p in params
        )
        entry = {
            "method": method,
            "path": path,
            "params": params,
            "body_fields": body_fields,
            "has_path_param": has_path_param,
        }
        endpoints.append(entry)
        if has_path_param:
            object_resources.append(entry)
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            write_operations.append(entry)
        if any(p["name"].lower() in _REDIRECT_PARAM_HINTS for p in params):
            redirect_candidates.append(entry)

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
    }
