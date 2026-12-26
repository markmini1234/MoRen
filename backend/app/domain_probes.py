from __future__ import annotations

import re
from typing import Any

from .agent.request_spec import PlannedProbe


URL_FIELD_MARKERS = (
    "url",
    "uri",
    "link",
    "redirect",
    "callback",
    "webhook",
    "next",
    "target",
)
FILE_FIELD_MARKERS = (
    "file",
    "upload",
    "attachment",
    "document",
    "path",
)
BUSINESS_FIELD_MARKERS = (
    "quantity",
    "amount",
    "price",
    "balance",
    "coupon",
    "order",
    "limit",
    "status",
)
OBJECT_FIELD_MARKERS = (
    "id",
    "user",
    "owner",
    "account",
    "tenant",
    "book",
)
CREDENTIAL_FIELD_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "email",
    "credential",
    "secret",
)
PRIVILEGE_FIELD_CANDIDATES = (
    "admin",
    "is_admin",
    "isadmin",
    "is_superuser",
    "role",
    "roles",
    "permissions",
    "is_staff",
    "verified",
)
PATH_PARAMETER = re.compile(r"\{([^{}]+)\}")
PATH_INJECTION_VALUE = "'"


def _field_match(name: str, markers: tuple[str, ...]) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in markers)


def _representative_path_value(
    field_name: str,
    known_values: dict[str, str],
) -> str:
    lowered = field_name.lower()
    if lowered in {"username", "user", "user_name", "login"}:
        return "admin"
    if lowered in {"book_title", "title", "book", "slug", "name"}:
        return "bookTitle1"
    if any(marker in lowered for marker in ("id", "uuid", "key")):
        return "1"
    known = known_values.get(field_name.strip().lower(), "")
    if known:
        return known
    return "admin"


def _login_path_for(operations: list[dict[str, Any]]) -> str:
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        path = str(operation.get("path") or "")
        if str(operation.get("method") or "").upper() != "POST":
            continue
        if any(
            marker in path.lower()
            for marker in ("/login", "/signin", "/auth/token", "/session")
        ):
            return path
    return "/login"


def _operation_path_value(
    operation: dict[str, Any],
    field_name: str,
    known_values: dict[str, str],
) -> str:
    known = known_values.get(field_name.strip().lower(), "")
    if known:
        return known
    for parameter in operation.get("parameters") or []:
        if not isinstance(parameter, dict):
            continue
        if str(parameter.get("name") or "") != field_name:
            continue
        example = str(parameter.get("example") or "").strip()
        if example and example.lower() not in {
            "nonexistent",
            "unknown",
            "example",
            "string",
            "null",
            "none",
        }:
            return example
    return _representative_path_value(field_name, known_values)


def _request_variants(
    operation: dict[str, Any],
    field_name: str,
    control_value: str,
    test_value: str,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    method = str(operation.get("method") or "GET").upper()
    path = str(operation.get("path") or "")
    if not path.startswith("/"):
        return None
    parameters = [
        item
        for item in operation.get("parameters") or []
        if isinstance(item, dict)
    ]
    parameter = next(
        (
            item
            for item in parameters
            if str(item.get("name") or "") == field_name
        ),
        None,
    )
    location = str((parameter or {}).get("location") or "").lower()
    if location == "path" or "{" + field_name + "}" in path:
        if method in {"GET", "HEAD", "OPTIONS"} and not parameter:
            return None
        control_path = path.replace(
            "{" + field_name + "}",
            control_value,
        )
        test_path = path.replace(
            "{" + field_name + "}",
            test_value,
        )
        return (
            {"method": method, "path": control_path},
            {"method": method, "path": test_path},
        )
    if location == "query":
        return (
            {
                "method": method,
                "path": path,
                "query": {field_name: control_value},
            },
            {
                "method": method,
                "path": path,
                "query": {field_name: test_value},
            },
        )
    if location in {"body", "formdata"} or field_name in (
        operation.get("body_fields") or []
    ):
        if method in {"GET", "HEAD", "OPTIONS"}:
            return None
        content_type = (
            "application/x-www-form-urlencoded"
            if field_name in (operation.get("form_fields") or [])
            else "application/json"
        )
        sibling_fields = [
            str(name)
            for name in (operation.get("body_fields") or [])
            if str(name) != field_name and not str(name).startswith("[]")
        ]
        return (
            {
                "method": method,
                "path": path,
                "body": {
                    field_name: control_value,
                    **{name: "probe" for name in sibling_fields},
                },
                "content_type": content_type,
            },
            {
                "method": method,
                "path": path,
                "body": {
                    field_name: test_value,
                    **{name: "probe" for name in sibling_fields},
                },
                "content_type": content_type,
            },
        )
    return None


def build_domain_probes(
    operations: list[dict[str, Any]],
    *,
    domains: set[str] | list[str],
    auth_profiles: list[dict[str, Any]] | None = None,
    known_path_values: dict[str, str] | None = None,
    victim_username: str = "",
    victim_password: str = "",
    max_probes: int = 10,
) -> list[PlannedProbe]:
    wanted = set(domains)
    profiles = [
        profile
        for profile in (auth_profiles or [])
        if profile.get("id")
    ]
    default_auth_profile_id = str(profiles[0]["id"]) if profiles else ""
    known_values = {
        str(key).strip().lower(): str(value)
        for key, value in (known_path_values or {}).items()
        if str(value).strip()
    }
    victim = victim_username.strip()
    probes: list[PlannedProbe] = []
    seen: set[str] = set()
    path_field_seen: set[str] = set()
    injection_user_pending = any(
        isinstance(op, dict)
        and any(
            isinstance(param, dict)
            and str(param.get("location") or "").lower() == "path"
            and any(
                marker in str(param.get("name") or "").lower()
                for marker in ("user", "login", "name", "account")
            )
            and bool(known_values.get(str(param.get("name") or "").strip().lower()))
            for param in (op.get("parameters") or [])
        )
        for op in operations
    )
    takeover_seen = False
    seeded_index = 1
    quota_total = max(max_probes, 12)
    budget = {
        "access_control": max(8, int(quota_total * 0.4)),
        "injection": max(8, int(quota_total * 0.4)),
        "other": max(4, quota_total - max(8, int(quota_total * 0.4)) - max(8, int(quota_total * 0.4))),
    }
    _DOMAIN_ALIASES = {
        "auth": "access_control",
        "auth_session": "access_control",
        "authorization": "access_control",
        "mass_assignment": "access_control",
        "file": "file_deserialization",
        "upload": "file_deserialization",
        "deserialization": "file_deserialization",
        "logic": "business_logic",
    }
    wanted = {_DOMAIN_ALIASES.get(item, item) for item in wanted}

    def append(
        raw_control: dict[str, Any],
        raw_test: dict[str, Any],
        *,
        validation_kind: str,
        purpose: str,
        confidence: str = "medium",
        auth_profile_id: str = "",
        control_auth_profile_id: str = "",
        auth_differing_headers: tuple[str, ...] = (),
        path_variant: bool = False,
        semantic: str = "",
        effect_probe: dict[str, Any] | None = None,
    ) -> None:
        if len(probes) >= max_probes:
            return
        bucket = (
            "access_control"
            if semantic in {"mass_assignment", "object_ownership"}
            or validation_kind == "authorization_delta"
            else "injection"
            if validation_kind in {"error_signature", "response_marker"}
            else "other"
        )
        if budget[bucket] <= 0:
            return
        if raw_test.get("path", "").startswith("http"):
            return
        try:
            control = {
                **raw_control,
                "auth_profile_id": (
                    control_auth_profile_id or default_auth_profile_id
                ),
            }
            if auth_differing_headers:
                control["auth_differing_headers"] = list(
                    auth_differing_headers
                )
            validation_payload: dict[str, Any] = {
                "kind": validation_kind,
                "control": control,
            }
            if path_variant:
                validation_payload["path_variant"] = True
            if effect_probe:
                validation_payload["effect_probe"] = effect_probe
            probe = PlannedProbe(
                **raw_test,
                purpose=purpose[:240],
                semantic=semantic,
                auth_profile_id=(
                    auth_profile_id or default_auth_profile_id
                ),
                validation=validation_payload,
            )
        except ValueError:
            return
        if probe.canonical_key in seen:
            return
        seen.add(probe.canonical_key)
        budget[bucket] -= 1
        probes.append(probe)

    def _generate(operations: list[dict[str, Any]], focus: str) -> None:
        for operation in operations:
            if len(probes) >= max_probes:
                return
            _generate_for_operation(operation, focus)

    def _generate_for_operation(
        operation: dict[str, Any],
        focus: str,
    ) -> None:
        nonlocal seeded_index, injection_user_pending, takeover_seen
        if not isinstance(operation, dict):
            return
        method = str(operation.get("method") or "GET").upper()
        path = str(operation.get("path") or "")
        if not path.startswith("/"):
            return
        parameters = [
            item
            for item in operation.get("parameters") or []
            if isinstance(item, dict) and item.get("name")
        ]
        body_fields = [
            str(field)
            for field in operation.get("body_fields") or []
            if field
        ]
        field_names = [
            *[str(item["name"]) for item in parameters],
            *body_fields,
        ]
        if "injection" in wanted and focus in {"", "injection"}:
            path_field = next(
                (
                    str(item["name"])
                    for item in parameters
                    if str(item.get("location") or "").lower() == "path"
                ),
                "",
            )
            if path_field and any(
                marker in path_field.lower()
                for marker in ("user", "login", "name", "account")
            ):
                if not known_values.get(path_field.strip().lower()):
                    return
            if (
                path_field
                and not any(
                    marker in path_field.lower()
                    for marker in ("user", "login", "name", "account")
                )
                and injection_user_pending
            ):
                path_field = ""
            if path_field:
                path_control = _operation_path_value(
                    operation, path_field, known_values
                )
                if path_control and path_control not in path_field_seen:
                    path_field_seen.add(path_control)
                    path_variants = _request_variants(
                        operation,
                        path_field,
                        path_control,
                        f"{path_control}{PATH_INJECTION_VALUE}",
                    )
                    if path_variants:
                        if any(
                            marker in path_field.lower()
                            for marker in ("user", "login", "name", "account")
                        ):
                            injection_user_pending = False
                        append(
                            path_variants[0],
                            path_variants[1],
                            validation_kind="error_signature",
                            path_variant=True,
                            purpose=(
                                f"验证 {method} {path} 路径参数 {path_field} 的报错注入边界"
                            ),
                        )
            marker_fields = [
                name for name in field_names
                if not _field_match(name, URL_FIELD_MARKERS)
                and name not in {path_field}
            ]
            for field_name in marker_fields[:2]:
                variants = _request_variants(
                    operation, field_name, "probe", "{{PROBE_NONCE}}"
                )
                if variants:
                    append(
                        variants[0],
                        variants[1],
                        validation_kind="response_marker",
                        purpose=(
                            f"验证 {method} {path} 字段 {field_name} 的输入反射边界"
                        ),
                    )
            for error_candidate in marker_fields[:4]:
                err_variants = _request_variants(
                    operation, error_candidate, "probe1", "probe1'"
                )
                if err_variants:
                    append(
                        err_variants[0],
                        err_variants[1],
                        validation_kind="error_signature",
                        purpose=(
                            f"验证 {method} {path} 字段 {error_candidate} 的 SQL 报错注入边界"
                        ),
                    )
                true_variants = _request_variants(
                    operation, error_candidate, "probe1", "probe1' AND '1'='1"
                )
                false_variants = _request_variants(
                    operation, error_candidate, "probe1", "probe1' AND '1'='2"
                )
                if true_variants and false_variants:
                    append(
                        false_variants[1],
                        true_variants[1],
                        validation_kind="length_delta",
                        purpose=(
                            f"验证 {method} {path} 字段 {error_candidate} 的布尔 SQL 盲注差分"
                        ),
                    )
        if (
            "access_control" in wanted
            and body_fields
            and method == "POST"
        ):
            if any(
                marker in path.lower()
                for marker in ("/login", "/signin", "/auth", "/token")
            ):
                body_fields = []
            if not any(
                marker in path.lower()
                for marker in ("/user", "/account", "/member", "/profile", "/admin")
            ):
                body_fields = []
        if (
            "access_control" in wanted
            and body_fields
            and method == "POST"
        ):
            privilege_field = next(
                (
                    name
                    for name in PRIVILEGE_FIELD_CANDIDATES
                    if name not in body_fields
                ),
                "admin",
            )
            probe_user = f"probe{seeded_index}"
            probe_pass = "probe-pass-1"
            control_user = f"{probe_user}ctrl"
            payload = {
                field: (
                    probe_user
                    if "user" in field.lower() or "login" in field.lower()
                    else probe_pass
                    if "pass" in field.lower()
                    else f"{probe_user}@example.com"
                    if "mail" in field.lower()
                    else "probe"
                )
                for field in body_fields
            }
            payload[privilege_field] = True
            control_payload = {
                field: (
                    control_user
                    if "user" in field.lower() or "login" in field.lower()
                    else f"{control_user}@example.com"
                    if "mail" in field.lower()
                    else value
                )
                for field, value in payload.items()
                if field != privilege_field
            }
            append(
                {
                    "method": method,
                    "path": path,
                    "body": control_payload,
                    "content_type": "application/json",
                },
                {
                    "method": method,
                    "path": path,
                    "body": payload,
                    "content_type": "application/json",
                },
                validation_kind="status_delta",
                purpose=(
                    f"验证 {method} {path} 是否接受客户端提交的 "
                    f"{privilege_field} 提权字段"
                ),
                semantic="mass_assignment",
                effect_probe={
                    "method": "POST",
                    "path": "/users/v1/login",
                    "body": {
                        field: value
                        for field, value in payload.items()
                        if "user" in field.lower()
                        or "login" in field.lower()
                        or "pass" in field.lower()
                    },
                    "expect_field": privilege_field,
                    "expect_value": "true",
                },
            )
            seeded_index += 1
        if "business_logic" in wanted and (
            method not in {"GET", "HEAD", "OPTIONS"} or body_fields
        ):
            field_name = next(
                (
                    field
                    for field in field_names
                    if _field_match(field, BUSINESS_FIELD_MARKERS)
                ),
                field_names[0] if field_names else "",
            )
            if field_name:
                variants = _request_variants(
                    operation,
                    field_name,
                    "1",
                    "0",
                )
                if variants:
                    append(
                        variants[0],
                        variants[1],
                        validation_kind="status_delta",
                        purpose=(
                            f"验证 {method} {path} 字段 {field_name} 的业务规则边界"
                        ),
                    )
        if "ssrf" in wanted:
            field_name = next(
                (
                    field
                    for field in field_names
                    if _field_match(field, URL_FIELD_MARKERS)
                ),
                "",
            )
            if field_name:
                variants = _request_variants(
                    operation,
                    field_name,
                    "http://127.0.0.1:9/",
                    "http://127.0.0.1:1/",
                )
                if variants:
                    append(
                        variants[0],
                        variants[1],
                        validation_kind="status_delta",
                        purpose=(
                            f"验证 {method} {path} 字段 {field_name} 的出站请求边界"
                        ),
                    )
        if "file_deserialization" in wanted:
            field_name = next(
                (
                    field
                    for field in field_names
                    if _field_match(field, FILE_FIELD_MARKERS)
                ),
                "",
            )
            if field_name:
                variants = _request_variants(
                    operation,
                    field_name,
                    "probe",
                    "probe-" + ("x" * 48),
                )
                if variants:
                    append(
                        variants[0],
                        variants[1],
                        validation_kind="length_delta",
                        purpose=(
                            f"验证 {method} {path} 文件/路径字段 {field_name} 的边界"
                        ),
                    )
        if (
            "access_control" in wanted
            and len(profiles) >= 2
            and focus in {"", "access_control"}
        ):
            if method in {"GET", "HEAD", "OPTIONS"} and any(
                str(item.get("location") or "").lower() == "path"
                for item in parameters
            ) and any(
                marker in path.lower()
                for marker in ("/password", "/email", "/role", "/admin")
            ):
                return
            if any(item.get("location") == "path" for item in parameters):
                field_name = next(
                    (
                        str(item["name"])
                        for item in parameters
                        if str(item.get("location") or "").lower() == "path"
                    ),
                    "",
                )
                if field_name:
                    is_identity_field = any(
                        marker in field_name.lower()
                        for marker in ("user", "login", "name", "account")
                    )
                    identifier = (
                        victim
                        if victim and is_identity_field
                        else _operation_path_value(
                            operation,
                            field_name,
                            known_values,
                        )
                    )
                    variants = _request_variants(
                        operation,
                        field_name,
                        identifier,
                        identifier,
                    )
                    if variants:
                        if method in {"GET", "HEAD", "OPTIONS"}:
                            variants = (
                                {
                                    **variants[0],
                                    "headers": {
                                        "authorization": "probe-authenticated"
                                    },
                                },
                                {
                                    **variants[1],
                                    "headers": {},
                                },
                            )
                        destructive_write = (
                            method not in {"GET", "HEAD", "OPTIONS"}
                            and any(
                                _field_match(name, CREDENTIAL_FIELD_MARKERS)
                                for name in field_names
                            )
                        )
                        if destructive_write:
                            write_field = next(
                                (
                                    name
                                    for name in body_fields
                                    if _field_match(
                                        name,
                                        CREDENTIAL_FIELD_MARKERS,
                                    )
                                ),
                                "",
                            )
                            if write_field:
                                is_password_write = "pass" in write_field.lower()
                                new_password = f"Aipentest-{seeded_index}-Pw"
                                original_password = str(
                                    known_values.get("password")
                                    or victim_password
                                    or ""
                                )
                                write_value = (
                                    "probe-user@example.com"
                                    if "email" in write_field.lower()
                                    else new_password
                                )
                                write_body = {
                                    write_field: write_value
                                }
                                variants = (
                                    {
                                        **variants[0],
                                        "body": dict(write_body),
                                        "content_type": "application/json",
                                    },
                                    {
                                        **variants[1],
                                        "body": dict(write_body),
                                        "content_type": "application/json",
                                    },
                                )
                                if is_password_write:
                                    if takeover_seen:
                                        return
                                    takeover_seen = True
                                    takeover_target = (
                                        victim
                                        or known_values.get("username")
                                        or identifier
                                    )
                                    append(
                                        variants[0],
                                        variants[1],
                                        validation_kind="authorization_delta",
                                        purpose=(
                                            f"验证低权限身份能否改写 "
                                            f"{takeover_target} 的口令并接管账号"
                                        ),
                                        auth_profile_id=str(profiles[1]["id"]),
                                        control_auth_profile_id=str(
                                            profiles[0]["id"]
                                        ),
                                        auth_differing_headers=(
                                            "authorization",
                                            "cookie",
                                        ),
                                        semantic="account_takeover",
                                        effect_probe={
                                            "method": "POST",
                                            "path": _login_path_for(
                                                operations
                                            ),
                                            "body": {
                                                "username": takeover_target,
                                                "password": new_password,
                                            },
                                            "expect_field": "auth_token",
                                            "expect_value": "",
                                            "restore": {
                                                "username": takeover_target,
                                                "password_field": write_field,
                                                "value": original_password,
                                            },
                                        },
                                    )
                                    seeded_index += 1
                                    return
                        append(
                            variants[0],
                            variants[1],
                            validation_kind="authorization_delta",
                            purpose=(
                                f"比较两个认证身份对 {method} {path} 的对象级写入权限"
                                if destructive_write
                                else f"比较两个认证身份访问 {method} {path} 的对象授权"
                            ),
                            auth_profile_id=str(profiles[1]["id"]),
                            control_auth_profile_id=str(profiles[0]["id"]),
                            auth_differing_headers=(
                                "authorization",
                                "cookie",
                            ),
                            semantic=(
                                "object_ownership" if destructive_write else ""
                            ),
                        )

    _generate(operations, "access_control")
    _generate(operations, "injection")
    _generate(operations, "")
    return probes
