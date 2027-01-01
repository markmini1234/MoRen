from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from html import unescape
from typing import Any, Literal
from urllib.parse import unquote, urlencode

from pydantic import BaseModel, Field, field_validator, model_validator

from ..scope import validate_safe_path


HttpMethod = Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
RequestContentType = Literal[
    "application/json",
    "application/x-www-form-urlencoded",
    "text/plain",
]
MAX_RAW_BODY_BYTES = 2 * 1024 * 1024
FORBIDDEN_REQUEST_HEADERS = {
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
RISK_PATTERNS: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "mass_assignment",
        (
            re.compile(
                r"(?is)[\"']?(?:is_admin|isadmin|is_superuser|superuser|"
                r"is_staff|admin|role|roles|permissions|privilege|"
                r"privileges|user_type|account_type|verified|is_verified)"
                r"[\"']?\s*[:=]\s*"
                r"(?:true|false|1|0|[\"']?(?:admin|superuser|root|staff)"
                r"[\"']?)"
            ),
        ),
    ),
    (
        "credential_write",
        (
            re.compile(
                r"(?is)/[^\s\"']*(?:password|passwd|pwd|reset|credential)"
                r"[^\s\"']*"
            ),
            re.compile(
                r"(?is)[\"']?(?:password|passwd|pwd|new_password|"
                r"newpassword)[\"']?\s*[:=]\s*[\"'][^\"']+[\"']"
            ),
        ),
    ),
    (
        "sql_injection",
        (
            re.compile(r"(?is)\bunion\s+(?:all\s+)?select\b"),
            re.compile(
                r"(?is)(?:['\"]|%27)\s*(?:or|and)\s+"
                r"(?:['\"]?[\w.-]+['\"]?|\d+)\s*(?:=|like)\s*"
                r"(?:['\"]?[\w.-]+['\"]?|\d+)"
            ),
            re.compile(r"(?is)\b(?:or|and)\s+1\s*=\s*1\b"),
            re.compile(
                r"(?is)\b(?:or|and)\s+"
                r"(?:['\"]?\w+['\"]?|\d+)\s*(?:=|<>|!=|like)\s*"
                r"(?:['\"]?\w+['\"]?|\d+)"
            ),
            re.compile(
                r"(?is);\s*(?:select|insert|update|delete|drop|alter|"
                r"truncate|create|grant|revoke)\b"
            ),
            re.compile(r"(?is)\b(?:sleep|benchmark|pg_sleep)\s*\("),
            re.compile(r"(?is)\bwaitfor\s+delay\b"),
            re.compile(r"(?is)\b(?:drop|truncate|alter)\s+(?:table|database|schema)\b"),
            re.compile(r"(?is)\binto\s+(?:out|dump)file\b"),
        ),
    ),
    (
        "xss",
        (
            re.compile(r"(?is)<\s*script\b"),
            re.compile(
                r"(?is)<\s*(?:img|svg|iframe|object|embed)\b[^>]*"
                r"(?:on[a-z]+\s*=|javascript\s*:|srcdoc\s*=)"
            ),
            re.compile(r"(?is)\bjavascript\s*:"),
            re.compile(r"(?is)\bon(?:error|load|click|mouseover|focus)\s*="),
            re.compile(r"(?is)\bdocument\.(?:cookie|domain|write)\b"),
            re.compile(r"(?is)\balert\s*\("),
        ),
    ),
    (
        "command_injection",
        (
            re.compile(
                r"(?is)(?:;|&&|\|\||\||`|\$\()\s*"
                r"(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell)\b"
            ),
        ),
    ),
    (
        "template_injection",
        (
            re.compile(
                r"(?is)\{\{\s*(?:config|self|request|application|"
                r"__class__|__mro__)\b"
            ),
            re.compile(r"(?is)\$\{\s*(?:jndi:|env:|sys:)"),
            re.compile(r"(?is)\{\{\s*\d+\s*[+*/-]\s*\d+\s*\}\}"),
            re.compile(r"(?is)<%=\s*[\w.]+\s*%>"),
        ),
    ),
    (
        "path_traversal",
        (
            re.compile(
                r"(?i)(?:^|[\s=\"'(])(?:\.\.|%2e%2e)(?:[/\\]|%2f|%5c)"
            ),
        ),
    ),
    (
        "nosql_injection",
        (
            re.compile(
                r"""(?is)["']?\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|"""
                r"""where|exists)["']?\s*:"""
            ),
        ),
    ),
    (
        "ssrf_probe",
        (
            re.compile(
                r"(?is)\b(?:https?|file|gopher|dict)://"
                r"(?:0\.0\.0\.0|127(?:\.\d{1,3}){3}|2130706433|"
                r"10(?:\.\d{1,3}){3}|"
                r"192\.168(?:\.\d{1,3}){2}|"
                r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
                r"169\.254\.169\.254|localhost|metadata\.google\.internal|"
                r"\[::(?:1)?\])"
            ),
        ),
    ),
)


PROBE_NONCE_PLACEHOLDER = "{{PROBE_NONCE}}"

MAX_UPLOAD_FILES = 10
MAX_UPLOAD_FILE_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_TOTAL_BYTES = 20 * 1024 * 1024


def decode_upload_files(
    raw_files: Any,
) -> list[tuple[str, tuple[str, bytes, str]]]:
    if raw_files in (None, []):
        return []
    if not isinstance(raw_files, list):
        raise ValueError("files 必须是数组")
    if len(raw_files) > MAX_UPLOAD_FILES:
        raise ValueError(f"上传文件数量超过上限 {MAX_UPLOAD_FILES}")
    decoded: list[tuple[str, tuple[str, bytes, str]]] = []
    total = 0
    for item in raw_files:
        if not isinstance(item, dict):
            raise ValueError("files 数组每项必须是对象")
        field = str(item.get("field") or "file").strip() or "file"
        filename = str(item.get("filename") or "upload.bin").strip() or "upload.bin"
        content_type = (
            str(item.get("content_type") or "application/octet-stream").strip()
            or "application/octet-stream"
        )
        for value in (field, filename, content_type):
            if any(ord(char) < 32 for char in value) or "\r" in value or "\n" in value:
                raise ValueError("上传文件元数据包含控制字符")
        encoded = item.get("content_base64")
        if encoded not in (None, ""):
            compact = "".join(str(encoded).split())
            try:
                data = base64.b64decode(compact, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ValueError(
                    f"文件 {filename} 的 content_base64 不是合法 Base64"
                ) from exc
        else:
            raw_content = item.get("content")
            if isinstance(raw_content, bytes):
                data = raw_content
            elif raw_content is None:
                data = b""
            else:
                data = str(raw_content).encode("utf-8", "surrogateescape")
        if len(data) > MAX_UPLOAD_FILE_BYTES:
            raise ValueError(
                f"文件 {filename} 超过单文件上限 {MAX_UPLOAD_FILE_BYTES} 字节"
            )
        total += len(data)
        if total > MAX_UPLOAD_TOTAL_BYTES:
            raise ValueError(
                f"上传文件总大小超过上限 {MAX_UPLOAD_TOTAL_BYTES} 字节"
            )
        decoded.append((field, (filename, data, content_type)))
    return decoded


def summarize_upload_files(raw_files: Any) -> list[dict[str, Any]]:
    return [
        {
            "field": field,
            "filename": filename,
            "content_type": content_type,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for field, (filename, data, content_type) in decode_upload_files(raw_files)
    ]


class HttpRequestSpec(BaseModel):
    method: HttpMethod = "GET"
    path: str = Field(min_length=1, max_length=1000)
    query: dict[str, str | int | float | bool] = Field(default_factory=dict, max_length=40)
    headers: dict[str, str] = Field(default_factory=dict, max_length=30)
    body: dict[str, Any] | list[Any] | str | None = None
    body_base64: str = Field(default="", max_length=3 * 1024 * 1024)
    content_type: str | None = Field(default=None, max_length=200)
    auth_profile_id: str = Field(default="", max_length=80)
    session_id: str = Field(default="", max_length=80)

    @field_validator("method", mode="before")
    @classmethod
    def normalize_method(cls, value: object) -> str:
        return str(value).strip().upper()

    @field_validator("content_type", mode="before")
    @classmethod
    def normalize_content_type(cls, value: object) -> object:
        if value is None:
            return None
        normalized = str(value).split(";", 1)[0].strip().lower()
        if not normalized:
            return None
        if (
            any(ord(char) < 32 or ord(char) > 126 for char in normalized)
            or not re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", normalized)
            or len(normalized) > 200
        ):
            raise ValueError("Content-Type 无效")
        return normalized

    @field_validator("auth_profile_id")
    @classmethod
    def strip_auth_profile_id(cls, value: str) -> str:
        return value.strip()

    @field_validator("session_id")
    @classmethod
    def strip_session_id(cls, value: str) -> str:
        return value.strip()

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        path = value.strip()
        if "://" in path or "?" in path or "#" in path:
            raise ValueError("检查路径不能包含外部协议、查询串或片段；查询参数请使用 query 字段")
        validate_safe_path(path)
        return path

    @field_validator("query")
    @classmethod
    def validate_query(
        cls,
        values: dict[str, str | int | float | bool],
    ) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for raw_key, raw_value in values.items():
            key = str(raw_key).strip()
            if not key or len(key) > 120 or any(ord(char) < 32 for char in key):
                raise ValueError("查询参数名无效")
            if isinstance(raw_value, bool):
                value = "true" if raw_value else "false"
            else:
                value = str(raw_value).strip()
            if len(value) > 2000 or "\r" in value or "\n" in value:
                raise ValueError(f"查询参数 {key} 的值无效或过长")
            normalized[key] = value
        if len(urlencode(normalized)) > 8192:
            raise ValueError("查询参数总长度超过 8 KiB")
        return normalized

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, values: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for raw_name, raw_value in values.items():
            name = raw_name.strip().lower()
            if not name or any(char not in "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz" for char in name):
                raise ValueError(f"请求头名称无效：{raw_name}")
            if name in FORBIDDEN_REQUEST_HEADERS:
                raise ValueError(f"请求头由执行器控制，不从计划接收：{name}")
            value = raw_value.strip()
            if "\r" in value or "\n" in value or len(value) > 4000:
                raise ValueError(f"请求头 {name} 的值无效或过长")
            normalized[name] = value
        encoded_size = len(
            json.dumps(normalized, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        )
        if encoded_size > 8192:
            raise ValueError("请求头总长度超过 8 KiB")
        return normalized

    @model_validator(mode="after")
    def validate_body(self) -> HttpRequestSpec:
        if (self.body is not None or self.body_base64) and self.method in {
            "GET",
            "HEAD",
            "OPTIONS",
        }:
            raise ValueError(f"{self.method} 请求不能携带请求体")
        if self.body is not None and self.body_base64:
            raise ValueError("body 与 body_base64 不能同时提供")
        if self.body_base64:
            compact = "".join(self.body_base64.split())
            try:
                decoded = base64.b64decode(compact, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ValueError("body_base64 不是合法 Base64") from exc
            if len(decoded) > MAX_RAW_BODY_BYTES:
                raise ValueError(
                    f"二进制请求体超过 {MAX_RAW_BODY_BYTES} 字节上限"
                )
            self.body_base64 = compact
            if self.content_type is None:
                self.content_type = "application/octet-stream"
            return self
        if self.content_type is None:
            if self.body is None:
                return self
            self.content_type = (
                "application/json" if isinstance(self.body, (dict, list)) else "text/plain"
            )
        if self.body is None:
            raise ValueError("设置 content_type 时必须同时提供 body")
        if self.content_type == "application/x-www-form-urlencoded" and not isinstance(
            self.body, dict
        ):
            raise ValueError("表单请求体必须是对象")
        if self.content_type == "application/x-www-form-urlencoded":
            for field_name, field_value in self.body.items():
                if not isinstance(field_name, str) or not field_name.strip():
                    raise ValueError("表单请求体的字段名必须是非空字符串")
                values = field_value if isinstance(field_value, list) else [field_value]
                if any(
                    isinstance(value, (dict, list)) or value is None
                    for value in values
                ):
                    raise ValueError(
                        f"表单字段 {field_name} 只接受标量或标量列表"
                    )
        if len(self.encoded_body() or b"") > 16 * 1024:
            raise ValueError("请求体超过 16 KiB")
        if len(json.dumps(self.body, ensure_ascii=False).encode("utf-8")) > 16 * 1024:
            raise ValueError("请求体超过 16 KiB")
        return self

    def encoded_body(self) -> bytes | None:
        if self.body_base64:
            return base64.b64decode(self.body_base64)
        if self.body is None:
            return None
        if isinstance(self.body, str):
            return self.body.encode("utf-8")
        if self.content_type == "application/x-www-form-urlencoded":
            return urlencode(self.body, doseq=True).encode("utf-8")
        return json.dumps(
            self.body,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

    @property
    def display_key(self) -> str:
        relative = self.path
        if self.query:
            relative = f"{relative}?{urlencode(sorted(self.query.items()))}"
        if self.method == "GET" and not self.query:
            return relative
        return f"{self.method} {relative}"

    @property
    def canonical_key(self) -> str:
        body = self.encoded_body() or b""
        header_digest = hashlib.sha256(
            json.dumps(
                sorted(self.headers.items()),
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:16]
        body_digest = hashlib.sha256(body).hexdigest()
        query_digest = hashlib.sha256(
            urlencode(sorted(self.query.items())).encode("utf-8")
        ).hexdigest()[:16]
        return (
            f"{self.method}|{self.path}|q:{query_digest}|h:{header_digest}|"
            f"b:{body_digest}|{self.content_type or ''}"
        )

    @property
    def risk_signals(self) -> list[str]:
        parts = [self.path]
        for key, value in self.query.items():
            parts.extend([key, value])
        for name, value in self.headers.items():
            if name != "authorization":
                parts.extend([name, value])
        if self.body is not None:
            parts.append(
                self.body
                if isinstance(self.body, str)
                else json.dumps(self.body, ensure_ascii=False)
            )
        elif self.body_base64:
            decoded = base64.b64decode(self.body_base64)
            parts.append(
                decoded.decode("utf-8", errors="ignore")
            )
        raw_text = "\n".join(parts)
        decoded_text = unquote(unquote(unescape(raw_text)))
        normalized_text = re.sub(r"/\*.*?\*/", " ", decoded_text)
        haystack = f"{raw_text}\n{decoded_text}\n{normalized_text}"
        return [
            signal
            for signal, patterns in RISK_PATTERNS
            if any(pattern.search(haystack) for pattern in patterns)
        ]

    def _raw_request_text(self) -> str:
        return json.dumps(
            {
                "path": self.path,
                "query": self.query,
                "headers": self.headers,
                "body": self.body,
            },
            ensure_ascii=False,
            sort_keys=True,
        )


class ProbeValidation(BaseModel):
    kind: Literal[
        "authorization_delta",
        "body_hash_delta",
        "error_signature",
        "length_delta",
        "response_marker",
        "status_delta",
    ]
    control: HttpRequestSpec
    auth_differing_headers: list[str] = Field(
        default_factory=list,
        max_length=4,
    )
    path_variant: bool = False
    effect_probe: dict[str, Any] = Field(default_factory=dict)

    @field_validator("effect_probe")
    @classmethod
    def validate_effect_probe(
        cls,
        value: dict[str, Any],
    ) -> dict[str, Any]:
        if not value:
            return {}
        path = str(value.get("path") or "")
        marker = str(value.get("expect_field") or "")
        if not path.startswith("/") or not marker:
            raise ValueError(
                "effect_probe 需要 path 与 expect_field"
            )
        return {
            "path": path,
            "expect_field": marker[:80],
            "expect_value": str(value.get("expect_value") or "")[:200],
            "auth_profile_id": str(
                value.get("auth_profile_id") or ""
            )[:80],
            "method": str(value.get("method") or "GET").upper()[:8],
            "body": value.get("body") if isinstance(
                value.get("body"), dict
            ) else {},
            "restore": (
                {
                    "username": str(
                        (value.get("restore") or {}).get("username") or ""
                    )[:120],
                    "password_field": str(
                        (value.get("restore") or {}).get("password_field")
                        or ""
                    )[:80],
                    "value": str(
                        (value.get("restore") or {}).get("value") or ""
                    )[:200],
                }
                if isinstance(value.get("restore"), dict)
                else {}
            ),
        }

    @field_validator("auth_differing_headers")
    @classmethod
    def normalize_differing_headers(cls, values: list[str]) -> list[str]:
        allowed = {"authorization", "cookie", "x-api-key", "x-auth-token"}
        return list(
            dict.fromkeys(
                value.strip().lower()
                for value in values
                if value.strip().lower() in allowed
            )
        )


class PlannedProbe(HttpRequestSpec):
    purpose: str = Field(min_length=3, max_length=240)
    validation: ProbeValidation | None = None
    hypothesis_id: str = Field(default="", max_length=80)
    semantic: str = Field(default="", max_length=60)

    @field_validator("hypothesis_id")
    @classmethod
    def strip_hypothesis_id(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def validate_validation_contract(self) -> PlannedProbe:
        validation = self.validation
        if validation is None:
            return self
        control = validation.control
        if self.method != control.method:
            raise ValueError("测试请求和对照请求必须使用相同的 HTTP 方法和路径")
        if self.path != control.path:
            if not validation.path_variant:
                raise ValueError(
                    "测试请求和对照请求必须使用相同的 HTTP 方法和路径"
                )
            if (
                validation.kind != "error_signature"
                or not control.path
                or not self.path.startswith(control.path)
                or len(self.path) - len(control.path) > 200
            ):
                raise ValueError(
                    "path_variant 只允许在对照路径后追加注入载荷，且仅用于 error_signature"
                )
        if validation.kind == "authorization_delta":
            same_payload = (
                self.query == control.query
                and self.body == control.body
                and self.content_type == control.content_type
            )
            if not same_payload:
                raise ValueError(
                    "authorization_delta 的测试请求和对照请求只能改变身份相关请求头"
                )
            identity_headers = {
                "authorization",
                "cookie",
                "x-api-key",
                "x-auth-token",
                *validation.auth_differing_headers,
            }
            self_identity = {
                key: value
                for key, value in self.headers.items()
                if key in identity_headers
            }
            control_identity = {
                key: value
                for key, value in control.headers.items()
                if key in identity_headers
            }
            self_other_headers = {
                key: value
                for key, value in self.headers.items()
                if key not in identity_headers
            }
            control_other_headers = {
                key: value
                for key, value in control.headers.items()
                if key not in identity_headers
            }
            if self_other_headers != control_other_headers:
                raise ValueError(
                    "authorization_delta 不能改变身份以外的请求头"
                )
            if (
                self_identity == control_identity
                and self.auth_profile_id == control.auth_profile_id
            ):
                raise ValueError(
                    "authorization_delta 必须提供不同的认证身份或身份请求头"
                )
            return self
        if validation.kind == "response_marker":
            marker_in_test = self._raw_request_text().count(
                PROBE_NONCE_PLACEHOLDER
            )
            marker_in_control = control._raw_request_text().count(
                PROBE_NONCE_PLACEHOLDER
            )
            if marker_in_test < 1:
                raise ValueError(
                    f"response_marker 测试请求必须包含占位符 "
                    f"{PROBE_NONCE_PLACEHOLDER}"
                )
            if marker_in_control:
                raise ValueError(
                    "response_marker 对照请求不能包含服务端标记占位符"
                )
            return self
        if self.canonical_key == control.canonical_key:
            raise ValueError("差分测试请求必须与对照请求至少有一处输入变化")
        return self
