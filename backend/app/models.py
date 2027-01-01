from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .netguard import assert_safe_endpoint
from .scope import validate_safe_path


EngineName = Literal["native", "agent_loop", "codex"]
FindingStatus = Literal["NEEDS_REVIEW", "CONFIRMED", "FALSE_POSITIVE", "FIXED"]


def validate_model_configuration(
    model_base_url: str, model_name: str, model_api_key: str
) -> None:
    configured_parts = [bool(model_base_url), bool(model_name), bool(model_api_key)]
    if any(configured_parts) and not all(configured_parts):
        raise ValueError("模型地址、模型名称和 API Key 必须同时填写，或全部留空")


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=8000)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=50)


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    authorization_ref: str = Field(min_length=1, max_length=160)
    scopes: list[str] = Field(min_length=1, max_length=100)

    @field_validator("name", "authorization_ref")
    @classmethod
    def strip_required(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("不能为空")
        return cleaned


class OrganizationUpdate(OrganizationCreate):
    pass


class TaskBudget(BaseModel):
    max_http_requests: int = Field(default=0, ge=0)
    max_runtime_seconds: int = Field(default=0, ge=0)
    max_model_calls: int = Field(default=0, ge=0)


class TaskCreate(BaseModel):
    organization_id: str
    prompt: str = Field(min_length=8, max_length=4000)
    engine: EngineName = "native"
    mode: Literal["web", "source", "autonomous"] = "web"
    source_id: str | None = None
    mcp_enabled: bool = False
    api_recon_enabled: bool | None = None
    domain_recon_enabled: bool | None = None
    path_recon_enabled: bool | None = None
    auth_profile_ids: list[str] = Field(default_factory=list, max_length=4)
    budget: TaskBudget = Field(default_factory=TaskBudget)
    worker_count: int | None = Field(default=None, ge=1, le=4)
    codex_planner_model: str | None = Field(default=None, max_length=200)
    codex_worker_model: str | None = Field(default=None, max_length=200)
    codex_orchestration: Literal["intent", "legacy"] | None = None

    @field_validator("prompt")
    @classmethod
    def strip_prompt(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 8:
            raise ValueError("请补充测试目标与关注点")
        return cleaned

    @model_validator(mode="after")
    def validate_mcp_mode(self) -> TaskCreate:
        if self.mode == "source":
            if self.api_recon_enabled:
                raise ValueError("API Recon 当前仅支持 Web 与自主协作任务")
            if self.domain_recon_enabled:
                raise ValueError("域名侦察当前仅支持 Web 与自主协作任务")
            if self.path_recon_enabled:
                raise ValueError("主动路径发现当前仅支持 Web 与自主协作任务")
            self.api_recon_enabled = False
            self.domain_recon_enabled = False
            self.path_recon_enabled = False
        else:
            if self.api_recon_enabled is None:
                self.api_recon_enabled = True
            if self.domain_recon_enabled is None:
                self.domain_recon_enabled = True
            if self.path_recon_enabled is None:
                self.path_recon_enabled = True
        return self


class HoneypotQuarantineRelease(BaseModel):
    note: str = Field(default="", max_length=500)

    @field_validator("note")
    @classmethod
    def strip_note(cls, value: str) -> str:
        return value.strip()


class OperatorAnswerCreate(BaseModel):
    answer: str = Field(min_length=2, max_length=2000)
    answered_by: str = Field(default="本地操作员", max_length=120)

    @field_validator("answer")
    @classmethod
    def strip_answer(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("回答至少需要 2 个字符")
        return cleaned


class TaskSteeringCreate(BaseModel):
    message: str = Field(min_length=4, max_length=2000)
    mode: str = Field(default="immediate")

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 4:
            raise ValueError("纠偏提示至少需要 4 个字符")
        return cleaned


class TaskContinuationCreate(BaseModel):
    message: str = Field(min_length=4, max_length=2000)

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 4:
            raise ValueError("继续深挖指令至少需要 4 个字符")
        return cleaned


class SourceCreate(BaseModel):
    organization_id: str
    name: str = Field(min_length=1, max_length=100)
    path: str = Field(min_length=1, max_length=1000)

    @field_validator("name", "path")
    @classmethod
    def strip_source_fields(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("不能为空")
        return cleaned


class AuthProfileCreate(BaseModel):
    organization_id: str
    name: str = Field(min_length=1, max_length=100)
    role: str = Field(min_length=1, max_length=80)
    headers: dict[str, str] = Field(min_length=1, max_length=10)
    login_path: str = Field(default="", max_length=300)
    login_method: Literal["POST", "PUT", "PATCH"] = "POST"
    login_body: dict[str, Any] = Field(default_factory=dict)
    login_content_type: Literal[
        "application/json",
        "application/x-www-form-urlencoded",
    ] = "application/json"

    @field_validator("name", "role")
    @classmethod
    def strip_auth_fields(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("不能为空")
        return cleaned

    @field_validator("login_path")
    @classmethod
    def validate_login_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        if "?" in cleaned or "#" in cleaned:
            raise ValueError("登录路径不能包含查询串或片段")
        return validate_safe_path(cleaned)

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        allowed = re.compile(r"^(authorization|cookie|x-[a-z0-9-]+)$")
        for name, value in headers.items():
            header_name = name.strip().lower()
            if not allowed.fullmatch(header_name):
                raise ValueError(f"不支持的认证头：{name}；仅允许 Authorization、Cookie 和 X-*")
            cleaned = value.strip()
            if not cleaned or len(cleaned) > 8000 or "\r" in cleaned or "\n" in cleaned:
                raise ValueError(f"认证头 {name} 的值无效")
            normalized[header_name] = cleaned
        if not normalized:
            raise ValueError("至少需要一个认证头")
        return normalized


class AccessCheckCreate(BaseModel):
    organization_id: str
    target: str = Field(min_length=8, max_length=500)
    path: str = Field(min_length=1, max_length=300)
    high_profile_id: str
    low_profile_id: str
    expect_low_denied: bool = True
    budget: TaskBudget = Field(default_factory=TaskBudget)

    @field_validator("path")
    @classmethod
    def validate_access_path(cls, value: str) -> str:
        cleaned = value.strip()
        if "?" in cleaned or "#" in cleaned:
            raise ValueError("越权对比路径不能包含查询串或片段")
        return validate_safe_path(cleaned)


class ScheduleCreate(BaseModel):
    organization_id: str
    name: str = Field(min_length=1, max_length=100)
    mode: Literal["web", "source"] = "web"
    prompt: str = Field(min_length=8, max_length=4000)
    target: str | None = Field(default=None, max_length=500)
    source_id: str | None = None
    interval_minutes: int = Field(default=60, ge=5, le=10080)
    run_now: bool = True
    budget: TaskBudget = Field(default_factory=TaskBudget)


class ScheduleUpdate(BaseModel):
    enabled: bool


class McpServerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    transport: Literal["streamable_http", "stdio"] = "streamable_http"
    endpoint: str = Field(default="", max_length=1000)
    bearer_token_env: str = Field(default="", max_length=120)
    headers: dict[str, str] = Field(default_factory=dict, max_length=30)
    env_headers: dict[str, str] = Field(default_factory=dict, max_length=30)
    stdio_command: str = Field(default="", max_length=500)
    stdio_args: list[str] = Field(default_factory=list, max_length=50)
    stdio_image: str = Field(default="", max_length=300)
    description: str = Field(default="", max_length=500)
    category: str = Field(default="custom", max_length=60)
    agent_keys: list[str] = Field(default_factory=list, max_length=20)
    skill_keys: list[str] = Field(default_factory=list, max_length=50)
    deferred: bool = False
    enabled: bool = True

    @field_validator(
        "name",
        "endpoint",
        "bearer_token_env",
        "stdio_command",
        "stdio_image",
        "description",
        "category",
    )
    @classmethod
    def strip_mcp_fields(cls, value: str) -> str:
        return value.strip()

    @field_validator("endpoint")
    @classmethod
    def validate_mcp_endpoint(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return cleaned
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("MCP 端点仅支持 http/https Streamable HTTP")
        if "@" in cleaned.split("/", 3)[2]:
            raise ValueError("MCP 端点不能包含账号或密码")
        assert_safe_endpoint(cleaned)
        return cleaned

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        forbidden = {
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "upgrade",
            "proxy-connection",
        }
        cleaned: dict[str, str] = {}
        for name, value in headers.items():
            header_name = name.strip()
            if not re.fullmatch(r"[A-Za-z0-9-]+", header_name):
                raise ValueError(f"请求头名称无效：{name}")
            if header_name.lower() in forbidden:
                raise ValueError(f"不允许设置请求头：{name}")
            if "\r" in value or "\n" in value or len(value) > 8000:
                raise ValueError(f"请求头 {name} 的值无效")
            if value:
                cleaned[header_name] = value
        return cleaned

    @field_validator("env_headers")
    @classmethod
    def validate_env_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for name, env_name in headers.items():
            header_name = name.strip()
            env_value = env_name.strip()
            if not re.fullmatch(r"[A-Za-z0-9-]+", header_name):
                raise ValueError(f"请求头名称无效：{name}")
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", env_value):
                raise ValueError(f"环境变量名称无效：{env_name}")
            cleaned[header_name] = env_value
        return cleaned

    @model_validator(mode="after")
    def validate_transport_configuration(self) -> McpServerCreate:
        if self.transport == "streamable_http" and not self.endpoint:
            raise ValueError("Streamable HTTP 必须填写 URL")
        if self.transport == "stdio" and not self.stdio_command:
            raise ValueError("STDIO 必须填写命令")
        if self.transport == "stdio":
            command_name = self.stdio_command.rsplit("/", 1)[-1]
            allowed = {"npx", "node", "uvx", "python", "python3", "sh"}
            if command_name not in allowed:
                raise ValueError("STDIO 命令不在沙箱允许列表中")
        return self


class McpServerUpdate(BaseModel):
    enabled: bool


class McpServerBindingUpdate(BaseModel):
    agent_keys: list[str] = Field(default_factory=list, max_length=20)
    skill_keys: list[str] = Field(default_factory=list, max_length=50)
    deferred: bool = False


class ExternalRunCreate(BaseModel):
    organization_id: str
    tool_id: Literal["zap", "strix", "shannon", "pentagi"]
    prompt: str = Field(min_length=8, max_length=2000)
    target: str | None = Field(default=None, max_length=500)
    source_id: str | None = None
    reason: str = Field(default="显式请求外部安全工具执行", min_length=4, max_length=500)


class AttackEdgeReview(BaseModel):
    decision: Literal["CONFIRMED", "REJECTED"]
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)


class AttackEdgeBulkDismiss(BaseModel):
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)
    dry_run: bool = False


class ApprovalDecision(BaseModel):
    approved: bool
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)
    scope: Literal["current", "similar", "conversation"] = "conversation"


class ApprovalGrantRevoke(BaseModel):
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)


class FindingUpdate(BaseModel):
    status: FindingStatus


class ReproductionStep(BaseModel):
    request: str = Field(default="", max_length=20000)
    response: str = Field(default="", max_length=20000)
    expected: str = Field(default="", max_length=1200)
    proves: str = Field(default="", max_length=1200)
    exchange_id: str = Field(default="", max_length=80)


class FindingReproduction(BaseModel):
    entry_point: str = Field(default="", max_length=1000)
    prerequisites: list[str] = Field(default_factory=list, max_length=20)
    steps: list[ReproductionStep] = Field(default_factory=list, max_length=20)
    provenance: str = Field(default="", max_length=2000)


class TrafficBindingRef(BaseModel):
    exchange_id: str = Field(min_length=1, max_length=80)
    role: Literal["baseline", "proof", "verification", "supporting"] = "supporting"
    note: str = Field(default="", max_length=500)


class FindingTrafficBind(BaseModel):
    refs: list[TrafficBindingRef] = Field(min_length=1, max_length=20)


class FindingAttachmentCreate(BaseModel):
    filename: str = Field(min_length=1, max_length=160)
    content_type: Literal["image/png", "image/jpeg", "image/gif", "image/webp"] = "image/png"
    content_base64: str = Field(min_length=8, max_length=12_000_000)
    caption: str = Field(default="", max_length=300)


class ModelSettingsUpdate(BaseModel):
    model_base_url: str = Field(default="", max_length=500)
    model_name: str = Field(default="", max_length=200)
    model_api_key: str | None = Field(default=None, max_length=500)
    max_http_requests: int = Field(default=0, ge=0)
    max_runtime_seconds: int = Field(default=0, ge=0)
    max_model_calls: int = Field(default=0, ge=0)
    worker_count: int = Field(default=2, ge=1, le=4)
    codex_timeout_seconds: int = Field(default=3600, ge=60, le=21600)
    auto_approve_session: bool = True

    @field_validator("model_base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if cleaned and not cleaned.startswith(("http://", "https://")):
            raise ValueError("模型地址必须以 http:// 或 https:// 开头")
        if cleaned:
            assert_safe_endpoint(cleaned)
        return cleaned

    @field_validator("model_name")
    @classmethod
    def strip_value(cls, value: str) -> str:
        return value.strip()


class ModelProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    model_base_url: str = Field(min_length=1, max_length=500)
    model_name: str = Field(min_length=1, max_length=200)
    model_api_key: str = Field(min_length=1, max_length=500)

    @field_validator("name", "model_name", "model_api_key")
    @classmethod
    def strip_profile_fields(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("不能为空")
        return cleaned

    @field_validator("model_base_url")
    @classmethod
    def validate_profile_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("模型地址必须以 http:// 或 https:// 开头")
        assert_safe_endpoint(cleaned)
        return cleaned


class ModelProfileUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    model_base_url: str = Field(min_length=1, max_length=500)
    model_name: str = Field(min_length=1, max_length=200)
    model_api_key: str | None = Field(default=None, max_length=500)

    @field_validator("name", "model_name")
    @classmethod
    def strip_profile_fields(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("不能为空")
        return cleaned

    @field_validator("model_api_key")
    @classmethod
    def strip_optional_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("model_base_url")
    @classmethod
    def validate_profile_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("模型地址必须以 http:// 或 https:// 开头")
        assert_safe_endpoint(cleaned)
        return cleaned


KnowledgeKind = Literal[
    "cwe",
    "vulnerability",
    "fingerprint",
    "payload",
    "rule",
    "validator",
    "playbook",
]


class KnowledgeItemCreate(BaseModel):
    kind: KnowledgeKind
    external_id: str = Field(default="", max_length=120)
    title: str = Field(min_length=1, max_length=240)
    summary: str = Field(default="", max_length=4000)
    severity: str = Field(default="", max_length=30)
    cwe: str = Field(default="", max_length=30)
    product: str = Field(default="", max_length=160)
    version_range: str = Field(default="", max_length=160)
    version: str = Field(default="0.1.0", min_length=1, max_length=40)
    confidence: float = Field(default=0.5, ge=0, le=1)
    source_url: str = Field(default="", max_length=1000)
    license_note: str = Field(default="", max_length=300)
    payload: dict[str, object] = Field(default_factory=dict)

    @field_validator(
        "external_id",
        "title",
        "summary",
        "severity",
        "cwe",
        "product",
        "version_range",
        "version",
        "source_url",
        "license_note",
    )
    @classmethod
    def strip_knowledge_fields(cls, value: str) -> str:
        return value.strip()


class KnowledgeImportRequest(BaseModel):
    source_name: str = Field(min_length=1, max_length=160)
    source_kind: str = Field(default="import", min_length=1, max_length=40)
    source_url: str = Field(default="", max_length=1000)
    trust_level: int = Field(default=3, ge=1, le=5)
    license_note: str = Field(default="", max_length=500)
    items: list[KnowledgeItemCreate] = Field(min_length=1, max_length=200)


class KnowledgeUploadRequest(BaseModel):
    kind: KnowledgeKind
    filename: str = Field(min_length=1, max_length=300)
    content_base64: str = Field(min_length=1, max_length=40_000_000)
    source_name: str = Field(default="", max_length=160)


class KnowledgePackInstallRequest(BaseModel):
    manifest_url: str = Field(default="", max_length=1000)
    pack_id: str = Field(min_length=1, max_length=120)


class KnowledgePackManifestUpdate(BaseModel):
    manifest_url: str = Field(default="", max_length=1000)

    @field_validator("manifest_url")
    @classmethod
    def strip_manifest_url(cls, value: str) -> str:
        return value.strip()


class KnowledgeReviewRequest(BaseModel):
    decision: Literal["approve", "reject", "return", "activate", "deprecate"]
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)
    comment: str = Field(default="", max_length=1000)


class KnowledgeBulkReviewRequest(BaseModel):
    kind: Literal[
        "cwe",
        "vulnerability",
        "fingerprint",
        "payload",
        "rule",
        "validator",
        "playbook",
    ] | None = None
    source_id: str | None = Field(default=None, max_length=120)
    status: str | None = Field(default=None, max_length=40)
    query: str | None = Field(default=None, max_length=200)
    decision: Literal[
        "approve",
        "activate",
        "approve_and_activate",
        "return",
        "reject",
    ]
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)
    comment: str = Field(default="", max_length=1000)
    max_items: int = Field(default=5000, ge=1, le=10000)


class KnowledgeRelationCreate(BaseModel):
    source_type: str = Field(min_length=1, max_length=40)
    source_id: str = Field(min_length=1, max_length=120)
    relation: Literal[
        "AFFECTS",
        "DETECTED_BY",
        "VERIFIED_BY",
        "RELATED_CWE",
        "MATCHES_FINGERPRINT",
        "SUGGESTS_TEST",
        "DERIVED_FROM",
        "OBSERVED_ON",
        "SUPERSEDES",
    ]
    target_type: str = Field(min_length=1, max_length=40)
    target_id: str = Field(min_length=1, max_length=120)
    evidence: dict[str, object] = Field(default_factory=dict)


class FingerprintReviewRequest(BaseModel):
    status: Literal["candidate", "confirmed", "rejected"]
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)


class HypothesisStatusUpdate(BaseModel):
    status: Literal["proposed", "accepted", "rejected", "tested"]
    reviewer: str = Field(default="本地操作员", min_length=1, max_length=80)


class KnowledgeConnectorCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    kind: Literal[
        "cisa_kev",
        "nvd",
        "osv",
        "github_advisory",
        "json_feed",
        "pocindex",
        "snapshot_json",
    ]
    url: str = Field(min_length=8, max_length=1000)
    trust_level: int = Field(default=3, ge=1, le=5)
    license_note: str = Field(default="", max_length=500)
    enabled: bool = False
    auto_publish: bool = False

    @field_validator("name", "license_note")
    @classmethod
    def strip_connector_fields(cls, value: str) -> str:
        return value.strip()

    @field_validator("url")
    @classmethod
    def validate_connector_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("Connector URL 必须以 http:// 或 https:// 开头")
        assert_safe_endpoint(cleaned)
        return cleaned


class KnowledgeSourceInput(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    category: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=8, max_length=1000)
    core_data: str = Field(default="", max_length=500)
    collection_method: str = Field(default="", max_length=200)
    priority: Literal["P0", "P1", "P2"] = "P1"
    agent_value: str = Field(default="", max_length=500)
    trust_level: int = Field(default=3, ge=1, le=5)
    license_note: str = Field(default="", max_length=500)

    @field_validator("name", "category", "core_data", "collection_method", "agent_value", "license_note")
    @classmethod
    def strip_knowledge_source_fields(cls, value: str) -> str:
        return value.strip()

    @field_validator("url")
    @classmethod
    def validate_knowledge_source_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("知识来源 URL 必须以 http:// 或 https:// 开头")
        assert_safe_endpoint(cleaned)
        return cleaned


class KnowledgeSourceImportRequest(BaseModel):
    items: list[KnowledgeSourceInput] = Field(min_length=1, max_length=500)


class AgentCapabilityToggleRequest(BaseModel):
    enabled: bool


class AgentCapabilityImportRequest(BaseModel):
    kind: Literal["skill", "prompt"]
    content: str = Field(min_length=1, max_length=520_000)
    filename: str = Field(default="", max_length=200)
    name: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=400)
    category: str = Field(default="", max_length=60)
    risk_level: Literal["low", "medium", "high"] = "low"
    enabled: bool = True


class KnowledgeLiveQueryRequest(BaseModel):
    query: str = Field(min_length=2, max_length=200)
    provider_ids: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("query")
    @classmethod
    def strip_live_query(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 2:
            raise ValueError("实时查询词至少需要 2 个字符")
        return cleaned

    @field_validator("provider_ids")
    @classmethod
    def normalize_live_provider_ids(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(value.strip() for value in values if value.strip()))
