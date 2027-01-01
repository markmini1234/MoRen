import type {
  AgentCapability,
  AgentCapabilityCatalog,
  AssetInventory,
  Approval,
  ApprovalScope,
  BootstrapData,
  CoverageMatrix,
  CoverageCellDetail,
  AuthProfile,
  BackupInfo,
  Finding,
  FindingAttachment,
  FindingStatus,
  FingerprintObservation,
  Hypothesis,
  KnowledgeItem,
  KnowledgeConnector,
  KnowledgeEvaluationRun,
  KnowledgeFacets,
  KnowledgeLiveProvider,
  KnowledgeLiveQueryResponse,
  KnowledgeOverview,
  KnowledgePackStatus,
  KnowledgeSource,
  KnowledgeUploadResult,
  LearningRecord,
  McpCatalogItem,
  McpServer,
  ModelProfile,
  ModelSettings,
  Organization,
  RepositoryUpdateStatus,
  SourceSnapshot,
  Schedule,
  Task,
  TaskDetail,
  TaskKnowledgeMatch,
  ToolInfo,
  WorkerControl,
  TaskQaMessage,
  TrafficBodyView,
  TrafficExchange,
} from "./types";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
): Promise<{ data: T; response: Response }> {
  const response = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (!response.ok) {
    const body = await response.text();
    let message = body || `请求失败（HTTP ${response.status}）`;
    if (body) {
      try {
        const parsed = JSON.parse(body) as { detail?: string | Array<{ msg?: string }> };
        if (typeof parsed.detail === "string") {
          message = parsed.detail;
        } else if (Array.isArray(parsed.detail)) {
          message = parsed.detail.map((item) => item.msg || "参数无效").join("；");
        }
      } catch {
        message = body;
      }
    }
    throw new ApiError(message, response.status);
  }
  return { data: (await response.json()) as T, response };
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  return (await requestJson<T>(path, init)).data;
}

export async function apiPage<T>(
  path: string,
  init?: RequestInit,
): Promise<{ items: T[]; total: number }> {
  const { data, response } = await requestJson<T[]>(path, init);
  const total = Number(response.headers.get("X-Total-Count") ?? data.length);
  return { items: data, total: Number.isFinite(total) ? total : data.length };
}

export const endpoints = {
  bootstrap: (organizationId?: string) =>
    api<BootstrapData>(
      `/api/bootstrap${
        organizationId
          ? `?organization_id=${encodeURIComponent(organizationId)}`
          : ""
      }`,
    ),
  chat: (messages: { role: "system" | "user" | "assistant"; content: string }[]) =>
    api<{ reply: string; model: string }>("/api/chat", {
      method: "POST",
      body: JSON.stringify({ messages }),
    }),
  overview: (organizationId?: string) =>
    api<BootstrapData["overview"]>(
      `/api/overview${organizationId ? `?organization_id=${encodeURIComponent(organizationId)}` : ""}`,
    ),
  assets: (organizationId: string, query = "") =>
    api<AssetInventory>(
      `/api/assets?organization_id=${encodeURIComponent(organizationId)}&limit=200${
        query ? `&query=${encodeURIComponent(query)}` : ""
      }`,
    ),
  tools: () => api<ToolInfo[]>("/api/tools"),
  agentCapabilities: () =>
    api<AgentCapabilityCatalog>("/api/agent-capabilities"),
  toggleAgentCapability: (capabilityId: string, enabled: boolean) =>
    api<AgentCapability>(
      `/api/agent-capabilities/${capabilityId}/enabled`,
      {
        method: "POST",
        body: JSON.stringify({ enabled }),
      },
    ),
  importAgentCapability: (payload: {
    kind: "skill" | "prompt";
    content: string;
    filename?: string;
    name?: string;
    description?: string;
    category?: string;
    risk_level?: "low" | "medium" | "high";
    enabled?: boolean;
  }) =>
    api<{ imported_count: number; items: AgentCapability[] }>(
      "/api/agent-capabilities/import",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  createOrganization: (payload: {
    name: string;
    authorization_ref: string;
    scopes: string[];
  }) =>
    api<Organization>("/api/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateOrganization: (
    id: string,
    payload: { name: string; authorization_ref: string; scopes: string[] },
  ) =>
    api<Organization>(`/api/organizations/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteOrganization: (id: string) =>
    api<{ deleted: boolean; id: string }>(`/api/organizations/${id}`, {
      method: "DELETE",
    }),
  createTask: (payload: {
    organization_id: string;
    prompt: string;
    engine: "native" | "agent_loop" | "codex";
    mode?: "web" | "source" | "autonomous";
    source_id?: string | null;
    mcp_enabled?: boolean;
    api_recon_enabled?: boolean;
    domain_recon_enabled?: boolean;
    path_recon_enabled?: boolean;
    auth_profile_ids?: string[];
    budget?: {
      max_http_requests: number;
      max_runtime_seconds: number;
      max_model_calls: number;
    };
  }) =>
    api<TaskDetail>("/api/tasks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  task: (id: string) => api<TaskDetail>(`/api/tasks/${id}`),
  taskConversation: (id: string) =>
    api<TaskDetail[]>(`/api/tasks/${id}/conversation`),
  taskRetests: (id: string) =>
    api<{ items: Task[] }>(`/api/tasks/${id}/retests`),
  retestTask: (id: string) =>
    api<TaskDetail>(`/api/tasks/${id}/retest`, {
      method: "POST",
    }),
  continueTask: (id: string, message: string) =>
    api<TaskDetail>(`/api/tasks/${id}/continue`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  sendTaskMessage: (id: string, message: string) =>
    api<{ ok: boolean; queued: boolean }>(`/api/tasks/${id}/message`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  taskQa: (id: string) => api<TaskQaMessage[]>(`/api/tasks/${id}/qa`),
  askTask: (id: string, message: string) =>
    api<{ answer: string; messages: TaskQaMessage[] }>(`/api/tasks/${id}/qa`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  cancelTask: (id: string) =>
    api<TaskDetail>(`/api/tasks/${id}/cancel`, {
      method: "POST",
    }),
  releaseHoneypotQuarantine: (id: string, note = "") =>
    api<TaskDetail>(`/api/tasks/${id}/honeypot/release`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  tasks: (organizationId: string) =>
    api<Task[]>(
      `/api/tasks?limit=30&organization_id=${encodeURIComponent(organizationId)}`,
    ),
  tasksPage: (payload: {
    limit?: number;
    offset?: number;
    status?: string;
    query?: string;
    organization_id: string;
  }) => {
    const params = new URLSearchParams({
      limit: String(payload.limit ?? 30),
      offset: String(payload.offset ?? 0),
      organization_id: payload.organization_id,
    });
    if (payload.status) params.set("status", payload.status);
    if (payload.query) params.set("query", payload.query);
    return apiPage<Task>(`/api/tasks?${params.toString()}`);
  },
  taskCoverageMatrix: (taskId: string) =>
    api<CoverageMatrix>(`/api/tasks/${taskId}/coverage-matrix`),
  organizationCoverageMatrix: (organizationId: string) =>
    api<CoverageMatrix>(
      `/api/organizations/${encodeURIComponent(organizationId)}/coverage-matrix`,
    ),
  coverageCellDetail: (payload: {
    taskId?: string;
    organizationId?: string;
    asset: string;
    domain: string;
  }) => {
    const params = new URLSearchParams({
      asset: payload.asset,
      domain: payload.domain,
    });
    if (payload.taskId) params.set("task_id", payload.taskId);
    if (payload.organizationId) {
      params.set("organization_id", payload.organizationId);
    }
    return api<CoverageCellDetail>(
      `/api/coverage/cell-detail?${params.toString()}`,
    );
  },
  taskRuntime: (taskId: string) =>
    api<TaskDetail["runtime"]>(`/api/tasks/${taskId}/runtime`),
  steerTask: (taskId: string, message: string, mode: "immediate" | "queue" = "immediate") =>
    api<{
      id: string;
      task_id: string;
      message: string;
      status: "pending";
      mode: "immediate" | "queue";
      created_at: string;
      applied_at: null;
    }>(`/api/tasks/${taskId}/steering`, {
      method: "POST",
      body: JSON.stringify({ message, mode }),
    }),
  answerOperatorQuestion: (questionId: string, answer: string) =>
    api<{
      id: string;
      status: string;
      answer: string;
      answered_by: string;
    }>(`/api/operator-questions/${encodeURIComponent(questionId)}/answer`, {
      method: "POST",
      body: JSON.stringify({ answer }),
    }),
  steerWorker: (taskId: string, workerId: string, message: string) =>
    api<WorkerControl>(
      `/api/tasks/${taskId}/workers/${encodeURIComponent(workerId)}/steer`,
      {
        method: "POST",
        body: JSON.stringify({ message }),
      },
    ),
  stopWorker: (taskId: string, workerId: string) =>
    api<WorkerControl>(
      `/api/tasks/${taskId}/workers/${encodeURIComponent(workerId)}/stop`,
      {
        method: "POST",
      },
    ),
  decideApproval: (
    approvalId: string,
    payload: {
      approved: boolean;
      scope: ApprovalScope;
      reviewer?: string;
    },
  ) =>
    api<Approval>(`/api/approvals/${approvalId}/decision`, {
      method: "POST",
      body: JSON.stringify({
        ...payload,
        reviewer: payload.reviewer ?? "本地操作员",
      }),
    }),
  revokeApprovalGrant: (grantId: string) =>
    api(`/api/approval-grants/${grantId}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reviewer: "本地操作员" }),
    }),
  sources: (organizationId?: string) =>
    api<SourceSnapshot[]>(
      `/api/sources${organizationId ? `?organization_id=${encodeURIComponent(organizationId)}` : ""}`,
    ),
  registerSource: (payload: { organization_id: string; name: string; path: string }) =>
    api<SourceSnapshot>("/api/sources", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  createAuthProfile: (payload: {
    organization_id: string;
    name: string;
    role: string;
    headers: Record<string, string>;
    login_path?: string;
    login_method?: "POST" | "PUT" | "PATCH";
    login_body?: Record<string, unknown>;
    login_content_type?: "application/json" | "application/x-www-form-urlencoded";
  }) =>
    api<AuthProfile>("/api/auth-profiles", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteAuthProfile: (id: string) =>
    api<{ deleted: boolean }>(`/api/auth-profiles/${id}`, { method: "DELETE" }),
  createAccessCheck: (payload: {
    organization_id: string;
    target: string;
    path: string;
    high_profile_id: string;
    low_profile_id: string;
    expect_low_denied: boolean;
    budget: {
      max_http_requests: number;
      max_runtime_seconds: number;
      max_model_calls: number;
    };
  }) =>
    api<TaskDetail>("/api/access-checks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  createExternalRun: (payload: {
    organization_id: string;
    tool_id: "zap" | "strix" | "shannon" | "pentagi";
    prompt: string;
    target?: string | null;
    source_id?: string | null;
    reason: string;
  }) =>
    api<TaskDetail>("/api/external-runs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  schedules: (organizationId: string) =>
    api<Schedule[]>(
      `/api/schedules?organization_id=${encodeURIComponent(organizationId)}`,
    ),
  createSchedule: (payload: {
    organization_id: string;
    name: string;
    mode: "web" | "source";
    prompt: string;
    target?: string | null;
    source_id?: string | null;
    interval_minutes: number;
    run_now: boolean;
    budget: {
      max_http_requests: number;
      max_runtime_seconds: number;
      max_model_calls: number;
    };
  }) =>
    api<Schedule>("/api/schedules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  toggleSchedule: (id: string, enabled: boolean) =>
    api<Schedule>(`/api/schedules/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  runScheduleNow: (id: string) =>
    api<{ scheduled: boolean; next_run_at: string }>(`/api/schedules/${id}/run-now`, {
      method: "POST",
    }),
  deleteSchedule: (id: string) =>
    api<{ deleted: boolean }>(`/api/schedules/${id}`, { method: "DELETE" }),
  mcpCatalog: () =>
    api<{
      catalog: McpCatalogItem[];
      servers: McpServer[];
      stdio_enabled: boolean;
    }>("/api/mcp/catalog"),
  addMcpServer: (payload: {
    name: string;
    transport?: "streamable_http" | "stdio";
    endpoint: string;
    bearer_token_env?: string;
    headers?: Record<string, string>;
    env_headers?: Record<string, string>;
    stdio_command?: string;
    stdio_args?: string[];
    stdio_image?: string;
    description: string;
    category: string;
    enabled: boolean;
  }) =>
    api<McpServer>("/api/mcp/servers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  toggleMcpServer: (id: string, enabled: boolean) =>
    api<McpServer>(`/api/mcp/servers/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  updateMcpBinding: (
    id: string,
    payload: { agent_keys: string[]; skill_keys: string[]; deferred: boolean },
  ) =>
    api<McpServer>(`/api/mcp/servers/${id}/binding`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  refreshMcpServer: (id: string) =>
    api<McpServer>(`/api/mcp/servers/${id}/refresh`, { method: "POST" }),
  deleteMcpServer: (id: string) =>
    api<{ deleted: boolean }>(`/api/mcp/servers/${id}`, { method: "DELETE" }),
  findings: (organizationId?: string) =>
    api<Finding[]>(
      `/api/findings?limit=50${
        organizationId
          ? `&organization_id=${encodeURIComponent(organizationId)}`
          : ""
      }`,
    ),
  findingsPage: (payload: {
    limit?: number;
    offset?: number;
    severity?: string;
    status?: string;
    query?: string;
    organization_id?: string;
  }) => {
    const params = new URLSearchParams({
      limit: String(payload.limit ?? 50),
      offset: String(payload.offset ?? 0),
    });
    if (payload.organization_id) {
      params.set("organization_id", payload.organization_id);
    }
    if (payload.severity) params.set("severity", payload.severity);
    if (payload.status) params.set("status", payload.status);
    if (payload.query) params.set("query", payload.query);
    return apiPage<Finding>(`/api/findings?${params.toString()}`);
  },
  updateFinding: (id: string, status: FindingStatus) =>
    api<Finding>(`/api/findings/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  findingTraffic: (findingId: string) =>
    api<TrafficExchange[]>(`/api/findings/${findingId}/traffic`),
  trafficExchange: (exchangeId: string) =>
    api<TrafficExchange>(`/api/traffic/${exchangeId}`),
  trafficBody: (exchangeId: string) =>
    api<TrafficBodyView>(`/api/traffic/${exchangeId}/body`),
  findingAttachments: (findingId: string) =>
    api<FindingAttachment[]>(`/api/findings/${findingId}/attachments`),
  addFindingAttachment: (
    findingId: string,
    payload: {
      filename: string;
      content_type: string;
      content_base64: string;
      caption: string;
    },
  ) =>
    api<FindingAttachment>(`/api/findings/${findingId}/attachments`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteAttachment: (attachmentId: string) =>
    api<{ deleted: boolean }>(`/api/attachments/${attachmentId}`, {
      method: "DELETE",
    }),
  settings: () => api<ModelSettings>("/api/settings"),
  modelProfiles: () => api<ModelProfile[]>("/api/model-profiles"),
  createModelProfile: (payload: {
    name: string;
    model_base_url: string;
    model_name: string;
    model_api_key: string;
  }) =>
    api<ModelProfile>("/api/model-profiles", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateModelProfile: (
    id: string,
    payload: {
      name: string;
      model_base_url: string;
      model_name: string;
      model_api_key?: string | null;
    },
  ) =>
    api<ModelProfile>(`/api/model-profiles/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  activateModelProfile: (id: string) =>
    api<ModelProfile>(`/api/model-profiles/${id}/activate`, { method: "POST" }),
  testModelProfile: (id: string) =>
    api<{ ok: boolean; latency_ms: number; profile: ModelProfile }>(
      `/api/model-profiles/${id}/test`,
      { method: "POST" },
    ),
  probeAllModelProfiles: () =>
    api<{
      results: Array<{
        id: string;
        name: string;
        status: "ok" | "error";
        latency_ms?: number;
        error?: string;
      }>;
      order: Array<{
        id: string;
        name: string;
        health_score: number;
        last_latency_ms: number;
        last_test_status: string;
        is_active: boolean;
      }>;
    }>("/api/model-profiles/probe-all", { method: "POST" }),
  deleteModelProfile: (id: string) =>
    api<{ deleted: boolean }>(`/api/model-profiles/${id}`, { method: "DELETE" }),
  knowledgeOverview: () => api<KnowledgeOverview>("/api/knowledge/overview"),
  knowledgePackStatus: (manifestUrl = "") =>
    api<KnowledgePackStatus>(
      `/api/knowledge/packs/status${
        manifestUrl ? `?manifest_url=${encodeURIComponent(manifestUrl)}` : ""
      }`,
    ),
  updateKnowledgePackManifest: (manifestUrl: string) =>
    api<{ manifest_url: string; generated_at: string; packs: unknown[] }>(
      "/api/knowledge/packs/manifest",
      {
        method: "PUT",
        body: JSON.stringify({ manifest_url: manifestUrl }),
      },
    ),
  installKnowledgePack: (packId: string, manifestUrl = "") =>
    api<KnowledgePackStatus["jobs"][number]>("/api/knowledge/packs/install", {
      method: "POST",
      body: JSON.stringify({ pack_id: packId, manifest_url: manifestUrl }),
    }),
  knowledgePackJob: (jobId: string) =>
    api<KnowledgePackStatus["jobs"][number]>(
      `/api/knowledge/packs/jobs/${encodeURIComponent(jobId)}`,
    ),
  knowledgeItems: (payload: {
    query?: string;
    kind?: string;
    status?: string;
    fp_kind?: string;
    fp_source?: string;
    limit?: number;
    offset?: number;
  }) => {
    const params = new URLSearchParams({
      limit: String(payload.limit ?? 50),
      offset: String(payload.offset ?? 0),
    });
    if (payload.query) params.set("query", payload.query);
    if (payload.kind) params.set("kind", payload.kind);
    if (payload.status) params.set("status", payload.status);
    if (payload.fp_kind) params.set("fp_kind", payload.fp_kind);
    if (payload.fp_source) params.set("fp_source", payload.fp_source);
    return apiPage<KnowledgeItem>(`/api/knowledge/items?${params.toString()}`);
  },
  knowledgeFacets: (kind: string) =>
    api<KnowledgeFacets>(
      `/api/knowledge/facets?kind=${encodeURIComponent(kind)}`,
    ),
  uploadKnowledge: (payload: {
    kind: string;
    filename: string;
    content_base64: string;
    source_name?: string;
  }) =>
    api<KnowledgeUploadResult>("/api/knowledge/upload", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  knowledgeItem: (id: string) =>
    api<KnowledgeItem>(`/api/knowledge/items/${id}`),
  createKnowledgeItem: (payload: {
    kind: string;
    external_id?: string;
    title: string;
    summary?: string;
    severity?: string;
    cwe?: string;
    product?: string;
    version_range?: string;
    version?: string;
    confidence?: number;
    source_url?: string;
    license_note?: string;
    payload?: Record<string, unknown>;
  }) =>
    api<KnowledgeItem>("/api/knowledge/items", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reviewKnowledgeItem: (
    id: string,
    payload: {
      decision: "approve" | "reject" | "return" | "activate" | "deprecate";
      reviewer?: string;
      comment?: string;
    },
  ) =>
    api<KnowledgeItem>(`/api/knowledge/items/${id}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  bulkReviewKnowledgeItems: (payload: {
    kind?: string;
    source_id?: string;
    status?: string;
    query?: string;
    decision: "approve" | "activate" | "approve_and_activate" | "return" | "reject";
    reviewer?: string;
    comment?: string;
    max_items?: number;
  }) =>
    api<{
      matched: number;
      updated: number;
      skipped: number;
      remaining: number;
      target_status: string;
    }>(
      "/api/knowledge/items/bulk-review",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  knowledgeSources: () =>
    api<KnowledgeSource[]>("/api/knowledge/sources"),
  knowledgeLiveSources: () =>
    api<{
      registered_sources: number;
      queryable_providers: number;
      providers: KnowledgeLiveProvider[];
    }>("/api/knowledge/live-sources"),
  knowledgeLiveQuery: (payload: {
    query: string;
    provider_ids: string[];
  }) =>
    api<KnowledgeLiveQueryResponse>("/api/knowledge/live-query", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  importKnowledgeSources: (payload: {
    items: Array<{
      name: string;
      category: string;
      url: string;
      core_data: string;
      collection_method: string;
      priority: "P0" | "P1" | "P2";
      agent_value: string;
      trust_level: number;
      license_note: string;
    }>;
  }) =>
    api<{ inserted: number; updated: number }>(
      "/api/knowledge/sources/import",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  knowledgeConnectors: () =>
    api<KnowledgeConnector[]>("/api/intel/connectors"),
  createKnowledgeConnector: (payload: {
    name: string;
    kind:
      | "cisa_kev"
      | "nvd"
      | "osv"
      | "github_advisory"
      | "json_feed"
      | "pocindex"
      | "snapshot_json";
    url: string;
    trust_level: number;
    license_note: string;
    enabled: boolean;
    auto_publish?: boolean;
  }) =>
    api<KnowledgeConnector>("/api/intel/connectors", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runKnowledgeConnector: (id: string) =>
    api<Record<string, unknown>>(`/api/intel/connectors/${id}/run`, {
      method: "POST",
    }),
  deleteKnowledgeConnector: (id: string) =>
    api<{ deleted: boolean }>(`/api/intel/connectors/${id}`, {
      method: "DELETE",
    }),
  knowledgeEvaluations: () =>
    api<KnowledgeEvaluationRun[]>("/api/knowledge/evaluations?limit=20"),
  runKnowledgeEvaluation: () =>
    api<KnowledgeEvaluationRun>("/api/knowledge/evaluations/run", {
      method: "POST",
    }),
  taskFingerprints: (taskId: string) =>
    api<FingerprintObservation[]>(`/api/tasks/${taskId}/fingerprints`),
  taskKnowledgeMatches: (taskId: string) =>
    api<TaskKnowledgeMatch[]>(`/api/tasks/${taskId}/knowledge-matches`),
  taskHypotheses: (taskId: string) =>
    api<Hypothesis[]>(`/api/tasks/${taskId}/hypotheses`),
  taskLearning: (taskId: string) =>
    api<LearningRecord[]>(`/api/tasks/${taskId}/learning`),
  updateHypothesis: (
    id: string,
    payload: { status: "proposed" | "accepted" | "rejected" | "tested" },
  ) =>
    api<Hypothesis>(`/api/hypotheses/${id}/status`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reviewFingerprint: (
    id: string,
    payload: { status: "candidate" | "confirmed" | "rejected"; reviewer?: string },
  ) =>
    api<FingerprintObservation>(`/api/knowledge/fingerprints/${id}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  saveSettings: (payload: {
    model_base_url: string;
    model_name: string;
    model_api_key: string | null;
    engine: "native";
    max_http_requests: number;
    max_runtime_seconds: number;
    max_model_calls: number;
    worker_count?: number;
    auto_approve_session?: boolean;
    codex_timeout_seconds?: number;
  }) =>
    api<ModelSettings>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testModel: () =>
    api<{ ok: boolean; model: string }>("/api/settings/test-model", {
      method: "POST",
    }),
  databaseStatus: () =>
    api<{ schema_version: number; latest_schema_version: number }>("/api/system/database"),
  repoUpdateStatus: () =>
    api<RepositoryUpdateStatus>("/api/system/repo-update"),
  checkRepoUpdate: () =>
    api<RepositoryUpdateStatus>("/api/system/repo-update/check", {
      method: "POST",
    }),
  backups: () => api<BackupInfo[]>("/api/system/backups"),
  createBackup: () =>
    api<BackupInfo>("/api/system/backups", { method: "POST" }),
  restoreBackup: (filename: string) =>
    api<{ restored: string; safety_backup: string }>(
      `/api/system/backups/${encodeURIComponent(filename)}/restore`,
      { method: "POST" },
    ),
};
