export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type FindingStatus = "CONFIRMED" | "NEEDS_REVIEW" | "FALSE_POSITIVE" | "FIXED";
export type TaskStatus =
  | "QUEUED"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "AWAITING_APPROVAL"
  | "CANCELLED";
export type ViewId =
  | "chat"
  | "tasks"
  | "sources"
  | "findings"
  | "approvals"
  | "intel"
  | "organizations"
  | "tools"
  | "environment"
  | "automation"
  | "help"
  | "settings";

export interface Organization {
  id: string;
  project_id: string;
  name: string;
  authorization_ref: string;
  scopes: string[];
  workspace_path: string;
  created_at: string;
  updated_at: string;
}

export interface PlanStep {
  id: string;
  title: string;
  agent: string;
  role_id?: string;
  role_title?: string;
  depends_on?: string[];
  description?: string;
  status:
    | "pending"
    | "queued"
    | "running"
    | "completed"
    | "failed"
    | "needs_review"
    | "skipped";
  started_at?: string;
  finished_at?: string;
  duration_seconds?: number;
}

export interface Task {
  id: string;
  project_id: string;
  organization_id: string;
  prompt: string;
  target: string;
  engine: string;
  mode: "web" | "source" | "autonomous" | "access" | "zap" | "strix" | "shannon" | "pentagi";
  source_id: string | null;
  parent_task_id: string | null;
  task_config: Record<string, unknown>;
  status: TaskStatus;
  progress: number;
  phase: string;
  plan: PlanStep[];
  scope_snapshot: string[];
  result_summary: string;
  error: string;
  model_used: string;
  coverage: Record<string, unknown>;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  finding_count?: number;
}

export interface TaskEvent {
  id: number;
  task_id: string;
  type: "status" | "agent" | "tool" | "finding" | "error" | "knowledge";
  title: string;
  detail: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export type ApprovalScope = "current" | "similar" | "conversation";

export interface Approval {
  id: string;
  task_id: string;
  project_id: string;
  organization_id: string;
  action: string;
  reason: string;
  target: string;
  level: number;
  status: "PENDING" | "APPROVED" | "REJECTED";
  reviewer: string;
  tool_id: string;
  risk_class: string;
  arguments_hash: string;
  conversation_root_id: string;
  decision_scope: ApprovalScope | "";
  created_at: string;
  decided_at: string | null;
}

export interface ApprovalGrant {
  id: string;
  project_id: string;
  organization_id: string;
  conversation_root_id: string;
  task_id: string;
  source_approval_id: string;
  scope: "similar" | "conversation";
  tool_id: string;
  risk_class: string;
  reviewer: string;
  created_at: string;
  revoked_at: string | null;
}

export interface Finding {
  id: string;
  task_id: string;
  project_id: string;
  organization_id: string;
  title: string;
  title_zh?: string;
  title_en?: string;
  type_zh?: string;
  type_en?: string;
  task_name?: string;
  task_mode?: string;
  occurrence_count?: number;
  first_seen_at?: string;
  severity: Severity;
  status: FindingStatus;
  category: string;
  cwe: string;
  cve: string;
  asset: string;
  endpoint: string;
  evidence: Record<string, unknown>;
  reproduction: FindingReproduction;
  impact: string;
  remediation: string;
  source: string;
  fingerprint: string;
  created_at: string;
  updated_at: string;
}

export interface ReproductionStep {
  request: string;
  response: string;
  expected: string;
  proves: string;
  exchange_id?: string;
}

export interface FindingReproduction {
  entry_point?: string;
  prerequisites?: string[];
  steps?: ReproductionStep[];
  provenance?: string;
}

export interface TaskDetail extends Task {
  events: TaskEvent[];
  findings: Finding[];
  tool_executions: ToolExecution[];
  attack_graph: TaskAttackGraph;
  stage_artifacts?: StageArtifact[];
  todos: TaskTodo[];
  steering: TaskSteeringMessage[];
  questions?: OperatorQuestion[];
  approvals: Approval[];
  approval_grants: ApprovalGrant[];
  runtime: TaskRuntime;
}

export interface OperatorQuestion {
  id: string;
  task_id: string;
  question: string;
  options: string[];
  status: "PENDING" | "ANSWERED" | "CANCELLED";
  answer: string;
  answered_by: string;
  created_at: string;
  answered_at: string | null;
}

export interface StageArtifact {
  id: string;
  schema_version: string;
  stage_id: string;
  role_id: string;
  role_name: string;
  status: string;
  input_refs: Array<{ type: string; value: unknown }>;
  outputs: Record<string, unknown>;
  created_at: string;
}

export interface TaskTodo {
  id: string;
  task_id: string;
  content: string;
  status: string;
  target: string;
  source: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface TaskSteeringMessage {
  id: string;
  task_id: string;
  message: string;
  status: "pending" | "applied" | "unapplied";
  created_at: string;
  applied_at: string | null;
}

export interface WorkerControl {
  id: string;
  task_id: string;
  worker_id: string;
  kind: "steer" | "stop";
  message: string;
  status: "pending" | "applied" | "executed" | "unapplied";
  created_at: string;
  processed_at: string | null;
}

export interface RuntimeIntent {
  id: string;
  task_id: string;
  agent: string;
  objective: string;
  source: "planner" | "coverage_gap" | string;
  coverage_domains: string[];
  paths: string[];
  status: string;
  priority: number;
  worker_id: string | null;
  metadata: Record<string, unknown>;
  result: Record<string, unknown>;
  idempotency_key: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
}

export interface RuntimeWorker {
  id: string;
  task_id: string;
  subtask_id: string | null;
  agent: string;
  model: string;
  status: string;
  objective: string;
  paths: string[];
  coverage_domains: string[];
  intent: RuntimeIntent | null;
  controls: WorkerControl[];
  subtask_result: Record<string, unknown>;
  created_at: string;
  finished_at: string | null;
}

export interface ToolGuardDecision {
  id: string;
  task_id: string;
  worker_id: string | null;
  tool_id: string;
  action_level: number;
  decision: "allow" | "ask" | "deny";
  rule: string;
  reason: string;
  target: string;
  arguments_hash: string;
  approval_id: string | null;
  created_at: string;
}

export interface TaskRuntime {
  intents: RuntimeIntent[];
  workers: RuntimeWorker[];
  tool_decisions: ToolGuardDecision[];
}

export interface CoverageMatrixCell {
  status: "tested" | "finding" | "untested" | "needs_review" | "not_applicable";
  findings: number;
  evidence: number;
  coverage_outcomes?: string[];
  confidence?: string;
  requests?: Array<Record<string, unknown>>;
  task_count?: number;
  last_tested_at?: string;
  finding_ids?: string[];
  graph_asset_ids?: string[];
  anchor_count?: number;
}

export interface CoverageMatrix {
  scope?: "task" | "organization";
  domains: Array<{
    id: string;
    label: string;
    description: string;
  }>;
  assets: Array<{
    asset: string;
    asset_label?: string;
    asset_type?: string;
    asset_key?: string;
    graph_asset_ids?: string[];
    cells: Record<string, CoverageMatrixCell>;
  }>;
  summary: {
    tested: number;
    untested: number;
    not_applicable?: number;
    finding?: number;
    asset_types?: Record<string, number>;
    gaps: Array<{
      asset: string;
      domain: string;
      label: string;
    }>;
  };
}

export interface CoverageCellDetail {
  scope: "task" | "organization";
  task_id: string | null;
  organization_id: string;
  asset: string;
  asset_label: string;
  asset_type: string;
  graph_asset_ids: string[];
  domain: {
    id: string;
    label: string;
    description: string;
  };
  status: "tested" | "finding" | "untested" | "needs_review" | "not_applicable";
  confidence: string;
  coverage_outcomes: string[];
  coverage_entries: Array<{
    id: string;
    task_id: string;
    task_target: string;
    task_mode: string;
    task_status: string;
    category: string;
    target: string;
    outcome: string;
    limitation: string;
    evidence_ref: string;
    domains: string[];
    confidence: string;
    requests: Array<Record<string, unknown>>;
    created_at: string;
  }>;
  findings: Array<{
    id: string;
    title: string;
    severity: string;
    status: string;
    category: string;
    cwe: string;
    asset: string;
    endpoint: string;
    evidence: Record<string, unknown>;
    impact: string;
    remediation: string;
    source: string;
    created_at: string;
  }>;
  requests: Array<Record<string, unknown>>;
  request_count: number;
  evidence_refs: string[];
  last_tested_at: string;
}

export interface ExplorationNode {
  id: string;
  task_id: string;
  kind: string;
  label: string;
  ref_id: string;
  created_at: string;
}

export interface ExplorationEdge {
  id: string;
  task_id: string;
  source_node: string;
  target_node: string;
  relation: string;
  evidence: Record<string, unknown>;
  status: string;
}

export interface AssetNode {
  id: string;
  project_id: string;
  organization_id: string;
  kind: string;
  natural_key: string;
  label: string;
  attributes: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AssetInventoryItem extends AssetNode {
  task_count: number;
  sources: string[];
  last_observed_at: string | null;
}

export interface AssetInventory {
  items: AssetInventoryItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AssetEdge {
  id: string;
  organization_id: string;
  source_asset_id: string;
  target_asset_id: string;
  relation: string;
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface ExplorationAnchor {
  id: string;
  task_id: string;
  node_id: string;
  asset_id: string;
  role: string;
  node_kind: string;
  node_label: string;
  node_ref_id: string;
  created_at: string;
}

export interface TaskAttackGraph {
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  assets: AssetNode[];
  asset_edges: AssetEdge[];
  anchors: ExplorationAnchor[];
}

export interface ToolExecution {
  id: string;
  task_id: string;
  tool_id: string;
  tool_name: string;
  action_level: number;
  status: string;
  exit_code: number | null;
  output_path: string;
  finding_count: number;
  duration_ms: number;
  coverage: Record<string, unknown>;
  error: string;
  created_at: string;
}

export interface TrafficExchange {
  id: string;
  task_id: string;
  organization_id: string;
  tool_id: string;
  method: string;
  host: string;
  url: string;
  response_status: number;
  content_type: string;
  response_sha256: string;
  response_body_size: number;
  response_preview: string;
  response_truncated: boolean;
  duration_ms: number;
  created_at: string;
  request_headers: Record<string, string>;
  response_headers: Record<string, string>;
  request_body?: string;
  response_body_path?: string;
  binding_id?: string;
  role?: string;
  note?: string;
  bound_at?: string;
}

export interface TrafficBodyView {
  exchange_id: string;
  content_type: string;
  size: number;
  truncated: boolean;
  binary: boolean;
  text: string;
}

export interface FindingAttachment {
  id: string;
  finding_id: string;
  task_id: string;
  organization_id: string;
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  caption: string;
  url: string;
  created_at: string;
}

export interface SourceSnapshot {
  id: string;
  project_id: string;
  organization_id: string;
  name: string;
  original_path: string;
  snapshot_path: string;
  kind: "directory" | "zip";
  file_count: number;
  total_bytes: number;
  skipped_count: number;
  created_at: string;
}

export interface AuthProfile {
  id: string;
  project_id: string;
  organization_id: string;
  name: string;
  role: string;
  header_names: string[];
  masked_headers: Record<string, string>;
  login_path: string;
  login_method: string;
  login_content_type: string;
  created_at: string;
  updated_at: string;
}

export interface Schedule {
  id: string;
  project_id: string;
  organization_id: string;
  name: string;
  mode: "web" | "source";
  prompt: string;
  target: string;
  source_id: string | null;
  task_config: Record<string, unknown>;
  interval_minutes: number;
  enabled: number;
  next_run_at: string | null;
  last_run_at: string | null;
  last_task_id: string | null;
  last_error: string;
  created_at: string;
  updated_at: string;
}

export interface McpCatalogItem {
  id: string;
  name: string;
  description: string;
  category: string;
  transport: string;
  endpoint: string;
  install_mode: "quick_connect" | "external_setup" | "sandbox_required";
  official_url: string;
}

export interface McpServer {
  id: string;
  name: string;
  transport: "streamable_http" | "stdio";
  endpoint: string;
  bearer_token_env: string;
  headers: Record<string, string>;
  header_names: string[];
  env_headers: Record<string, string>;
  stdio_command: string;
  stdio_args: string[];
  stdio_image: string;
  description: string;
  category: string;
  agent_keys: string[];
  skill_keys: string[];
  deferred: boolean;
  enabled: boolean;
  status: "unchecked" | "connected" | "error";
  last_error: string;
  discovered_tools: Array<{
    name: string;
    description: string;
    annotations?: { readOnlyHint?: boolean };
    effective_read_only?: boolean;
  }>;
  last_checked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface BackupInfo {
  filename: string;
  path: string;
  size: number;
  created_at: string;
}

export interface RepositoryCommit {
  sha: string;
  short_sha: string;
  subject: string;
  date: string;
  url: string;
}

export interface RepositoryUpdateStatus {
  repository: string;
  repository_url: string;
  repository_source: "env" | "git-origin" | "default";
  branch: string;
  current_commit: string;
  current_commit_short: string;
  current_commit_subject: string;
  current_commit_date: string;
  tracked_by_git: boolean;
  status:
    | "never_checked"
    | "unsupported"
    | "up_to_date"
    | "update_available"
    | "diverged"
    | "ahead";
  update_available: boolean;
  commits_behind: number;
  commits_ahead: number;
  latest_commit: string;
  latest_commit_short: string;
  latest_commit_subject: string;
  latest_commit_date: string;
  latest_commit_url: string;
  compare_url: string;
  commits: RepositoryCommit[];
  checked_at: string;
  detail: string;
}

export interface ModelSettings {
  id: number;
  model_base_url: string;
  model_name: string;
  has_api_key: boolean;
  api_key_masked: string;
  model_configured: boolean;
  max_http_requests: number;
  max_runtime_seconds: number;
  max_model_calls: number;
  worker_count: number;
  codex_timeout_seconds: number;
  auto_approve_session?: number;
  updated_at: string;
}

export interface ModelProfile {
  id: string;
  name: string;
  model_base_url: string;
  model_name: string;
  is_active: boolean;
  configured: boolean;
  has_api_key: boolean;
  api_key_masked: string;
  last_test_status: "untested" | "ok" | "error";
  last_test_error: string;
  last_tested_at: string | null;
  last_latency_ms: number;
  health_score: number;
  created_at: string;
  updated_at: string;
}

export type KnowledgeKind =
  | "cwe"
  | "vulnerability"
  | "fingerprint"
  | "payload"
  | "rule"
  | "validator"
  | "playbook";

export interface KnowledgeItem {
  id: string;
  kind: KnowledgeKind;
  external_id: string;
  title: string;
  summary: string;
  severity: string;
  cwe: string;
  product: string;
  version_range: string;
  status: "draft" | "testing" | "approved" | "active" | "deprecated";
  version: string;
  confidence: number;
  source_id: string | null;
  source_name?: string;
  source_url: string;
  license_note: string;
  payload: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  reviewed_at: string | null;
  reviewed_by: string;
  versions?: Array<Record<string, unknown>>;
  reviews?: Array<Record<string, unknown>>;
  relations?: Array<Record<string, unknown>>;
}

export interface KnowledgeOverview {
  sources: number;
  documents: number;
  items: number;
  relations: number;
  reviews: number;
  by_kind: Record<string, number>;
  by_status: Record<string, number>;
}

export interface KnowledgeFacetValue {
  value: string;
  count: number;
}

export interface KnowledgeFacetGroup {
  key: string;
  label: string;
  values: KnowledgeFacetValue[];
}

export interface KnowledgeFacets {
  kind: string;
  total: number;
  by_status: Record<string, number>;
  groups: KnowledgeFacetGroup[];
}

export interface KnowledgeUploadResult {
  kind: string;
  filename: string;
  source_name: string;
  parsed: number;
  inserted: number;
  updated: number;
  skipped: number;
  conflicts: number;
  matchers: number;
}

export interface FingerprintObservation {
  id: string;
  task_id: string;
  organization_id: string;
  asset_id: string;
  asset_label: string;
  asset_kind: string;
  product: string;
  version: string;
  confidence: number;
  status: "candidate" | "confirmed" | "rejected";
  source_tool: string;
  evidence: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  reviewed_at: string | null;
  reviewed_by: string;
}

export interface TaskKnowledgeMatch {
  observation: FingerprintObservation;
  knowledge_item: KnowledgeItem;
  version_match: "matched" | "unknown";
  match_basis: string[];
  confidence: number;
  related: Array<{
    relation: string;
    item: Pick<KnowledgeItem, "id" | "kind" | "external_id" | "title" | "status">;
  }>;
}

export interface Hypothesis {
  id: string;
  task_id: string;
  organization_id: string;
  asset_id: string;
  knowledge_item_id: string | null;
  fingerprint_observation_id: string | null;
  title: string;
  hypothesis_type: string;
  description: string;
  status: "proposed" | "accepted" | "rejected" | "tested";
  priority_score: number;
  confidence: number;
  scoring: Record<string, number>;
  supporting_evidence: Array<Record<string, unknown>>;
  counter_evidence: string[];
  next_steps: string[];
  created_at: string;
  updated_at: string;
  reviewed_at: string | null;
  reviewed_by: string;
}

export interface LearningRecord {
  id: string;
  task_id: string;
  organization_id: string;
  record_type: string;
  summary: string;
  payload: {
    findings?: { total: number; by_status: Record<string, number> };
    hypotheses?: { total: number; by_status: Record<string, number> };
    fingerprints?: { total: number; by_status: Record<string, number> };
    coverage_gaps?: string[];
    suggestions?: Array<{
      kind: string;
      external_id: string;
      title: string;
      status: string;
      knowledge_item_id: string;
      suggestion_type: string;
      rationale: string;
    }>;
  };
  created_at: string;
  updated_at: string;
}

export interface KnowledgeConnector {
  id: string;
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
  enabled: boolean;
  trust_level: number;
  license_note: string;
  auto_publish: boolean;
  cursor: Record<string, unknown>;
  last_run_at: string | null;
  last_status: "never_run" | "completed" | "failed";
  last_error: string;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeSource {
  id: string;
  name: string;
  kind: string;
  url: string;
  trust_level: number;
  license_note: string;
  enabled: boolean;
  item_count?: number;
  metadata: {
    category?: string;
    priority?: "P0" | "P1" | "P2";
    core_data?: string;
    collection_method?: string;
    agent_value?: string;
  };
  created_at: string;
  updated_at: string;
}

export type KnowledgeLiveMode =
  | "live"
  | "mcp"
  | "mirror"
  | "api_key"
  | "link"
  | "internal";

export interface KnowledgeLiveProvider {
  id: string;
  name: string;
  mode: KnowledgeLiveMode;
  queryable: boolean;
  ready: boolean;
  supports: string[];
  requires_auth: boolean;
  reason: string;
  description: string;
  url: string;
  category: string;
  priority: string;
  registered_source_ids: string[];
}

export interface KnowledgeLiveRun {
  id: string;
  name: string;
  mode: KnowledgeLiveMode;
  status: "ok" | "empty" | "skipped" | "error";
  duration_ms: number;
  cached: boolean;
  count: number;
  error: string;
  reason: string;
}

export interface KnowledgeLiveResult {
  provider_id: string;
  source: string;
  external_id: string;
  title: string;
  summary: string;
  url: string;
  severity: string;
  cvss: number | null;
  published: string;
  updated: string;
  tags: string[];
  data: Record<string, unknown>;
}

export interface KnowledgeLiveQueryResponse {
  query: string;
  normalized_cve: string;
  status: "ok" | "partial" | "empty" | "error";
  results: KnowledgeLiveResult[];
  runs: KnowledgeLiveRun[];
  limitations: string[];
  queried_at: string;
}

export interface KnowledgeEvaluationRun {
  id: string;
  fixture_version: string;
  fixture_hash: string;
  precision: number;
  recall: number;
  false_positive_rate: number;
  passed: boolean;
  metrics: {
    precision: number;
    recall: number;
    false_positive_rate: number;
    unknown_candidates: number;
    passed: boolean;
    cases: Array<Record<string, unknown>>;
  };
  delta: {
    precision: number;
    recall: number;
    false_positive_rate: number;
  } | null;
  created_at: string;
}

export interface ToolInfo {
  id: string;
  name: string;
  kind: "agent" | "tool" | "model" | "external";
  description: string;
  status: "available" | "unconfigured" | "detected" | "not_installed";
  detail: string;
  binary_path?: string;
  binary_source?: string;
}

export interface AgentCapability {
  id: string;
  kind: "skill" | "prompt";
  name: string;
  description: string;
  category: string;
  source_names: string[];
  source_urls: string[];
  license: string;
  risk_level: "low" | "medium" | "high";
  version: string;
  enabled: boolean;
  roles: string[];
  stages: string[];
  content: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AgentCapabilityCatalog {
  items: AgentCapability[];
  sources: Array<{
    id: string;
    name: string;
    url: string;
    license: string;
    commit: string;
    strengths: string;
  }>;
  counts: Record<"skill" | "prompt", { total: number; enabled: number }>;
}

export interface Overview {
  tasks_total: number;
  tasks_running: number;
  task_status_counts: Record<TaskStatus, number>;
  findings_total: number;
  assets_total: number;
  severity_counts: Record<Severity, number>;
  status_counts: Record<FindingStatus, number>;
}

export interface BootstrapData {
  project: { id: string; name: string; description: string };
  organizations: Organization[];
  organization_id: string | null;
  sources: SourceSnapshot[];
  auth_profiles: AuthProfile[];
  tasks: Task[];
  settings: ModelSettings;
  overview: Overview;
  organization_overviews: Record<string, Overview>;
  tools: ToolInfo[];
}

export interface KnowledgePackJob {
  id: string;
  pack_id: string;
  version: string;
  status: "queued" | "running" | "completed" | "failed";
  phase: string;
  processed: number;
  item_count: number;
  result: {
    pack_id: string;
    version: string;
    processed: number;
    inserted: number;
    updated: number;
    skipped: number;
    invalid: number;
    matchers: number;
    duration_ms: number;
  } | null;
  error: string;
  started_at: number;
  updated_at: number;
}

export interface KnowledgePack {
  id: string;
  name: string;
  version: string;
  kind: string;
  file: string;
  url: string;
  mirrors: string[];
  sha256: string;
  size: number;
  item_count: number;
  source_name: string;
  source_kind: string;
  source_url: string;
  trust_level: number;
  license_note: string;
  description: string;
  status: "missing" | "installed" | "update_available";
  installed_version: string;
  installed_at: string;
}

export interface KnowledgePackStatus {
  installed: Array<Record<string, unknown>>;
  default_manifest_url: string;
  manifest_url_source: "env" | "config" | "";
  active_manifest_url: string;
  manifest_error: string;
  packs: KnowledgePack[];
  knowledge: KnowledgeOverview;
  fingerprint_matchers: number;
  jobs: KnowledgePackJob[];
  environment: {
    sandbox: {
      docker_installed: boolean;
      docker_running: boolean;
      image: string;
      image_ready: boolean;
      status: string;
      detail: string;
    };
    tools: Array<{
      id: string;
      name: string;
      status: string;
      available: boolean;
      detail: string;
    }>;
  };
}


export interface TaskQaMessage {
  id: string;
  task_id: string;
  role: "operator" | "assistant";
  content: string;
  created_at: string;
}
