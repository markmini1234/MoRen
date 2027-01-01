from __future__ import annotations

import json
import os
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import config


SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  authorization_ref TEXT NOT NULL,
  scopes TEXT NOT NULL,
  workspace_path TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  prompt TEXT NOT NULL,
  target TEXT NOT NULL,
  engine TEXT NOT NULL DEFAULT 'native',
  mode TEXT NOT NULL DEFAULT 'web',
  source_id TEXT,
  parent_task_id TEXT,
  task_config TEXT NOT NULL DEFAULT '{}',
  schedule_id TEXT,
  status TEXT NOT NULL,
  progress INTEGER NOT NULL DEFAULT 0,
  phase TEXT NOT NULL DEFAULT 'queued',
  plan TEXT NOT NULL DEFAULT '[]',
  scope_snapshot TEXT NOT NULL,
  result_summary TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  model_used TEXT NOT NULL DEFAULT '',
  coverage TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);

CREATE TABLE IF NOT EXISTS task_qa_messages (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_qa_task ON task_qa_messages(task_id, created_at);

CREATE TABLE IF NOT EXISTS task_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL,
  category TEXT NOT NULL,
  cwe TEXT NOT NULL DEFAULT '',
  cve TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  evidence TEXT NOT NULL,
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(task_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  action TEXT NOT NULL,
  reason TEXT NOT NULL,
  target TEXT NOT NULL,
  level INTEGER NOT NULL DEFAULT 2,
  status TEXT NOT NULL DEFAULT 'PENDING',
  reviewer TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  decided_at TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  model_base_url TEXT NOT NULL DEFAULT '',
  model_name TEXT NOT NULL DEFAULT '',
  model_api_key TEXT NOT NULL DEFAULT '',
  max_http_requests INTEGER NOT NULL DEFAULT 0,
  max_runtime_seconds INTEGER NOT NULL DEFAULT 0,
  max_model_calls INTEGER NOT NULL DEFAULT 0,
  auto_approve_session INTEGER NOT NULL DEFAULT 1,
  codex_timeout_seconds INTEGER NOT NULL DEFAULT 3600,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  model_base_url TEXT NOT NULL,
  model_name TEXT NOT NULL,
  model_api_key TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 0,
  last_test_status TEXT NOT NULL DEFAULT 'untested',
  last_test_error TEXT NOT NULL DEFAULT '',
  last_tested_at TEXT,
  last_latency_ms INTEGER NOT NULL DEFAULT 0,
  health_score REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'internal',
  url TEXT NOT NULL DEFAULT '',
  trust_level INTEGER NOT NULL DEFAULT 3,
  license_note TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_documents (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES knowledge_sources(id) ON DELETE RESTRICT,
  title TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT 'application/json',
  content_hash TEXT NOT NULL,
  content_text TEXT NOT NULL DEFAULT '',
  storage_path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'imported',
  parser_version TEXT NOT NULL DEFAULT 'v1',
  published_at TEXT,
  imported_at TEXT NOT NULL,
  UNIQUE(source_id, content_hash)
);

CREATE TABLE IF NOT EXISTS knowledge_items (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  external_id TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cwe TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  version_range TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  version TEXT NOT NULL DEFAULT '0.1.0',
  confidence REAL NOT NULL DEFAULT 0.5,
  source_id TEXT REFERENCES knowledge_sources(id) ON DELETE SET NULL,
  source_url TEXT NOT NULL DEFAULT '',
  document_id TEXT REFERENCES knowledge_documents(id) ON DELETE SET NULL,
  content_hash TEXT NOT NULL,
  license_note TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  reviewed_at TEXT,
  reviewed_by TEXT NOT NULL DEFAULT '',
  UNIQUE(kind, external_id, version)
);

CREATE TABLE IF NOT EXISTS knowledge_item_versions (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
  version TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  change_reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '本地操作员',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_relations (
  id TEXT PRIMARY KEY,
  source_type TEXT NOT NULL,
  source_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE(source_type, source_id, relation, target_type, target_id)
);

CREATE TABLE IF NOT EXISTS knowledge_reviews (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
  decision TEXT NOT NULL,
  reviewer TEXT NOT NULL,
  comment TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fingerprint_observations (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
  product TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0.5,
  status TEXT NOT NULL DEFAULT 'candidate',
  source_tool TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  reviewed_at TEXT,
  reviewed_by TEXT NOT NULL DEFAULT '',
  UNIQUE(task_id, asset_id, product, version, source_tool)
);

CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
  knowledge_item_id TEXT REFERENCES knowledge_items(id) ON DELETE SET NULL,
  fingerprint_observation_id TEXT REFERENCES fingerprint_observations(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  hypothesis_type TEXT NOT NULL DEFAULT 'vulnerability',
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  priority_score REAL NOT NULL,
  confidence REAL NOT NULL,
  scoring_json TEXT NOT NULL DEFAULT '{}',
  supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
  counter_evidence_json TEXT NOT NULL DEFAULT '[]',
  next_steps_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  reviewed_at TEXT,
  reviewed_by TEXT NOT NULL DEFAULT '',
  UNIQUE(task_id, knowledge_item_id, fingerprint_observation_id)
);

CREATE TABLE IF NOT EXISTS learning_records (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  record_type TEXT NOT NULL DEFAULT 'task_learning',
  summary TEXT NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(task_id, record_type)
);

CREATE TABLE IF NOT EXISTS knowledge_connectors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  trust_level INTEGER NOT NULL DEFAULT 3,
  license_note TEXT NOT NULL DEFAULT '',
  auto_publish INTEGER NOT NULL DEFAULT 0,
  cursor_json TEXT NOT NULL DEFAULT '{}',
  last_run_at TEXT,
  last_status TEXT NOT NULL DEFAULT 'never_run',
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_eval_runs (
  id TEXT PRIMARY KEY,
  fixture_version TEXT NOT NULL,
  fixture_hash TEXT NOT NULL,
  precision REAL NOT NULL,
  recall REAL NOT NULL,
  false_positive_rate REAL NOT NULL,
  passed INTEGER NOT NULL DEFAULT 0,
  metrics_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_snapshots (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  name TEXT NOT NULL,
  original_path TEXT NOT NULL,
  snapshot_path TEXT NOT NULL,
  kind TEXT NOT NULL,
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  skipped_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_executions (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  tool_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  action_level INTEGER NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  output_path TEXT NOT NULL DEFAULT '',
  finding_count INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  coverage TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_profiles (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  secret_headers TEXT NOT NULL,
  login_path TEXT NOT NULL DEFAULT '',
  login_method TEXT NOT NULL DEFAULT 'POST',
  login_body_json TEXT NOT NULL DEFAULT '{}',
  login_content_type TEXT NOT NULL DEFAULT 'application/json',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  name TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'web',
  prompt TEXT NOT NULL,
  target TEXT NOT NULL,
  source_id TEXT,
  task_config TEXT NOT NULL DEFAULT '{}',
  interval_minutes INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  next_run_at TEXT,
  last_run_at TEXT,
  last_task_id TEXT,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  transport TEXT NOT NULL DEFAULT 'streamable_http',
  endpoint TEXT NOT NULL,
  bearer_token_env TEXT NOT NULL DEFAULT '',
  headers TEXT NOT NULL DEFAULT '{}',
  env_headers TEXT NOT NULL DEFAULT '{}',
  stdio_command TEXT NOT NULL DEFAULT '',
  stdio_args TEXT NOT NULL DEFAULT '[]',
  stdio_image TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'custom',
  enabled INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'unchecked',
  last_error TEXT NOT NULL DEFAULT '',
  discovered_tools TEXT NOT NULL DEFAULT '[]',
  last_checked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_subtasks (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  parent_id TEXT,
  agent TEXT NOT NULL,
  objective TEXT NOT NULL,
  depends_on TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'PENDING',
  result TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);

CREATE TABLE IF NOT EXISTS blackboard_entries (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_runs (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  subtask_id TEXT,
  agent TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'RUNNING',
  created_at TEXT NOT NULL,
  finished_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_messages (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  subtask_id TEXT,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  structured_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage_entries (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  target TEXT NOT NULL,
  outcome TEXT NOT NULL,
  limitation TEXT NOT NULL DEFAULT '',
  evidence_ref TEXT NOT NULL DEFAULT '',
  domains_json TEXT NOT NULL DEFAULT '[]',
  confidence TEXT NOT NULL DEFAULT 'medium',
  requests_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_nodes (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  ref_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_edges (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  source_node TEXT NOT NULL,
  target_node TEXT NOT NULL,
  relation TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'CONFIRMED',
  reviewer TEXT NOT NULL DEFAULT '',
  reviewed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_nodes (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  kind TEXT NOT NULL,
  natural_key TEXT NOT NULL,
  label TEXT NOT NULL,
  attributes TEXT NOT NULL DEFAULT '{}',
  asset_risk TEXT NOT NULL DEFAULT '{}',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE(organization_id, kind, natural_key)
);

CREATE TABLE IF NOT EXISTS asset_edges (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  source_asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
  target_asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
  relation TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE(source_asset_id, target_asset_id, relation)
);

CREATE TABLE IF NOT EXISTS exploration_anchors (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES attack_nodes(id) ON DELETE CASCADE,
  asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(task_id, node_id, asset_id, role)
);

CREATE TABLE IF NOT EXISTS traffic_exchanges (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  tool_id TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT 'GET',
  host TEXT NOT NULL,
  url TEXT NOT NULL,
  request_headers TEXT NOT NULL DEFAULT '{}',
  response_status INTEGER NOT NULL,
  response_headers TEXT NOT NULL DEFAULT '{}',
  content_type TEXT NOT NULL DEFAULT '',
  response_sha256 TEXT NOT NULL DEFAULT '',
  response_body_size INTEGER NOT NULL DEFAULT 0,
  response_body_path TEXT NOT NULL DEFAULT '',
  response_preview TEXT NOT NULL DEFAULT '',
  response_truncated INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  worker_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  exchange_id TEXT NOT NULL REFERENCES traffic_exchanges(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'supporting',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(finding_id, exchange_id, role)
);

CREATE TABLE IF NOT EXISTS task_checkpoints (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  stage TEXT NOT NULL,
  state TEXT NOT NULL,
  created_at TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def connect(path: Path | None = None) -> sqlite3.Connection:
    connection = sqlite3.connect(path or config.db_path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    connection = connect()
    try:
        yield connection
        connection.commit()
    except BaseException:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()


def fetch_one(sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    connection = connect()
    try:
        row = connection.execute(sql, params).fetchone()
        return dict(row) if row else None
    finally:
        connection.close()


def fetch_all(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    connection = connect()
    try:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]
    finally:
        connection.close()


def execute(sql: str, params: tuple[Any, ...] = ()) -> None:
    with transaction() as connection:
        connection.execute(sql, params)


def ensure_column(
    connection: sqlite3.Connection, table: str, column: str, definition: str
) -> None:
    columns = {
        row["name"] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in columns:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def initialize_database(path: Path | None = None) -> None:
    db_path = path or config.db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    from .migrations import migrate_database

    migrate_database(db_path)
    connection = connect(db_path)
    try:
        ensure_column(
            connection,
            "task_steering_messages",
            "mode",
            "TEXT NOT NULL DEFAULT 'immediate'",
        )
        timestamp = now_iso()
        project = connection.execute("SELECT id FROM projects LIMIT 1").fetchone()
        if not project:
            connection.execute(
                "INSERT INTO projects (id, name, description, created_at) VALUES (?, ?, ?, ?)",
                ("proj_default", "默认项目", "本地授权渗透测试与漏洞验证", timestamp),
            )
        organization = connection.execute("SELECT id FROM organizations LIMIT 1").fetchone()
        if not organization:
            workspace = config.workspaces_dir / "lab-range"
            workspace.mkdir(parents=True, exist_ok=True)
            workspace.chmod(0o700)
            lab_host = "127.0.0.1" if config.host in {"0.0.0.0", "::"} else config.host
            connection.execute(
                """
                INSERT INTO organizations
                  (id, project_id, name, authorization_ref, scopes, workspace_path,
                   created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "org_lab",
                    "proj_default",
                    "本地授权靶场",
                    "LAB-ONLY / 内置演示环境",
                    json.dumps(
                        [
                            f"http://{lab_host}:{config.port}/lab/demo",
                            f"http://localhost:{config.port}/lab/demo",
                        ],
                        ensure_ascii=False,
                    ),
                    str(workspace),
                    timestamp,
                    timestamp,
                ),
            )
        settings = connection.execute("SELECT id FROM settings WHERE id = 1").fetchone()
        if not settings:
            connection.execute(
                """
                INSERT INTO settings
                  (id, model_base_url, model_name, model_api_key,
                   max_http_requests, max_runtime_seconds, max_model_calls, updated_at)
                VALUES (1, ?, ?, ?, 0, 0, 0, ?)
                """,
                (
                    os.environ.get("MODEL_BASE_URL", ""),
                    os.environ.get("MODEL_NAME", ""),
                    os.environ.get("MODEL_API_KEY", ""),
                    timestamp,
                ),
            )
        model_count = connection.execute(
            "SELECT COUNT(*) FROM model_profiles"
        ).fetchone()[0]
        if model_count == 0:
            legacy_model = connection.execute(
                """
                SELECT model_base_url, model_name, model_api_key, updated_at
                FROM settings WHERE id = 1
                """
            ).fetchone()
            if legacy_model and all(
                (
                    legacy_model["model_base_url"],
                    legacy_model["model_name"],
                    legacy_model["model_api_key"],
                )
            ):
                connection.execute(
                    """
                    INSERT INTO model_profiles
                      (id, name, model_base_url, model_name, model_api_key, is_active,
                       last_test_status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, 'untested', ?, ?)
                    """,
                    (
                        "model_legacy_default",
                        legacy_model["model_name"].strip() or "默认模型",
                        legacy_model["model_base_url"],
                        legacy_model["model_name"],
                        legacy_model["model_api_key"],
                        legacy_model["updated_at"],
                        legacy_model["updated_at"],
                    ),
                )
        from .knowledge_seed import seed_builtin_knowledge

        seed_builtin_knowledge(connection)
        from .knowledge_corpus import seed_security_corpus

        seed_security_corpus(connection)
        from .agent_capabilities import seed_agent_capabilities

        seed_agent_capabilities(connection)
        connection.commit()
    finally:
        connection.close()
    db_path.chmod(0o600)


def decode_json_fields(row: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    decoded = dict(row)
    for field in fields:
        value = decoded.get(field)
        if isinstance(value, str):
            decoded[field] = json.loads(value)
    return decoded


def audit(
    project_id: str,
    actor: str,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict[str, Any],
) -> None:
    execute(
        """
        INSERT INTO audit_logs
          (project_id, actor, action, object_type, object_id, detail, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id,
            actor,
            action,
            object_type,
            object_id,
            json.dumps(detail, ensure_ascii=False),
            now_iso(),
        ),
    )
