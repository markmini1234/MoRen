from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


LATEST_SCHEMA_VERSION = 47


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]


INDEX_MIGRATION = Migration(
    version=2,
    name="query_indexes",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_findings_task_created ON findings(task_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint)",
        "CREATE INDEX IF NOT EXISTS idx_events_task_id ON task_events(task_id, id)",
        "CREATE INDEX IF NOT EXISTS idx_tool_task ON tool_executions(task_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_attack_edges_task_status ON attack_edges(task_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_blackboard_task_created ON blackboard_entries(task_id, created_at)",
    ),
)

DUAL_GRAPH_MIGRATION = Migration(
    version=3,
    name="dual_graph",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS asset_nodes (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
          kind TEXT NOT NULL,
          natural_key TEXT NOT NULL,
          label TEXT NOT NULL,
          attributes TEXT NOT NULL DEFAULT '{}',
          first_seen_at TEXT NOT NULL,
          last_seen_at TEXT NOT NULL,
          UNIQUE(organization_id, kind, natural_key)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS asset_edges (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
          source_asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
          target_asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
          relation TEXT NOT NULL,
          evidence TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          UNIQUE(source_asset_id, target_asset_id, relation)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS exploration_anchors (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          node_id TEXT NOT NULL REFERENCES attack_nodes(id) ON DELETE CASCADE,
          asset_id TEXT NOT NULL REFERENCES asset_nodes(id) ON DELETE CASCADE,
          role TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE(task_id, node_id, asset_id, role)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_asset_nodes_org_kind ON asset_nodes(organization_id, kind)",
        "CREATE INDEX IF NOT EXISTS idx_asset_edges_source ON asset_edges(source_asset_id)",
        "CREATE INDEX IF NOT EXISTS idx_asset_edges_target ON asset_edges(target_asset_id)",
        "CREATE INDEX IF NOT EXISTS idx_anchors_task_asset ON exploration_anchors(task_id, asset_id)",
    ),
)

TRAFFIC_EVIDENCE_MIGRATION = Migration(
    version=4,
    name="traffic_evidence",
    statements=(
        """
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
          created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
          id TEXT PRIMARY KEY,
          finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
          exchange_id TEXT NOT NULL REFERENCES traffic_exchanges(id) ON DELETE CASCADE,
          role TEXT NOT NULL DEFAULT 'supporting',
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          UNIQUE(finding_id, exchange_id, role)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_traffic_task_created ON traffic_exchanges(task_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_traffic_host_created ON traffic_exchanges(host, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_bindings_finding ON finding_traffic_bindings(finding_id)",
        "CREATE INDEX IF NOT EXISTS idx_bindings_exchange ON finding_traffic_bindings(exchange_id)",
    ),
)

MODEL_PROFILES_MIGRATION = Migration(
    version=5,
    name="model_profiles",
    statements=(
        """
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
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_model_profiles_active ON model_profiles(is_active, updated_at DESC)",
        """
        INSERT OR IGNORE INTO model_profiles
          (id, name, model_base_url, model_name, model_api_key, is_active,
           last_test_status, created_at, updated_at)
        SELECT
          'model_legacy_default',
          CASE WHEN trim(model_name) = '' THEN '默认模型' ELSE trim(model_name) END,
          model_base_url,
          model_name,
          model_api_key,
          1,
          'untested',
          updated_at,
          updated_at
        FROM settings
        WHERE id = 1
          AND model_base_url != ''
          AND model_name != ''
          AND model_api_key != ''
          AND NOT EXISTS (SELECT 1 FROM model_profiles)
        """,
    ),
)

KNOWLEDGE_HUB_MIGRATION = Migration(
    version=6,
    name="knowledge_hub",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS knowledge_sources (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL UNIQUE,
          kind TEXT NOT NULL DEFAULT 'internal',
          url TEXT NOT NULL DEFAULT '',
          trust_level INTEGER NOT NULL DEFAULT 3,
          license_note TEXT NOT NULL DEFAULT '',
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS knowledge_documents (
          id TEXT PRIMARY KEY,
          source_id TEXT NOT NULL REFERENCES knowledge_sources(id) ON DELETE RESTRICT,
          title TEXT NOT NULL,
          url TEXT NOT NULL DEFAULT '',
          content_type TEXT NOT NULL DEFAULT 'application/json',
          content_hash TEXT NOT NULL,
          content_text TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'imported',
          parser_version TEXT NOT NULL DEFAULT 'v1',
          published_at TEXT,
          imported_at TEXT NOT NULL,
          UNIQUE(source_id, content_hash)
        )
        """,
        """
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
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS knowledge_item_versions (
          id TEXT PRIMARY KEY,
          item_id TEXT NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
          version TEXT NOT NULL,
          content_hash TEXT NOT NULL,
          snapshot_json TEXT NOT NULL,
          change_reason TEXT NOT NULL DEFAULT '',
          created_by TEXT NOT NULL DEFAULT '本地操作员',
          created_at TEXT NOT NULL
        )
        """,
        """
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
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS knowledge_reviews (
          id TEXT PRIMARY KEY,
          item_id TEXT NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
          decision TEXT NOT NULL,
          reviewer TEXT NOT NULL,
          comment TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_status ON knowledge_items(kind, status, updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_cwe ON knowledge_items(cwe)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_hash ON knowledge_items(content_hash)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_relations_source ON knowledge_relations(source_type, source_id)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_relations_target ON knowledge_relations(target_type, target_id)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_reviews_item ON knowledge_reviews(item_id, created_at DESC)",
    ),
)

FINGERPRINT_MIGRATION = Migration(
    version=7,
    name="fingerprint_observations",
    statements=(
        """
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
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_fingerprint_task ON fingerprint_observations(task_id, product)",
        "CREATE INDEX IF NOT EXISTS idx_fingerprint_org_product ON fingerprint_observations(organization_id, product)",
        "CREATE INDEX IF NOT EXISTS idx_fingerprint_asset ON fingerprint_observations(asset_id)",
    ),
)

HYPOTHESIS_MIGRATION = Migration(
    version=8,
    name="hypothesis_engine",
    statements=(
        """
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
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_hypotheses_task_priority ON hypotheses(task_id, priority_score DESC)",
        "CREATE INDEX IF NOT EXISTS idx_hypotheses_asset ON hypotheses(asset_id)",
        "CREATE INDEX IF NOT EXISTS idx_hypotheses_status ON hypotheses(status, updated_at DESC)",
    ),
)

LEARNING_MIGRATION = Migration(
    version=9,
    name="learning_records",
    statements=(
        """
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
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_learning_task ON learning_records(task_id, updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_learning_org_type ON learning_records(organization_id, record_type, updated_at DESC)",
    ),
)

INTEL_CONNECTOR_MIGRATION = Migration(
    version=10,
    name="intel_connectors_and_evaluation",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS knowledge_connectors (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL UNIQUE,
          kind TEXT NOT NULL,
          url TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 0,
          trust_level INTEGER NOT NULL DEFAULT 3,
          license_note TEXT NOT NULL DEFAULT '',
          cursor_json TEXT NOT NULL DEFAULT '{}',
          last_run_at TEXT,
          last_status TEXT NOT NULL DEFAULT 'never_run',
          last_error TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        """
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
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_connectors_status ON knowledge_connectors(last_status, updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_eval_runs_created ON knowledge_eval_runs(created_at DESC)",
    ),
)

KNOWLEDGE_SOURCE_REGISTRY_MIGRATION = Migration(
    version=11,
    name="knowledge_source_registry",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_knowledge_sources_enabled_kind ON knowledge_sources(enabled, kind)",
    ),
)

KNOWLEDGE_AUTO_QUALITY_GATE_MIGRATION = Migration(
    version=12,
    name="knowledge_auto_quality_gate",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_source_status ON knowledge_items(source_id, status, updated_at DESC)",
    ),
)

AGENT_CAPABILITIES_MIGRATION = Migration(
    version=13,
    name="agent_capabilities",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS agent_capabilities (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL CHECK(kind IN ('skill', 'prompt')),
          name TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          category TEXT NOT NULL DEFAULT '',
          source_names_json TEXT NOT NULL DEFAULT '[]',
          source_urls_json TEXT NOT NULL DEFAULT '[]',
          license TEXT NOT NULL DEFAULT '',
          risk_level TEXT NOT NULL DEFAULT 'low',
          version TEXT NOT NULL DEFAULT '1.0.0',
          enabled INTEGER NOT NULL DEFAULT 1,
          content_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_agent_capabilities_kind_enabled ON agent_capabilities(kind, enabled)",
        "CREATE INDEX IF NOT EXISTS idx_agent_capabilities_category ON agent_capabilities(category)",
    ),
)

AGENT_CAPABILITY_SCOPES_MIGRATION = Migration(
    version=18,
    name="agent_capability_scopes",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS agent_capability_scopes (
          capability_id TEXT NOT NULL REFERENCES agent_capabilities(id) ON DELETE CASCADE,
          role_id TEXT NOT NULL,
          stage_id TEXT NOT NULL DEFAULT '',
          priority INTEGER NOT NULL DEFAULT 0,
          assignment_source TEXT NOT NULL DEFAULT 'rule'
            CHECK(assignment_source IN ('rule', 'manual')),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY(capability_id, role_id, stage_id)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_agent_capability_scopes_role_stage ON agent_capability_scopes(role_id, stage_id)",
        "CREATE INDEX IF NOT EXISTS idx_agent_capability_scopes_capability ON agent_capability_scopes(capability_id)",
    ),
)

SEMANTIC_CHAIN_REVIEW_QUALITY_MIGRATION = Migration(
    version=14,
    name="semantic_chain_review_quality",
    statements=(
        """
        DELETE FROM attack_edges
        WHERE relation IN ('credential_context_for', 'context_for')
          AND status = 'NEEDS_REVIEW'
          AND evidence LIKE '%requires_manual_chain_review%'
        """,
    ),
)

TASK_RUNTIME_STATE_MIGRATION = Migration(
    version=15,
    name="task_runtime_state",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS task_todos (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          content TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          target TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'planner',
          metadata_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS task_steering_messages (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          message TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL,
          applied_at TEXT
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_task_todos_task_status ON task_todos(task_id, status, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_task_steering_task_status ON task_steering_messages(task_id, status, created_at)",
    ),
)

RUNTIME_LOOP_MIGRATION = Migration(
    version=16,
    name="runtime_loop",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS runtime_intents (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          agent TEXT NOT NULL,
          objective TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'planner',
          coverage_domains_json TEXT NOT NULL DEFAULT '[]',
          paths_json TEXT NOT NULL DEFAULT '[]',
          status TEXT NOT NULL DEFAULT 'PENDING',
          priority INTEGER NOT NULL DEFAULT 50,
          worker_id TEXT,
          metadata_json TEXT NOT NULL DEFAULT '{}',
          result_json TEXT NOT NULL DEFAULT '{}',
          idempotency_key TEXT NOT NULL,
          created_at TEXT NOT NULL,
          started_at TEXT,
          finished_at TEXT,
          updated_at TEXT NOT NULL,
          UNIQUE(task_id, idempotency_key)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS task_worker_controls (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          worker_id TEXT NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
          kind TEXT NOT NULL CHECK(kind IN ('steer', 'stop')),
          message TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL,
          processed_at TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tool_guard_decisions (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          worker_id TEXT,
          tool_id TEXT NOT NULL,
          action_level INTEGER NOT NULL,
          decision TEXT NOT NULL CHECK(decision IN ('allow', 'ask', 'deny')),
          rule TEXT NOT NULL DEFAULT '',
          reason TEXT NOT NULL DEFAULT '',
          target TEXT NOT NULL DEFAULT '',
          arguments_hash TEXT NOT NULL DEFAULT '',
          approval_id TEXT,
          created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_runtime_intents_task_status ON runtime_intents(task_id, status, priority DESC, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_worker_controls_worker_status ON task_worker_controls(worker_id, status, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_tool_guard_task_created ON tool_guard_decisions(task_id, created_at DESC)",
    ),
)

APPROVAL_SCOPE_MIGRATION = Migration(
    version=17,
    name="approval_scope_grants",
    statements=(
        "ALTER TABLE approvals ADD COLUMN tool_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approvals ADD COLUMN risk_class TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approvals ADD COLUMN arguments_hash TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approvals ADD COLUMN conversation_root_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approvals ADD COLUMN decision_scope TEXT NOT NULL DEFAULT ''",
        """
        CREATE TABLE IF NOT EXISTS approval_grants (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
          conversation_root_id TEXT NOT NULL,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          source_approval_id TEXT NOT NULL REFERENCES approvals(id) ON DELETE CASCADE,
          scope TEXT NOT NULL CHECK(scope IN ('similar', 'conversation')),
          tool_id TEXT NOT NULL,
          risk_class TEXT NOT NULL,
          reviewer TEXT NOT NULL,
          created_at TEXT NOT NULL,
          revoked_at TEXT
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_approval_grants_conversation ON approval_grants(conversation_root_id, revoked_at, scope)",
        "CREATE INDEX IF NOT EXISTS idx_approval_grants_task ON approval_grants(task_id, created_at DESC)",
    ),
)

MODEL_HEALTH_MIGRATION = Migration(
    version=19,
    name="model_profile_health",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_model_profiles_health ON model_profiles(health_score DESC, last_latency_ms ASC)",
    ),
)

ASSET_LEDGER_MIGRATION = Migration(
    version=20,
    name="asset_ledger_observations",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS asset_observations (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL
            REFERENCES organizations(id) ON DELETE RESTRICT,
          asset_id TEXT NOT NULL
            REFERENCES asset_nodes(id) ON DELETE CASCADE,
          task_id TEXT NOT NULL
            REFERENCES tasks(id) ON DELETE CASCADE,
          source TEXT NOT NULL,
          attributes_json TEXT NOT NULL DEFAULT '{}',
          observed_at TEXT NOT NULL,
          UNIQUE(asset_id, task_id, source)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_asset_observations_org ON asset_observations(organization_id, observed_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_asset_observations_asset ON asset_observations(asset_id, observed_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_asset_observations_task ON asset_observations(task_id)",
    ),
)

OPERATOR_QUESTION_MIGRATION = Migration(
    version=22,
    name="operator_questions",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS operator_questions (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          question TEXT NOT NULL,
          options_json TEXT NOT NULL DEFAULT '[]',
          status TEXT NOT NULL DEFAULT 'PENDING',
          answer TEXT NOT NULL DEFAULT '',
          answered_by TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          answered_at TEXT
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_operator_questions_task ON operator_questions(task_id, status, created_at)",
    ),
)


COVERAGE_DOMAIN_MIGRATION = Migration(
    version=21,
    name="coverage_domains_and_confidence",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_coverage_task_domain ON coverage_entries(task_id, created_at DESC)",
    ),
)

UNLIMITED_BUDGET_MIGRATION = Migration(
    version=23,
    name="unlimited_default_budget",
    statements=(
        "UPDATE settings SET max_http_requests = 0, max_runtime_seconds = 0, max_model_calls = 0",
    ),
)

AUTH_PROFILE_LOGIN_MIGRATION = Migration(
    version=24,
    name="auth_profile_login",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_auth_profiles_login ON auth_profiles(login_path)",
    ),
)


TASK_QA_MESSAGES_MIGRATION = Migration(
    version=25,
    name="task_qa_messages",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS task_qa_messages (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          role TEXT NOT NULL,
          content TEXT NOT NULL,
          created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_task_qa_task ON task_qa_messages(task_id, created_at)",
    ),
)

FINGERPRINT_PACK_INDEX_MIGRATION = Migration(
    version=26,
    name="fingerprint_pack_index",
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_status_product "
        "ON knowledge_items(kind, status, product)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_status_title "
        "ON knowledge_items(kind, status, title)",
    ),
)

FINGERPRINT_MATCHER_MIGRATION = Migration(
    version=27,
    name="fingerprint_matchers",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS fingerprint_matchers (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          knowledge_item_id TEXT NOT NULL REFERENCES knowledge_items(id) ON DELETE CASCADE,
          engine TEXT NOT NULL,
          match_key TEXT NOT NULL DEFAULT '',
          matcher_json TEXT NOT NULL,
          product TEXT NOT NULL DEFAULT ''
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_fingerprint_matchers_engine_key "
        "ON fingerprint_matchers(engine, match_key)",
        "CREATE INDEX IF NOT EXISTS idx_fingerprint_matchers_item "
        "ON fingerprint_matchers(knowledge_item_id)",
    ),
)

KNOWLEDGE_FTS_MIGRATION = Migration(
    version=28,
    name="knowledge_fts_trigram",
    statements=(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
          title, summary, product, external_id,
          content='knowledge_items',
          content_rowid='rowid',
          tokenize='trigram'
        )
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_items_ai AFTER INSERT ON knowledge_items BEGIN
          INSERT INTO knowledge_fts(rowid, title, summary, product, external_id)
          VALUES (new.rowid, new.title, new.summary, new.product, new.external_id);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_items_ad AFTER DELETE ON knowledge_items BEGIN
          INSERT INTO knowledge_fts(knowledge_fts, rowid, title, summary, product, external_id)
          VALUES ('delete', old.rowid, old.title, old.summary, old.product, old.external_id);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_items_au AFTER UPDATE ON knowledge_items BEGIN
          INSERT INTO knowledge_fts(knowledge_fts, rowid, title, summary, product, external_id)
          VALUES ('delete', old.rowid, old.title, old.summary, old.product, old.external_id);
          INSERT INTO knowledge_fts(rowid, title, summary, product, external_id)
          VALUES (new.rowid, new.title, new.summary, new.product, new.external_id);
        END
        """,
        "INSERT INTO knowledge_fts(knowledge_fts) VALUES ('rebuild')",
    ),
)

FINDING_REPRODUCTION_MIGRATION = Migration(
    version=29,
    name="finding_reproduction",
    statements=(
        "ALTER TABLE findings ADD COLUMN reproduction TEXT NOT NULL DEFAULT '{}'",
    ),
)

EXPLORATION_GRAPH_MIGRATION = Migration(
    version=30,
    name="persistent_exploration_graph",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS exploration_nodes (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          kind TEXT NOT NULL CHECK (kind IN ('goal','intent','fact','finding','hint','checkpoint')),
          title TEXT NOT NULL DEFAULT '',
          payload_json TEXT NOT NULL DEFAULT '{}',
          status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_exploration_nodes_task_kind "
        "ON exploration_nodes(task_id, kind, updated_at DESC)",
        """
        CREATE TABLE IF NOT EXISTS exploration_edges (
          id TEXT PRIMARY KEY,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          source_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
          target_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
          relation TEXT NOT NULL CHECK (relation IN ('derived_from','yields','proves','observed')),
          evidence_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          UNIQUE(task_id, source_id, target_id, relation)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_exploration_edges_source "
        "ON exploration_edges(task_id, source_id, relation)",
        "CREATE INDEX IF NOT EXISTS idx_exploration_edges_target "
        "ON exploration_edges(task_id, target_id, relation)",
    ),
)

MCP_AGENT_BINDING_MIGRATION = Migration(
    version=31,
    name="mcp_agent_binding",
    statements=(
        "ALTER TABLE mcp_servers ADD COLUMN agent_keys_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE mcp_servers ADD COLUMN deferred INTEGER NOT NULL DEFAULT 0",
    ),
)

MCP_SKILL_BINDING_MIGRATION = Migration(
    version=32,
    name="mcp_skill_binding",
    statements=(
        "ALTER TABLE mcp_servers ADD COLUMN skill_keys_json TEXT NOT NULL DEFAULT '[]'",
    ),
)

WORKER_COUNT_MIGRATION = Migration(
    version=33,
    name="worker_count_setting",
    statements=(
        "ALTER TABLE settings ADD COLUMN worker_count INTEGER NOT NULL DEFAULT 2",
    ),
)


REQUEST_BODY_MIGRATION = Migration(
    version=34,
    name="traffic_request_body",
    statements=(
        "ALTER TABLE traffic_exchanges ADD COLUMN request_body TEXT NOT NULL DEFAULT ''",
    ),
)


FINDING_ATTACHMENT_MIGRATION = Migration(
    version=35,
    name="finding_attachments",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS finding_attachments (
          id TEXT PRIMARY KEY,
          finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
          filename TEXT NOT NULL,
          content_type TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          sha256 TEXT NOT NULL DEFAULT '',
          storage_path TEXT NOT NULL DEFAULT '',
          caption TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_attachments_finding "
        "ON finding_attachments(finding_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_attachments_task "
        "ON finding_attachments(task_id, created_at)",
    ),
)


CODEX_TIMEOUT_MIGRATION = Migration(
    version=36,
    name="codex_timeout_setting",
    statements=(
        "ALTER TABLE settings ADD COLUMN codex_timeout_seconds INTEGER NOT NULL DEFAULT 3600",
    ),
)


FINGERPRINT_MATCHER_SEARCH_MIGRATION = Migration(
    version=37,
    name="fingerprint_matcher_search_index",
    statements=(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS fingerprint_matcher_fts USING fts5(
          tokens,
          tokenize='unicode61'
        )
        """,
    ),
)


KNOWLEDGE_DETAIL_FTS_MIGRATION = Migration(
    version=38,
    name="knowledge_detail_fts",
    statements=(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_detail_fts USING fts5(
          title, summary, payload_json,
          content='knowledge_items',
          content_rowid='rowid',
          tokenize='trigram'
        )
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_detail_fts_ai
        AFTER INSERT ON knowledge_items
        WHEN new.kind != 'fingerprint'
        BEGIN
          INSERT INTO knowledge_detail_fts(rowid, title, summary, payload_json)
          VALUES (new.rowid, new.title, new.summary, new.payload_json);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_detail_fts_ad
        AFTER DELETE ON knowledge_items
        WHEN old.kind != 'fingerprint'
        BEGIN
          INSERT INTO knowledge_detail_fts(
            knowledge_detail_fts, rowid, title, summary, payload_json
          )
          VALUES ('delete', old.rowid, old.title, old.summary, old.payload_json);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_detail_fts_au_delete
        AFTER UPDATE OF title, summary, payload_json, kind ON knowledge_items
        WHEN old.kind != 'fingerprint'
        BEGIN
          INSERT INTO knowledge_detail_fts(
            knowledge_detail_fts, rowid, title, summary, payload_json
          )
          VALUES ('delete', old.rowid, old.title, old.summary, old.payload_json);
        END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS knowledge_detail_fts_au_insert
        AFTER UPDATE OF title, summary, payload_json, kind ON knowledge_items
        WHEN new.kind != 'fingerprint'
        BEGIN
          INSERT INTO knowledge_detail_fts(rowid, title, summary, payload_json)
          VALUES (new.rowid, new.title, new.summary, new.payload_json);
        END
        """,
        """
        INSERT INTO knowledge_detail_fts(rowid, title, summary, payload_json)
        SELECT rowid, title, summary, payload_json
        FROM knowledge_items
        WHERE kind != 'fingerprint'
        """,
    ),
)


PRODUCT_MATCH_AND_PLACEHOLDER_MIGRATION = Migration(
    version=39,
    name="product_lookup_and_placeholder_fingerprints",
    statements=(
        """
        CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_status_lower_product
        ON knowledge_items(kind, status, LOWER(product))
        """,
        # fingerprinthub 等源把 tcp 正则的捕获组占位 $1 直接当成了产品名/title。
        # 规则本身仍可参与 matcher 匹配，但不能让匹配观测的产品名变成字面量 "$1"。
        """
        UPDATE knowledge_items
        SET product = '',
            title = CASE WHEN title LIKE '$%' THEN '指纹规则 ' || external_id ELSE title END,
            updated_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')
        WHERE kind = 'fingerprint' AND product LIKE '$%'
        """,
        """
        UPDATE fingerprint_matchers
        SET product = ''
        WHERE product LIKE '$%'
        """,
    ),
)


FINDING_TRAFFIC_BINDING_BACKFILL_MIGRATION = Migration(
    version=40,
    name="finding_traffic_binding_backfill",
    statements=(
        # Codex / Agent Loop 曾只把 traffic_exchange_id 写进 evidence，没有写绑定行，
        # 导致详情浮窗看不到流量包。这里按 evidence 回填绑定表（仅限同任务的有效交换）。
        """
        INSERT OR IGNORE INTO finding_traffic_bindings
          (id, finding_id, exchange_id, role, note, created_at)
        SELECT
          'binding_backfill_' || f.id,
          f.id,
          t.id,
          CASE WHEN UPPER(f.status) = 'CONFIRMED' THEN 'proof' ELSE 'verification' END,
          '迁移回填：从发现证据 traffic_exchange_id 关联',
          strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')
        FROM findings f
        JOIN traffic_exchanges t
          ON t.id = CASE WHEN json_valid(f.evidence)
                         THEN json_extract(f.evidence, '$.traffic_exchange_id') END
         AND t.task_id = f.task_id
        WHERE CASE WHEN json_valid(f.evidence)
                   THEN json_extract(f.evidence, '$.traffic_exchange_id') END IS NOT NULL
          AND CASE WHEN json_valid(f.evidence)
                   THEN json_extract(f.evidence, '$.traffic_exchange_id') END != ''
          AND NOT EXISTS (
            SELECT 1 FROM finding_traffic_bindings b
            WHERE b.finding_id = f.id AND b.exchange_id = t.id
          )
        """,
    ),
)


CODEX_AGENT_SESSION_MIGRATION = Migration(
    version=41,
    name="codex_agent_sessions_and_evidence_cache",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS agent_sessions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          session_id TEXT NOT NULL,
          headers_json TEXT NOT NULL DEFAULT '{}',
          cookies_json TEXT NOT NULL DEFAULT '{}',
          name TEXT NOT NULL DEFAULT '',
          role TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'runtime',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(task_id, session_id)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_agent_sessions_task ON agent_sessions(task_id)",
        """
        CREATE TABLE IF NOT EXISTS agent_evidence_cache (
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          kind TEXT NOT NULL,
          cache_key TEXT NOT NULL,
          payload_json TEXT NOT NULL DEFAULT '{}',
          updated_at TEXT NOT NULL,
          PRIMARY KEY (task_id, kind, cache_key)
        )
        """,
    ),
)


ASSET_RISK_MIGRATION = Migration(
    version=42,
    name="asset_risk",
    statements=(
        "ALTER TABLE asset_nodes ADD COLUMN asset_risk TEXT NOT NULL DEFAULT '{}'",
    ),
)


KNOWLEDGE_FACET_INDEX_MIGRATION = Migration(
    version=43,
    name="knowledge_facet_indexes",
    statements=(
        "ALTER TABLE knowledge_items ADD COLUMN fp_kind TEXT GENERATED ALWAYS AS "
        "(CASE WHEN kind = 'fingerprint' THEN json_extract(payload_json, '$.kind') END) VIRTUAL",
        "ALTER TABLE knowledge_items ADD COLUMN fp_source TEXT GENERATED ALWAYS AS "
        "(CASE WHEN kind = 'fingerprint' THEN json_extract(payload_json, '$.source') END) VIRTUAL",
        "ALTER TABLE knowledge_items ADD COLUMN fp_dataset TEXT GENERATED ALWAYS AS "
        "(CASE WHEN kind = 'fingerprint' THEN json_extract(payload_json, '$.dataset') END) VIRTUAL",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_fp_kind "
        "ON knowledge_items(kind, fp_kind, (status != 'active'), updated_at DESC, external_id)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_fp_source "
        "ON knowledge_items(kind, fp_source, (status != 'active'), updated_at DESC, external_id)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_fp_dataset "
        "ON knowledge_items(kind, fp_dataset)",
        "CREATE INDEX IF NOT EXISTS idx_knowledge_items_kind_active_updated "
        "ON knowledge_items(kind, (status != 'active'), updated_at DESC, external_id)",
    ),
)


PRUNE_UNCONNECTED_SOURCES_MIGRATION = Migration(
    version=44,
    name="prune_unconnected_source_registry",
    statements=(
        """
        DELETE FROM knowledge_sources
        WHERE id IN (
          'ksource_38bf23e244db', 'ksource_27052d803f7f', 'ksource_5cadfc5e6c13',
          'ksource_601682bf14d1', 'ksource_dbaccd0f3583', 'ksource_064f5cffa48a',
          'ksource_9b8c7c6f3fe8', 'ksource_bb020db565a1', 'ksource_c4175113dc25',
          'ksource_d5681e7a9ec4', 'ksource_ed6d6a9a6fa0', 'ksource_f1e442f64e67',
          'ksource_5c33a266ddec', 'ksource_edb4119eb3e3', 'ksource_af9b4828f577',
          'ksource_de0bd500c01c', 'ksource_214b7679de69', 'ksource_81535fffd914',
          'ksource_f30c5092e66d', 'ksource_dbaf371b4fcd', 'ksource_eb05b1c39bfa',
          'ksource_4a49f1198d3c', 'ksource_a2ab31cbea94'
        )
          AND NOT EXISTS (
            SELECT 1 FROM knowledge_items i WHERE i.source_id = knowledge_sources.id
          )
          AND NOT EXISTS (
            SELECT 1 FROM knowledge_documents d WHERE d.source_id = knowledge_sources.id
          )
        """,
    ),
)


NVD_CONNECTOR_WINDOW_MIGRATION = Migration(
    version=45,
    name="nvd_connector_window",
    statements=(
        """
        UPDATE knowledge_connectors
        SET url = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
        WHERE kind = 'nvd'
          AND url LIKE 'https://services.nvd.nist.gov/rest/json/cves/2.0?%'
        """,
    ),
)

INTENT_RUNTIME_GUARDS_MIGRATION = Migration(
    version=47,
    name="intent_runtime_guards",
    statements=(
        "ALTER TABLE traffic_exchanges ADD COLUMN worker_id TEXT NOT NULL DEFAULT ''",
        "CREATE INDEX IF NOT EXISTS idx_traffic_task_worker_created "
        "ON traffic_exchanges(task_id, worker_id, created_at)",
        """
        CREATE TABLE IF NOT EXISTS payload_repeat_guard (
          task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
          worker_id TEXT NOT NULL DEFAULT '',
          repeat_key TEXT NOT NULL,
          response_sig TEXT NOT NULL DEFAULT '',
          consecutive_count INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (task_id, worker_id, repeat_key)
        )
        """,
    ),
)


GUARD_RULES_MIGRATION = Migration(
    version=46,
    name="guard_rules",
    statements=(
        """
        CREATE TABLE IF NOT EXISTS guard_rules (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          pattern TEXT NOT NULL,
          rule TEXT NOT NULL,
          reason TEXT NOT NULL,
          hint TEXT NOT NULL DEFAULT '',
          lab_only INTEGER NOT NULL DEFAULT 0,
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_guard_rules_kind ON guard_rules(kind, enabled)",
        """
        INSERT OR IGNORE INTO guard_rules
          (id, kind, pattern, rule, reason, hint, lab_only, enabled, created_at)
        VALUES
          ('deny-metadata-ip', 'deny_target', '169.254.169.254', 'forbidden_target_marker',
           '工具调用被硬规则拒绝：目标或参数包含云元数据地址', '', 0, 1, datetime('now')),
          ('deny-metadata-gcp', 'deny_target', 'metadata.google.internal', 'forbidden_target_marker',
           '工具调用被硬规则拒绝：目标或参数包含云元数据主机名', '', 0, 1, datetime('now')),
          ('deny-gopher', 'deny_target', 'gopher://', 'forbidden_target_marker',
           '工具调用被硬规则拒绝：gopher:// 协议不可用于目标测试', '', 0, 1, datetime('now')),
          ('lab-file-scheme', 'lab_allowed_target', 'file://', 'forbidden_target_marker',
           '工具调用被硬规则拒绝：非靶场环境不允许 file:// 目标',
           '本地 loopback 靶场档可直接测试 file://；其他目标请改用上传接口或 HTTP 读取。',
           1, 1, datetime('now')),
          ('danger-recursive-delete', 'dangerous_pattern', '(?i)\\brm\\s+-[a-z]*r[a-z]*f\\b', 'recursive_delete',
           '工具调用被硬规则拒绝：命中危险动作规则 recursive_delete',
           '删除类动作不在自动测试范围内；请改用只读接口验证影响。', 0, 1, datetime('now')),
          ('danger-filesystem-format', 'dangerous_pattern', '(?i)\\bmkfs(?:\\.[a-z0-9]+)?\\b', 'filesystem_format',
           '工具调用被硬规则拒绝：命中危险动作规则 filesystem_format', '', 0, 1, datetime('now')),
          ('danger-raw-device', 'dangerous_pattern', '(?i)\\bdd\\s+if=', 'raw_device_write',
           '工具调用被硬规则拒绝：命中危险动作规则 raw_device_write', '', 0, 1, datetime('now')),
          ('danger-firewall-flush', 'dangerous_pattern', '(?i)\\biptables\\s+-[a-z]*F\\b', 'firewall_flush',
           '工具调用被硬规则拒绝：命中危险动作规则 firewall_flush', '', 0, 1, datetime('now')),
          ('danger-host-power', 'dangerous_pattern', '(?i)\\b(?:shutdown|poweroff|reboot)\\b', 'host_power',
           '工具调用被硬规则拒绝：命中危险动作规则 host_power', '', 0, 1, datetime('now')),
          ('danger-fork-bomb', 'dangerous_pattern', ':\\(\\)\\s*\\{', 'fork_bomb',
           '工具调用被硬规则拒绝：命中危险动作规则 fork_bomb', '', 0, 1, datetime('now')),
          ('danger-world-writable', 'dangerous_pattern', '(?i)\\bchmod\\s+777\\b', 'world_writable',
           '工具调用被硬规则拒绝：命中危险动作规则 world_writable', '', 0, 1, datetime('now')),
          ('danger-sudo', 'dangerous_pattern', '(?i)\\bsudo\\b', 'privilege_escalation',
           '工具调用被硬规则拒绝：命中危险动作规则 privilege_escalation', '', 0, 1, datetime('now')),
          ('danger-remote-pipe', 'dangerous_pattern',
           '(?i)\\b(?:curl|wget)\\b[^\\n|]*\\|\\s*(?:sh|bash)\\b', 'remote_pipe_shell',
           '工具调用被硬规则拒绝：命中危险动作规则 remote_pipe_shell', '', 0, 1, datetime('now')),
          ('danger-metadata-curl', 'dangerous_pattern',
           '(?i)\\b(?:curl|wget)\\b[^\\n]*(?:169\\.254\\.169\\.254|metadata)', 'metadata_access',
           '工具调用被硬规则拒绝：命中危险动作规则 metadata_access', '', 0, 1, datetime('now')),
          ('lab-destructive-read', 'destructive_read', 'state_change:get', 'destructive_read',
           '工具调用被硬规则拒绝：只读方法可能触发破坏性副作用（如初始化或清空数据）',
           '该端点可能属于状态变更路径：靶场档可直接改用 POST/参数确认；非靶场请改用不会触发初始化/清空的只读端点，或先申请人工授权。',
           1, 1, datetime('now'))
        """,
    ),
)


MIGRATIONS: tuple[Migration, ...] = (
    INDEX_MIGRATION,
    DUAL_GRAPH_MIGRATION,
    TRAFFIC_EVIDENCE_MIGRATION,
    MODEL_PROFILES_MIGRATION,
    KNOWLEDGE_HUB_MIGRATION,
    FINGERPRINT_MIGRATION,
    HYPOTHESIS_MIGRATION,
    LEARNING_MIGRATION,
    INTEL_CONNECTOR_MIGRATION,
    KNOWLEDGE_SOURCE_REGISTRY_MIGRATION,
    KNOWLEDGE_AUTO_QUALITY_GATE_MIGRATION,
    AGENT_CAPABILITIES_MIGRATION,
    SEMANTIC_CHAIN_REVIEW_QUALITY_MIGRATION,
    TASK_RUNTIME_STATE_MIGRATION,
    RUNTIME_LOOP_MIGRATION,
    APPROVAL_SCOPE_MIGRATION,
    AGENT_CAPABILITY_SCOPES_MIGRATION,
    MODEL_HEALTH_MIGRATION,
    ASSET_LEDGER_MIGRATION,
    COVERAGE_DOMAIN_MIGRATION,
    OPERATOR_QUESTION_MIGRATION,
    UNLIMITED_BUDGET_MIGRATION,
    AUTH_PROFILE_LOGIN_MIGRATION,
    TASK_QA_MESSAGES_MIGRATION,
    FINGERPRINT_PACK_INDEX_MIGRATION,
    FINGERPRINT_MATCHER_MIGRATION,
    KNOWLEDGE_FTS_MIGRATION,
    FINDING_REPRODUCTION_MIGRATION,
    EXPLORATION_GRAPH_MIGRATION,
    MCP_AGENT_BINDING_MIGRATION,
    MCP_SKILL_BINDING_MIGRATION,
    WORKER_COUNT_MIGRATION,
    REQUEST_BODY_MIGRATION,
    FINDING_ATTACHMENT_MIGRATION,
    CODEX_TIMEOUT_MIGRATION,
    FINGERPRINT_MATCHER_SEARCH_MIGRATION,
    KNOWLEDGE_DETAIL_FTS_MIGRATION,
    PRODUCT_MATCH_AND_PLACEHOLDER_MIGRATION,
    FINDING_TRAFFIC_BINDING_BACKFILL_MIGRATION,
    CODEX_AGENT_SESSION_MIGRATION,
    ASSET_RISK_MIGRATION,
    KNOWLEDGE_FACET_INDEX_MIGRATION,
    PRUNE_UNCONNECTED_SOURCES_MIGRATION,
    NVD_CONNECTOR_WINDOW_MIGRATION,
    GUARD_RULES_MIGRATION,
    INTENT_RUNTIME_GUARDS_MIGRATION,
)


def _schema_statements() -> tuple[str, ...]:
    from .db import SCHEMA

    return tuple(
        statement.strip()
        for statement in SCHEMA.split(";")
        if statement.strip()
    )


def _legacy_columns() -> tuple[tuple[str, str, str], ...]:
    return (
        ("tasks", "mode", "TEXT NOT NULL DEFAULT 'web'"),
        ("tasks", "source_id", "TEXT"),
        ("tasks", "coverage", "TEXT NOT NULL DEFAULT '{}'"),
        ("tasks", "parent_task_id", "TEXT"),
        ("tasks", "task_config", "TEXT NOT NULL DEFAULT '{}'"),
        ("tasks", "schedule_id", "TEXT"),
        ("attack_edges", "status", "TEXT NOT NULL DEFAULT 'CONFIRMED'"),
        ("attack_edges", "reviewer", "TEXT NOT NULL DEFAULT ''"),
        ("attack_edges", "reviewed_at", "TEXT"),
        ("settings", "max_http_requests", "INTEGER NOT NULL DEFAULT 30"),
        ("settings", "max_runtime_seconds", "INTEGER NOT NULL DEFAULT 180"),
        ("settings", "max_model_calls", "INTEGER NOT NULL DEFAULT 4"),
        ("settings", "auto_approve_session", "INTEGER NOT NULL DEFAULT 1"),
        ("settings", "codex_timeout_seconds", "INTEGER NOT NULL DEFAULT 3600"),
        ("mcp_servers", "transport", "TEXT NOT NULL DEFAULT 'streamable_http'"),
        ("mcp_servers", "bearer_token_env", "TEXT NOT NULL DEFAULT ''"),
        ("mcp_servers", "headers", "TEXT NOT NULL DEFAULT '{}'"),
        ("mcp_servers", "env_headers", "TEXT NOT NULL DEFAULT '{}'"),
        ("mcp_servers", "stdio_command", "TEXT NOT NULL DEFAULT ''"),
        ("mcp_servers", "stdio_args", "TEXT NOT NULL DEFAULT '[]'"),
        ("mcp_servers", "stdio_image", "TEXT NOT NULL DEFAULT ''"),
        ("knowledge_documents", "storage_path", "TEXT NOT NULL DEFAULT ''"),
        ("knowledge_sources", "metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("knowledge_connectors", "auto_publish", "INTEGER NOT NULL DEFAULT 0"),
        ("model_profiles", "last_latency_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("model_profiles", "health_score", "REAL NOT NULL DEFAULT 0"),
        ("coverage_entries", "domains_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("coverage_entries", "confidence", "TEXT NOT NULL DEFAULT 'medium'"),
        ("coverage_entries", "requests_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("asset_nodes", "asset_risk", "TEXT NOT NULL DEFAULT '{}'"),
        ("auth_profiles", "login_path", "TEXT NOT NULL DEFAULT ''"),
        ("auth_profiles", "login_method", "TEXT NOT NULL DEFAULT 'POST'"),
        ("auth_profiles", "login_body_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("auth_profiles", "login_content_type", "TEXT NOT NULL DEFAULT 'application/json'"),
        ("traffic_exchanges", "worker_id", "TEXT NOT NULL DEFAULT ''"),
    )


def _table_exists(connection: sqlite3.Connection, table: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()
    return row is not None


def _ensure_legacy_columns(connection: sqlite3.Connection) -> None:
    from .db import ensure_column

    for table, column, definition in _legacy_columns():
        if _table_exists(connection, table):
            ensure_column(connection, table, column, definition)


def _backup_path(db_path: Path, target_version: int) -> Path:
    directory = db_path.parent / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    return directory / f"pre-migration-v{target_version}-{timestamp}.db"


def _backup_database(db_path: Path, destination: Path) -> None:
    source = sqlite3.connect(db_path)
    target = sqlite3.connect(destination)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    destination.chmod(0o600)


def _restore_database(backup: Path, db_path: Path) -> None:
    source = sqlite3.connect(backup)
    target = sqlite3.connect(db_path)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


def migrate_database(
    db_path: Path,
    *,
    extra_migrations: Iterable[Migration] | None = None,
) -> dict[str, object]:
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        )
        """
    )
    now = datetime.now(UTC).isoformat(timespec="seconds")
    existing_database = _table_exists(connection, "projects")
    legacy_backup: Path | None = None
    has_migration_rows = bool(
        connection.execute("SELECT 1 FROM schema_migrations LIMIT 1").fetchone()
    )
    if existing_database:
        if not has_migration_rows:
            legacy_backup = _backup_path(db_path, 1)
            _backup_database(db_path, legacy_backup)
        try:
            _ensure_legacy_columns(connection)
        except Exception:
            connection.close()
            if legacy_backup:
                _restore_database(legacy_backup, db_path)
            raise
    else:
        for statement in _schema_statements():
            try:
                connection.execute(statement)
            except sqlite3.OperationalError:
                # PRAGMA statements can fail harmlessly when also configured by connect().
                if not statement.upper().startswith("PRAGMA"):
                    raise
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES (1, 'baseline', ?)",
        (now,),
    )
    connection.commit()
    current_version = int(
        connection.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
    )
    migrations = tuple(extra_migrations if extra_migrations is not None else MIGRATIONS)
    pending = [migration for migration in migrations if migration.version > current_version]
    connection.close()
    if not pending:
        return {
            "from_version": current_version,
            "to_version": current_version,
            "applied": [],
            "backup": None,
        }

    backup = _backup_path(db_path, pending[0].version)
    _backup_database(db_path, backup)
    applied: list[int] = []
    try:
        for migration in pending:
            connection = sqlite3.connect(db_path)
            connection.execute("PRAGMA foreign_keys = ON")
            try:
                with connection:
                    for statement in migration.statements:
                        try:
                            connection.execute(statement)
                        except sqlite3.OperationalError as exc:
                            if "duplicate column name" not in str(exc):
                                raise
                    connection.execute(
                        """
                        INSERT INTO schema_migrations(version, name, applied_at)
                        VALUES (?, ?, ?)
                        """,
                        (
                            migration.version,
                            migration.name,
                            datetime.now(UTC).isoformat(timespec="seconds"),
                        ),
                    )
                applied.append(migration.version)
            finally:
                connection.close()
    except Exception:
        _restore_database(backup, db_path)
        raise
    return {
        "from_version": current_version,
        "to_version": pending[-1].version,
        "applied": applied,
        "backup": str(backup),
    }


def schema_version(db_path: Path) -> int:
    connection = sqlite3.connect(db_path)
    try:
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        ).fetchone()
        if not exists:
            return 0
        row = connection.execute(
            "SELECT MAX(version) FROM schema_migrations"
        ).fetchone()
        return int(row[0] or 0)
    finally:
        connection.close()
