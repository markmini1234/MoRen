import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ClipboardCheck,
  Code2,
  FileLock2,
  Fingerprint,
  Globe2,
  Network,
  PlugZap,
  Radar,
  ShieldCheck,
  TimerReset,
} from "lucide-react";
import { api, ApiError } from "../api";
import { ApprovalActions } from "../components/ApprovalActions";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import {
  findingStatusLabel,
  formatDate,
  getFindingStatusLabel,
  getSeverityMeta,
  severityMeta,
} from "../labels";
import type { Approval, ApprovalScope, Finding } from "../types";

interface AuditLog {
  id: number;
  actor: string;
  action: string;
  object_type: string;
  object_id: string;
  detail: Record<string, unknown>;
  created_at: string;
}

interface AttackEdge {
  id: string;
  task_id: string;
  relation: string;
  status: string;
  source_label: string;
  target_label: string;
  evidence: Record<string, unknown>;
}

interface ChainFindingSummary {
  id: string;
  title: string;
  severity: string;
  status: string;
  endpoint: string;
  cwe: string;
}

interface ChainEvidence {
  relation_label?: string;
  question?: string;
  reason?: string;
  verification_steps?: string[];
  confirmation_effect?: string;
  rejection_effect?: string;
  source_finding?: ChainFindingSummary;
  target_finding?: ChainFindingSummary;
}

const chainRelationLabels: Record<string, string> = {
  credential_context_for: "凭据暴露可能放大后续漏洞",
  context_for: "上下文可能影响后续漏洞",
};

const auditActionLabels: Record<string, string> = {
  "organization.created": "创建授权单位",
  "organization.updated": "更新授权范围",
  "auth_profile.created": "添加认证身份",
  "auth_profile.deleted": "删除认证身份",
  "access_check.created": "创建 L2 越权对比",
  "source.registered": "登记源码快照",
  "task.created": "创建测试任务",
  "task.retest_created": "创建复测任务",
  "finding.status_changed": "变更发现状态",
  "attack_edge.reviewed": "确认攻击链关系",
  "schedule.triggered": "触发自动化任务",
  "schedule.trigger_failed": "自动化触发失败",
  "mcp_server.registered": "登记 MCP 服务",
  "mcp_server.refreshed": "刷新 MCP 工具",
  "model_profile.created": "添加模型配置",
  "model_profile.updated": "更新模型配置",
  "model_profile.activated": "切换默认模型",
  "model_profile.deleted": "删除模型配置",
  "knowledge_item.created": "创建知识草案",
  "knowledge_item.approve": "审核通过知识条目",
  "knowledge_item.reject": "拒绝知识条目",
  "knowledge_item.return": "退回知识条目修改",
  "knowledge_item.activate": "启用知识条目",
  "knowledge_item.deprecate": "停用知识条目",
  "knowledge.imported": "导入知识文档",
  "knowledge_relation.created": "创建知识关系",
  "knowledge_connector.created": "登记情报源",
  "knowledge_connector.deleted": "删除情报源",
  "knowledge_connector.completed": "情报采集完成",
  "knowledge_connector.failed": "情报采集失败",
  "fingerprint.reviewed": "审核目标指纹",
  "hypothesis.status_changed": "更新漏洞假设状态",
  "learning.recorded": "生成任务学习记录",
  "settings.updated": "更新模型设置",
};

function auditSummary(entry: AuditLog): string {
  const detail = entry.detail;
  if (entry.action === "finding.status_changed") {
    const endpoint = String(detail.endpoint || detail.title || entry.object_id);
    const status = String(detail.to || "") as keyof typeof findingStatusLabel;
    return `发现 ${endpoint} 状态改为${findingStatusLabel[status] ?? status}`;
  }
  if (entry.action === "task.created" || entry.action === "task.retest_created") {
    return String(detail.target || detail.parent_task_id || entry.object_id);
  }
  if (entry.action === "settings.updated") {
    return detail.model_name
      ? `模型 ${String(detail.model_name)}`
      : "模型与预算设置";
  }
  if (entry.action === "attack_edge.reviewed") {
    const relation =
      chainRelationLabels[String(detail.relation || "")] ??
      String(detail.relation || "攻击链关系");
    const source = String(detail.source_label || "源发现");
    const target = String(detail.target_label || "目标发现");
    return `${relation}：${source} → ${target}（${
      detail.decision === "CONFIRMED" ? "已确认" : "已拒绝"
    }）`;
  }
  if (detail.name) return String(detail.name);
  if (detail.target) return String(detail.target);
  return `${Object.keys(detail).length} 个字段`;
}

export function ApprovalsPage({ organizationId }: { organizationId?: string }) {
  const { t } = useI18n();
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [attackEdges, setAttackEdges] = useState<AttackEdge[]>([]);
  const [error, setError] = useState("");
  const [decidingId, setDecidingId] = useState("");
  const [chainNotice, setChainNotice] = useState("");

  const approvalsUrl = organizationId
    ? `/api/approvals?organization_id=${encodeURIComponent(organizationId)}`
    : "/api/approvals";

  useEffect(() => {
    Promise.all([
      api<Approval[]>(approvalsUrl),
      api<AuditLog[]>("/api/audit-logs?limit=100"),
      api<AttackEdge[]>("/api/attack-edges?status=NEEDS_REVIEW"),
    ])
      .then(([approvalRows, auditRows, edgeRows]) => {
        setApprovals(approvalRows);
        setAuditLogs(auditRows);
        setAttackEdges(edgeRows);
      })
      .catch((caught) => {
        setError(caught instanceof ApiError ? caught.message : "审批与审计记录加载失败");
      });
  }, [approvalsUrl]);

  async function decideApproval(
    id: string,
    approved: boolean,
    scope: ApprovalScope,
  ) {
    setDecidingId(id);
    try {
      await api(`/api/approvals/${id}/decision`, {
        method: "POST",
        body: JSON.stringify({
          approved,
          reviewer: "本地操作员",
          scope,
        }),
      });
      const [approvalRows, auditRows] = await Promise.all([
        api<Approval[]>(approvalsUrl),
        api<AuditLog[]>("/api/audit-logs?limit=100"),
      ]);
      setApprovals(approvalRows);
      setAuditLogs(auditRows);
      setError("");
    } catch (caught) {
      const message =
        caught instanceof ApiError ? caught.message : "审批处理失败";
      setError(message);
      throw new Error(message);
    } finally {
      setDecidingId("");
    }
  }

  async function decideEdge(id: string, decision: "CONFIRMED" | "REJECTED") {
    setDecidingId(id);
    try {
      await api(`/api/attack-edges/${id}/review`, {
        method: "POST",
        body: JSON.stringify({ decision, reviewer: "本地操作员" }),
      });
      setAttackEdges(
        (await api<AttackEdge[]>("/api/attack-edges?status=NEEDS_REVIEW")),
      );
      setError("");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "语义关系确认失败");
    } finally {
      setDecidingId("");
    }
  }

  async function dismissHistoricalEdges() {
    setDecidingId("bulk");
    try {
      const result = await api<{ dismissed: number; tasks: number }>(
        "/api/attack-edges/bulk-dismiss",
        {
          method: "POST",
          body: JSON.stringify({ reviewer: "本地操作员", dry_run: false }),
        },
      );
      setAttackEdges(
        (await api<AttackEdge[]>("/api/attack-edges?status=NEEDS_REVIEW")),
      );
      setChainNotice(
        result.dismissed > 0
          ? `已把 ${result.dismissed} 条历史待复核关系标为不成立（覆盖 ${result.tasks} 个已完成任务）。`
          : "没有可清理的历史待复核关系。",
      );
      setError("");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "批量清理失败");
    } finally {
      setDecidingId("");
    }
  }

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("人工审批与审计", "APPROVALS & AUDIT")}
        title={t("审批与审计", "Approvals & Audit")}
        description={t(
          "状态修改及 SQL 注入、XSS 等风险载荷先进入人工审批；审批绑定具体方法、路径、参数与请求体，变更后必须重新审批，拒绝后跳过该动作。",
          "State-changing requests and risky payloads require operator approval bound to exact method, path, query, and body.",
        )}
      />

      {approvals.length > 0 ? (
        <section className="panel approval-list">
          {approvals.map((approval) => (
            <article key={approval.id}>
              <ClipboardCheck size={18} />
              <div>
                <strong>
                  L{approval.level} · {approval.action}
                </strong>
                <p>{approval.reason}</p>
                <code>{approval.target}</code>
              </div>
              {approval.status === "PENDING" ? (
                <ApprovalActions
                  approvalId={approval.id}
                  onDecision={decideApproval}
                  disabled={decidingId === approval.id}
                />
              ) : (
                <span className={`approval-status ${approval.status.toLowerCase()}`}>
                  {approval.status === "APPROVED"
                    ? `已批准${
                        approval.decision_scope === "similar"
                          ? " · 会话同类"
                          : approval.decision_scope === "conversation"
                            ? " · 会话全部"
                            : " · 仅本次"
                      }`
                    : approval.status === "REJECTED"
                      ? "已拒绝"
                      : approval.status}
                </span>
              )}
            </article>
          ))}
        </section>
      ) : (
        <section className="panel approval-empty">
          <div className="approval-empty-icon">
            <FileLock2 size={32} />
          </div>
          <h2>{t("暂无审批记录", "No approval records")}</h2>
          <p>
            {t(
              "安全读取自动执行；POST、PUT、PATCH、DELETE 以及携带 SQL 注入、XSS 等风险载荷的请求会先进入人工审批，批准后按原请求执行，拒绝后跳过。",
              "Safe read requests run automatically; state-changing or risky probes pause here for approval.",
            )}
          </p>
          {error && <span className="form-error">{error}</span>}
        </section>
      )}

      <section className="panel policy-panel">
        <div>
          <span className="eyebrow">ACTION LEVELS</span>
          <h2>工具动作分级</h2>
        </div>
        <div className="action-matrix">
          <article>
            <b>L0</b>
            <strong>信息收集</strong>
            <p>页面、响应头、公开文档。</p>
            <em>自动执行</em>
          </article>
          <article>
            <b>L1</b>
            <strong>安全读取</strong>
            <p>无风险参数的普通 GET、HEAD、OPTIONS 与证据匹配。</p>
            <em>自动执行</em>
          </article>
          <article>
            <b>L2</b>
            <strong>显式授权检查</strong>
            <p>操作员主动创建的身份与访问边界对比。</p>
            <em>任务授权</em>
          </article>
          <article>
            <b>L3</b>
            <strong>状态变更与风险载荷</strong>
            <p>POST/PUT/PATCH/DELETE，或 GET 中的注入、越界与数据修改动作。</p>
            <em>必须人工审批</em>
          </article>
          <article className="blocked">
            <b>L4</b>
            <strong>主机级破坏</strong>
            <p>宿主机删除、磁盘写入、防火墙清空与云元数据访问。</p>
            <em>默认禁止</em>
          </article>
        </div>
      </section>

      {attackEdges.length > 0 && (
        <section className="panel approval-list chain-review-list">
          <header className="panel-head">
            <div>
              <span className="eyebrow">SEMANTIC CHAIN REVIEW</span>
              <h2>攻击链关系复核</h2>
              <p className="chain-review-intro">
                这里复核的是“两条高危发现是否值得连成候选链”，不是审批漏洞本身，也不是授权执行攻击。确认关系不会改变任一发现的确认状态。
              </p>
            </div>
            <div className="chain-review-actions">
              <span className="honest-badge">{attackEdges.length} 条高危候选</span>
              <button
                className="btn btn-small"
                type="button"
                disabled={decidingId === "bulk"}
                onClick={() => void dismissHistoricalEdges()}
              >
                {decidingId === "bulk" ? "清理中…" : "清理历史待复核"}
              </button>
            </div>
          </header>
          {chainNotice && <p className="chain-review-intro">{chainNotice}</p>}
          {attackEdges.map((edge) => {
            const evidence = edge.evidence as unknown as ChainEvidence;
            const source = evidence.source_finding;
            const target = evidence.target_finding;
            const sourceSeverity = source
              ? (severityMeta[source.severity as keyof typeof severityMeta]?.label ??
                source.severity)
              : "";
            const targetSeverity = target
              ? (severityMeta[target.severity as keyof typeof severityMeta]?.label ??
                target.severity)
              : "";
            const sourceStatus = source
              ? (findingStatusLabel[
                  source.status as keyof typeof findingStatusLabel
                ] ?? source.status)
              : "";
            const targetStatus = target
              ? (findingStatusLabel[
                  target.status as keyof typeof findingStatusLabel
                ] ?? target.status)
              : "";
            return (
              <article key={edge.id} className="chain-review-item">
                <div className="chain-review-main">
                  <div className="chain-review-title">
                    <Network size={18} />
                    <strong>
                      {evidence.relation_label ??
                        chainRelationLabels[edge.relation] ??
                        edge.relation}
                    </strong>
                    <span>关系待复核</span>
                  </div>

                  {source && target ? (
                    <div className="chain-relation-flow">
                      <div>
                        <small>源发现 · {sourceSeverity} · {sourceStatus}</small>
                        <strong>{source.title}</strong>
                        <code>{source.endpoint || source.id}</code>
                      </div>
                      <span className="chain-relation-arrow">
                        <ArrowRight size={17} />
                        <small>可能影响</small>
                      </span>
                      <div>
                        <small>目标发现 · {targetSeverity} · {targetStatus}</small>
                        <strong>{target.title}</strong>
                        <code>{target.endpoint || target.id}</code>
                      </div>
                    </div>
                  ) : (
                    <p>
                      {edge.source_label} → {edge.target_label}
                    </p>
                  )}

                  <div className="chain-review-block">
                    <b>要确认什么</b>
                    <p>
                      {evidence.question ||
                        "确认源发现是否可能为目标发现提供直接或间接的利用条件。"}
                    </p>
                  </div>
                  <div className="chain-review-block">
                    <b>为什么出现在这里</b>
                    <p>
                      {evidence.reason ||
                        "两条发现属于同一资产且组合可能形成攻击链，但目前只有关联线索。"}
                    </p>
                  </div>
                  {(evidence.verification_steps ?? []).length > 0 && (
                    <div className="chain-review-block">
                      <b>确认前应核验</b>
                      <ol>
                        {(evidence.verification_steps ?? []).map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ol>
                    </div>
                  )}
                  <div className="chain-review-effects">
                    <span>
                      <b>确认后：</b>
                      {evidence.confirmation_effect ||
                        "仅保留为候选攻击链关系，不改变任何发现状态。"}
                    </span>
                    <span>
                      <b>拒绝后：</b>
                      {evidence.rejection_effect ||
                        "该关系不再进入攻击链候选。"}
                    </span>
                  </div>
                </div>
                <div className="approval-actions">
                  <button
                    className="btn btn-small btn-gold"
                    disabled={decidingId === edge.id}
                    onClick={() => void decideEdge(edge.id, "CONFIRMED")}
                  >
                    确认此关联
                  </button>
                  <button
                    className="btn btn-small btn-danger"
                    disabled={decidingId === edge.id}
                    onClick={() => void decideEdge(edge.id, "REJECTED")}
                  >
                    关系不成立
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      )}

      <section className="panel audit-panel">
        <header className="panel-head">
          <div>
            <span className="eyebrow">AUDIT TRAIL</span>
            <h2>本地操作审计</h2>
          </div>
          <span className="honest-badge">{auditLogs.length} 条记录</span>
        </header>
        {auditLogs.length > 0 ? (
          <div className="audit-list">
            {auditLogs.map((entry) => (
              <article key={entry.id}>
                <time>{formatDate(entry.created_at)}</time>
                <div>
                  <strong>{auditActionLabels[entry.action] ?? entry.action}</strong>
                  <small>
                    {entry.actor} · {entry.object_type} / {entry.object_id}
                  </small>
                </div>
                <code title={JSON.stringify(entry.detail)}>
                  {auditSummary(entry)}
                </code>
              </article>
            ))}
          </div>
        ) : (
          <div className="audit-empty">尚无操作审计记录。</div>
        )}
      </section>
    </div>
  );
}

export function InventoryContent({
  findings,
}: {
  findings: Finding[];
  }) {
  const { lang, t } = useI18n();
  const severityMeta = getSeverityMeta(lang);
  const findingStatusLabel = getFindingStatusLabel(lang);
  const assets = useMemo(() => {
    const grouped = new Map<string, Finding[]>();
    for (const finding of findings) {
      grouped.set(finding.asset, [...(grouped.get(finding.asset) ?? []), finding]);
    }
    return [...grouped.entries()];
  }, [findings]);

  return (
    <>
      {assets.length === 0 ? (
        <section className="panel empty-state tall">
          <Fingerprint size={36} />
          <strong>{t("尚未沉淀资产指纹", "No asset fingerprints yet")}</strong>
          <p>{t("运行任务后，侦察响应头、页面特征与发现位置会在这里按资产聚合。", "Run a task to aggregate observed headers, signatures, and endpoints per asset.")}</p>
        </section>
      ) : (
        <div className="asset-stack">
          {assets.map(([asset, assetFindings]) => (
            <section className="panel asset-card" key={asset}>
              <header>
                <span className="asset-icon">
                  <Globe2 size={19} />
                </span>
                <div>
                  <span className="eyebrow">OBSERVED ASSET</span>
                  <h2>{asset}</h2>
                </div>
                <div className="asset-counts">
                  <b>{assetFindings.length}</b>
                  <span>{t("条发现", "findings")}</span>
                </div>
              </header>
              <div className="asset-body">
                <div>
                  <h3>{t("已定位端点", "Endpoints")}</h3>
                  <div className="endpoint-list">
                    {[...new Set(assetFindings.map((finding) => finding.endpoint))].map((endpoint) => (
                      <code key={endpoint}>{endpoint}</code>
                    ))}
                  </div>
                </div>
                <div>
                  <h3>{t("弱点分布", "Findings")}</h3>
                  <div className="weakness-list">
                    {assetFindings.map((finding) => (
                      <div key={finding.id}>
                        <span className={`severity-badge ${String(finding.severity || "medium").trim().toLowerCase()}`}>
                          {severityMeta[String(finding.severity || "").trim().toUpperCase() as keyof typeof severityMeta]?.label ?? finding.severity}
                        </span>
                        <strong>{lang === "en" ? finding.title_en || finding.title : finding.title_zh || finding.title}</strong>
                        <em>{findingStatusLabel[finding.status]}</em>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}

export function HelpPage() {
  const { t } = useI18n();
  const origin = window.location.origin;
  const [diagText, setDiagText] = useState("");
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagCopied, setDiagCopied] = useState(false);
  const [diagError, setDiagError] = useState("");

  async function generateDiagnostics() {
    setDiagBusy(true);
    setDiagError("");
    setDiagCopied(false);
    try {
      const data = await api<{ markdown: string }>("/api/system/diagnostics");
      setDiagText(data.markdown);
    } catch (caught) {
      setDiagError(
        caught instanceof Error
          ? caught.message
          : t("脱敏诊断信息生成失败", "Failed to generate diagnostics"),
      );
    } finally {
      setDiagBusy(false);
    }
  }

  async function copyDiagnostics() {
    if (!diagText) return;
    try {
      await navigator.clipboard.writeText(diagText);
      setDiagCopied(true);
      window.setTimeout(() => setDiagCopied(false), 1800);
    } catch {
      setDiagError(t("复制失败，请手动全选复制。", "Copy failed; please copy manually."));
    }
  }

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("操作指南", "GUIDE")}
        title={t("帮助文档", "Help & Documentation")}
        description={t(
          "从授权范围到证据报告，一页看清首版运行方式与边界。",
          "Understand authorization scopes, execution flow, and evidence boundaries at a glance.",
        )}
      />
      <div className="help-layout">
        <section className="panel help-main">
          <h2>{t("三步完成一次授权测试", "Three Steps to Run an Authorized Test")}</h2>
          <div className="help-steps">
            <article>
              <b>01</b>
              <div>
                <h3>{t("配置单位与授权范围", "Configure Organization & Scopes")}</h3>
                <p>{t("在左侧新建或编辑单位，填写授权依据和允许访问的 URL、域名或 CIDR。", "Create or edit an organization in the sidebar with written authorization and allowed URLs, domains, or CIDRs.")}</p>
              </div>
            </article>
            <article>
              <b>02</b>
              <div>
                <h3>{t("用自然语言下达测试目标", "Launch with Natural Language")}</h3>
                <p>{t("说明要验证的接口、参数、认证边界或业务规则，Planner 会生成可复核的结构化请求。", "Describe target endpoints, auth boundaries, or business logic to verify with verifiable structured probes.")}</p>
              </div>
            </article>
            <article>
              <b>03</b>
              <div>
                <h3>{t("复核证据并导出报告", "Review Evidence & Export Report")}</h3>
                <p>{t("确认项必须包含响应状态、脱敏证据与验证方法；待复核项由人工决定最终状态。", "Confirmed items require verified response evidence; items under review await operator triage.")}</p>
              </div>
            </article>
          </div>
          <div className="help-callout">
            <CheckCircle2 size={18} />
            <p>
              内置演练入口：使用“本地授权靶场”并输入
              <code>{origin}/lab/demo</code>。该靶场只包含平台自带的固定演示数据。
            </p>
          </div>
        </section>
        <aside className="settings-aside">
          <section className="panel runtime-card">
            <div className="runtime-icon">
              <Code2 size={22} />
            </div>
            <span className="eyebrow">ARCHITECTURE</span>
            <h2>原生执行链</h2>
            <ul>
              <li>
                <ShieldCheck size={14} />
                Orchestrator：授权校验、DAG 计划与任务分派
              </li>
              <li>
                <Radar size={14} />
                Recon Agent：同源侦察、API 与指纹
              </li>
              <li>
                <Code2 size={14} />
                Vulnerability Analysis Agent：源码、接口与假设分析
              </li>
              <li>
                <BookOpen size={14} />
                Vulnerability Research Agent：知识库、验证计划与低影响只读验证
              </li>
              <li>
                <CheckCircle2 size={14} />
                Exploit Validation Agent：审批后的最小影响证明
              </li>
              <li>
                <FileLock2 size={14} />
                Evidence Verifier：独立证据裁决
              </li>
              <li>
                <ClipboardCheck size={14} />
                Finding Reporter：仅汇总已验证结论
              </li>
            </ul>
          </section>
          <section className="panel footprint-card">
            <span className="eyebrow">INTERFACES</span>
            <h3>{t("本地开发入口", "Local Interfaces")}</h3>
            <div>
              <span>Web UI</span>
              <code>{origin}</code>
            </div>
            <div>
              <span>OpenAPI</span>
              <code>/docs</code>
            </div>
            <div>
              <span>SSE</span>
              <code>/api/tasks/:id/events/stream</code>
            </div>
          </section>

          <section className="panel footprint-card">
            <span className="eyebrow">DIAGNOSTICS & PRIVACY</span>
            <h3>{t("脱敏诊断与社区反馈", "Redacted Diagnostics & Feedback")}</h3>
            <p style={{ fontSize: 13, opacity: 0.82, lineHeight: 1.55, margin: "6px 0 10px" }}>
              {t(
                "本平台默认零遥测、零静默上报。点击下方按钮仅在本地生成脱敏环境信息（已剔除目标 URL、IP、密钥与本地路径），由你亲自检查后再决定是否粘贴到 GitHub Issue。",
                "Zero telemetry and zero silent outbound reporting. Generate a local redacted summary (stripped of URLs, IPs, keys, and local paths) to inspect before pasting into a GitHub Issue.",
              )}
            </p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
              <button
                className="btn btn-gold btn-small"
                type="button"
                disabled={diagBusy}
                onClick={() => void generateDiagnostics()}
              >
                {diagBusy
                  ? t("生成中…", "Generating…")
                  : t("生成脱敏诊断信息", "Generate Diagnostics")}
              </button>
              {diagText && (
                <button
                  className="btn btn-ghost btn-small"
                  type="button"
                  onClick={() => void copyDiagnostics()}
                >
                  {diagCopied ? t("已复制", "Copied") : t("复制 Markdown", "Copy Markdown")}
                </button>
              )}
            </div>
            {diagError && <small className="form-error">{diagError}</small>}
            {diagText && (
              <textarea
                readOnly
                rows={9}
                value={diagText}
                style={{
                  width: "100%",
                  fontFamily: "var(--font-mono, monospace)",
                  fontSize: 12,
                  padding: 8,
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle, rgba(128,128,128,0.25))",
                  background: "var(--surface-2, transparent)",
                  color: "inherit",
                  resize: "vertical",
                }}
              />
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}

export function RoadmapPage({ type }: { type: "plugins" | "automation" }) {
  const plugin = type === "plugins";
  const Icon = plugin ? PlugZap : TimerReset;
  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={plugin ? "EXTENSION PROTOCOL" : "CONTINUOUS ASSESSMENT"}
        title={plugin ? "插件" : "自动化"}
        description={
          plugin
            ? "后续用于连接外部安全平台、MCP Server 与企业工单系统。"
            : "后续用于定时复测、回归验证与授权到期提醒。"
        }
      />
      <section className="panel roadmap-panel">
        <div className="roadmap-icon">
          <Icon size={32} />
        </div>
        <span className="honest-badge">首版明确未启用</span>
        <h2>{plugin ? "插件执行协议尚未开放" : "自动调度尚未开放"}</h2>
        <p>
          {plugin
            ? "在权限隔离、清单签名与输出验证完成前，不提供可执行插件入口。当前“技能·工具”页可查看实际健康状态。"
            : "当前任务必须由操作员在已授权单位下明确创建，不会在后台自行定时扫描或自动扩大范围。"}
        </p>
        <div className="roadmap-points">
          {(plugin
            ? ["工具参数 Schema 校验", "调用前授权与影响分级", "结构化调用日志与失败保留", "外部服务凭证隔离"]
            : ["授权有效期与到期阻断", "固定范围快照的回归复测", "修复状态变化通知", "任务预算与并发配额"]
          ).map((item) => (
            <span key={item}>
              <CheckCircle2 size={14} />
              {item}
            </span>
          ))}
        </div>
      </section>
    </div>
  );
}
