import { useEffect, useState } from "react";
import {
  BookOpen,
  CheckCircle2,
  CircleAlert,
  Database,
  ExternalLink,
  FileLock2,
  Globe2,
  Plus,
  Search,
  ShieldCheck,
} from "lucide-react";
import { ApiError, endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type {
  KnowledgeConnector,
  KnowledgeEvaluationRun,
  KnowledgeItem,
  KnowledgeKind,
  KnowledgeLiveProvider,
  KnowledgeLiveResult,
  KnowledgeLiveRun,
  KnowledgeOverview,
  KnowledgeSource,
} from "../types";

type KnowledgeTab = "all" | KnowledgeKind | "sources" | "live";

const kindTabs: Array<{ value: KnowledgeTab; zh: string; en: string }> = [
  { value: "all", zh: "全部", en: "All" },
  { value: "cwe", zh: "漏洞知识", en: "Vulnerabilities" },
  { value: "fingerprint", zh: "指纹", en: "Fingerprints" },
  { value: "rule", zh: "规则", en: "Rules" },
  { value: "validator", zh: "验证器", en: "Validators" },
  { value: "playbook", zh: "Playbook", en: "Playbooks" },
  { value: "sources", zh: "情报源", en: "Feeds" },
  { value: "live", zh: "实时查询", en: "Live Query" },
];

const kindLabel: Record<string, { zh: string; en: string }> = {
  cwe: { zh: "漏洞知识", en: "Vulnerability" },
  vulnerability: { zh: "漏洞情报", en: "Advisory" },
  fingerprint: { zh: "指纹", en: "Fingerprint" },
  rule: { zh: "检测规则", en: "Rule" },
  validator: { zh: "验证器", en: "Validator" },
  playbook: { zh: "Playbook", en: "Playbook" },
};

const statusLabel: Record<string, { zh: string; en: string }> = {
  draft: { zh: "草案", en: "Draft" },
  testing: { zh: "测试中", en: "Testing" },
  approved: { zh: "已审核", en: "Approved" },
  active: { zh: "已启用", en: "Active" },
  deprecated: { zh: "已停用", en: "Deprecated" },
};

const decisionLabel: Record<string, string> = {
  auto_approve: "自动质量门通过",
  approve: "审核通过",
  reject: "拒绝",
  return: "退回修改",
  activate: "启用",
  deprecate: "停用",
};

const liveModeLabel: Record<string, string> = {
  live: "实时 API",
  mcp: "MCP",
  mirror: "本地镜像",
  api_key: "需密钥",
  link: "页面入口",
  internal: "平台内置",
};

const liveRunStatusLabel: Record<string, string> = {
  ok: "已命中",
  empty: "无结果",
  skipped: "已跳过",
  error: "失败",
};

interface KnowledgeDetailPayload {
  cvss?: {
    version?: string;
    vector?: string;
    base_score?: number;
    base_severity?: string;
    exploitability_score?: number;
    impact_score?: number;
    source?: string;
    type?: string;
  };
  affected_products?: Array<{
    vendor?: string;
    product?: string;
    display_name?: string;
    part?: string;
    cpe?: string;
    version_range?: string;
  }>;
  weaknesses?: string[];
  references?: Array<{
    url: string;
    source?: string;
    tags?: string[];
  }>;
  published?: string;
  last_modified?: string;
  vuln_status?: string;
  source_identifier?: string;
  vendor?: string;
  date_added?: string;
  required_action?: string;
  known_ransomware_use?: string;
  known_exploited?: boolean;
  provenance?: Array<{
    source_id?: string;
    source_kind?: string;
    source_url?: string;
  }>;
}

const emptyOverview: KnowledgeOverview = {
  sources: 0,
  documents: 0,
  items: 0,
  relations: 0,
  reviews: 0,
  by_kind: {},
  by_status: {},
};

export function KnowledgePage() {
  const { t } = useI18n();
  const [overview, setOverview] = useState<KnowledgeOverview>(emptyOverview);
  const [items, setItems] = useState<KnowledgeItem[]>([]);
  const [total, setTotal] = useState(0);
  const [kind, setKind] = useState<KnowledgeTab>("all");
  const [status, setStatus] = useState("all");
  const [queryDraft, setQueryDraft] = useState("");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<KnowledgeItem | null>(null);
  const [reviewComment, setReviewComment] = useState("");
  const [reviewBusy, setReviewBusy] = useState("");
  const [importOpen, setImportOpen] = useState(false);
  const [importSource, setImportSource] = useState("");
  const [importUrl, setImportUrl] = useState("");
  const [importText, setImportText] = useState("");
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState("");
  const [message, setMessage] = useState("");
  const [connectors, setConnectors] = useState<KnowledgeConnector[]>([]);
  const [knowledgeSources, setKnowledgeSources] = useState<KnowledgeSource[]>([]);
  const [evaluations, setEvaluations] = useState<KnowledgeEvaluationRun[]>([]);
  const [connectorOpen, setConnectorOpen] = useState(false);
  const [connectorName, setConnectorName] = useState("");
  const [connectorKind, setConnectorKind] =
    useState<"cisa_kev" | "nvd" | "snapshot_json">("cisa_kev");
  const [connectorUrl, setConnectorUrl] = useState("");
  const [connectorLicense, setConnectorLicense] = useState("");
  const [connectorAutoPublish, setConnectorAutoPublish] = useState(false);
  const [connectorBusy, setConnectorBusy] = useState("");
  const [connectorError, setConnectorError] = useState("");
  const [evaluationBusy, setEvaluationBusy] = useState(false);
  const [liveProviders, setLiveProviders] = useState<KnowledgeLiveProvider[]>([]);
  const [liveQuery, setLiveQuery] = useState("");
  const [selectedLiveIds, setSelectedLiveIds] = useState<string[]>([]);
  const [liveResults, setLiveResults] = useState<KnowledgeLiveResult[]>([]);
  const [liveRuns, setLiveRuns] = useState<KnowledgeLiveRun[]>([]);
  const [liveError, setLiveError] = useState("");
  const [liveMessage, setLiveMessage] = useState("");
  const [liveBusy, setLiveBusy] = useState(false);

  async function refreshOverview() {
    setOverview(await endpoints.knowledgeOverview());
  }

  async function loadItems(nextKind = kind, nextQuery = query, nextStatus = status) {
    if (nextKind === "sources" || nextKind === "live") return;
    setLoading(true);
    setError("");
    try {
      const page = await endpoints.knowledgeItems({
        kind: nextKind === "all" ? undefined : nextKind,
        status: nextStatus === "all" ? undefined : nextStatus,
        query: nextQuery || undefined,
        limit: 30,
        offset: 0,
      });
      setItems(page.items);
      setTotal(page.total);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "知识列表加载失败");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void Promise.all([refreshOverview(), loadItems()]).catch((caught) => {
      setError(caught instanceof Error ? caught.message : "知识中枢加载失败");
    });
  }, []);

  async function loadSourcesPanel() {
    setError("");
    try {
      const [connectorRows, evaluationRows, sourceRows, liveCatalog] = await Promise.all([
        endpoints.knowledgeConnectors(),
        endpoints.knowledgeEvaluations(),
        endpoints.knowledgeSources(),
        endpoints.knowledgeLiveSources(),
      ]);
      setConnectors(connectorRows);
      setEvaluations(evaluationRows);
      setKnowledgeSources(sourceRows);
      setLiveProviders(liveCatalog.providers);
      setSelectedLiveIds((current) => {
        const available = liveCatalog.providers
          .filter((provider) => provider.queryable && provider.ready)
          .map((provider) => provider.id);
        const kept = current.filter((id) => available.includes(id));
        return kept.length > 0 ? kept : available;
      });
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "情报源与评估状态加载失败");
    }
  }

  async function selectKind(nextKind: KnowledgeTab) {
    setKind(nextKind);
    if (nextKind === "sources" || nextKind === "live") {
      await loadSourcesPanel();
      return;
    }
    await loadItems(nextKind, query, status);
  }

  async function applySearch(event: React.FormEvent) {
    event.preventDefault();
    if (kind === "sources" || kind === "live") return;
    const nextQuery = queryDraft.trim();
    setQuery(nextQuery);
    await loadItems(kind, nextQuery, status);
  }

  async function applyStatus(nextStatus: string) {
    setStatus(nextStatus);
    await loadItems(kind, query, nextStatus);
  }

  async function loadMore() {
    setLoadingMore(true);
    setError("");
    try {
      const page = await endpoints.knowledgeItems({
        kind: kind === "all" ? undefined : kind,
        status: status === "all" ? undefined : status,
        query: query || undefined,
        limit: 30,
        offset: items.length,
      });
      setItems((current) => [
        ...current,
        ...page.items.filter((item) => !current.some((existing) => existing.id === item.id)),
      ]);
      setTotal(page.total);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "更多知识条目加载失败");
    } finally {
      setLoadingMore(false);
    }
  }

  async function openItem(id: string) {
    setSelectedId(id);
    setReviewComment("");
    setError("");
    try {
      setDetail(await endpoints.knowledgeItem(id));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "知识条目加载失败");
      setSelectedId(null);
    }
  }

  async function review(
    decision: "approve" | "reject" | "return" | "activate" | "deprecate",
  ) {
    if (!detail) return;
    setReviewBusy(decision);
    setError("");
    setMessage("");
    try {
      const updated = await endpoints.reviewKnowledgeItem(detail.id, {
        decision,
        comment: reviewComment.trim(),
      });
      setDetail(updated);
      setReviewComment("");
      await Promise.all([loadItems(), refreshOverview()]);
      setMessage(`“${updated.title}”已${decisionLabel[decision]}。`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "知识审核失败");
    } finally {
      setReviewBusy("");
    }
  }

  async function importItems(event: React.FormEvent) {
    event.preventDefault();
    setImportBusy(true);
    setImportError("");
    setMessage("");
    try {
      const parsed = JSON.parse(importText) as unknown;
      const rawItems = Array.isArray(parsed) ? parsed : [parsed];
      const result = await endpoints.importKnowledge({
        source_name: importSource.trim(),
        source_kind: "import",
        source_url: importUrl.trim(),
        trust_level: 3,
        license_note: "由操作员导入，发布前需审核来源与许可",
        items: rawItems as Array<Record<string, unknown>>,
      });
      setImportOpen(false);
      setImportText("");
      setImportSource("");
      setImportUrl("");
      setMessage(
        `导入完成：新增 ${result.inserted}，更新 ${result.updated}，跳过 ${result.skipped}，冲突 ${result.conflicts}。`,
      );
      await Promise.all([loadItems(), refreshOverview()]);
    } catch (caught) {
      setImportError(
        caught instanceof ApiError || caught instanceof Error
          ? caught.message
          : "知识导入失败，请检查 JSON 格式",
      );
    } finally {
      setImportBusy(false);
    }
  }

  function openConnectorModal() {
    setConnectorName("");
    setConnectorKind("cisa_kev");
    setConnectorUrl("");
    setConnectorLicense("");
    setConnectorAutoPublish(false);
    setConnectorError("");
    setConnectorOpen(true);
  }

  async function createConnector(event: React.FormEvent) {
    event.preventDefault();
    setConnectorBusy("create");
    setConnectorError("");
    try {
      await endpoints.createKnowledgeConnector({
        name: connectorName.trim(),
        kind: connectorKind,
        url: connectorUrl.trim(),
        trust_level: connectorKind === "cisa_kev" ? 4 : 3,
        license_note: connectorLicense.trim(),
        enabled: true,
        auto_publish: connectorAutoPublish,
      });
      setConnectorOpen(false);
      setMessage("情报源已登记；Connector 只会在显式点击运行后采集。");
      await loadSourcesPanel();
    } catch (caught) {
      setConnectorError(
        caught instanceof Error ? caught.message : "情报源登记失败",
      );
    } finally {
      setConnectorBusy("");
    }
  }

  async function runConnector(connector: KnowledgeConnector) {
    setConnectorBusy(connector.id);
    setConnectorError("");
    setMessage("");
    try {
      const result = await endpoints.runKnowledgeConnector(connector.id);
      const imported = (result.imported || {}) as Record<string, number>;
      setMessage(
        `“${connector.name}”采集完成：新增 ${imported.inserted ?? 0}，跳过 ${imported.skipped ?? 0}。`,
      );
      await Promise.all([loadSourcesPanel(), refreshOverview()]);
    } catch (caught) {
      setConnectorError(
        caught instanceof Error ? caught.message : "Connector 采集失败",
      );
      await loadSourcesPanel();
    } finally {
      setConnectorBusy("");
    }
  }

  async function removeConnector(connector: KnowledgeConnector) {
    if (!window.confirm(`确认删除情报源“${connector.name}”？`)) return;
    setConnectorBusy(connector.id);
    setConnectorError("");
    try {
      await endpoints.deleteKnowledgeConnector(connector.id);
      await loadSourcesPanel();
    } catch (caught) {
      setConnectorError(
        caught instanceof Error ? caught.message : "Connector 删除失败",
      );
    } finally {
      setConnectorBusy("");
    }
  }

  async function runEvaluation() {
    setEvaluationBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await endpoints.runKnowledgeEvaluation();
      setMessage(
        `固定评估完成：Precision ${result.precision} / Recall ${result.recall} / 误报率 ${result.false_positive_rate}。`,
      );
      await loadSourcesPanel();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "知识评估运行失败");
    } finally {
      setEvaluationBusy(false);
    }
  }

  async function bulkApproveAndActivate() {
    if (
      !window.confirm(
        `确认对当前筛选中可审核的知识执行“通过并启用”？共筛选 ${total} 条，将自动分批处理完，已启用和停用条目不会被改动。`,
      )
    ) {
      return;
    }
    setBulkBusy(true);
    setError("");
    setMessage("");
    try {
      let matched = 0;
      let updated = 0;
      let skipped = 0;
      let remaining = 1;
      while (remaining > 0) {
        const result = await endpoints.bulkReviewKnowledgeItems({
          kind: kind === "all" || kind === "sources" || kind === "live" ? undefined : kind,
          status: status === "all" ? undefined : status,
          query: query || undefined,
          decision: "approve_and_activate",
          comment: "操作员基于当前筛选条件批量通过并启用",
          max_items: 5000,
        });
        matched += result.matched;
        updated += result.updated;
        skipped += result.skipped;
        remaining = result.remaining;
        if (remaining > 0 && result.updated === 0) {
          throw new Error(`仍有 ${remaining} 条可审核记录，但本批次没有取得进展`);
        }
      }
      setMessage(
        `批量审核完成：匹配 ${matched}，更新 ${updated}，跳过 ${skipped}。`,
      );
      await Promise.all([loadItems(), refreshOverview()]);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "批量审核失败");
    } finally {
      setBulkBusy(false);
    }
  }

  function toggleLiveProvider(provider: KnowledgeLiveProvider) {
    if (!provider.queryable || !provider.ready) return;
    setSelectedLiveIds((current) =>
      current.includes(provider.id)
        ? current.filter((id) => id !== provider.id)
        : [...current, provider.id],
    );
  }

  async function runLiveQuery(event: React.FormEvent) {
    event.preventDefault();
    const term = liveQuery.trim();
    if (term.length < 2) return;
    setLiveBusy(true);
    setLiveError("");
    setLiveMessage("");
    try {
      const providerIds =
        selectedLiveIds.length > 0
          ? selectedLiveIds
          : liveProviders
              .filter((provider) => provider.queryable && provider.ready)
              .map((provider) => provider.id);
      const result = await endpoints.knowledgeLiveQuery({
        query: term,
        provider_ids: providerIds,
      });
      setLiveResults(result.results);
      setLiveRuns(result.runs);
      const errors = result.runs.filter((run) => run.status === "error").length;
      setLiveMessage(
        `查询完成：命中 ${result.results.length} 条，${result.runs.length} 个来源已返回状态${errors ? `，其中 ${errors} 个来源失败` : ""}。`,
      );
      if (errors > 0) {
        setLiveError("部分来源查询失败，详情见下方逐源状态；结果没有被当作已确认漏洞。");
      }
    } catch (caught) {
      setLiveError(caught instanceof Error ? caught.message : "实时查询失败");
      setLiveResults([]);
      setLiveRuns([]);
    } finally {
      setLiveBusy(false);
    }
  }

  const hasMore = items.length < total;
  const registrySources = knowledgeSources.filter(
    (source) => source.metadata?.priority,
  );
  const queryableLiveProviders = liveProviders.filter((provider) => provider.queryable);
  const passiveLiveProviders = liveProviders.filter((provider) => !provider.queryable);
  const detailPayload = (detail?.payload ?? {}) as KnowledgeDetailPayload;

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow="KNOWLEDGE HUB"
        title={t("知识中枢", "Knowledge Hub")}
        description={t(
          "结构化保存漏洞知识、指纹、规则、验证器和 Playbook；CISA/NVD 官方结构化源通过自动质量门启用，其他外部导入进入草案后人工复核。",
          "Structured store for vulnerabilities, fingerprints, rules, verifiers, and playbooks with automated quality gates and review.",
        )}
        actions={
          <button className="btn btn-gold" onClick={() => setImportOpen(true)}>
            <Plus size={15} />
            {t("导入知识", "Import Knowledge")}
          </button>
        }
      />

      <section className="knowledge-metric-grid">
        <article>
          <span>{t("知识条目", "Knowledge Items")}</span>
          <strong>{overview.items}</strong>
          <small>{t(`${overview.by_status.active ?? 0} 条已启用`, `${overview.by_status.active ?? 0} active`)}</small>
        </article>
        <article>
          <span>{t("来源 / 文档", "Sources / Docs")}</span>
          <strong>
            {overview.sources} / {overview.documents}
          </strong>
          <small>{t("保留来源与内容哈希", "Source provenance & content hashes")}</small>
        </article>
        <article>
          <span>{t("知识关系", "Relations")}</span>
          <strong>{overview.relations}</strong>
          <small>{t("用于漏洞、规则与资产关联", "Links vulns, rules, and assets")}</small>
        </article>
        <article>
          <span>{t("审核记录", "Reviews")}</span>
          <strong>{overview.reviews}</strong>
          <small>{t("含自动质量门与人工审核", "Auto gates & manual reviews")}</small>
        </article>
      </section>

      <section className="panel knowledge-panel">
        <div className="knowledge-kind-tabs" role="tablist" aria-label={t("知识类型", "Knowledge kind")}>
          {kindTabs.map((tab) => (
            <button
              key={tab.value}
              role="tab"
              aria-selected={kind === tab.value}
              className={kind === tab.value ? "active" : ""}
              onClick={() => void selectKind(tab.value)}
            >
              {t(tab.zh, tab.en)}
              <em>
                {tab.value === "all"
                  ? overview.items
                  : tab.value === "sources"
                    ? connectors.length
                  : tab.value === "live"
                    ? queryableLiveProviders.length
                  : (overview.by_kind[tab.value] ?? 0)}
              </em>
            </button>
          ))}
        </div>

        {kind === "live" ? (
          <div className="live-query-console">
            <div className="connector-toolbar">
              <div>
                <strong>按需实时查询</strong>
                <small>
                  直接查询公开 API 与已连接的 Zhishiku MCP；结果不自动写入本地知识库，也不把命中等同于确认漏洞。
                </small>
              </div>
              <span className="live-registry-count">
                <Globe2 size={14} />
                {queryableLiveProviders.length} 个可查询源 · {liveProviders.length} 个来源已登记
              </span>
            </div>
            <form className="live-query-form" onSubmit={runLiveQuery}>
              <label className="search-field">
                <Search size={15} />
                <input
                  value={liveQuery}
                  onChange={(event) => setLiveQuery(event.target.value)}
                  placeholder="输入 CVE 编号或关键词，例如：CVE-2021-44228、log4j command..."
                  aria-label="实时查询关键词"
                />
              </label>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={liveBusy || liveQuery.trim().length < 2}
              >
                {liveBusy ? "查询中…" : "实时查询"}
              </button>
            </form>
            <div className="live-provider-selector">
              <small>
                {selectedLiveIds.length > 0
                  ? `已选 ${selectedLiveIds.length} 个来源，可点击切换`
                  : "未选择时查询全部可用来源"}
              </small>
              <div>
                {queryableLiveProviders.map((provider) => {
                  const selected = selectedLiveIds.includes(provider.id);
                  return (
                    <button
                      key={provider.id}
                      className={`live-provider-chip ${selected ? "active" : ""}`}
                      type="button"
                      onClick={() => toggleLiveProvider(provider)}
                      disabled={!provider.ready}
                      title={provider.reason || provider.description}
                    >
                      <span>{provider.name}</span>
                      <em>{liveModeLabel[provider.mode] ?? provider.mode}</em>
                    </button>
                  );
                })}
              </div>
            </div>
            {liveMessage && (
              <div className="form-success">
                <CheckCircle2 size={15} />
                {liveMessage}
              </div>
            )}
            {liveError && (
              <div className="form-error">
                <CircleAlert size={15} />
                {liveError}
              </div>
            )}
            {liveRuns.length > 0 && (
              <div className="live-run-list" aria-label="实时来源查询状态">
                {liveRuns.map((run) => (
                  <span
                    key={run.id}
                    className={`live-run-status ${run.status}`}
                    title={run.error || run.reason || "实时查询成功"}
                  >
                    {run.name} · {liveRunStatusLabel[run.status] ?? run.status}
                    {run.status === "ok" ? ` (${run.count})` : ""}
                    {run.cached ? " · 缓存" : ""}
                  </span>
                ))}
              </div>
            )}
            {liveResults.length > 0 ? (
              <div className="live-result-grid">
                {liveResults.map((result) => (
                  <article
                    key={`${result.provider_id}-${result.external_id}-${result.url}`}
                    className="live-result-card"
                  >
                    <header>
                      <span>{result.source}</span>
                      <b>{result.severity || "INFO"}</b>
                    </header>
                    <code>{result.external_id || result.provider_id}</code>
                    <strong>{result.title}</strong>
                    <p>{result.summary || "来源未返回摘要。"}</p>
                    {result.tags.length > 0 && (
                      <div className="live-result-tags">
                        {result.tags.slice(0, 4).map((tag) => (
                          <span key={tag}>{tag}</span>
                        ))}
                      </div>
                    )}
                    <footer>
                      {result.cvss !== null && <span>CVSS {result.cvss.toFixed(1)}</span>}
                      {result.published && <span>{formatDate(result.published)}</span>}
                      {result.url && (
                        <a href={result.url} target="_blank" rel="noreferrer">
                          打开来源 <ExternalLink size={12} />
                        </a>
                      )}
                    </footer>
                  </article>
                ))}
              </div>
            ) : (
              <div className="knowledge-source-empty">
                <Search size={24} />
                <strong>还没有实时查询结果</strong>
                <p>
                  输入 CVE 编号可同时查询多个权威来源；关键词查询会优先使用支持全文检索的来源。
                  没有结果的来源会如实显示状态和限制。
                </p>
              </div>
            )}
            {passiveLiveProviders.length > 0 && (
              <div className="live-capability-section">
                <div>
                  <strong>其他来源状态</strong>
                  <small>这些来源没有可用的无密钥实时适配器，不会伪装成 API 查询结果。</small>
                </div>
                <div className="live-capability-grid">
                  {passiveLiveProviders.map((provider) => (
                    <article key={provider.id}>
                      <header>
                        <span>{liveModeLabel[provider.mode] ?? provider.mode}</span>
                        <i>{provider.category || "其他"}</i>
                      </header>
                      <strong>{provider.name}</strong>
                      <p>{provider.reason || provider.description}</p>
                      {provider.url && (
                        <a href={provider.url} target="_blank" rel="noreferrer">
                          打开官方来源 <ExternalLink size={11} />
                        </a>
                      )}
                    </article>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : kind === "sources" ? (
          <div className="connector-console">
            <div className="connector-toolbar">
              <div>
                <strong>情报 Connector</strong>
                <small>Connector 默认不自动运行；点击“立即采集”后才访问配置的数据源。</small>
              </div>
              <div>
                <button
                  className="btn btn-ghost btn-small"
                  type="button"
                  onClick={() => void runEvaluation()}
                  disabled={evaluationBusy}
                >
                  {evaluationBusy ? "评估中…" : "运行固定评估"}
                </button>
                <button
                  className="btn btn-gold btn-small"
                  type="button"
                  onClick={openConnectorModal}
                >
                  <Plus size={14} />
                  添加情报源
                </button>
              </div>
            </div>
            {connectorError && (
              <div className="form-error">
                <CircleAlert size={15} />
                {connectorError}
              </div>
            )}
            {connectors.length > 0 ? (
              <div className="connector-list">
                {connectors.map((connector) => (
                  <article key={connector.id}>
                    <div>
                      <span>
                        {connector.kind} · 信任级别 L{connector.trust_level}
                        {connector.auto_publish ? " · 自动质量门" : ""}
                      </span>
                      <strong>{connector.name}</strong>
                      <code>{connector.url}</code>
                      {connector.last_error && <p>{connector.last_error}</p>}
                    </div>
                    <div className="connector-state">
                      <em className={connector.last_status}>
                        {connector.last_status === "completed"
                          ? "最近成功"
                          : connector.last_status === "failed"
                            ? "最近失败"
                            : "尚未运行"}
                      </em>
                      <small>
                        {connector.last_run_at
                          ? formatDate(connector.last_run_at)
                          : "显式触发"}
                      </small>
                    </div>
                    <div className="connector-actions">
                      <button
                        className="btn btn-small btn-gold"
                        type="button"
                        disabled={Boolean(connectorBusy)}
                        onClick={() => void runConnector(connector)}
                      >
                        {connectorBusy === connector.id ? "采集中…" : "立即采集"}
                      </button>
                      <button
                        className="btn btn-small btn-ghost"
                        type="button"
                        disabled={Boolean(connectorBusy)}
                        onClick={() => void removeConnector(connector)}
                      >
                        删除
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="knowledge-source-empty">
                <Database size={24} />
                <strong>尚未配置外部情报源</strong>
                <p>可配置 CISA KEV、NVD 或 JSON 快照源；导入内容先进入 Draft。</p>
              </div>
            )}
            {registrySources.length > 0 && (
              <div className="source-registry-section">
                <div>
                  <strong>资料来源与官方链接</strong>
                  <small>
                    已登记 {registrySources.length} 个来源；P0 {registrySources.filter((source) => source.metadata.priority === "P0").length} 个。登记不代表已自动采集。
                  </small>
                </div>
                <div className="source-registry-grid">
                  {registrySources.map((source) => (
                    <article key={source.id}>
                      <header>
                        <span
                          className={`source-priority ${(source.metadata.priority ?? "P1").toLowerCase()}`}
                        >
                          {source.metadata.priority}
                        </span>
                        <i>{source.metadata.category ?? source.kind}</i>
                      </header>
                      <strong>{source.name}</strong>
                      {source.metadata.core_data && (
                        <p>{source.metadata.core_data}</p>
                      )}
                      <dl>
                        <dt>采集方式</dt>
                        <dd>{source.metadata.collection_method || "需人工确认"}</dd>
                        <dt>Agent 价值</dt>
                        <dd>{source.metadata.agent_value || "待评估"}</dd>
                      </dl>
                      <a href={source.url} target="_blank" rel="noreferrer">
                        打开官方来源
                      </a>
                    </article>
                  ))}
                </div>
              </div>
            )}
            <div className="evaluation-runs">
              <div>
                <strong>固定评估集与回归对比</strong>
                <small>使用内置版本匹配夹具验证 Precision、Recall 和误报率。</small>
              </div>
              {evaluations.length > 0 ? (
                <div className="evaluation-run-list">
                  {evaluations.slice(0, 5).map((run) => (
                    <article key={run.id}>
                      <header>
                        <strong>{run.fixture_version}</strong>
                        <span className={run.passed ? "passed" : "failed"}>
                          {run.passed ? "通过" : "未通过"}
                        </span>
                      </header>
                      <div>
                        <span>Precision <b>{run.precision}</b></span>
                        <span>Recall <b>{run.recall}</b></span>
                        <span>误报率 <b>{run.false_positive_rate}</b></span>
                      </div>
                      <small>
                        {formatDate(run.created_at)}
                        {run.delta
                          ? ` · ΔP ${run.delta.precision} / ΔR ${run.delta.recall}`
                          : " · 基线"}
                      </small>
                    </article>
                  ))}
                </div>
              ) : (
                <p>尚无评估记录，点击“运行固定评估”建立基线。</p>
              )}
            </div>
          </div>
        ) : (
          <>
        <form className="filter-row knowledge-hub-filter" onSubmit={applySearch}>
          <label className="search-field">
            <Search size={15} />
            <input
              value={queryDraft}
              onChange={(event) => setQueryDraft(event.target.value)}
              placeholder={t("搜索 CVE、CWE、产品、版本、规则或说明…", "Search CVE, CWE, product, version, rule, or description…")}
            />
          </label>
          <label className="filter-field">
            <FileLock2 size={14} />
            <select
              value={status}
              onChange={(event) => void applyStatus(event.target.value)}
            >
              <option value="all">{t("全部状态", "All Statuses")}</option>
              {Object.entries(statusLabel).map(([value, label]) => (
                <option key={value} value={value}>
                  {t(label.zh, label.en)}
                </option>
              ))}
            </select>
          </label>
          <button className="btn btn-ghost filter-submit" type="submit" disabled={loading}>
            {loading ? t("检索中…", "Searching…") : t("检索", "Search")}
          </button>
          {total > 0 && (
            <button
              className="btn btn-gold filter-submit"
              type="button"
              disabled={bulkBusy}
              onClick={() => void bulkApproveAndActivate()}
            >
              {bulkBusy
                ? t("批量处理中…", "Processing…")
                : t(`批量通过并启用 (${total})`, `Approve & Activate All (${total})`)}
            </button>
          )}
        </form>

        {message && (
          <div className="form-success">
            <CheckCircle2 size={15} />
            {message}
          </div>
        )}
        {error && (
          <div className="form-error">
            <CircleAlert size={15} />
            {error}
          </div>
        )}

        {items.length > 0 ? (
          <div className="knowledge-item-grid">
            {items.map((item) => (
              <button
                key={item.id}
                className="knowledge-item-card"
                onClick={() => void openItem(item.id)}
              >
                <div className="knowledge-item-head">
                  <i>{kindLabel[item.kind] ? t(kindLabel[item.kind].zh, kindLabel[item.kind].en) : item.kind}</i>
                  <span className={`knowledge-status ${item.status}`}>
                    {statusLabel[item.status] ? t(statusLabel[item.status].zh, statusLabel[item.status].en) : item.status}
                  </span>
                </div>
                <code>{item.external_id}</code>
                <strong>{item.title}</strong>
                <p>{item.summary}</p>
                <footer>
                  <span>{item.cwe || item.product || t("通用知识", "General")}</span>
                  <small>
                    v{item.version} · {item.source_name || t("手工录入", "Manual")}
                  </small>
                </footer>
              </button>
            ))}
          </div>
        ) : (
          <div className="empty-state">
            <BookOpen size={34} />
            <strong>
              {total === 0
                ? t("没有符合条件的知识条目", "No matching knowledge items")
                : t("暂无知识条目", "No knowledge items")}
            </strong>
            <p>{t("调整类型、状态或搜索条件，也可以导入新的结构化知识 JSON。", "Adjust filters or import structured knowledge JSON.")}</p>
          </div>
        )
        }
        {total > 0 && (
          <div className="pagination-bar">
            <span>
              {t(`已加载 ${items.length} / ${total} 条`, `Loaded ${items.length} / ${total}`)}
            </span>
            {hasMore && (
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => void loadMore()}
                disabled={loadingMore}
              >
                {loadingMore ? t("加载中…", "Loading…") : t("加载更多", "Load more")}
              </button>
            )}
          </div>
        )}
          </>
        )}
      </section>

      <section className="panel intel-source">
        <div>
          <Database size={20} />
          <div>
            <strong>知识治理原则</strong>
            <p>
              官方 CISA/NVD 结构化数据通过质量门自动启用并保留审核记录；其他外部知识和验证器仍须人工复核。来源、版本、内容哈希和合并证据全程可追溯。
            </p>
          </div>
        </div>
      </section>

      {selectedId && detail && (
        <Modal
          title={detail.title}
          eyebrow={`${kindLabel[detail.kind] ? t(kindLabel[detail.kind].zh, kindLabel[detail.kind].en) : detail.kind} · ${detail.external_id}`}
          onClose={() => {
            setSelectedId(null);
            setDetail(null);
          }}
          wide
        >
          <div className="knowledge-detail">
            <div className="knowledge-detail-tags">
              <span className={`knowledge-status ${detail.status}`}>
                {statusLabel[detail.status] ? t(statusLabel[detail.status].zh, statusLabel[detail.status].en) : detail.status}
              </span>
              <span>版本 {detail.version}</span>
              <span>置信度 {Math.round(detail.confidence * 100)}%</span>
              {detail.source_name && <span>来源 {detail.source_name}</span>}
            </div>
            <p>{detail.summary}</p>
            {(detailPayload.cvss?.base_score !== undefined ||
              detailPayload.known_exploited) && (
              <div className="knowledge-risk-strip">
                {detailPayload.cvss?.base_score !== undefined && (
                  <div>
                    <small>CVSS {detailPayload.cvss.version}</small>
                    <strong>{detailPayload.cvss.base_score}</strong>
                    <span>{detailPayload.cvss.base_severity || "未评级"}</span>
                  </div>
                )}
                {detailPayload.cvss?.vector && (
                  <code>{detailPayload.cvss.vector}</code>
                )}
                {detailPayload.known_exploited && (
                  <em>已在野利用 · KEV</em>
                )}
              </div>
            )}
            <div className="knowledge-detail-grid">
              <span>
                <b>CWE</b>
                {detail.cwe ||
                  (detailPayload.weaknesses?.length
                    ? detailPayload.weaknesses.join(" / ")
                    : "未关联")}
              </span>
              <span>
                <b>产品</b>
                {detail.product || "通用"}
              </span>
              <span>
                <b>影响版本</b>
                {detail.version_range || "未限定"}
              </span>
              <span>
                <b>最近更新</b>
                {formatDate(detail.updated_at)}
              </span>
            </div>
            {detailPayload.affected_products &&
              detailPayload.affected_products.length > 0 && (
                <section>
                  <h3>受影响产品与版本</h3>
                  <div className="affected-product-list">
                    {detailPayload.affected_products.map((product, index) => (
                      <article key={`${product.cpe || product.display_name}-${index}`}>
                        <div>
                          <strong>
                            {product.display_name || product.product || "未知产品"}
                          </strong>
                          <span>
                            {product.part === "o"
                              ? "操作系统"
                              : product.part === "h"
                                ? "硬件"
                                : "应用/组件"}
                          </span>
                        </div>
                        <code>{product.version_range || "版本未限定"}</code>
                        {product.cpe && <small>{product.cpe}</small>}
                      </article>
                    ))}
                  </div>
                </section>
              )}
            {(detailPayload.required_action ||
              detailPayload.date_added ||
              detailPayload.vuln_status ||
              detailPayload.published) && (
              <section>
                <h3>情报上下文</h3>
                <div className="knowledge-context-list">
                  {detailPayload.vuln_status && (
                    <span>
                      <b>漏洞状态</b>
                      {detailPayload.vuln_status}
                    </span>
                  )}
                  {detailPayload.published && (
                    <span>
                      <b>发布日期</b>
                      {formatDate(detailPayload.published)}
                    </span>
                  )}
                  {detailPayload.last_modified && (
                    <span>
                      <b>情报更新</b>
                      {formatDate(detailPayload.last_modified)}
                    </span>
                  )}
                  {detailPayload.date_added && (
                    <span>
                      <b>加入 KEV</b>
                      {detailPayload.date_added}
                    </span>
                  )}
                  {detailPayload.known_ransomware_use && (
                    <span>
                      <b>勒索利用</b>
                      {detailPayload.known_ransomware_use}
                    </span>
                  )}
                  {detailPayload.required_action && (
                    <span>
                      <b>处置要求</b>
                      {detailPayload.required_action}
                    </span>
                  )}
                </div>
              </section>
            )}
            {detailPayload.provenance &&
              detailPayload.provenance.length > 0 && (
                <section>
                  <h3>数据来源与合并记录</h3>
                  <div className="knowledge-reference-list">
                    {detailPayload.provenance.map((entry, index) => (
                      <a
                        key={`${entry.source_kind || "source"}-${entry.source_url || index}`}
                        href={entry.source_url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {entry.source_kind === "connector:nvd"
                          ? "NVD 官方数据"
                          : entry.source_kind === "connector:cisa_kev"
                            ? "CISA KEV 官方数据"
                            : entry.source_kind || "外部来源"}
                        {" · "}
                        {entry.source_url}
                      </a>
                    ))}
                  </div>
                </section>
              )}
            {detailPayload.references &&
              detailPayload.references.length > 0 && (
                <section>
                  <h3>参考链接</h3>
                  <div className="knowledge-reference-list">
                    {detailPayload.references.slice(0, 12).map((reference) => (
                      <a
                        key={reference.url}
                        href={reference.url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {reference.url}
                      </a>
                    ))}
                  </div>
                </section>
              )}
            <section>
              <h3>结构化内容</h3>
              <details className="knowledge-raw-json">
                <summary>查看原始结构化 JSON</summary>
                <pre>{JSON.stringify(detail.payload, null, 2)}</pre>
              </details>
            </section>
            {detail.relations && detail.relations.length > 0 && (
              <section>
                <h3>关联关系</h3>
                <div className="knowledge-review-list">
                  {detail.relations.map((relation, index) => (
                    <article key={String(relation.id ?? index)}>
                      <strong>{String(relation.relation)}</strong>
                      <span>
                        {String(relation.target_type)} · {String(relation.target_id)}
                      </span>
                      <small>
                        {formatDate(String(relation.created_at || detail.updated_at))}
                      </small>
                    </article>
                  ))}
                </div>
              </section>
            )}
            {detail.reviews && detail.reviews.length > 0 && (
              <section>
                <h3>审核记录</h3>
                <div className="knowledge-review-list">
                  {detail.reviews.map((review, index) => (
                    <article key={String(review.id ?? index)}>
                      <strong>{decisionLabel[String(review.decision)] ?? String(review.decision)}</strong>
                      <span>{String(review.reviewer || "本地操作员")}</span>
                      <small>{formatDate(String(review.created_at || detail.updated_at))}</small>
                      {review.comment ? <p>{String(review.comment)}</p> : null}
                    </article>
                  ))}
                </div>
              </section>
            )}
            <label className="field">
              <span>审核意见</span>
              <input
                value={reviewComment}
                onChange={(event) => setReviewComment(event.target.value)}
                placeholder="说明依据、修改要求或启用原因"
              />
            </label>
            <div className="modal-actions knowledge-review-actions">
              {(detail.status === "draft" || detail.status === "testing") && (
                <>
                  <button
                    className="btn btn-ghost"
                    type="button"
                    disabled={Boolean(reviewBusy)}
                    onClick={() => void review("reject")}
                  >
                    拒绝
                  </button>
                  <button
                    className="btn btn-ghost"
                    type="button"
                    disabled={Boolean(reviewBusy)}
                    onClick={() => void review("return")}
                  >
                    退回修改
                  </button>
                  <button
                    className="btn btn-gold"
                    type="button"
                    disabled={Boolean(reviewBusy)}
                    onClick={() => void review("approve")}
                  >
                    审核通过
                  </button>
                </>
              )}
              {detail.status === "approved" && (
                <>
                  <button
                    className="btn btn-ghost"
                    type="button"
                    disabled={Boolean(reviewBusy)}
                    onClick={() => void review("return")}
                  >
                    退回修改
                  </button>
                  <button
                    className="btn btn-gold"
                    type="button"
                    disabled={Boolean(reviewBusy)}
                    onClick={() => void review("activate")}
                  >
                    启用为正式知识
                  </button>
                </>
              )}
              {detail.status === "active" && (
                <button
                  className="btn btn-ghost"
                  type="button"
                  disabled={Boolean(reviewBusy)}
                  onClick={() => void review("deprecate")}
                >
                  停用
                </button>
              )}
              {detail.status === "deprecated" && (
                <div className="callout callout-gold">
                  <ShieldCheck size={17} />
                  <p>该条目已停用，不能直接重新启用；请创建新版本后重新审核。</p>
                </div>
              )}
            </div>
          </div>
        </Modal>
      )}

      {connectorOpen && (
        <Modal
          title="添加情报源 Connector"
          eyebrow="INTEL CONNECTOR"
          onClose={() => setConnectorOpen(false)}
          wide
        >
          <form className="form-stack" onSubmit={createConnector}>
            <label className="field">
              <span>名称</span>
              <input
                value={connectorName}
                onChange={(event) => setConnectorName(event.target.value)}
                placeholder="例如：CISA KEV"
                autoFocus
              />
            </label>
            <label className="field">
              <span>类型</span>
              <select
                value={connectorKind}
                onChange={(event) => {
                  const next = event.target.value as
                    | "cisa_kev"
                    | "nvd"
                    | "snapshot_json";
                  setConnectorKind(next);
                  if (!["cisa_kev", "nvd"].includes(next)) {
                    setConnectorAutoPublish(false);
                  }
                }}
              >
                <option value="cisa_kev">CISA KEV JSON</option>
                <option value="nvd">NVD CVE JSON</option>
                <option value="snapshot_json">固定 JSON 快照</option>
              </select>
            </label>
            <label className="field">
              <span>数据源 URL</span>
              <input
                value={connectorUrl}
                onChange={(event) => setConnectorUrl(event.target.value)}
                placeholder="https://..."
              />
              <small>URL 会经过 SSRF 安全校验；不跟随重定向，响应上限 10 MiB。</small>
            </label>
            <label className="field">
              <span>许可说明</span>
              <input
                value={connectorLicense}
                onChange={(event) => setConnectorLicense(event.target.value)}
                placeholder="例如：public government data"
              />
            </label>
            <label className="connector-auto-option">
              <input
                type="checkbox"
                checked={connectorAutoPublish}
                disabled={
                  !["cisa_kev", "nvd"].includes(connectorKind)
                }
                onChange={(event) =>
                  setConnectorAutoPublish(event.target.checked)
                }
              />
              <span>
                <strong>官方结构化源自动质量门</strong>
                <small>
                  仅 CISA KEV / NVD 可启用。通过 CVE 编号、标题、摘要、来源和内容哈希检查后自动成为 Active，避免数万条逐条审核。
                </small>
              </span>
            </label>
            <div className="callout callout-gold">
              <ShieldCheck size={18} />
              <p>
                登记后不会自动联网；只有点击“立即采集”才拉取数据。原始响应保存到受控目录，解析出的知识条目统一进入 Draft。
              </p>
            </div>
            {connectorError && (
              <div className="form-error">
                <CircleAlert size={15} />
                {connectorError}
              </div>
            )}
            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setConnectorOpen(false)}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  connectorBusy === "create" ||
                  !connectorName.trim() ||
                  !connectorUrl.trim()
                }
              >
                {connectorBusy === "create" ? "登记中…" : "登记情报源"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {importOpen && (
        <Modal
          title="导入知识条目"
          eyebrow="KNOWLEDGE IMPORT"
          onClose={() => setImportOpen(false)}
          wide
        >
          <form className="form-stack" onSubmit={importItems}>
            <label className="field">
              <span>来源名称</span>
              <input
                value={importSource}
                onChange={(event) => setImportSource(event.target.value)}
                placeholder="例如：内部安全研究或厂商公告"
              />
            </label>
            <label className="field">
              <span>来源 URL</span>
              <input
                value={importUrl}
                onChange={(event) => setImportUrl(event.target.value)}
                placeholder="https://..."
              />
            </label>
            <label className="field">
              <span>知识 JSON</span>
              <textarea
                rows={12}
                value={importText}
                onChange={(event) => setImportText(event.target.value)}
                placeholder={`[
  {
    "kind": "vulnerability",
    "external_id": "CVE-2026-0001",
    "title": "示例漏洞",
    "summary": "包含来源依据的结构化描述",
    "cwe": "CWE-89",
    "product": "example-app",
    "version_range": "< 2.0",
    "payload": {"检测要求": ["需要结合版本与可达性"]}
  }
]`}
              />
              <small>导入内容统一进入草案，不会自动启用；相同版本和内容重复导入会被跳过。</small>
            </label>
            {importError && (
              <div className="form-error">
                <CircleAlert size={15} />
                {importError}
              </div>
            )}
            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setImportOpen(false)}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={importBusy || !importSource.trim() || !importText.trim()}
              >
                {importBusy ? "正在导入…" : "导入为草案"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
