import { useEffect, useState } from "react";
import {
  BookOpen,
  CheckCircle2,
  CircleAlert,
  ExternalLink,
  FileLock2,
  Globe2,
  Plus,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { ApiError, endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type {
  KnowledgeConnector,
  KnowledgeEvaluationRun,
  KnowledgeFacets,
  KnowledgeItem,
  KnowledgeLiveProvider,
  KnowledgeLiveResult,
  KnowledgeLiveRun,
  KnowledgeOverview,
  KnowledgeSource,
} from "../types";

type KnowledgeKindTab =
  | "vulnerability"
  | "fingerprint"
  | "payload"
  | "playbook"
  | "rule"
  | "cwe"
  | "validator";

type KnowledgeTab = KnowledgeKindTab | "sources" | "live";

const kindTabs: Array<{ value: KnowledgeTab; zh: string; en: string }> = [
  { value: "vulnerability", zh: "漏洞情报", en: "Vulnerabilities" },
  { value: "fingerprint", zh: "指纹", en: "Fingerprints" },
  { value: "payload", zh: "Payload", en: "Payloads" },
  { value: "playbook", zh: "Playbook", en: "Playbooks" },
  { value: "rule", zh: "规则", en: "Rules" },
  { value: "cwe", zh: "CWE", en: "CWE" },
  { value: "validator", zh: "验证器", en: "Validators" },
  { value: "sources", zh: "情报源", en: "Sources" },
  { value: "live", zh: "实时查询", en: "Live Query" },
];

const boardCopy: Record<
  KnowledgeKindTab,
  { description: string; placeholder: string; uploadHint: string }
> = {
  vulnerability: {
    description: "CVE 漏洞公告与厂商通告：按严重度、来源和 CVE 编号检索。",
    placeholder: "搜索 CVE、产品、版本、摘要…",
    uploadHint: "JSON / CSV / MD / TXT / ZIP",
  },
  fingerprint: {
    description:
      "组件、框架、服务、WAF 与硬件指纹：按指纹类型、来源和数据集检索。",
    placeholder: "搜索名称或 id，如 nginx、shiro、致远OA…",
    uploadHint: "ZIP / YAML / JSON / TXT / MD / CSV",
  },
  payload: {
    description: "可复现载荷与判定方法：按漏洞主题归类，与 Playbook 配合使用。",
    placeholder: "搜索 SQL、XSS、SSTI、SSRF 载荷…",
    uploadHint: "MD / TXT / JSON / CSV / ZIP",
  },
  playbook: {
    description:
      "测试方法论：步骤、前置条件、风险与停止条件（不是 Payload 本身）。",
    placeholder: "搜索侦察、认证、越权、注入等 Playbook…",
    uploadHint: "MD / TXT / JSON / CSV / ZIP",
  },
  rule: {
    description: "检测规则与规则绑定。",
    placeholder: "搜索规则名称、编号或说明…",
    uploadHint: "YAML / JSON / MD / TXT / ZIP",
  },
  cwe: {
    description: "弱点分类与根因知识。",
    placeholder: "搜索 CWE 编号或弱点名称…",
    uploadHint: "JSON / CSV / MD / TXT",
  },
  validator: {
    description: "证据验证器与确认标准。",
    placeholder: "搜索验证器名称或编号…",
    uploadHint: "JSON / MD / TXT",
  },
};

const kindLabel: Record<string, { zh: string; en: string }> = {
  cwe: { zh: "CWE", en: "CWE" },
  vulnerability: { zh: "漏洞情报", en: "Advisory" },
  fingerprint: { zh: "指纹", en: "Fingerprint" },
  payload: { zh: "Payload", en: "Payload" },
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

function isKindTab(value: KnowledgeTab): value is KnowledgeKindTab {
  return value !== "sources" && value !== "live";
}

async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

export function KnowledgePage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<KnowledgeTab>("fingerprint");
  const [overview, setOverview] = useState<KnowledgeOverview>(emptyOverview);
  const [items, setItems] = useState<KnowledgeItem[]>([]);
  const [total, setTotal] = useState(0);
  const [status, setStatus] = useState("all");
  const [queryDraft, setQueryDraft] = useState("");
  const [query, setQuery] = useState("");
  const [fpKind, setFpKind] = useState("");
  const [fpSource, setFpSource] = useState("");
  const [facets, setFacets] = useState<KnowledgeFacets | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<KnowledgeItem | null>(null);
  const [reviewComment, setReviewComment] = useState("");
  const [reviewBusy, setReviewBusy] = useState("");
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadError, setUploadError] = useState("");
  const [uploadMessage, setUploadMessage] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [connectors, setConnectors] = useState<KnowledgeConnector[]>([]);
  const [knowledgeSources, setKnowledgeSources] = useState<KnowledgeSource[]>([]);
  const [evaluations, setEvaluations] = useState<KnowledgeEvaluationRun[]>([]);
  const [connectorOpen, setConnectorOpen] = useState(false);
  const [connectorName, setConnectorName] = useState("");
  const [connectorKind, setConnectorKind] =
    useState<
      | "cisa_kev"
      | "nvd"
      | "osv"
      | "github_advisory"
      | "json_feed"
      | "pocindex"
      | "snapshot_json"
    >("cisa_kev");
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

  async function loadFacets(nextTab: KnowledgeKindTab) {
    setFacets(await endpoints.knowledgeFacets(nextTab));
  }

  async function loadItems(
    nextTab: KnowledgeKindTab,
    nextQuery: string,
    nextStatus: string,
    nextFpKind: string,
    nextFpSource: string,
  ) {
    setLoading(true);
    setError("");
    try {
      const page = await endpoints.knowledgeItems({
        kind: nextTab,
        status: nextStatus === "all" ? undefined : nextStatus,
        query: nextQuery || undefined,
        fp_kind: nextFpKind || undefined,
        fp_source: nextFpSource || undefined,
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

  useEffect(() => {
    void Promise.all([
      refreshOverview(),
      loadItems("fingerprint", "", "all", "", ""),
      loadFacets("fingerprint"),
      loadSourcesPanel(),
    ]).catch((caught) => {
      setError(caught instanceof Error ? caught.message : "知识中枢加载失败");
    });
  }, []);

  async function selectTab(nextTab: KnowledgeTab) {
    if (nextTab === tab) return;
    setTab(nextTab);
    setMessage("");
    setError("");
    setUploadMessage("");
    setUploadError("");
    if (!isKindTab(nextTab)) {
      await loadSourcesPanel();
      return;
    }
    setQuery("");
    setQueryDraft("");
    setStatus("all");
    setFpKind("");
    setFpSource("");
    setFacets(null);
    await Promise.all([
      loadItems(nextTab, "", "all", "", ""),
      loadFacets(nextTab),
    ]);
  }

  async function applySearch(event: React.FormEvent) {
    event.preventDefault();
    if (!isKindTab(tab)) return;
    const nextQuery = queryDraft.trim();
    setQuery(nextQuery);
    await loadItems(tab, nextQuery, status, fpKind, fpSource);
  }

  async function applyStatus(nextStatus: string) {
    if (!isKindTab(tab)) return;
    setStatus(nextStatus);
    await loadItems(tab, query, nextStatus, fpKind, fpSource);
  }

  async function applyFpKind(nextValue: string) {
    if (tab !== "fingerprint") return;
    setFpKind(nextValue);
    await loadItems("fingerprint", query, status, nextValue, fpSource);
  }

  async function applyFpSource(nextValue: string) {
    if (tab !== "fingerprint") return;
    setFpSource(nextValue);
    await loadItems("fingerprint", query, status, fpKind, nextValue);
  }

  async function resetFilters() {
    if (!isKindTab(tab)) return;
    setQuery("");
    setQueryDraft("");
    setStatus("all");
    setFpKind("");
    setFpSource("");
    await loadItems(tab, "", "all", "", "");
  }

  async function loadMore() {
    if (!isKindTab(tab)) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await endpoints.knowledgeItems({
        kind: tab,
        status: status === "all" ? undefined : status,
        query: query || undefined,
        fp_kind: fpKind || undefined,
        fp_source: fpSource || undefined,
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
      if (isKindTab(tab)) {
        await Promise.all([
          loadItems(tab, query, status, fpKind, fpSource),
          loadFacets(tab),
          refreshOverview(),
        ]);
      }
      setMessage(`“${updated.title}”已${decisionLabel[decision]}。`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "知识审核失败");
    } finally {
      setReviewBusy("");
    }
  }

  async function uploadFiles(files: File[]) {
    if (!isKindTab(tab) || files.length === 0) return;
    const activeTab = tab;
    setUploadBusy(true);
    setUploadError("");
    setUploadMessage("");
    try {
      let inserted = 0;
      let skipped = 0;
      let conflicts = 0;
      let matchers = 0;
      for (const file of files) {
        const result = await endpoints.uploadKnowledge({
          kind: activeTab,
          filename: file.name,
          content_base64: await fileToBase64(file),
        });
        inserted += result.inserted;
        skipped += result.skipped;
        conflicts += result.conflicts;
        matchers += result.matchers;
      }
      setUploadMessage(
        `上传完成：新增 ${inserted} 条，跳过 ${skipped} 条${conflicts ? `，冲突 ${conflicts} 条` : ""}${matchers ? `，生成指纹匹配器 ${matchers} 个` : ""}。`,
      );
      await Promise.all([
        loadItems(activeTab, query, status, fpKind, fpSource),
        loadFacets(activeTab),
        refreshOverview(),
      ]);
    } catch (caught) {
      setUploadError(caught instanceof Error ? caught.message : "上传失败");
    } finally {
      setUploadBusy(false);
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
      setMessage(
        "情报源已登记并启用自动同步（默认每 6 小时）；也可点击“立即采集”手动触发。",
      );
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
    if (!isKindTab(tab)) return;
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
          kind: tab,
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
      await Promise.all([
        loadItems(tab, query, status, fpKind, fpSource),
        loadFacets(tab),
        refreshOverview(),
      ]);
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

  const activeKind = isKindTab(tab) ? tab : null;
  const copy = activeKind ? boardCopy[activeKind] : null;
  const typeGroup = facets?.groups.find((group) => group.key === "fp_kind");
  const sourceGroup = facets?.groups.find((group) => group.key === "fp_source");
  const datasetGroup = facets?.groups.find((group) => group.key === "fp_dataset");
  const otherFacetGroups = (facets?.groups ?? []).filter(
    (group) => !["fp_kind", "fp_source", "fp_dataset"].includes(group.key),
  );
  const hasMore = items.length < total;
  const queryableLiveProviders = liveProviders.filter((provider) => provider.queryable);
  const detailPayload = (detail?.payload ?? {}) as KnowledgeDetailPayload;
  const ingestedSources = knowledgeSources
    .filter((source) => (source.item_count ?? 0) > 0)
    .sort((left, right) => (right.item_count ?? 0) - (left.item_count ?? 0));
  const pendingReview =
    (facets?.by_status.draft ?? 0) +
    (facets?.by_status.testing ?? 0) +
    (facets?.by_status.approved ?? 0);

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow="KNOWLEDGE HUB"
        title={t("知识中枢", "Knowledge Hub")}
        description={t(
          "漏洞情报、指纹、Payload、Playbook、规则与验证器分区维护：每个板块独立检索与上传，情报源集中管理。",
          "Vulnerabilities, fingerprints, payloads, playbooks, rules and validators each with their own search and upload.",
        )}
      />

      <nav
        className="knowledge-tabs"
        role="tablist"
        aria-label={t("知识板块", "Knowledge sections")}
      >
        {kindTabs.map((entry) => (
          <button
            key={entry.value}
            role="tab"
            aria-selected={tab === entry.value}
            className={tab === entry.value ? "active" : ""}
            onClick={() => void selectTab(entry.value)}
          >
            {t(entry.zh, entry.en)}
            <em>
              {entry.value === "sources"
                ? connectors.length
                : entry.value === "live"
                  ? queryableLiveProviders.length
                  : (overview.by_kind[entry.value] ?? 0)}
            </em>
          </button>
        ))}
      </nav>

      {activeKind && copy ? (
        <section className="panel knowledge-board">
          <header className="knowledge-board-head">
            <div>
              <h2>{t(kindLabel[activeKind]?.zh ?? activeKind, kindLabel[activeKind]?.en ?? activeKind)}</h2>
              <p>{copy.description}</p>
            </div>
            <div className="knowledge-board-count">
              <strong>{facets?.total ?? total}</strong>
              <span>
                {t("条", "items")} · {t("已启用", "active")} {facets?.by_status.active ?? "—"}
              </span>
            </div>
          </header>

          <form className="knowledge-toolbar" onSubmit={applySearch}>
            <label className="search-field">
              <Search size={15} />
              <input
                value={queryDraft}
                onChange={(event) => setQueryDraft(event.target.value)}
                placeholder={copy.placeholder}
              />
            </label>
            {activeKind === "fingerprint" && (
              <>
                <label className="filter-field">
                  <select
                    value={fpKind}
                    onChange={(event) => void applyFpKind(event.target.value)}
                    aria-label={t("指纹类型", "Fingerprint type")}
                  >
                    <option value="">{t("全部类型", "All types")}</option>
                    {(typeGroup?.values ?? []).map((entry) => (
                      <option key={entry.value} value={entry.value}>
                        {entry.value} ({entry.count})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="filter-field">
                  <select
                    value={fpSource}
                    onChange={(event) => void applyFpSource(event.target.value)}
                    aria-label={t("指纹来源", "Fingerprint source")}
                  >
                    <option value="">{t("全部来源", "All sources")}</option>
                    {(sourceGroup?.values ?? []).map((entry) => (
                      <option key={entry.value} value={entry.value}>
                        {entry.value} ({entry.count})
                      </option>
                    ))}
                  </select>
                </label>
              </>
            )}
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
            <button className="btn btn-gold btn-small" type="submit" disabled={loading}>
              {loading ? t("检索中…", "Searching…") : t("检索", "Search")}
            </button>
            <button className="btn btn-ghost btn-small" type="button" onClick={() => void resetFilters()}>
              {t("重置", "Reset")}
            </button>
          </form>

          <label
            className={`knowledge-upload-zone ${dragActive ? "dragging" : ""} ${uploadBusy ? "busy" : ""}`}
            onDragOver={(event) => {
              event.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(event) => {
              event.preventDefault();
              setDragActive(false);
              void uploadFiles(Array.from(event.dataTransfer.files));
            }}
          >
            <input
              type="file"
              multiple
              accept=".zip,.md,.txt,.json,.jsonl,.ndjson,.csv,.yaml,.yml"
              onChange={(event) => {
                const files = Array.from(event.target.files ?? []);
                event.target.value = "";
                void uploadFiles(files);
              }}
            />
            <Upload size={16} />
            <span>
              {uploadBusy
                ? t("正在解析上传文件…", "Uploading…")
                : t(`上传${kindLabel[activeKind]?.zh ?? activeKind}：拖拽或点击选择文件`, `Upload ${kindLabel[activeKind]?.en ?? activeKind}: drop or click to choose files`)}
            </span>
            <em>{copy.uploadHint}</em>
          </label>

          {uploadMessage && (
            <div className="form-success">
              <CheckCircle2 size={15} />
              {uploadMessage}
            </div>
          )}
          {uploadError && (
            <div className="form-error">
              <CircleAlert size={15} />
              {uploadError}
            </div>
          )}

          {facets && facets.groups.length > 0 && (
            <div className="knowledge-facets">
              {activeKind === "fingerprint" ? (
                <>
                  <div className="knowledge-facet-row">
                    <span className="knowledge-facet-label">{t("指纹类型", "Type")}</span>
                    <div className="knowledge-facet-chips">
                      {(typeGroup?.values ?? []).map((entry) => (
                        <button
                          key={entry.value}
                          type="button"
                          className={`knowledge-chip ${fpKind === entry.value ? "active" : ""}`}
                          onClick={() => void applyFpKind(fpKind === entry.value ? "" : entry.value)}
                        >
                          {entry.value}
                          <b>{entry.count}</b>
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="knowledge-facet-row">
                    <span className="knowledge-facet-label">{t("来源", "Source")}</span>
                    <div className="knowledge-facet-chips">
                      {(sourceGroup?.values ?? []).map((entry) => (
                        <button
                          key={entry.value}
                          type="button"
                          className={`knowledge-chip ${fpSource === entry.value ? "active" : ""}`}
                          onClick={() => void applyFpSource(fpSource === entry.value ? "" : entry.value)}
                        >
                          {entry.value}
                          <b>{entry.count}</b>
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="knowledge-facet-row">
                    <span className="knowledge-facet-label">{t("数据集", "Dataset")}</span>
                    <div className="knowledge-facet-text">
                      {(datasetGroup?.values ?? []).map((entry) => (
                        <span key={entry.value}>
                          {entry.value} <b>{entry.count}</b>
                        </span>
                      ))}
                    </div>
                  </div>
                </>
              ) : (
                otherFacetGroups.map((group) => (
                  <div className="knowledge-facet-row" key={group.key}>
                    <span className="knowledge-facet-label">{group.label}</span>
                    <div className="knowledge-facet-text">
                      {group.values.slice(0, 24).map((entry) => (
                        <span key={entry.value}>
                          {entry.value} <b>{entry.count}</b>
                        </span>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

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

          {pendingReview > 0 && !fpKind && !fpSource && (
            <div className="knowledge-review-strip">
              <span>
                {t(`有 ${pendingReview} 条待审核/待启用条目`, `${pendingReview} items pending review`)}
              </span>
              <button
                className="btn btn-ghost btn-small"
                type="button"
                disabled={bulkBusy}
                onClick={() => void bulkApproveAndActivate()}
              >
                {bulkBusy
                  ? t("批量处理中…", "Processing…")
                  : t(`批量通过并启用 (${total})`, `Approve & Activate (${total})`)}
              </button>
            </div>
          )}

          <div className="knowledge-rows" role="list">
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                role="listitem"
                className="knowledge-row"
                onClick={() => void openItem(item.id)}
              >
                <span className="knowledge-row-main">
                  <strong>{item.title}</strong>
                  <small>{item.external_id}</small>
                </span>
                <span className="knowledge-row-summary">{item.summary || "—"}</span>
                <span className="knowledge-row-tags">
                  {item.cwe && <i>{item.cwe}</i>}
                  {item.severity && <i>{item.severity}</i>}
                  {item.source_name && <i>{item.source_name}</i>}
                </span>
                <span className={`knowledge-status ${item.status}`}>
                  {statusLabel[item.status]
                    ? t(statusLabel[item.status].zh, statusLabel[item.status].en)
                    : item.status}
                </span>
                <small className="knowledge-row-time">{formatDate(item.updated_at)}</small>
              </button>
            ))}
          </div>

          {items.length === 0 && !loading && (
            <div className="empty-state">
              <BookOpen size={30} />
              <strong>
                {total === 0
                  ? t("没有符合条件的知识条目", "No matching knowledge items")
                  : t("暂无知识条目", "No knowledge items")}
              </strong>
              <p>
                {t(
                  "调整搜索或筛选条件，也可以直接把文件拖到上方上传框导入本板块。",
                  "Adjust filters, or drop files onto the upload area above.",
                )}
              </p>
            </div>
          )}

          {total > 0 && (
            <div className="pagination-bar">
              <span>
                {t(`已加载 ${items.length} / ${total} 条`, `Loaded ${items.length} / ${total}`)}
              </span>
              {hasMore && (
                <button
                  className="btn btn-ghost btn-small"
                  type="button"
                  onClick={() => void loadMore()}
                  disabled={loadingMore}
                >
                  {loadingMore ? t("加载中…", "Loading…") : t("加载更多", "Load more")}
                </button>
              )}
            </div>
          )}
        </section>
      ) : tab === "sources" ? (
        <section className="panel knowledge-board">
          <header className="knowledge-board-head">
            <div>
              <h2>{t("情报源", "Sources")}</h2>
              <p>
                {t(
                  "自动同步源由后台定时拉取官方漏洞情报（默认每 6 小时）；实时查询源按需检索、不落库；知识来源是已入库语料的出处。",
                  "Auto-sync connectors pull official advisories on a schedule; live providers query on demand; ingested sources list what actually feeds the knowledge base.",
                )}
              </p>
            </div>
            <div className="knowledge-board-actions">
              <button
                className="btn btn-ghost btn-small"
                type="button"
                onClick={() => void runEvaluation()}
                disabled={evaluationBusy}
              >
                {evaluationBusy ? t("评估中…", "Evaluating…") : t("运行固定评估", "Run evaluation")}
              </button>
              <button
                className="btn btn-gold btn-small"
                type="button"
                onClick={openConnectorModal}
              >
                <Plus size={14} />
                {t("添加情报源", "Add connector")}
              </button>
            </div>
          </header>

          {connectorError && (
            <div className="form-error">
              <CircleAlert size={15} />
              {connectorError}
            </div>
          )}
          {message && (
            <div className="form-success">
              <CheckCircle2 size={15} />
              {message}
            </div>
          )}

          <section className="knowledge-source-section">
            <header>
              <strong>{t("自动同步", "Auto sync")}</strong>
              <small>
                {connectors.filter((connector) => connector.enabled).length} {t("个已启用 · 后台每 6 小时检查", "enabled · checked every 6 hours")}
              </small>
            </header>
            {connectors.length > 0 ? (
              <div className="connector-list">
                {connectors.map((connector) => (
                  <article key={connector.id}>
                    <div>
                      <span>
                        {connector.kind} · {t("信任级别", "trust")} L{connector.trust_level}
                        {connector.enabled ? t(" · 自动同步开启", " · auto sync") : t(" · 仅手动", " · manual")}
                        {connector.auto_publish ? t(" · 自动质量门", " · auto gate") : ""}
                      </span>
                      <strong>{connector.name}</strong>
                      <code>{connector.url}</code>
                      {connector.last_error && <p>{connector.last_error}</p>}
                    </div>
                    <div className="connector-state">
                      <em className={connector.last_status}>
                        {connector.last_status === "completed"
                          ? t("最近成功", "Last run OK")
                          : connector.last_status === "failed"
                            ? t("最近失败", "Last run failed")
                            : t("尚未运行", "Never run")}
                      </em>
                      <small>
                        {connector.last_run_at
                          ? formatDate(connector.last_run_at)
                          : t("尚未自动运行", "Not run yet")}
                      </small>
                    </div>
                    <div className="connector-actions">
                      <button
                        className="btn btn-small btn-gold"
                        type="button"
                        disabled={Boolean(connectorBusy)}
                        onClick={() => void runConnector(connector)}
                      >
                        {connectorBusy === connector.id ? t("采集中…", "Running…") : t("立即采集", "Run now")}
                      </button>
                      <button
                        className="btn btn-small btn-ghost"
                        type="button"
                        disabled={Boolean(connectorBusy)}
                        onClick={() => void removeConnector(connector)}
                      >
                        {t("删除", "Delete")}
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="knowledge-source-empty">
                <strong>{t("尚未配置自动同步源", "No connectors configured")}</strong>
                <p>{t("可添加 CISA KEV、NVD、OSV、GitHub Advisory 或 JSON 快照源。", "Add CISA KEV, NVD, OSV, GitHub Advisory or a JSON snapshot.")}</p>
              </div>
            )}
          </section>

          <section className="knowledge-source-section">
            <header>
              <strong>{t("实时查询", "Live query")}</strong>
              <small>
                {queryableLiveProviders.length} {t("个可查询源 · 按需查询，不写入本地知识库", "providers · on-demand, not persisted")}
              </small>
            </header>
            <div className="knowledge-facet-chips">
              {queryableLiveProviders.map((provider) => (
                <span
                  key={provider.id}
                  className={`live-provider-chip ${provider.ready ? "active" : ""}`}
                  title={provider.reason || provider.description}
                >
                  <span>{provider.name}</span>
                  <em>
                    {provider.ready
                      ? liveModeLabel[provider.mode] ?? provider.mode
                      : provider.reason || t("未就绪", "not ready")}
                  </em>
                </span>
              ))}
            </div>
            <button
              className="btn btn-ghost btn-small"
              type="button"
              onClick={() => void selectTab("live")}
            >
              {t("打开实时查询", "Open live query")}
            </button>
          </section>

          <section className="knowledge-source-section">
            <header>
              <strong>{t("已入库知识来源", "Ingested sources")}</strong>
              <small>
                {ingestedSources.length} {t("个来源", "sources")} · {overview.items} {t("条知识", "items")}
              </small>
            </header>
            <div className="knowledge-source-table">
              {ingestedSources.map((source) => (
                <div key={source.id} className="knowledge-source-row">
                  <strong>{source.name}</strong>
                  <span>{source.kind}</span>
                  <b>{source.item_count}</b>
                </div>
              ))}
            </div>
          </section>

          <section className="knowledge-source-section">
            <header>
              <strong>{t("固定评估集与回归对比", "Evaluation runs")}</strong>
              <small>{t("使用内置版本匹配夹具验证 Precision、Recall 和误报率。", "Precision, recall and false-positive rate on the built-in fixture.")}</small>
            </header>
            {evaluations.length > 0 ? (
              <div className="evaluation-run-list">
                {evaluations.slice(0, 5).map((run) => (
                  <article key={run.id}>
                    <header>
                      <strong>{run.fixture_version}</strong>
                      <span className={run.passed ? "passed" : "failed"}>
                        {run.passed ? t("通过", "passed") : t("未通过", "failed")}
                      </span>
                    </header>
                    <div>
                      <span>Precision <b>{run.precision}</b></span>
                      <span>Recall <b>{run.recall}</b></span>
                      <span>{t("误报率", "FPR")} <b>{run.false_positive_rate}</b></span>
                    </div>
                    <small>
                      {formatDate(run.created_at)}
                      {run.delta
                        ? ` · ΔP ${run.delta.precision} / ΔR ${run.delta.recall}`
                        : ` · ${t("基线", "baseline")}`}
                    </small>
                  </article>
                ))}
              </div>
            ) : (
              <p className="knowledge-source-empty">
                {t("尚无评估记录，点击“运行固定评估”建立基线。", "No evaluation runs yet.")}
              </p>
            )}
          </section>
        </section>
      ) : (
        <section className="panel knowledge-board">
          <div className="live-query-console">
            <div className="connector-toolbar">
              <div>
                <strong>{t("按需实时查询", "Live query")}</strong>
                <small>
                  {t(
                    "直接查询公开 API 与已连接的 Zhishiku MCP；结果不自动写入本地知识库，也不把命中等同于确认漏洞。",
                    "Query public APIs and connected Zhishiku MCP on demand; results are not persisted and are not confirmed findings.",
                  )}
                </small>
              </div>
              <span className="live-registry-count">
                <Globe2 size={14} />
                {queryableLiveProviders.length} {t("个可查询源", "providers")} · {liveProviders.length} {t("个来源已登记", "registered")}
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
          </div>
        </section>
      )}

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
                    | "osv"
                    | "github_advisory"
                    | "json_feed"
                    | "pocindex"
                    | "snapshot_json";
                  setConnectorKind(next);
                  if (
                    ![
                      "cisa_kev",
                      "nvd",
                      "osv",
                      "github_advisory",
                    ].includes(next)
                  ) {
                    setConnectorAutoPublish(false);
                  }
                }}
              >
                <option value="cisa_kev">CISA KEV JSON</option>
                <option value="nvd">NVD CVE JSON</option>
                <option value="osv">OSV Vulnerability JSON</option>
                <option value="github_advisory">
                  GitHub Security Advisory JSON
                </option>
                <option value="json_feed">
                  JSON Feed 订阅源（RSS/Atom 类情报）
                </option>
                <option value="pocindex">
                  PoC Index（CVE 公开 PoC 链接）
                </option>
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
                  ![
                    "cisa_kev",
                    "nvd",
                    "osv",
                    "github_advisory",
                  ].includes(connectorKind)
                }
                onChange={(event) =>
                  setConnectorAutoPublish(event.target.checked)
                }
              />
              <span>
                <strong>官方结构化源自动质量门</strong>
                <small>
                  仅 CISA KEV / NVD / OSV / GitHub Advisory 可启用。通过 CVE 编号、标题、摘要、来源和内容哈希检查后自动成为 Active，避免数万条逐条审核。
                </small>
              </span>
            </label>
            <div className="callout callout-gold">
              <ShieldCheck size={18} />
              <p>
                登记后由后台按间隔自动同步（默认每 6 小时），也可随时点击“立即采集”手动触发。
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
    </div>
  );
}
