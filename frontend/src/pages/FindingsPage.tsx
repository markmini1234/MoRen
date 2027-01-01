import { useEffect, useRef, useState } from "react";
import { ChevronRight, Download, FileSearch, Filter, Search } from "lucide-react";
import { endpoints } from "../api";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate, getFindingStatusLabel, getSeverityMeta } from "../labels";
import { InventoryContent } from "./MorePages";
import { BoardPage } from "./BoardPage";
import type { Finding, FindingStatus, Overview, Severity, Task, TaskDetail } from "../types";

interface FindingsPageProps {
  organizationId: string;
  findings: Finding[];
  overview: Overview;
  activeTask: TaskDetail | null;
  tasks: Task[];
  onSelectTaskForBoard: (taskId: string) => void;
  onOpenTask: () => void;
  onOpenFinding: (finding: Finding) => void;
  onSelectTask?: (taskId: string) => void;
}

const severities: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const statuses: FindingStatus[] = ["CONFIRMED", "NEEDS_REVIEW", "FALSE_POSITIVE", "FIXED"];

export function FindingsPage({
  organizationId,
  findings,
  overview,
  activeTask,
  tasks,
  onSelectTaskForBoard,
  onOpenTask,
  onOpenFinding,
  onSelectTask,
}: FindingsPageProps) {
  const { lang, setLang, t } = useI18n();
  const severityMeta = getSeverityMeta(lang);
  const findingStatusLabel = getFindingStatusLabel(lang);
  const [pagedFindings, setPagedFindings] = useState(findings);
  const [total, setTotal] = useState(overview.findings_total);
  const [severity, setSeverity] = useState<string>("ALL");
  const [status, setStatus] = useState<string>("ALL");
  const [queryDraft, setQueryDraft] = useState("");
  const [applied, setApplied] = useState({ severity: "ALL", status: "ALL", query: "" });
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [section, setSection] = useState<"findings" | "assets" | "board">(
    () => (window.location.hash === "#/board" ? "board" : "findings"),
  );
  const [assetFindings, setAssetFindings] = useState<Finding[]>([]);
  const orgRef = useRef(organizationId);

  const hasMore = pagedFindings.length < total;
  const distributionTotal = Math.max(overview.findings_total, 1);

  function toggleLang(next: "zh" | "en") {
    setLang(next);
  }

  function displayTitle(finding: Finding): string {
    return lang === "en"
      ? finding.title_en || finding.title
      : finding.title_zh || finding.title;
  }

  function displaySubtitle(finding: Finding): string {
    const typeLabel = lang === "en" ? finding.type_en : finding.type_zh;
    const parts: string[] = [];
    if (finding.cwe) parts.push(finding.cwe);
    if (typeLabel && typeLabel !== finding.cwe) parts.push(typeLabel);
    if (finding.source) parts.push(finding.source);
    return parts.join(" · ") || finding.category || finding.source;
  }

  useEffect(() => {
    const orgChanged = orgRef.current !== organizationId;
    orgRef.current = organizationId;
    let cancelled = false;
    if (orgChanged) {
      setSeverity("ALL");
      setStatus("ALL");
      setQueryDraft("");
      setApplied({ severity: "ALL", status: "ALL", query: "" });
    }
    setPagedFindings(organizationId ? findings : []);
    setTotal(organizationId ? overview.findings_total : 0);
    setError("");
    if (!organizationId) return;
    setLoading(true);
    const filters = orgChanged
      ? { severity: "ALL", status: "ALL", query: "" }
      : applied;
    void endpoints
      .findingsPage({
        organization_id: organizationId,
        limit: 50,
        offset: 0,
        severity: filters.severity === "ALL" ? undefined : filters.severity,
        status: filters.status === "ALL" ? undefined : filters.status,
        query: filters.query || undefined,
      })
      .then((page) => {
        if (cancelled) return;
        setPagedFindings(page.items);
        setTotal(page.total);
      })
      .catch((caught) => {
        if (cancelled) return;
        setError(caught instanceof Error ? caught.message : "发现列表加载失败");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [organizationId, overview.findings_total]);

  useEffect(() => {
    if (!organizationId || section !== "assets") return;
    let cancelled = false;
    void endpoints
      .findingsPage({
        organization_id: organizationId,
        limit: 500,
        offset: 0,
      })
      .then((page) => {
        if (!cancelled) setAssetFindings(page.items);
      })
      .catch(() => {
        if (!cancelled) setAssetFindings([]);
      });
    return () => {
      cancelled = true;
    };
  }, [organizationId, overview.findings_total, section]);

  useEffect(() => {
    function syncSectionFromHash() {
      const hash = window.location.hash.replace(/^#\/?/, "");
      if (hash === "board") {
        setSection("board");
      } else if (hash === "findings") {
        setSection((current) => (current === "board" ? "findings" : current));
      }
    }
    window.addEventListener("hashchange", syncSectionFromHash);
    return () => window.removeEventListener("hashchange", syncSectionFromHash);
  }, []);

  async function filterFindings(event: React.FormEvent) {
    event.preventDefault();
    if (!organizationId) {
      setPagedFindings([]);
      setTotal(0);
      return;
    }
    setLoading(true);
    setError("");
    const next = { severity, status, query: queryDraft.trim() };
    try {
      const page = await endpoints.findingsPage({
        organization_id: organizationId,
        limit: 50,
        offset: 0,
        severity: next.severity === "ALL" ? undefined : next.severity,
        status: next.status === "ALL" ? undefined : next.status,
        query: next.query || undefined,
      });
      setPagedFindings(page.items);
      setTotal(page.total);
      setApplied(next);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "发现列表加载失败");
    } finally {
      setLoading(false);
    }
  }

  async function loadMore() {
    if (!organizationId) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await endpoints.findingsPage({
        organization_id: organizationId,
        limit: 50,
        offset: pagedFindings.length,
        severity: applied.severity === "ALL" ? undefined : applied.severity,
        status: applied.status === "ALL" ? undefined : applied.status,
        query: applied.query || undefined,
      });
      setPagedFindings((current) => [
        ...current,
        ...page.items.filter((item) => !current.some((existing) => existing.id === item.id)),
      ]);
      setTotal(page.total);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "更多发现加载失败");
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("成果台账", "FINDINGS LEDGER")}
        title={t("成果与资产", "Findings & Assets")}
        description={t(
          "统一管理去重后的漏洞清单与资产指纹；每次任务的原始证据仍然完整保留。",
          "Manage deduplicated findings and asset fingerprints across tasks while preserving full raw evidence.",
        )}
        actions={
          <div className="findings-header-actions">
            <div className="lang-switch" role="group" aria-label={t("系统与命名语言", "Language")}>
              <button
                type="button"
                className={lang === "zh" ? "active" : ""}
                onClick={() => toggleLang("zh")}
              >
                中文规范
              </button>
              <button
                type="button"
                className={lang === "en" ? "active" : ""}
                onClick={() => toggleLang("en")}
              >
                EN
              </button>
            </div>
            {organizationId ? (
              <a
                className="btn btn-gold"
                href={`/api/organizations/${organizationId}/findings-report${
                  (() => {
                    const params = new URLSearchParams();
                    if (applied.severity !== "ALL") params.set("severity", applied.severity);
                    if (applied.status !== "ALL") params.set("status", applied.status);
                    if (applied.query) params.set("query", applied.query);
                    const qs = params.toString();
                    return qs ? `?${qs}` : "";
                  })()
                }`}
              >
                <Download size={15} />
                {t("导出 Markdown 报告", "Export Markdown")}
              </a>
            ) : null}
          </div>
        }
      />

      <div className="page-tabs" role="tablist" aria-label={t("成果视图", "Findings view")}>
        <button
          role="tab"
          aria-selected={section === "findings"}
          className={section === "findings" ? "active" : ""}
          onClick={() => {
            setSection("findings");
            window.history.replaceState(null, "", "#/findings");
          }}
        >
          {t("漏洞清单", "Findings")}
          <em>{overview.findings_total}</em>
        </button>
        <button
          role="tab"
          aria-selected={section === "assets"}
          className={section === "assets" ? "active" : ""}
          onClick={() => {
            setSection("assets");
            window.history.replaceState(null, "", "#/findings");
          }}
        >
          {t("资产指纹", "Asset Fingerprints")}
          <em>{overview.assets_total}</em>
        </button>
        <button
          role="tab"
          aria-selected={section === "board"}
          className={section === "board" ? "active" : ""}
          onClick={() => {
            setSection("board");
            window.history.replaceState(null, "", "#/board");
          }}
        >
          {t("协作画板", "Collaboration Board")}
        </button>
      </div>

      {section === "findings" ? (
        <>
      <section className="metric-grid">
        <article className="metric-card primary">
          <span>{t("结构化发现", "Total Findings")}</span>
          <strong>{overview.findings_total}</strong>
          <small>{t("跨任务按漏洞指纹去重", "Deduplicated by fingerprint")}</small>
        </article>
        <article className="metric-card">
          <span>{t("已有证据确认", "Confirmed")}</span>
          <strong>{overview.status_counts.CONFIRMED}</strong>
          <small>{t("具备直接响应证据", "Verified with direct evidence")}</small>
        </article>
        <article className="metric-card">
          <span>{t("待人工复核", "Needs Review")}</span>
          <strong>{overview.status_counts.NEEDS_REVIEW}</strong>
          <small>{t("配置风险与上下文候选", "Candidates awaiting review")}</small>
        </article>
        <article className="metric-card danger">
          <span>{t("高危 / 严重", "High / Critical")}</span>
          <strong>{overview.severity_counts.CRITICAL + overview.severity_counts.HIGH}</strong>
          <small>{t("建议优先响应", "Prioritize remediation")}</small>
        </article>
      </section>

      <section className="panel ledger-panel">
        <div className="severity-overview">
          <div className="severity-title">
            <span>{t("风险分布", "Severity Distribution")}</span>
            <b>{t(`${overview.findings_total} 条`, `${overview.findings_total} total`)}</b>
          </div>
          <div className="severity-ribbon">
            {severities.map((item) =>
              overview.severity_counts[item] > 0 ? (
                <i
                  key={item}
                  className={item.toLowerCase()}
                  style={{ width: `${(overview.severity_counts[item] / distributionTotal) * 100}%` }}
                />
              ) : null,
            )}
          </div>
          <div className="severity-legend">
            {severities.map((item) => (
              <span key={item}>
                <i className={item.toLowerCase()} />
                {severityMeta[item].label} {overview.severity_counts[item]}
              </span>
            ))}
          </div>
        </div>

        <form className="filter-row" onSubmit={(event) => void filterFindings(event)}>
          <label className="search-field">
            <Search size={15} />
            <input
              value={queryDraft}
              onChange={(event) => setQueryDraft(event.target.value)}
              placeholder={t("搜索标题、端点或 CWE…", "Search title, endpoint, or CWE…")}
            />
          </label>
          <label className="filter-field">
            <Filter size={14} />
            <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
              <option value="ALL">{t("全部等级", "All Severities")}</option>
              {severities.map((item) => (
                <option key={item} value={item}>
                  {severityMeta[item].label}
                </option>
              ))}
            </select>
          </label>
          <label className="filter-field">
            <select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="ALL">{t("全部状态", "All Statuses")}</option>
              {statuses.map((item) => (
                <option key={item} value={item}>
                  {findingStatusLabel[item]}
                </option>
              ))}
            </select>
          </label>
          <button className="btn btn-ghost filter-submit" type="submit" disabled={loading}>
            {loading ? t("筛选中…", "Filtering…") : t("筛选", "Filter")}
          </button>
        </form>

        {error && <div className="form-error">{error}</div>}

        {pagedFindings.length > 0 ? (
          <div className="finding-table">
            <div className="finding-row finding-row-head">
              <span>{t("风险", "Severity")}</span>
              <span>{t("发现", "Finding")}</span>
              <span>{t("位置", "Location")}</span>
              <span>{t("来源任务与时间", "Source Task & Time")}</span>
              <span>{t("状态", "Status")}</span>
              <span />
            </div>
            {pagedFindings.map((finding) => (
              <div
                className="finding-row"
                key={finding.id}
                role="button"
                tabIndex={0}
                onClick={() => onOpenFinding(finding)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onOpenFinding(finding);
                  }
                }}
              >
                <span>
                  <i className={`severity-badge ${String(finding.severity || "medium").trim().toLowerCase()}`}>
                    {severityMeta[String(finding.severity || "").trim().toUpperCase() as keyof typeof severityMeta]?.label ?? finding.severity}
                  </i>
                </span>
                <span className="finding-main">
                  <strong title={finding.title}>{displayTitle(finding)}</strong>
                  <small>{displaySubtitle(finding)}</small>
                </span>
                <span className="endpoint-cell">
                  <code>{finding.endpoint}</code>
                  <small>{finding.asset.replace(/^https?:\/\//, "")}</small>
                </span>
                <span className="finding-task-cell">
                  <span className="finding-task-top">
                    {onSelectTask && finding.task_id ? (
                      <button
                        type="button"
                        className="finding-task-link"
                        title={t(`跳转至任务 ${finding.task_id}`, `Open task ${finding.task_id}`)}
                        onClick={(event) => {
                          event.stopPropagation();
                          onSelectTask(finding.task_id);
                        }}
                      >
                        {finding.task_name || t(`任务 #${finding.task_id.slice(-6)}`, `Task #${finding.task_id.slice(-6)}`)}
                      </button>
                    ) : (
                      <span className="finding-task-name">
                        {finding.task_name || t(`任务 #${finding.task_id.slice(-6)}`, `Task #${finding.task_id.slice(-6)}`)}
                      </span>
                    )}
                    {(finding.occurrence_count ?? 1) > 1 && (
                      <em className="finding-occ-badge" title={t(`在 ${finding.occurrence_count} 次任务中均命中`, `Observed in ${finding.occurrence_count} tasks`)}>
                        ×{finding.occurrence_count}
                      </em>
                    )}
                  </span>
                  <small title={finding.first_seen_at ? t(`首次发现：${formatDate(finding.first_seen_at, lang)}`, `First seen: ${formatDate(finding.first_seen_at, lang)}`) : undefined}>
                    {formatDate(finding.created_at, lang)}
                  </small>
                </span>
                <span>
                  <i className={`status-badge ${finding.status.toLowerCase()}`}>
                    {findingStatusLabel[finding.status]}
                  </i>
                </span>
                <ChevronRight size={16} />
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-state">
            <FileSearch size={34} />
            <strong>
              {overview.findings_total > 0
                ? t("没有符合筛选条件的发现", "No matching findings")
                : t("还没有形成发现", "No findings yet")}
            </strong>
            <p>
              {overview.findings_total > 0
                ? t("调整风险等级、状态或搜索关键词。", "Adjust severity, status, or search keywords.")
                : t(
                    "回到对话页启动一次授权任务，结果会自动归档到这里。",
                    "Start an authorized task from Workspace and verified results will appear here.",
                  )}
            </p>
          </div>
        )}
      </section>
        </>
      ) : section === "assets" ? (
        <InventoryContent findings={assetFindings} />
      ) : (
        <BoardPage
          embedded
          tasks={tasks}
          activeTask={activeTask}
          onSelectTask={onSelectTaskForBoard}
          onOpenTask={onOpenTask}
          onOpenFinding={onOpenFinding}
        />
      )}
      {section === "findings" && total > 0 && (
        <div className="pagination-bar">
          <span>
            {t(`已加载 ${pagedFindings.length} / ${total} 条`, `Loaded ${pagedFindings.length} / ${total}`)}
          </span>
          {hasMore && (
            <button
              className="btn btn-ghost"
              type="button"
              disabled={loadingMore}
              onClick={() => void loadMore()}
            >
              {loadingMore ? t("加载中…", "Loading…") : t("加载更多", "Load more")}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
