import { useEffect, useRef, useState } from "react";
import { ChevronRight, Download, FileSearch, Filter, Search } from "lucide-react";
import { endpoints } from "../api";
import { PageHeader } from "../components/PageHeader";
import { findingStatusLabel, severityMeta } from "../labels";
import { InventoryContent } from "./MorePages";
import type { Finding, FindingStatus, Overview, Severity, TaskDetail } from "../types";

interface FindingsPageProps {
  organizationId: string;
  findings: Finding[];
  overview: Overview;
  activeTask: TaskDetail | null;
  onOpenFinding: (finding: Finding) => void;
}

const severities: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const statuses: FindingStatus[] = ["CONFIRMED", "NEEDS_REVIEW", "FALSE_POSITIVE", "FIXED"];

export function FindingsPage({
  organizationId,
  findings,
  overview,
  onOpenFinding,
}: FindingsPageProps) {
  const [pagedFindings, setPagedFindings] = useState(findings);
  const [total, setTotal] = useState(overview.findings_total);
  const [severity, setSeverity] = useState<string>("ALL");
  const [status, setStatus] = useState<string>("ALL");
  const [queryDraft, setQueryDraft] = useState("");
  const [applied, setApplied] = useState({ severity: "ALL", status: "ALL", query: "" });
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [section, setSection] = useState<"findings" | "assets">("findings");
  const [assetFindings, setAssetFindings] = useState<Finding[]>([]);
  const orgRef = useRef(organizationId);

  const hasMore = pagedFindings.length < total;
  const distributionTotal = Math.max(overview.findings_total, 1);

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
        eyebrow="成果台账"
        title="成果与资产"
        description="统一管理去重后的漏洞清单与资产指纹；每次任务的原始证据仍然完整保留。"
        actions={
          organizationId ? (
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
              导出 Markdown 报告
            </a>
          ) : undefined
        }
      />

      <div className="page-tabs" role="tablist" aria-label="成果视图">
        <button
          role="tab"
          aria-selected={section === "findings"}
          className={section === "findings" ? "active" : ""}
          onClick={() => setSection("findings")}
        >
          漏洞清单
          <em>{overview.findings_total}</em>
        </button>
        <button
          role="tab"
          aria-selected={section === "assets"}
          className={section === "assets" ? "active" : ""}
          onClick={() => setSection("assets")}
        >
          资产指纹
          <em>{overview.assets_total}</em>
        </button>
      </div>

      {section === "findings" ? (
        <>
      <section className="metric-grid">
        <article className="metric-card primary">
          <span>结构化发现</span>
          <strong>{overview.findings_total}</strong>
          <small>跨任务按漏洞指纹去重</small>
        </article>
        <article className="metric-card">
          <span>已有证据确认</span>
          <strong>{overview.status_counts.CONFIRMED}</strong>
          <small>具备直接响应证据</small>
        </article>
        <article className="metric-card">
          <span>待人工复核</span>
          <strong>{overview.status_counts.NEEDS_REVIEW}</strong>
          <small>配置风险与上下文候选</small>
        </article>
        <article className="metric-card danger">
          <span>高危 / 严重</span>
          <strong>{overview.severity_counts.CRITICAL + overview.severity_counts.HIGH}</strong>
          <small>建议优先响应</small>
        </article>
      </section>

      <section className="panel ledger-panel">
        <div className="severity-overview">
          <div className="severity-title">
            <span>风险分布</span>
            <b>{overview.findings_total} 条</b>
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
              placeholder="搜索标题、端点或 CWE…"
            />
          </label>
          <label className="filter-field">
            <Filter size={14} />
            <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
              <option value="ALL">全部等级</option>
              {severities.map((item) => (
                <option key={item} value={item}>
                  {severityMeta[item].label}
                </option>
              ))}
            </select>
          </label>
          <label className="filter-field">
            <select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="ALL">全部状态</option>
              {statuses.map((item) => (
                <option key={item} value={item}>
                  {findingStatusLabel[item]}
                </option>
              ))}
            </select>
          </label>
          <button className="btn btn-ghost filter-submit" type="submit" disabled={loading}>
            {loading ? "筛选中…" : "筛选"}
          </button>
        </form>

        {error && <div className="form-error">{error}</div>}

        {pagedFindings.length > 0 ? (
          <div className="finding-table">
            <div className="finding-row finding-row-head">
              <span>风险</span>
              <span>发现</span>
              <span>位置</span>
              <span>状态</span>
              <span />
            </div>
            {pagedFindings.map((finding) => (
              <button className="finding-row" key={finding.id} onClick={() => onOpenFinding(finding)}>
                <span>
                  <i className={`severity-badge ${finding.severity.toLowerCase()}`}>
                    {severityMeta[finding.severity].label}
                  </i>
                </span>
                <span className="finding-main">
                  <strong>{finding.title}</strong>
                  <small>
                    {finding.cwe || finding.category} · {finding.source}
                  </small>
                </span>
                <span className="endpoint-cell">
                  <code>{finding.endpoint}</code>
                  <small>{finding.asset.replace(/^https?:\/\//, "")}</small>
                </span>
                <span>
                  <i className={`status-badge ${finding.status.toLowerCase()}`}>
                    {findingStatusLabel[finding.status]}
                  </i>
                </span>
                <ChevronRight size={16} />
              </button>
            ))}
          </div>
        ) : (
          <div className="empty-state">
            <FileSearch size={34} />
            <strong>
              {overview.findings_total > 0 ? "没有符合筛选条件的发现" : "还没有形成发现"}
            </strong>
            <p>
              {overview.findings_total > 0
                ? "调整风险等级、状态或搜索关键词。"
                : "回到对话页启动一次授权任务，结果会自动归档到这里。"}
            </p>
          </div>
        )}
      </section>
        </>
      ) : (
        <InventoryContent findings={assetFindings} />
      )}
      {total > 0 && (
        <div className="pagination-bar">
          <span>
            已加载 {pagedFindings.length} / {total} 条
          </span>
          {hasMore && (
            <button
              className="btn btn-ghost"
              type="button"
              disabled={loadingMore}
              onClick={() => void loadMore()}
            >
              {loadingMore ? "加载中…" : "加载更多"}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
