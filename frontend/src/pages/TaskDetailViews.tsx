import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  FileSearch,
  RefreshCw,
} from "lucide-react";
import { useState } from "react";
import type { ReactNode } from "react";
import { useI18n } from "../i18n";
import {
  formatDate,
  getFindingStatusLabel,
  getSeverityMeta,
  getTaskStatusLabel,
} from "../labels";
import type {
  CoverageMatrix,
  Finding,
  PlanStep,
  Task,
  TaskDetail,
} from "../types";

export type TaskDetailView =
  | "conversation"
  | "overview"
  | "findings"
  | "retests"
  | "coverage"
  | "execution"
  | "report";

export function TaskDetailTabs({
  active,
  findingCount,
  retestCount,
  onSelect,
}: {
  active: TaskDetailView;
  findingCount: number;
  retestCount: number;
  onSelect: (view: TaskDetailView) => void;
}) {
  const { t } = useI18n();
  const tabs: Array<{
    id: TaskDetailView;
    label: string;
    count?: number;
  }> = [
    { id: "conversation", label: t("会话", "Conversation") },
    { id: "overview", label: t("总览", "Overview") },
    { id: "findings", label: t("发现", "Findings"), count: findingCount },
    { id: "retests", label: t("复测", "Retests"), count: retestCount },
    { id: "coverage", label: t("覆盖", "Coverage") },
    { id: "execution", label: t("原始执行轨", "Raw Run") },
    { id: "report", label: t("报告", "Report") },
  ];
  return (
    <nav className="task-detail-tabs" role="tablist" aria-label={t("任务详情", "Task detail")}>
      {tabs.map((tab) => (
        <button
          key={tab.id}
          className={`task-detail-tab ${active === tab.id ? "active" : ""}`}
          type="button"
          role="tab"
          aria-selected={active === tab.id}
          onClick={() => onSelect(tab.id)}
        >
          {tab.label}
          {tab.count ? <em>{tab.count}</em> : null}
        </button>
      ))}
    </nav>
  );
}

const planStatusLabel: Record<PlanStep["status"], string> = {
  pending: "等待调度",
  queued: "排队中",
  running: "执行中",
  completed: "已完成",
  failed: "执行失败",
  needs_review: "等待人工审核",
  skipped: "已跳过",
};

function PaneHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="task-detail-pane-head">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
      {actions ? <div className="task-detail-pane-actions">{actions}</div> : null}
    </header>
  );
}

export function TaskOverviewPane({
  task,
  coverage,
  retests,
}: {
  task: TaskDetail;
  coverage: CoverageMatrix | null;
  retests: Task[];
}) {
  const { lang, t } = useI18n();
  const statusLabels = getTaskStatusLabel(lang);
  const severityMeta = getSeverityMeta(lang);
  const confirmed = task.findings.filter(
    (finding) => finding.status === "CONFIRMED",
  ).length;
  const highRisk = task.findings.filter(
    (finding) =>
      finding.severity === "CRITICAL" || finding.severity === "HIGH",
  ).length;
  const coverageTotal = coverage
    ? coverage.summary.tested + coverage.summary.untested
    : 0;
  const coverageRate =
    coverage && coverageTotal > 0
      ? `${Math.round((coverage.summary.tested / coverageTotal) * 100)}%`
      : "—";

  return (
    <section className="task-detail-pane">
      <PaneHeader
        eyebrow="TASK OVERVIEW"
        title={t("任务总览", "Task Overview")}
        description={t(
          "执行状态、证据产出、覆盖与复测摘要集中在这里。",
          "Execution status, evidence output, coverage, and retest summary.",
        )}
        actions={
          <span className={`task-state ${task.status.toLowerCase()}`}>
            {statusLabels[task.status]}
          </span>
        }
      />

      <div className="task-detail-summary-grid">
        <article>
          <span>{t("执行进度", "Progress")}</span>
          <strong>{task.progress}%</strong>
          <small>{task.phase || "—"}</small>
        </article>
        <article>
          <span>{t("发现", "Findings")}</span>
          <strong>{task.findings.length}</strong>
          <small>
            {confirmed} {t("已确认", "confirmed")} · {highRisk} {t("高危", "high risk")}
          </small>
        </article>
        <article>
          <span>{t("覆盖", "Coverage")}</span>
          <strong>{coverageRate}</strong>
          <small>
            {coverage
              ? `${coverage.summary.tested} ${t("已测", "tested")} · ${coverage.summary.untested} ${t("未测", "untested")}`
              : t("加载中", "Loading")}
          </small>
        </article>
        <article>
          <span>{t("复测", "Retests")}</span>
          <strong>{retests.length}</strong>
          <small>{t("同一任务的回归验证", "Regression passes for this task")}</small>
        </article>
      </div>

      <div className="task-detail-overview-grid">
        <section className="task-detail-block">
          <h3>{t("目标与授权", "Target & Scope")}</h3>
          <dl>
            <div>
              <dt>{t("目标", "Target")}</dt>
              <dd>{task.target}</dd>
            </div>
            <div>
              <dt>{t("任务指令", "Prompt")}</dt>
              <dd>{task.prompt}</dd>
            </div>
            <div>
              <dt>{t("授权范围", "Authorized scope")}</dt>
              <dd>{task.scope_snapshot.join(" · ") || "—"}</dd>
            </div>
            <div>
              <dt>{t("执行时间", "Execution time")}</dt>
              <dd>
                {formatDate(task.started_at, lang)} —{" "}
                {task.finished_at ? formatDate(task.finished_at, lang) : t("执行中", "Running")}
              </dd>
            </div>
          </dl>
        </section>

        <section className="task-detail-block">
          <h3>{t("风险分布", "Risk distribution")}</h3>
          <div className="task-risk-distribution">
            {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const).map(
              (severity) => (
                <div key={severity} className={`severity-${severity.toLowerCase()}`}>
                  <span>{severityMeta[severity].label}</span>
                  <strong>
                    {
                      task.findings.filter(
                        (finding) => finding.severity === severity,
                      ).length
                    }
                  </strong>
                </div>
              ),
            )}
          </div>
        </section>
      </div>

      <section className="task-detail-block">
        <h3>{t("执行阶段", "Execution plan")}</h3>
        <div className="task-detail-plan">
          {task.plan.map((step, index) => (
            <article key={step.id} className={step.status}>
              <i>{step.status === "completed" ? <CheckCircle2 size={12} /> : index + 1}</i>
              <div>
                <strong>{step.title}</strong>
                <small>
                  {step.role_title ? `${step.role_title} · ` : ""}
                  {step.agent} · {planStatusLabel[step.status]}
                </small>
              </div>
            </article>
          ))}
          {task.plan.length === 0 && (
            <p className="task-detail-empty">{t("执行计划尚未生成。", "The execution plan is not ready yet.")}</p>
          )}
        </div>
      </section>

      <section className="task-detail-block">
        <h3>{t("任务内 Agent / Worker", "Agents / Workers in this task")}</h3>
        <p className="task-agent-note">
          {t(
            "这是当前任务内的执行单元补充视图，不替代右侧“任务轮次”列表。",
            "This is an execution-unit view inside the current task. It does not replace the Task Passes rail.",
          )}
        </p>
        <div className="task-agent-grid">
          {(task.runtime?.workers ?? []).slice(-8).reverse().map((worker) => (
            <article key={worker.id} className="task-agent-card">
              <header>
                <strong>{worker.agent}</strong>
                <span className={`runtime-status ${worker.status.toLowerCase()}`}>
                  {worker.status}
                </span>
              </header>
              <p>{worker.objective || worker.intent?.objective || "—"}</p>
              <small>
                {worker.model || "—"} · {worker.coverage_domains.join(" / ") || t("未标注问题域", "No domains")}
              </small>
            </article>
          ))}
          {(task.runtime?.workers ?? []).length === 0 && (
            <p className="task-detail-empty">
              {t("当前任务尚未派发 Worker。", "No Worker has been dispatched for this task yet.")}
            </p>
          )}
        </div>
        {(task.runtime?.intents ?? []).length > 0 && (
          <div className="task-intent-list">
            {(task.runtime?.intents ?? []).slice(-6).reverse().map((intent) => (
              <div key={intent.id}>
                <span className={`runtime-status ${intent.status.toLowerCase()}`}>
                  {intent.status}
                </span>
                <strong>{intent.objective}</strong>
                <small>{intent.agent} · {intent.coverage_domains.join(" / ") || t("未标注问题域", "No domains")}</small>
              </div>
            ))}
          </div>
        )}
      </section>
    </section>
  );
}

export function TaskFindingsPane({
  task,
  onOpenFinding,
}: {
  task: TaskDetail;
  onOpenFinding: (finding: Finding) => void;
}) {
  const { lang, t } = useI18n();
  const severityMeta = getSeverityMeta(lang);
  const findingStatusLabels = getFindingStatusLabel(lang);
  const findings = task.findings;

  return (
    <section className="task-detail-pane">
      <PaneHeader
        eyebrow="TASK FINDINGS"
        title={t("本次任务发现", "Task Findings")}
        description={t(
          "只展示当前任务形成的发现；点击进入原始证据与复现详情。",
          "Findings from this task only; open a row to review evidence and reproduction.",
        )}
      />
      {findings.length === 0 ? (
        <div className="task-detail-empty-state">
          <FileSearch size={30} />
          <strong>{t("当前任务还没有发现", "No findings for this task")}</strong>
          <p>
            {t(
              "没有发现不等于没有漏洞，请结合“覆盖”页签检查未测区域。",
              "No findings does not mean no vulnerabilities. Check the Coverage tab for untested areas.",
            )}
          </p>
        </div>
      ) : (
        <div className="task-detail-finding-list">
          {findings.map((finding) => (
            <button
              key={finding.id}
              type="button"
              className="task-detail-finding"
              onClick={() => onOpenFinding(finding)}
            >
              <span className={`severity-badge severity-${finding.severity.toLowerCase()}`}>
                {severityMeta[finding.severity].label}
              </span>
              <span className="task-detail-finding-copy">
                <strong>
                  {lang === "en"
                    ? finding.title_en || finding.title
                    : finding.title_zh || finding.title}
                </strong>
                <small>
                  <code>{finding.endpoint || finding.asset}</code>
                  <span>{finding.cwe || finding.category}</span>
                  <em>{findingStatusLabels[finding.status]}</em>
                </small>
              </span>
              <ArrowRight size={15} />
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

export function TaskRetestsPane({
  task,
  retests,
  loading,
  error,
  onRetest,
  onSelectTask,
}: {
  task: TaskDetail;
  retests: Task[];
  loading: boolean;
  error: string;
  onRetest: (taskId: string) => Promise<void>;
  onSelectTask: (taskId: string) => void;
}) {
  const { lang, t } = useI18n();
  const statusLabels = getTaskStatusLabel(lang);
  const [busy, setBusy] = useState(false);
  const [retestError, setRetestError] = useState("");

  async function createRetest() {
    if (busy) return;
    setBusy(true);
    setRetestError("");
    try {
      await onRetest(task.id);
    } catch (caught) {
      setRetestError(caught instanceof Error ? caught.message : t("复测创建失败", "Failed to create retest"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="task-detail-pane">
      <PaneHeader
        eyebrow="REGRESSION PASSES"
        title={t("复测记录", "Retest History")}
        description={t(
          "复测是同一目标、同一证据口径下的回归验证，不会覆盖原任务记录。",
          "Retests are regression passes under the same target and evidence rules; the original task remains intact.",
        )}
        actions={
          task.status === "COMPLETED" ? (
            <button className="btn btn-gold btn-small" type="button" onClick={() => void createRetest()} disabled={busy}>
              <RefreshCw size={13} className={busy ? "spin" : ""} />
              {busy ? t("创建中…", "Creating…") : t("创建复测", "Create retest")}
            </button>
          ) : null
        }
      />
      {error && <div className="inline-error">{error}</div>}
      {retestError && <div className="inline-error">{retestError}</div>}
      {loading ? (
        <p className="task-detail-empty">{t("正在加载复测记录…", "Loading retest history…")}</p>
      ) : retests.length === 0 ? (
        <div className="task-detail-empty-state">
          <RefreshCw size={28} />
          <strong>{t("还没有复测记录", "No retests yet")}</strong>
          <p>{t("任务完成后可创建复测，验证修复是否有效。", "Create a retest after completion to verify the fix.")}</p>
        </div>
      ) : (
        <div className="task-retest-list">
          {retests.map((retest) => (
            <button key={retest.id} type="button" onClick={() => onSelectTask(retest.id)}>
              <span className={`recent-dot ${retest.status.toLowerCase()}`} />
              <span>
                <strong>{retest.prompt}</strong>
                <small>
                  {statusLabels[retest.status]} · {retest.target} · {formatDate(retest.created_at, lang)}
                </small>
              </span>
              <ArrowRight size={14} />
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

export function TaskCoveragePane({
  coverage,
  loading,
  error,
}: {
  coverage: CoverageMatrix | null;
  loading: boolean;
  error: string;
}) {
  const { t } = useI18n();
  if (loading) {
    return <section className="task-detail-pane"><p className="task-detail-empty">{t("正在加载覆盖矩阵…", "Loading coverage matrix…")}</p></section>;
  }
  if (error) {
    return <section className="task-detail-pane"><div className="inline-error">{error}</div></section>;
  }
  if (!coverage) {
    return (
      <section className="task-detail-pane">
        <div className="task-detail-empty-state">
          <AlertTriangle size={28} />
          <strong>{t("暂无覆盖数据", "No coverage data")}</strong>
          <p>{t("任务开始后，测试资产与问题域的覆盖记录会显示在这里。", "Coverage appears after the task starts testing assets and domains.")}</p>
        </div>
      </section>
    );
  }
  return (
    <section className="task-detail-pane">
      <PaneHeader
        eyebrow="COVERAGE MATRIX"
        title={t("问题域覆盖", "Coverage Matrix")}
        description={t(
          "已测、发现、未测和不适用分别标记；未测不等于安全。",
          "Tested, findings, untested, and not applicable are tracked separately. Untested does not mean safe.",
        )}
      />
      <div className="task-detail-summary-grid">
        <article>
          <span>{t("已测", "Tested")}</span>
          <strong>{coverage.summary.tested}</strong>
        </article>
        <article>
          <span>{t("未测", "Untested")}</span>
          <strong>{coverage.summary.untested}</strong>
        </article>
        <article>
          <span>{t("发现", "Findings")}</span>
          <strong>{coverage.summary.finding ?? 0}</strong>
        </article>
        <article>
          <span>{t("不适用", "Not applicable")}</span>
          <strong>{coverage.summary.not_applicable ?? 0}</strong>
        </article>
      </div>
      <div className="task-coverage-table-wrap">
        <table className="task-coverage-table">
          <thead>
            <tr>
              <th>{t("资产", "Asset")}</th>
              {coverage.domains.map((domain) => (
                <th key={domain.id} title={domain.description}>{domain.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {coverage.assets.map((asset) => (
              <tr key={asset.asset}>
                <th>
                  <strong>{asset.asset_label || asset.asset}</strong>
                  <small>{asset.asset_type || "—"}</small>
                </th>
                {coverage.domains.map((domain) => {
                  const cell = asset.cells[domain.id];
                  return (
                    <td key={domain.id} className={`coverage-cell ${cell?.status ?? "empty"}`}>
                      {cell?.status === "finding"
                        ? `${t("发现", "Finding")} ${cell.findings}`
                        : cell?.status === "tested"
                          ? t("已测", "Tested")
                          : cell?.status === "needs_review"
                            ? t("待复核", "Review")
                            : cell?.status === "not_applicable"
                              ? t("不适用", "N/A")
                              : t("未测", "Untested")}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {coverage.summary.gaps.length > 0 && (
        <section className="task-detail-block">
          <h3>{t("覆盖缺口", "Coverage gaps")}</h3>
          <ul className="task-coverage-gaps">
            {coverage.summary.gaps.slice(0, 20).map((gap) => (
              <li key={`${gap.asset}-${gap.domain}`}>
                <span>{gap.asset}</span>
                <em>{gap.label}</em>
              </li>
            ))}
          </ul>
        </section>
      )}
    </section>
  );
}

export function TaskReportPane({
  task,
  coverage,
}: {
  task: TaskDetail;
  coverage: CoverageMatrix | null;
}) {
  const { t } = useI18n();
  const confirmed = task.findings.filter((finding) => finding.status === "CONFIRMED").length;
  return (
    <section className="task-detail-pane">
      <PaneHeader
        eyebrow="REPORT"
        title={t("任务报告", "Task Report")}
        description={t(
          "报告只汇总本任务已留存证据、覆盖边界与导出格式。",
          "The report summarizes only this task's evidence, coverage boundaries, and export formats.",
        )}
        actions={
          task.status === "COMPLETED" ? (
            <div className="export-group">
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=md`}>
                <Download size={14} /> Markdown
              </a>
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=json`}>
                JSON
              </a>
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=sarif`}>
                SARIF
              </a>
            </div>
          ) : null
        }
      />
      <div className="task-report-summary">
        <strong>{task.result_summary || t("任务尚未生成报告摘要。", "The task has not produced a report summary yet.")}</strong>
        <div>
          <span>{t("发现", "Findings")}: {task.findings.length}</span>
          <span>{t("已确认", "Confirmed")}: {confirmed}</span>
          <span>{t("覆盖已测", "Coverage tested")}: {coverage?.summary.tested ?? 0}</span>
          <span>{t("覆盖未测", "Coverage untested")}: {coverage?.summary.untested ?? 0}</span>
        </div>
      </div>
      <div className="task-detail-block">
        <h3>{t("报告口径", "Report scope")}</h3>
        <p>
          {t(
            "报告包含本任务的请求/响应证据、发现状态和覆盖限制；不会把其他授权单位或其他任务的记录混入。",
            "The report includes this task's request/response evidence, finding status, and coverage limits, without mixing records from other organizations or tasks.",
          )}
        </p>
      </div>
    </section>
  );
}
