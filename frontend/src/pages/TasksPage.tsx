import { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  Clock3,
  ListTodo,
  Plus,
  Search,
  Target,
  XCircle,
} from "lucide-react";
import { endpoints } from "../api";
import { PageHeader } from "../components/PageHeader";
import { ProtectionTags } from "../components/ProtectionStatus";
import { useI18n } from "../i18n";
import { formatDate, getTaskStatusLabel } from "../labels";
import type { Overview, Task, TaskStatus } from "../types";

interface TasksPageProps {
  organizationId: string;
  tasks: Task[];
  overview: Overview;
  onOpenTask: (id: string) => void;
  onNewTask: () => void;
}

const statuses: TaskStatus[] = [
  "RUNNING",
  "QUEUED",
  "AWAITING_APPROVAL",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
];

export function TasksPage({
  organizationId,
  tasks,
  overview,
  onOpenTask,
  onNewTask,
}: TasksPageProps) {
  const { lang, t } = useI18n();
  const taskStatusLabel = getTaskStatusLabel(lang);
  const [pagedTasks, setPagedTasks] = useState(tasks);
  const [total, setTotal] = useState(overview.tasks_total);
  const [status, setStatus] = useState<string>("ALL");
  const [queryDraft, setQueryDraft] = useState("");
  const [applied, setApplied] = useState({ status: "ALL", query: "" });
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");

  const counts = overview.task_status_counts;
  const hasMore = pagedTasks.length < total;
  const orgRef = useRef(organizationId);

  useEffect(() => {
    const orgChanged = orgRef.current !== organizationId;
    orgRef.current = organizationId;
    let cancelled = false;
    if (orgChanged) {
      setStatus("ALL");
      setQueryDraft("");
      setApplied({ status: "ALL", query: "" });
    }
    setPagedTasks(organizationId ? tasks : []);
    setTotal(organizationId ? overview.tasks_total : 0);
    setError("");
    if (!organizationId) return;
    setLoading(true);
    const filters = orgChanged ? { status: "ALL", query: "" } : applied;
    void endpoints
      .tasksPage({
        organization_id: organizationId,
        limit: 30,
        offset: 0,
        status: filters.status === "ALL" ? undefined : filters.status,
        query: filters.query || undefined,
      })
      .then((page) => {
        if (cancelled) return;
        setPagedTasks(page.items);
        setTotal(page.total);
      })
      .catch((caught) => {
        if (cancelled) return;
        setError(caught instanceof Error ? caught.message : "任务列表加载失败");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [organizationId, overview.tasks_total]);

  async function filterTasks(event: React.FormEvent) {
    event.preventDefault();
    if (!organizationId) {
      setPagedTasks([]);
      setTotal(0);
      return;
    }
    setLoading(true);
    setError("");
    const next = { status, query: queryDraft.trim() };
    try {
      const page = await endpoints.tasksPage({
        organization_id: organizationId,
        limit: 30,
        offset: 0,
        status: next.status === "ALL" ? undefined : next.status,
        query: next.query || undefined,
      });
      setPagedTasks(page.items);
      setTotal(page.total);
      setApplied(next);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "任务列表加载失败");
    } finally {
      setLoading(false);
    }
  }

  async function loadMore() {
    if (!organizationId) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await endpoints.tasksPage({
        organization_id: organizationId,
        limit: 30,
        offset: pagedTasks.length,
        status: applied.status === "ALL" ? undefined : applied.status,
        query: applied.query || undefined,
      });
      setPagedTasks((current) => [
        ...current,
        ...page.items.filter((item) => !current.some((existing) => existing.id === item.id)),
      ]);
      setTotal(page.total);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "更多任务加载失败");
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("任务中心", "TASKS")}
        title={t("任务", "Tasks")}
        description={t(
          "集中查看执行状态、授权目标与失败现场；打开任务可回到实时轨迹、证据和报告。",
          "Track execution status, authorized targets, and failures; open a task to inspect live trace, evidence, and reports.",
        )}
        actions={
          <button className="btn btn-gold" onClick={onNewTask}>
            <Plus size={15} />
            {t("新建任务", "New Task")}
          </button>
        }
      />

      <section className="task-metric-grid">
        <article>
          <span>{t("全部任务", "All Tasks")}</span>
          <strong>{overview.tasks_total}</strong>
        </article>
        <article className="running">
          <span>{t("执行中 / 排队 / 待审批", "Running / Queued / Approval")}</span>
          <strong>{counts.RUNNING + counts.QUEUED + counts.AWAITING_APPROVAL}</strong>
        </article>
        <article className="completed">
          <span>{t("已完成", "Completed")}</span>
          <strong>{counts.COMPLETED}</strong>
        </article>
        <article className="failed">
          <span>{t("失败 / 已取消", "Failed / Cancelled")}</span>
          <strong>{counts.FAILED + counts.CANCELLED}</strong>
        </article>
      </section>

      <section className="panel tasks-panel">
        <form className="filter-row" onSubmit={(event) => void filterTasks(event)}>
          <label className="search-field">
            <Search size={15} />
            <input
              value={queryDraft}
              onChange={(event) => setQueryDraft(event.target.value)}
              placeholder={t("搜索任务指令、目标或任务编号…", "Search prompt, target, or task ID…")}
            />
          </label>
          <label className="filter-field">
            <ListTodo size={14} />
            <select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="ALL">{t("全部状态", "All Statuses")}</option>
              {statuses.map((item) => (
                <option key={item} value={item}>
                  {taskStatusLabel[item]}
                </option>
              ))}
            </select>
          </label>
          <button className="btn btn-ghost filter-submit" type="submit" disabled={loading}>
            {loading ? t("筛选中…", "Filtering…") : t("筛选", "Filter")}
          </button>
        </form>

        {error && <div className="form-error">{error}</div>}

        {pagedTasks.length > 0 ? (
          <div className="task-list">
            {pagedTasks.map((task) => {
              const StateIcon =
                task.status === "COMPLETED"
                  ? CheckCircle2
                  : task.status === "FAILED"
                    ? XCircle
                    : Clock3;
              return (
                <button
                  key={task.id}
                  className={`task-history-row ${task.status.toLowerCase()}`}
                  onClick={() => onOpenTask(task.id)}
                >
                  <span className="task-history-icon">
                    <StateIcon size={18} />
                  </span>
                  <span className="task-history-copy">
                    <span className="task-history-tags">
                      <i className={`task-state ${task.status.toLowerCase()}`}>
                        {taskStatusLabel[task.status]}
                      </i>
                      {task.mode === "source" && <i className="mode-tag">{t("源码", "Source")}</i>}
                      <ProtectionTags coverage={task.coverage} />
                      <i className="mode-tag">{t(`${task.finding_count ?? 0} 条发现`, `${task.finding_count ?? 0} findings`)}</i>
                      <code>{task.id}</code>
                    </span>
                    <strong>{task.prompt}</strong>
                    <small>
                      <Target size={12} />
                      {task.target}
                    </small>
                  </span>
                  <span className="task-history-progress">
                    <b>{task.progress}%</b>
                    <i>
                      <em style={{ width: `${task.progress}%` }} />
                    </i>
                    <small>{formatDate(task.created_at, lang)}</small>
                  </span>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="empty-state">
            <ListTodo size={34} />
            <strong>
              {overview.tasks_total > 0
                ? t("没有符合筛选条件的任务", "No matching tasks")
                : t("还没有执行记录", "No task runs yet")}
            </strong>
            <p>
              {overview.tasks_total > 0
                ? t("调整状态筛选或搜索条件。", "Adjust status filter or search query.")
                : t(
                    "从对话页创建一次授权任务，执行状态会持续显示在这里。",
                    "Create an authorized task from Workspace to track its execution here.",
                  )}
            </p>
          </div>
        )}
        {total > 0 && (
          <div className="pagination-bar">
            <span>
              {t(`已加载 ${pagedTasks.length} / ${total} 条`, `Loaded ${pagedTasks.length} / ${total}`)}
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
      </section>
    </div>
  );
}
