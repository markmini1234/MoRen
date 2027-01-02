import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  Check,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Clock3,
  Download,
  FileSearch,
  FolderLock,
  Globe2,
  LoaderCircle,
  Plus,
  Radar,
  RefreshCw,
  SearchCode,
  ShieldCheck,
  Sparkles,
  Target,
  TerminalSquare,
  Wrench,
  XCircle,
} from "lucide-react";
import { ApiError, endpoints } from "../api";
import { useI18n } from "../i18n";
import {
  findingStatusLabel,
  formatDate,
  getTaskStatusLabel,
  severityMeta,
  taskStatusLabel,
} from "../labels";
import type {
  ApprovalScope,
  AuthProfile,
  CoverageMatrix,
  Finding,
  ModelSettings,
  Organization,
  PlanStep,
  Task,
  TaskDetail,
  TaskEvent,
} from "../types";
import { Logo } from "../components/Logo";
import { ConversationExecutionCard, ConversationRun } from "./ConversationRun";
import {
  TaskCoveragePane,
  TaskDetailTabs,
  TaskFindingsPane,
  TaskOverviewPane,
  TaskReportPane,
  TaskRetestsPane,
  type TaskDetailView,
} from "./TaskDetailViews";

interface WorkbenchProps {
  organization?: Organization;
  authProfiles: AuthProfile[];
  settings: ModelSettings;
  tasks: Task[];
  activeTask: TaskDetail | null;
  conversation: TaskDetail[];
  streamConnected: boolean;
  onOpenOrgModal: () => void;
  onValidateScope: () => Promise<void>;
  onCreateTask: (
    prompt: string,
    mode?: "web" | "autonomous",
    mcpEnabled?: boolean,
    apiReconEnabled?: boolean,
    domainReconEnabled?: boolean,
    pathReconEnabled?: boolean,
    authProfileIds?: string[],
    engine?: "native" | "agent_loop" | "codex",
  ) => Promise<void>;
  onSelectTask: (id: string) => void;
  onNewTask: () => void;
  onRetest: (taskId: string) => Promise<void>;
  onCancel: (taskId: string) => Promise<void>;
  onSteerTask: (taskId: string, message: string) => Promise<void>;
  onSendTaskMessage: (taskId: string, message: string) => Promise<void>;
  onContinueTask: (taskId: string, message: string) => Promise<void>;
  onSteerWorker: (
    taskId: string,
    workerId: string,
    message: string,
  ) => Promise<void>;
  onStopWorker: (taskId: string, workerId: string) => Promise<void>;
  onDecideApproval: (
    approvalId: string,
    approved: boolean,
    scope: ApprovalScope,
  ) => Promise<void>;
  onAnswerQuestion: (questionId: string, answer: string) => Promise<void>;
  onRevokeApprovalGrant: (grantId: string) => Promise<void>;
  onReleaseHoneypot: (taskId: string) => Promise<void>;
  onOpenApprovals: () => void;
  onOpenFinding: (finding: Finding) => void;
  onOpenSettings: () => void;
}

interface SessionGroup {
  rootId: string;
  rootTask: Task;
  latestTask: Task;
  rounds: number;
}

function conversationRootId(task: Task): string {
  const rootId = task.task_config?.conversation_root_id;
  return typeof rootId === "string" && rootId.length > 0 ? rootId : task.id;
}

function TaskSessionRail({
  tasks,
  activeTask,
  onSelectTask,
  onNewTask,
}: {
  tasks: Task[];
  activeTask: TaskDetail | null;
  onSelectTask: (id: string) => void;
  onNewTask: () => void;
}) {
  const { lang, t } = useI18n();
  const statusLabels = getTaskStatusLabel(lang);
  const [query, setQuery] = useState("");
  const activeRootId = activeTask ? conversationRootId(activeTask) : null;
  const groups = useMemo(() => {
    const ordered = [...tasks].sort(
      (left, right) =>
        left.created_at.localeCompare(right.created_at) ||
        left.id.localeCompare(right.id),
    );
    const byRoot = new Map<string, SessionGroup>();
    for (const task of ordered) {
      const rootId = conversationRootId(task);
      const existing = byRoot.get(rootId);
      if (existing) {
        existing.latestTask = task;
        existing.rounds += 1;
        if (task.id === rootId) existing.rootTask = task;
      } else {
        byRoot.set(rootId, {
          rootId,
          rootTask: task,
          latestTask: task,
          rounds: 1,
        });
      }
    }
    return [...byRoot.values()].sort((left, right) =>
      right.latestTask.created_at.localeCompare(left.latestTask.created_at),
    );
  }, [tasks]);
  const normalizedQuery = query.trim().toLowerCase();
  const visibleGroups = normalizedQuery
    ? groups.filter((group) =>
        `${group.rootTask.prompt} ${group.latestTask.target}`
          .toLowerCase()
          .includes(normalizedQuery),
      )
    : groups;

  return (
    <aside className="conversation-session-rail" aria-label={t("会话列表", "Sessions")}>
      <header className="session-rail-head">
        <div>
          <span className="eyebrow">TASK PASSES</span>
          <h2>{t("任务轮次", "Task Passes")}</h2>
        </div>
        <button
          className="btn btn-gold btn-small"
          type="button"
          onClick={onNewTask}
        >
          <Plus size={13} />
          {t("新建任务", "New Task")}
        </button>
      </header>

      <label className="conversation-session-search">
        <FileSearch size={14} />
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={t("搜索目标或指令", "Search target or prompt")}
          aria-label={t("搜索会话", "Search sessions")}
        />
      </label>

      <div className="conversation-session-list">
        {visibleGroups.map((group) => {
          const active = group.rootId === activeRootId;
          return (
            <button
              key={group.rootId}
              type="button"
              className={`conversation-session-item ${
                active ? "active" : ""
              }`}
              onClick={() => onSelectTask(group.latestTask.id)}
            >
              <span
                className={`recent-dot ${group.latestTask.status.toLowerCase()}`}
              />
              <span className="conversation-session-copy">
                <strong>{group.rootTask.prompt}</strong>
                <small>
                  <Target size={11} />
                  {group.latestTask.target}
                </small>
                <em>
                  {statusLabels[group.latestTask.status]} ·{" "}
                  {t(`${group.rounds} 轮`, `${group.rounds} ${group.rounds > 1 ? "passes" : "pass"}`)} ·{" "}
                  {formatDate(group.latestTask.created_at, lang)}
                </em>
              </span>
              <ChevronRight size={14} />
            </button>
          );
        })}
        {visibleGroups.length === 0 && (
          <div className="conversation-session-empty">
            <Bot size={22} />
            <strong>
              {groups.length === 0
                ? t("还没有会话", "No sessions yet")
                : t("没有匹配的会话", "No matching sessions")}
            </strong>
            <p>
              {groups.length === 0
                ? t(
                    "创建任务后，会在这里按授权目标持续保存每一轮深挖。",
                    "Sessions and multi-pass runs per authorized target will appear here.",
                  )
                : "换一个目标或指令关键词再试。"}
            </p>
          </div>
        )}
      </div>
      <footer className="session-rail-footer">
        <span>{groups.length} 个任务线程</span>
        <span>记录仅存于本机</span>
      </footer>
    </aside>
  );
}

const quickPrompts = [
  {
    zhLabel: "本地靶场演示",
    enLabel: "Local Lab Demo",
    zhText: "审计目标入口的敏感文件暴露、调试接口与 Web 配置风险，优先寻找可复核的直接证据。",
    enText: "Audit the target for sensitive file exposure, debug endpoints, and web misconfigurations with verifiable direct evidence.",
  },
  {
    zhLabel: "敏感文件暴露",
    enLabel: "Sensitive Exposure",
    zhText: "重点检查环境配置、备份归档、仓库元数据等敏感文件是否可被未授权读取。",
    enText: "Check whether environment configs, backup archives, or repository metadata are exposed without authentication.",
  },
  {
    zhLabel: "Web 配置风险",
    enLabel: "Web Hardening",
    zhText: "检查安全响应头、Cookie 保护属性、服务指纹和公开接口文档。",
    enText: "Audit security response headers, cookie flags, service fingerprints, and public API docs.",
  },
];

const runtimeStatusLabel: Record<string, string> = {
  PENDING: "待调度",
  RUNNING: "执行中",
  COMPLETED: "已完成",
  FAILED: "失败",
  SKIPPED: "跳过",
  STOPPED: "已停止",
  CANCELLED: "已取消",
  STEERED: "已纠偏",
};

const intentSourceLabel: Record<string, string> = {
  planner: "规划器",
  coverage_gap: "覆盖缺口",
};

const guardDecisionLabel: Record<string, string> = {
  allow: "允许",
  ask: "等待审批",
  deny: "拒绝",
};

function PlanRail({ plan }: { plan: PlanStep[] }) {
  return (
    <div className="plan-rail">
      {plan.map((step, index) => (
        <div
          key={step.id}
          className={`plan-step ${step.status}`}
          title={step.description}
        >
          <div className="plan-dot">
            {step.status === "completed" ? (
              <Check size={13} />
            ) : step.status === "running" ? (
              <LoaderCircle size={13} className="spin" />
            ) : (
              <span>{index + 1}</span>
            )}
          </div>
          <div>
            <strong>{step.title}</strong>
            <small>
              {step.role_title ? `${step.role_title} · ${step.agent}` : step.agent}
            </small>
          </div>
          {index < plan.length - 1 && <i />}
        </div>
      ))}
    </div>
  );
}

function EventIcon({ type }: { type: TaskEvent["type"] }) {
  if (type === "finding") return <FileSearch size={15} />;
  if (type === "tool") return <Wrench size={15} />;
  if (type === "error") return <XCircle size={15} />;
  if (type === "agent") return <Bot size={15} />;
  return <Activity size={15} />;
}

function localizeEventDetail(detail: string): string {
  const labels: Record<string, string> = {
    CRITICAL: "严重",
    HIGH: "高危",
    MEDIUM: "中危",
    LOW: "低危",
    INFO: "信息",
    CONFIRMED: "已确认",
    NEEDS_REVIEW: "待复核",
    FALSE_POSITIVE: "误报",
    FIXED: "已修复",
  };
  return detail.replace(
    /\b(CRITICAL|HIGH|MEDIUM|LOW|INFO|CONFIRMED|NEEDS_REVIEW|FALSE_POSITIVE|FIXED)\b/g,
    (value) => labels[value] ?? value,
  );
}

function TaskRun({
  task,
  streamConnected,
  onNewTask,
  onRetest,
  onCancel,
  onSteerTask,
  onSteerWorker,
  onStopWorker,
  onOpenApprovals,
  onOpenFinding,
  onBackToConversation,
}: {
  task: TaskDetail;
  streamConnected: boolean;
  onNewTask: () => void;
  onRetest: (taskId: string) => Promise<void>;
  onCancel: (taskId: string) => Promise<void>;
  onSteerTask: (message: string) => Promise<void>;
  onSteerWorker: (workerId: string, message: string) => Promise<void>;
  onStopWorker: (workerId: string) => Promise<void>;
  onOpenApprovals: () => void;
  onOpenFinding: (finding: Finding) => void;
  onBackToConversation?: () => void;
}) {
  const timelineRef = useRef<HTMLDivElement>(null);
  const [retestBusy, setRetestBusy] = useState(false);
  const [retestError, setRetestError] = useState("");
  const [cancelBusy, setCancelBusy] = useState(false);
  const [steerOpen, setSteerOpen] = useState(false);
  const [steerText, setSteerText] = useState("");
  const [steerBusy, setSteerBusy] = useState(false);
  const [steerError, setSteerError] = useState("");
  const [workerSteerId, setWorkerSteerId] = useState<string | null>(null);
  const [workerSteerText, setWorkerSteerText] = useState("");
  const [workerBusy, setWorkerBusy] = useState("");
  const [workerError, setWorkerError] = useState("");

  useEffect(() => {
    timelineRef.current?.scrollTo({
      top: timelineRef.current.scrollHeight,
      behavior: "smooth",
    });
  }, [task.events.length]);

  const confirmed = task.findings.filter((finding) => finding.status === "CONFIRMED").length;
  const needsReview = task.findings.filter(
    (finding) => finding.status === "NEEDS_REVIEW",
  ).length;
  const falsePositive = task.findings.filter(
    (finding) => finding.status === "FALSE_POSITIVE",
  ).length;
  const highRisk = task.findings.filter(
    (finding) => finding.severity === "CRITICAL" || finding.severity === "HIGH",
  ).length;
  const liveSummary =
    task.findings.length > 0
      ? `当前共 ${task.findings.length} 条发现：已确认 ${confirmed} 条，待复核 ${needsReview} 条，误报 ${falsePositive} 条，其中高危/严重 ${highRisk} 条。`
      : task.result_summary;
  const runtime = task.runtime ?? {
    intents: [],
    workers: [],
    tool_decisions: [],
  };
  const visibleIntents = [...runtime.intents].reverse().slice(0, 6);
  const visibleWorkers = [...runtime.workers].reverse().slice(0, 8);
  const visibleDecisions = runtime.tool_decisions.slice(0, 8);

  async function submitSteering(event: React.FormEvent) {
    event.preventDefault();
    const message = steerText.trim();
    if (message.length < 4 || steerBusy) return;
    setSteerError("");
    setSteerBusy(true);
    try {
      await onSteerTask(message);
      setSteerText("");
      setSteerOpen(false);
    } catch (caught) {
      setSteerError(caught instanceof Error ? caught.message : "纠偏提示提交失败");
    } finally {
      setSteerBusy(false);
    }
  }

  async function submitWorkerSteering(event: React.FormEvent) {
    event.preventDefault();
    const message = workerSteerText.trim();
    if (!workerSteerId || message.length < 4 || workerBusy) return;
    setWorkerError("");
    setWorkerBusy(workerSteerId);
    try {
      await onSteerWorker(workerSteerId, message);
      setWorkerSteerText("");
      setWorkerSteerId(null);
    } catch (caught) {
      setWorkerError(caught instanceof Error ? caught.message : "Worker 纠偏失败");
    } finally {
      setWorkerBusy("");
    }
  }

  async function stopWorker(workerId: string) {
    if (workerBusy) return;
    setWorkerError("");
    setWorkerBusy(workerId);
    try {
      await onStopWorker(workerId);
    } catch (caught) {
      setWorkerError(caught instanceof Error ? caught.message : "Worker 停止失败");
    } finally {
      setWorkerBusy("");
    }
  }

  return (
    <div className="task-run animate-in">
      <header className="task-head">
        <div className="task-head-copy">
          <div className="task-kicker">
            <span className={`task-state ${task.status.toLowerCase()}`}>
              {task.status === "RUNNING" && <i className="pulse-dot" />}
              {taskStatusLabel[task.status]}
            </span>
            <span>{task.target}</span>
          </div>
          <h1>{task.prompt}</h1>
        </div>
        <div className="task-head-actions">
          {onBackToConversation && (
            <button className="btn btn-ghost" onClick={onBackToConversation}>
              <Bot size={14} />
              返回对话
            </button>
          )}
          {task.status === "AWAITING_APPROVAL" && (
            <button className="btn btn-gold" onClick={onOpenApprovals}>
              前往审批
            </button>
          )}
          {["web", "source", "autonomous"].includes(task.mode) &&
            ["RUNNING", "QUEUED", "AWAITING_APPROVAL"].includes(task.status) && (
            <>
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setSteerOpen((open) => !open)}
              >
                <Sparkles size={14} />
                注入提示
              </button>
              <button
                className="btn btn-danger"
                disabled={cancelBusy}
                onClick={async () => {
                  setRetestError("");
                  setCancelBusy(true);
                  try {
                    await onCancel(task.id);
                  } catch (caught) {
                    setRetestError(caught instanceof Error ? caught.message : "取消任务失败");
                  } finally {
                    setCancelBusy(false);
                  }
                }}
              >
                {cancelBusy ? "正在取消…" : "取消任务"}
              </button>
            </>
          )}
          {task.status === "COMPLETED" && (
            <>
              <div className="export-group">
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=md`}>
                <Download size={15} />
                Markdown
              </a>
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=json`}>
                <Download size={13} />
                JSON
              </a>
              <a className="btn btn-ghost" href={`/api/tasks/${task.id}/report?format=sarif`}>
                <Download size={13} />
                SARIF
              </a>
              </div>
              <button
                className="btn btn-ghost"
                disabled={retestBusy}
                onClick={async () => {
                  setRetestError("");
                  setRetestBusy(true);
                  try {
                    await onRetest(task.id);
                  } catch (caught) {
                    setRetestError(caught instanceof Error ? caught.message : "复测任务创建失败");
                  } finally {
                    setRetestBusy(false);
                  }
                }}
              >
                <RefreshCw size={14} className={retestBusy ? "spin" : ""} />
                {retestBusy ? "创建中" : "复测"}
              </button>
            </>
          )}
          <button className="btn btn-gold" onClick={onNewTask}>
            <Plus size={15} />
            新建任务
          </button>
        </div>
      </header>
      {retestError && <div className="inline-error">{retestError}</div>}
      {steerOpen && (
        <form className="task-steering-form" onSubmit={(event) => void submitSteering(event)}>
          <label className="search-field">
            <Sparkles size={15} />
            <input
              value={steerText}
              onChange={(event) => setSteerText(event.target.value)}
              placeholder="告诉运行中的 Agent 停止什么、转向什么，例如：跳过目录枚举，优先检查 JWT 作用域"
              aria-label="向运行中的 Agent 注入提示"
              autoFocus
            />
          </label>
          <button
            className="btn btn-gold"
            type="submit"
            disabled={steerBusy || steerText.trim().length < 4}
          >
            {steerBusy ? "提交中…" : "提交提示"}
          </button>
        </form>
      )}
      {steerError && <div className="inline-error">{steerError}</div>}

      {(task.todos.length > 0 || task.steering.length > 0) && (
        <section className="task-runtime-context">
          {task.todos.length > 0 && (
            <details open>
              <summary>规划待办 {task.todos.length}</summary>
              <ul>
                {task.todos.map((todo) => (
                  <li key={todo.id} className={todo.status.toLowerCase()}>
                    <i />
                    <span>{todo.content}</span>
                    <em>
                      {todo.status.toLowerCase() === "completed"
                        ? "已完成"
                        : todo.status.toLowerCase() === "skipped"
                          ? "跳过"
                          : todo.status.toLowerCase() === "failed"
                            ? "失败"
                            : todo.status.toLowerCase() === "cancelled"
                              ? "已取消"
                              : "待执行"}
                    </em>
                  </li>
                ))}
              </ul>
            </details>
          )}
          {task.steering.length > 0 && (
            <details open>
              <summary>操作员提示 {task.steering.length}</summary>
              <ul>
                {task.steering.map((message) => (
                  <li key={message.id} className={message.status}>
                    <i />
                    <span>{message.message}</span>
                    <em>
                      {message.status === "applied"
                        ? "已应用"
                        : message.status === "unapplied"
                          ? "未应用（任务已结束）"
                          : "待规划器读取"}
                    </em>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>
      )}

      {(runtime.intents.length > 0 ||
        runtime.workers.length > 0 ||
        runtime.tool_decisions.length > 0) && (
        <section className="runtime-loop-panel">
          <header className="runtime-loop-head">
            <div>
              <span className="eyebrow">PLANNER × WORKER RUNTIME</span>
              <h2>事件驱动运行时</h2>
            </div>
            <span className="honest-badge">
              {runtime.intents.length} Intent · {runtime.workers.length} Worker
            </span>
          </header>
          {workerError && <div className="inline-error">{workerError}</div>}
          <div className="runtime-loop-grid">
            <div className="runtime-list-card">
              <h3>Intent 队列</h3>
              {visibleIntents.length > 0 ? (
                <div className="runtime-intent-list">
                  {visibleIntents.map((intent) => (
                    <article key={intent.id}>
                      <span className={`runtime-status ${intent.status.toLowerCase()}`}>
                        {runtimeStatusLabel[intent.status] ?? intent.status}
                      </span>
                      <div>
                        <strong>{intent.objective}</strong>
                        <small>
                          {intent.agent} ·{" "}
                          {intentSourceLabel[intent.source] ?? intent.source} ·{" "}
                          {intent.paths.length} 条路径
                        </small>
                        {intent.coverage_domains.length > 0 && (
                          <em>{intent.coverage_domains.join(" / ")}</em>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <p className="runtime-empty">当前任务尚未产生持久 Intent。</p>
              )}
            </div>
            <div className="runtime-list-card">
              <h3>Worker 控制</h3>
              {visibleWorkers.length > 0 ? (
                <div className="runtime-worker-list">
                  {visibleWorkers.map((worker) => {
                    const active = ["PENDING", "RUNNING"].includes(worker.status);
                    const lastControl =
                      worker.controls[worker.controls.length - 1] ?? null;
                    return (
                      <article key={worker.id} className={worker.status.toLowerCase()}>
                        <div className="runtime-worker-copy">
                          <span
                            className={`runtime-status ${worker.status.toLowerCase()}`}
                          >
                            {runtimeStatusLabel[worker.status] ?? worker.status}
                          </span>
                          <div>
                            <strong>
                              {worker.agent} · {worker.objective || "受控检查"}
                            </strong>
                            <small>
                              {worker.paths.length} 条路径
                              {lastControl
                                ? ` · 最近控制：${
                                    lastControl.kind === "stop" ? "停止" : "纠偏"
                                  }（${lastControl.status}）`
                                : ""}
                            </small>
                          </div>
                        </div>
                        {active && (
                          <div className="runtime-worker-actions">
                            <button
                              className="btn btn-ghost"
                              type="button"
                              disabled={workerBusy === worker.id}
                              onClick={() =>
                                setWorkerSteerId((current) =>
                                  current === worker.id ? null : worker.id,
                                )
                              }
                            >
                              <Sparkles size={13} />
                              纠偏
                            </button>
                            <button
                              className="btn btn-danger"
                              type="button"
                              disabled={workerBusy === worker.id}
                              onClick={() => void stopWorker(worker.id)}
                            >
                              {workerBusy === worker.id ? "处理中…" : "停止"}
                            </button>
                          </div>
                        )}
                        {workerSteerId === worker.id && (
                          <form
                            className="worker-steering-form"
                            onSubmit={(event) =>
                              void submitWorkerSteering(event)
                            }
                          >
                            <input
                              value={workerSteerText}
                              onChange={(event) =>
                                setWorkerSteerText(event.target.value)
                              }
                              placeholder="只调整这个 Worker 的后续路径，例如：停止目录枚举，优先检查认证接口"
                              aria-label={`纠偏 ${worker.agent}`}
                              autoFocus
                            />
                            <button
                              className="btn btn-gold"
                              type="submit"
                              disabled={
                                workerBusy === worker.id ||
                                workerSteerText.trim().length < 4
                              }
                            >
                              发送
                            </button>
                          </form>
                        )}
                      </article>
                    );
                  })}
                </div>
              ) : (
                <p className="runtime-empty">当前任务没有可控制的 Worker。</p>
              )}
            </div>
          </div>
          {visibleDecisions.length > 0 && (
            <details className="tool-guard-trail">
              <summary>
                工具门禁决策 {runtime.tool_decisions.length}
              </summary>
              <div>
                {visibleDecisions.map((decision) => (
                  <article key={decision.id}>
                    <span className={`guard-decision ${decision.decision}`}>
                      {guardDecisionLabel[decision.decision] ?? decision.decision}
                    </span>
                    <strong>{decision.tool_id}</strong>
                    <small>
                      L{decision.action_level} · {decision.reason || decision.rule}
                    </small>
                  </article>
                ))}
              </div>
            </details>
          )}
        </section>
      )}

      <div className="progress-shell">
        <div className="progress-copy">
          <span>
            <ShieldCheck size={14} />
            原生 Agent 执行轨
          </span>
          <b>{task.progress}%</b>
        </div>
        <div className="progress-track">
          <i style={{ width: `${task.progress}%` }} className={task.status.toLowerCase()} />
        </div>
        {task.plan.length > 0 ? (
          <PlanRail plan={task.plan} />
        ) : (
          <div className="plan-loading">主控 Agent 正在生成执行计划…</div>
        )}
      </div>

      <div className="run-grid">
        <section className="panel timeline-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">执行活动</span>
              <h2>执行轨迹</h2>
            </div>
            <span className={`stream-state ${streamConnected ? "online" : ""}`}>
              <i />
              {task.status === "RUNNING" ? (streamConnected ? "实时同步" : "重新连接中") : "记录已封存"}
            </span>
          </header>
          <div className="timeline" ref={timelineRef}>
            {task.events.map((event, index) => (
              <article key={event.id} className={`timeline-item ${event.type}`}>
                <div className="timeline-axis">
                  <div className="timeline-icon">
                    <EventIcon type={event.type} />
                  </div>
                  {index < task.events.length - 1 && <i />}
                </div>
                <div className="timeline-card">
                  <header>
                    <strong>{event.title}</strong>
                    <time>{formatDate(event.created_at)}</time>
                  </header>
                  {event.detail && <p>{localizeEventDetail(event.detail)}</p>}
                </div>
              </article>
            ))}
            {task.status === "RUNNING" && (
              <div className="thinking-row">
                <span />
                <span />
                <span />
                Agent 正在分析当前证据
              </div>
            )}
          </div>
        </section>

        <section className="panel result-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">证据面板</span>
              <h2>发现预览</h2>
            </div>
            <div className="mini-stats">
              <span>
                <b>{task.findings.length}</b> 发现
              </span>
              <span>
                <b>{confirmed}</b> 已确认
              </span>
              <span className={highRisk ? "danger" : ""}>
                <b>{highRisk}</b> 高危
              </span>
            </div>
          </header>

          {task.status === "FAILED" && (
            <div className="failure-card">
              <CircleAlert size={18} />
              <div>
                <strong>任务没有完成，现场已保留</strong>
                <p>{task.error}</p>
              </div>
            </div>
          )}

          {(liveSummary || task.status === "RUNNING") && (
            <div className={`summary-card ${task.status.toLowerCase()}`}>
              <Sparkles size={17} />
              <p>
                {liveSummary ||
                  "探针会在授权范围内执行结构化同源请求；状态修改及 SQL 注入、XSS 等风险载荷先进入人工审批，批准后执行，拒绝后跳过。"}
              </p>
            </div>
          )}

          <div className="finding-preview-list">
            {task.findings.map((finding) => (
              <button
                key={finding.id}
                className="finding-preview"
                onClick={() => onOpenFinding(finding)}
              >
                <span className={`severity-line ${finding.severity.toLowerCase()}`} />
                <div className="finding-preview-copy">
                  <div>
                    <span className={`severity-badge ${finding.severity.toLowerCase()}`}>
                      {severityMeta[String(finding.severity || "").trim().toUpperCase() as keyof typeof severityMeta]?.label ?? finding.severity}
                    </span>
                    <span className={`status-badge ${finding.status.toLowerCase()}`}>
                      {findingStatusLabel[finding.status]}
                    </span>
                  </div>
                  <strong>{finding.title}</strong>
                  <small>
                    <code>{finding.endpoint}</code>
                    <span>{finding.cwe || finding.category}</span>
                  </small>
                </div>
                <ChevronRight size={16} />
              </button>
            ))}
            {task.findings.length === 0 && task.status === "RUNNING" && (
              <div className="empty-scan">
                <div className="radar">
                  <Radar size={34} />
                  <i />
                </div>
                <strong>证据探针执行中</strong>
                <p>发现会先进入候选区，通过证据完整性复核后再展示。</p>
              </div>
            )}
            {task.findings.length === 0 && task.status === "COMPLETED" && (
              <div className="empty-scan">
                <CircleCheck size={32} />
                <strong>当前检查面未形成发现</strong>
                <p>没有发现不等于没有漏洞，报告会明确记录本次覆盖边界。</p>
              </div>
            )}
          </div>

          <footer className="result-footer">
            <span>
              <TerminalSquare size={14} />
              {task.model_used ? `模型 ${task.model_used}` : "本地确定性基线"}
            </span>
            <span>
              <Clock3 size={14} />
              {formatDate(task.started_at)} —{" "}
              {task.finished_at ? formatDate(task.finished_at) : "执行中"}
            </span>
          </footer>
        </section>
      </div>
    </div>
  );
}

export function Workbench({
  organization,
  authProfiles,
  settings,
  tasks,
  activeTask,
  conversation,
  streamConnected,
  onOpenOrgModal,
  onValidateScope,
  onCreateTask,
  onSelectTask,
  onNewTask,
  onRetest,
  onCancel,
  onSteerTask,
  onSendTaskMessage,
  onContinueTask,
  onSteerWorker,
  onStopWorker,
  onDecideApproval,
  onAnswerQuestion,
  onRevokeApprovalGrant,
  onReleaseHoneypot,
  onOpenApprovals,
  onOpenFinding,
  onOpenSettings,
}: WorkbenchProps) {
  const { lang, t } = useI18n();
  const statusLabels = getTaskStatusLabel(lang);
  const [prompt, setPrompt] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [validating, setValidating] = useState(false);
  const [selectedTarget, setSelectedTarget] = useState("");
  const [executionMode, setExecutionMode] = useState<"web" | "autonomous">("web");
  const [engine, setEngine] = useState<"native" | "agent_loop" | "codex">("codex");
  const [useMcp, setUseMcp] = useState(true);
  const [useApiRecon, setUseApiRecon] = useState(true);
  const [useDomainRecon, setUseDomainRecon] = useState(true);
  const [usePathRecon, setUsePathRecon] = useState(true);
  const [selectedAuthProfileIds, setSelectedAuthProfileIds] = useState<
    string[]
  >([]);
  const [taskDetailView, setTaskDetailView] =
    useState<TaskDetailView>("conversation");
  const [taskRetests, setTaskRetests] = useState<Task[]>([]);
  const [taskCoverage, setTaskCoverage] = useState<CoverageMatrix | null>(null);
  const [taskDetailLoading, setTaskDetailLoading] = useState(false);
  const [taskDetailError, setTaskDetailError] = useState("");
  const [chatMessages, setChatMessages] = useState<
    { role: "user" | "assistant"; content: string }[]
  >([]);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatError, setChatError] = useState("");

  const targets = useMemo(() => {
    const values = (organization?.scopes ?? []).flatMap((scope) => {
      const trimmed = scope.trim();
      if (/^https?:\/\//i.test(trimmed)) return [trimmed];
      const singleHost = trimmed.match(
        /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/32)?$/,
      );
      if (singleHost) return [`http://${singleHost[1]}`];
      if (
        /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/i.test(trimmed) &&
        !trimmed.startsWith("*.")
      ) {
        return [`http://${trimmed}`];
      }
      return [];
    });
    return [...new Set(values)];
  }, [organization]);
  const canRunTask = Boolean(organization && targets.length > 0);
  const mcpEligible =
    settings.model_configured &&
    (settings.max_model_calls === 0 || settings.max_model_calls >= 2);
  const activeConversation = useMemo(() => {
    if (!activeTask) return [];
    return conversation.some((task) => task.id === activeTask.id)
      ? conversation
      : [activeTask];
  }, [activeTask, conversation]);
  const sessionTasks = useMemo(() => {
    const byId = new Map<string, Task>();
    const organizationId = organization?.id;
    if (!organizationId) return [];
    for (const task of tasks) {
      if (task.organization_id === organizationId) byId.set(task.id, task);
    }
    if (activeTask?.organization_id === organizationId) {
      byId.set(activeTask.id, activeTask);
    }
    for (const task of conversation) {
      if (task.organization_id === organizationId) byId.set(task.id, task);
    }
    return [...byId.values()];
  }, [activeTask, conversation, organization?.id, tasks]);

  useEffect(() => {
    if (!targets.includes(selectedTarget)) {
      setSelectedTarget(targets[0] ?? "");
    }
  }, [targets, selectedTarget]);

  useEffect(() => {
    if (!mcpEligible) setUseMcp(false);
  }, [mcpEligible]);

  useEffect(() => {
    const allowed = new Set(authProfiles.map((profile) => profile.id));
    setSelectedAuthProfileIds((current) =>
      current.filter((profileId) => allowed.has(profileId)),
    );
  }, [authProfiles]);

  useEffect(() => {
    setTaskDetailView("conversation");
  }, [activeTask?.id]);

  useEffect(() => {
    if (!activeTask?.id) {
      setTaskRetests([]);
      setTaskCoverage(null);
      setTaskDetailError("");
      return;
    }
    let disposed = false;
    setTaskDetailLoading(true);
    setTaskDetailError("");
    void Promise.all([
      endpoints.taskCoverageMatrix(activeTask.id),
      endpoints.taskRetests(activeTask.id),
    ])
      .then(([coverage, retests]) => {
        if (disposed) return;
        setTaskCoverage(coverage);
        setTaskRetests(retests.items);
      })
      .catch((caught) => {
        if (disposed) return;
        setTaskDetailError(
          caught instanceof Error ? caught.message : "任务详情数据加载失败",
        );
      })
      .finally(() => {
        if (!disposed) setTaskDetailLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [activeTask?.id, activeTask?.status]);

  async function submit() {
    const cleaned = prompt.trim();
    if (!canRunTask) {

      if (!cleaned || chatBusy) return;
      const history = [...chatMessages, { role: "user" as const, content: cleaned }];
      setChatMessages(history);
      setPrompt("");
      setChatError("");
      setChatBusy(true);
      try {
        const result = await endpoints.chat(
          history.map((item) => ({ role: item.role, content: item.content })),
        );
        setChatMessages((prev) => [
          ...prev,
          { role: "assistant", content: result.reply },
        ]);
      } catch (caught) {
        setChatError(
          caught instanceof ApiError ? caught.message : "对话失败，请检查模型设置与服务状态。",
        );
      } finally {
        setChatBusy(false);
      }
      return;
    }
    if (!organization || cleaned.length < 8 || submitting) return;
    setError("");
    setSubmitting(true);
    const hasTarget = /https?:\/\//i.test(cleaned);
    const completePrompt =
      hasTarget || !selectedTarget ? cleaned : `目标：${selectedTarget}\n${cleaned}`;
    try {
      await onCreateTask(
        completePrompt,
        executionMode,
        useMcp && mcpEligible,
        useApiRecon,
        useDomainRecon,
        usePathRecon,
        selectedAuthProfileIds,
        engine,
      );
      setPrompt("");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "任务创建失败，请检查服务端状态。");
    } finally {
      setSubmitting(false);
    }
  }

  async function validate() {
    setValidating(true);
    setError("");
    try {
      await onValidateScope();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "授权范围校验失败，请检查本地服务。");
    } finally {
      setValidating(false);
    }
  }

  if (activeTask) {
    return (
      <div className="task-detail-shell">
        <TaskDetailTabs
          active={taskDetailView}
          findingCount={activeTask.findings.length}
          retestCount={taskRetests.length}
          onSelect={setTaskDetailView}
        />
        <div className="chat-workspace task-detail-workspace">
          <main className="chat-main task-detail-mode">
            {taskDetailError && (
              <div className="inline-error task-detail-load-error">
                <CircleAlert size={15} />
                {taskDetailError}
              </div>
            )}
            <div className="task-detail-panel">
            {taskDetailView === "conversation" && (
              <ConversationRun
                conversation={activeConversation}
                streamConnected={streamConnected}
                onRetest={onRetest}
                onCancel={onCancel}
                onSteerTask={onSteerTask}
                onSendTaskMessage={onSendTaskMessage}
                onContinueTask={onContinueTask}
                onSteerWorker={onSteerWorker}
                onStopWorker={onStopWorker}
                onDecideApproval={onDecideApproval}
                onAnswerQuestion={onAnswerQuestion}
                onRevokeApprovalGrant={onRevokeApprovalGrant}
                onReleaseHoneypot={onReleaseHoneypot}
                onOpenApprovals={onOpenApprovals}
                onOpenFinding={onOpenFinding}
              />
            )}
            {taskDetailView === "overview" && (
              <TaskOverviewPane
                task={activeTask}
                coverage={taskCoverage}
                retests={taskRetests}
              />
            )}
            {taskDetailView === "findings" && (
              <TaskFindingsPane
                task={activeTask}
                onOpenFinding={onOpenFinding}
              />
            )}
            {taskDetailView === "retests" && (
              <TaskRetestsPane
                task={activeTask}
                retests={taskRetests}
                loading={taskDetailLoading}
                error={taskDetailError}
                onRetest={onRetest}
                onSelectTask={onSelectTask}
              />
            )}
            {taskDetailView === "coverage" && (
              <TaskCoveragePane
                coverage={taskCoverage}
                loading={taskDetailLoading}
                error={taskDetailError}
              />
            )}
            {taskDetailView === "execution" && (
              <TaskRun
                task={activeTask}
                streamConnected={streamConnected}
                onNewTask={onNewTask}
                onRetest={onRetest}
                onCancel={onCancel}
                onSteerTask={(message) => onSteerTask(activeTask.id, message)}
                onSteerWorker={(workerId, message) =>
                  onSteerWorker(activeTask.id, workerId, message)
                }
                onStopWorker={(workerId) =>
                  onStopWorker(activeTask.id, workerId)
                }
                onOpenApprovals={onOpenApprovals}
                onOpenFinding={onOpenFinding}
                onBackToConversation={() => setTaskDetailView("conversation")}
              />
            )}
            {taskDetailView === "report" && (
              <TaskReportPane task={activeTask} coverage={taskCoverage} />
            )}
            </div>
          </main>
          <aside className="task-detail-sidebar">
            <TaskSessionRail
              tasks={sessionTasks}
              activeTask={activeTask}
              onSelectTask={onSelectTask}
              onNewTask={onNewTask}
            />
            <ConversationExecutionCard
              task={activeTask}
              streamConnected={streamConnected}
            />
          </aside>
        </div>
      </div>
    );
  }

  return (
    <div className="chat-workspace">
      <main className="chat-main">
        <div className="workbench">
          <section className="hero-stage animate-in">
        <div className="hero-watermark">AIPENTEST</div>
        <div className="hero-title">
          <Logo size={42} />
          <div>
            <h1>
              {t("AI 渗透测试平台", "AI Pentest Platform")} <i>·</i>{" "}
              <span>{t("让它有证据地思考", "Evidence-First Autonomous Testing")}</span>
            </h1>
            <p>NATIVE AGENT / EVIDENCE FIRST / AUTHORIZED ONLY</p>
          </div>
        </div>

        <div className={`scope-banner ${organization ? "ready" : "warning"}`}>
          <span className="scope-accent" />
          <div className="scope-copy">
            {organization ? (
              <>
                <strong>
                  {t(`已授权 · ${organization.name}`, `Authorized · ${organization.name}`)}
                  <span>{t(`${organization.scopes.length} 个范围`, `${organization.scopes.length} scopes`)}</span>
                </strong>
                <p>
                  {t(
                    `授权依据：${organization.authorization_ref}。每次任务都会保存范围快照并重新校验。`,
                    `Authorization ref: ${organization.authorization_ref}. Scopes are snapshotted and re-verified on every run.`,
                  )}
                </p>
              </>
            ) : (
              <>
                <strong>{t("请先创建授权单位与专用工作目录", "Create an authorized organization first")}</strong>
                <p>{t("测试指令必须绑定到明确的授权范围，平台不接受未授权目标。", "Tasks must bind to an explicit authorized scope.")}</p>
              </>
            )}
          </div>
          <div className="scope-actions">
            <button className="btn btn-ghost" onClick={onOpenOrgModal}>
              <FolderLock size={14} />
              {organization ? t("配置工作目录", "Configure Scope") : t("新建授权单位", "New Organization")}
            </button>
            {organization && (
              <button className="btn btn-ghost" onClick={validate} disabled={validating}>
                <RefreshCw size={14} className={validating ? "spin" : ""} />
                {t("重新校验", "Re-verify")}
              </button>
            )}
          </div>
        </div>

        {chatMessages.length > 0 && (
          <div className="general-chat">
            {chatMessages.map((item, index) => (
              <div key={index} className={`general-chat-msg ${item.role}`}>
                <span className="general-chat-role">
                  {item.role === "user" ? t("我", "You") : t("主控 Agent", "Lead Agent")}
                </span>
                <div className="general-chat-content">{item.content}</div>
              </div>
            ))}
            {chatBusy && (
              <div className="general-chat-msg assistant pending">
                <span className="general-chat-role">{t("主控 Agent", "Lead Agent")}</span>
                <div className="general-chat-content">{t("思考中…", "Thinking…")}</div>
              </div>
            )}
          </div>
        )}

        <div className="composer-shell">
          <div className="composer-topline">
            <span className="composer-label">
              <Bot size={14} />
              {t("主控 Agent 指令", "Lead Agent Prompt")}
            </span>
            <span className="composer-hint">
              {t("状态修改与风险载荷 · 审批后执行", "State changes & risky probes · Approval gated")}
            </span>
          </div>
          <textarea
            rows={5}
            value={prompt}
            onChange={(event) => setPrompt(event.target.value)}
            onKeyDown={(event) => {
              if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
                event.preventDefault();
                void submit();
              }
            }}
            disabled={chatBusy || submitting}
            placeholder={
              canRunTask
                ? t(
                    "描述测试重点，例如：检查敏感文件暴露与调试接口，并验证是否存在直接证据…",
                    "Describe your test scope, e.g. audit sensitive file exposure, auth boundaries, and verify direct evidence…",
                  )
                : t(
                    "向主控 Agent 提问，例如：解释这段代码 / 帮我写个正则 / 总结这段日志…",
                    "Ask the Lead Agent a question, e.g. explain this code or summarize this log…",
                  )
            }
          />
          <div className="composer-bottom">
            <div className="composer-tools">
              <button
                className="square-btn"
                onClick={onOpenOrgModal}
                aria-label={t("配置授权范围", "Configure authorized scope")}
              >
                <Plus size={18} />
              </button>
              {canRunTask && targets.length > 0 && (
                <label className="target-pill">
                  <Target size={13} />
                  <span>{t("目标", "Target")}</span>
                  <select
                    value={selectedTarget}
                    onChange={(event) => setSelectedTarget(event.target.value)}
                    aria-label={t("默认目标入口", "Default target")}
                  >
                    {targets.map((target) => (
                      <option key={target} value={target}>
                        {target.replace(/^https?:\/\//, "")}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {canRunTask && authProfiles.length > 0 && (
                <label
                  className="target-pill"
                  title={t(
                    "绑定认证身份；服务端会把对应 Authorization/Cookie 注入请求，不会把密钥发送给模型。可多选以进行身份差分。",
                    "Bind auth identities; Authorization/Cookie headers are injected server-side without exposing secrets to the model.",
                  )}
                >
                  <ShieldCheck size={13} />
                  <span>{t("身份", "Identity")}</span>
                  <select
                    multiple
                    size={Math.min(2, authProfiles.length)}
                    value={selectedAuthProfileIds}
                    onChange={(event) =>
                      setSelectedAuthProfileIds(
                        Array.from(event.target.selectedOptions).map(
                          (option) => option.value,
                        ),
                      )
                    }
                    aria-label={t("绑定认证身份", "Bind auth identity")}
                  >
                    {authProfiles.map((profile) => (
                      <option key={profile.id} value={profile.id}>
                        {profile.name} · {profile.role}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <button
                className={`model-pill ${settings.model_configured ? "connected" : ""}`}
                onClick={onOpenSettings}
                title={t("模型设置", "Model settings")}
              >
                <Sparkles size={13} />
                {settings.model_configured ? settings.model_name : t("Native 基线", "Native Baseline")}
              </button>
              {canRunTask && (
                <>
              <label
                className="execution-mode-pill"
                title={t(
                  "执行引擎：\n· Native 流水线＝固定阶段+规则探针，最快最稳\n· Agent Loop＝模型多轮自主决定请求，速度中等\n· Codex 主 Agent＝内置 Codex 当大脑，推理最强但最慢",
                  "Execution Engine:\n· Native Pipeline = deterministic stages & rules (fastest)\n· Agent Loop = multi-turn model exploration\n· Codex Lead Agent = strongest reasoning via controlled MCP",
                )}
              >
                <Bot size={13} />
                <select
                  value={engine}
                  onChange={(event) =>
                    setEngine(
                      event.target.value as "native" | "agent_loop" | "codex",
                    )
                  }
                >
                  <option value="codex">{t("Codex 主 Agent（最强推理·最慢）", "Codex Lead Agent (Deepest)")}</option>
                  <option value="agent_loop">{t("Agent Loop（模型多轮探索）", "Agent Loop (Multi-Turn)")}</option>
                  <option value="native">{t("Native 流水线（快·稳·规则）", "Native Pipeline (Fast · Rules)")}</option>
                </select>
              </label>
              <label className="execution-mode-pill" title={t("执行架构", "Orchestration mode")}>
                <Bot size={13} />
                <select
                  value={executionMode}
                  onChange={(event) =>
                    setExecutionMode(event.target.value as "web" | "autonomous")
                  }
                >
                  <option value="web">{t("主控 Agent", "Lead Agent")}</option>
                  <option value="autonomous">{t("自主协作（受控）", "Autonomous Team")}</option>
                </select>
              </label>
              <label
                className={`mcp-optin-pill ${useMcp ? "active" : ""} ${
                  mcpEligible ? "" : "disabled"
                }`}
                title={
                  mcpEligible
                    ? t(
                        "最多 4 次，同一 MCP 最多 2 次；只调用声明 readOnlyHint=true 或命中受信任只读清单的工具，可在多个 MCP 间交叉补充。远程 HTTP 服务行为不由本机沙箱控制，仅接入可信服务。",
                        "Read-only MCP tool calls (max 4 per run, max 2 per server).",
                      )
                    : t(
                        "需要配置模型，并将最大模型调用次数设为至少 2 次",
                        "Requires a configured model with max model calls >= 2",
                      )
                }
              >
                <input
                  type="checkbox"
                  checked={useMcp && mcpEligible}
                  disabled={!mcpEligible}
                  onChange={(event) => setUseMcp(event.target.checked)}
                  aria-label={t("允许 Agent 调用 MCP 只读工具", "Allow read-only MCP tools")}
                />
                <Wrench size={12} />
                <span>{t("MCP 只读", "MCP Read-Only")}</span>
              </label>
              <label
                className={`mcp-optin-pill ${useApiRecon ? "active" : ""}`}
                title={t(
                  "采集同源 HTML/JavaScript，静态提取 API 与前端路由；不绕过登录，不执行浏览器运行时枚举。",
                  "Collect same-origin HTML/JS to extract APIs and frontend routes.",
                )}
              >
                <input
                  type="checkbox"
                  checked={useApiRecon}
                  onChange={(event) => setUseApiRecon(event.target.checked)}
                  aria-label={t("启用 API Recon 静态脚本采集", "Enable API Recon")}
                />
                <SearchCode size={12} />
                <span>API Recon</span>
              </label>
              <label
                className={`mcp-optin-pill ${useDomainRecon ? "active" : ""}`}
                title={t(
                  "通过证书透明日志和 DNS-over-HTTPS 发现授权范围内域名与地址；仅执行只读查询。",
                  "Passive read-only CT log and DoH discovery within authorized scope.",
                )}
              >
                <input
                  type="checkbox"
                  checked={useDomainRecon}
                  onChange={(event) => setUseDomainRecon(event.target.checked)}
                  aria-label={t("启用域名与 DNS 侦察", "Enable Domain Recon")}
                />
                <Globe2 size={12} />
                <span>{t("域名侦察", "Domain Recon")}</span>
              </label>
              <label
                className={`mcp-optin-pill ${usePathRecon ? "active" : ""}`}
                title={t(
                  "用固定小词表执行受控同源 GET 探测，先排除软 404，再按预算记录 2xx/3xx/401/403 入口。",
                  "Controlled same-origin GET path discovery with soft-404 filtering.",
                )}
              >
                <input
                  type="checkbox"
                  checked={usePathRecon}
                  onChange={(event) => setUsePathRecon(event.target.checked)}
                  aria-label={t("启用主动路径发现", "Enable Active Paths")}
                />
                <Radar size={12} />
                <span>{t("主动路径", "Active Paths")}</span>
              </label>
                </>
              )}
            </div>
            <button
              className="send-btn"
              onClick={() => void submit()}
              disabled={
                canRunTask
                  ? prompt.trim().length < 8 || submitting
                  : prompt.trim().length < 1 || chatBusy
              }
              aria-label={canRunTask ? t("启动任务", "Start task") : t("发送对话", "Send message")}
            >
              {(canRunTask ? submitting : chatBusy) ? (
                <LoaderCircle size={19} className="spin" />
              ) : (
                <ArrowRight size={19} />
              )}
            </button>
          </div>
        </div>
        {error && (
          <div className="inline-error">
            <CircleAlert size={15} />
            {error}
          </div>
        )}
        {!canRunTask && chatError && (
          <div className="inline-error">
            <CircleAlert size={15} />
            {chatError}
          </div>
        )}

        <div className="quick-row">
          <span>{t("快速指令", "Quick Prompts")}</span>
          {quickPrompts.map((item) => (
            <button
              key={item.zhLabel}
              onClick={() => setPrompt(t(item.zhText, item.enText))}
            >
              {t(item.zhLabel, item.enLabel)}
            </button>
          ))}
        </div>

        <p className="safety-line">
          <ShieldCheck size={13} />
          {t(
            "模型不能直接访问 Shell；工具参数在边界校验，失败会保留现场并明确标记，不会自动当作成功。",
            "Models cannot access the host shell; all tool calls are scope-checked and audited with explicit failure markers.",
          )}
        </p>

        {tasks.length > 0 && (
          <div className="recent-strip">
            <div className="recent-title">
              <Clock3 size={14} />
              {t("最近任务", "Recent Tasks")}
            </div>
            {tasks.slice(0, 3).map((task) => (
              <button key={task.id} className="recent-task" onClick={() => onSelectTask(task.id)}>
                <span className={`recent-dot ${task.status.toLowerCase()}`} />
                <span>
                  <strong>{task.prompt}</strong>
                  <small>
                    {statusLabels[task.status]} · {formatDate(task.created_at, lang)}
                  </small>
                </span>
                <ChevronRight size={15} />
              </button>
            ))}
          </div>
        )}
          </section>
        </div>
      </main>
      <TaskSessionRail
        tasks={sessionTasks}
        activeTask={activeTask}
        onSelectTask={onSelectTask}
        onNewTask={onNewTask}
      />
    </div>
  );
}
