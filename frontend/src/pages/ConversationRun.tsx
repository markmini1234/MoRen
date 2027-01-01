import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  Activity,
  ArrowUp,
  Bot,
  Check,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Clock3,
  Download,
  FileSearch,
  LoaderCircle,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Target,
  TerminalSquare,
  Wrench,
  XCircle,
} from "lucide-react";
import { Logo } from "../components/Logo";
import { ApprovalActions } from "../components/ApprovalActions";
import { OperatorQuestionCard } from "../components/OperatorQuestionCard";
import { ProtectionBanners, extractProtection } from "../components/ProtectionStatus";
import { endpoints } from "../api";
import {
  findingStatusLabel,
  formatDate,
  severityMeta,
  taskStatusLabel,
} from "../labels";
import type {
  Approval,
  ApprovalGrant,
  ApprovalScope,
  Finding,
  PlanStep,
  TaskDetail,
  TaskEvent,
  TaskQaMessage,
} from "../types";

interface ConversationRunProps {
  conversation: TaskDetail[];
  streamConnected: boolean;
  onRetest: (taskId: string) => Promise<void>;
  onCancel: (taskId: string) => Promise<void>;
  onSteerTask: (
    taskId: string,
    message: string,
    mode?: "immediate" | "queue",
  ) => Promise<void>;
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
}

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

const steerableModes = new Set(["web", "source", "autonomous"]);
const runningStatuses = new Set([
  "QUEUED",
  "RUNNING",
  "AWAITING_APPROVAL",
  "AWAITING_INPUT",
]);

const followupSuggestions = [
  "优先复核待确认发现，并补充可复现证据",
  "沿认证上下文、权限边界与 API 参数继续深挖",
  "检查上一轮未覆盖的问题域与业务逻辑",
];

type ComposerMode = "ask" | "queue" | "steer" | "continue";

const planStatusLabel: Record<PlanStep["status"], string> = {
  pending: "等待调度",
  queued: "排队中",
  running: "执行中",
  completed: "已完成",
  failed: "执行失败",
  needs_review: "等待人工审核",
  skipped: "已跳过",
};

function eventInStepWindow(
  event: TaskEvent,
  step: PlanStep,
): boolean {
  if (!step.started_at) return false;
  const created = Date.parse(event.created_at);
  const started = Date.parse(step.started_at);
  const finished = step.finished_at
    ? Date.parse(step.finished_at)
    : Number.POSITIVE_INFINITY;
  return created >= started && created <= finished;
}

function PlanRail({ task }: { task: TaskDetail }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const stageArtifacts = task.stage_artifacts ?? [];
  const workflowRoute = task.coverage?.workflow_route as
    | { route?: string; reason?: string; confidence?: string }
    | undefined;
  const budget = task.coverage?.budget as
    | { model_calls_used?: number }
    | undefined;
  const modelUsage = task.coverage?.model_usage as
    | { total_tokens?: number }
    | undefined;
  return (
    <div className="plan-rail conversation-plan-rail">
      {task.plan.map((step, index) => {
        const artifact = [...stageArtifacts]
          .reverse()
          .find((item) => item.stage_id === step.id);
        const knowledgeEvents = task.events.filter(
          (event) =>
            event.type === "knowledge" &&
            (event.payload.stage_id === step.id ||
              eventInStepWindow(event, step)),
        );
        const toolEvents = task.events.filter(
          (event) =>
            event.type === "tool" &&
            eventInStepWindow(event, step),
        );
        const stepFindings = task.findings.filter((finding) =>
          eventInStepWindow(
            {
              created_at: finding.created_at,
            } as TaskEvent,
            step,
          ),
        );
        const isExpanded = expanded === step.id;
        return (
          <div
            key={step.id}
            className={`plan-step ${step.status} ${
              isExpanded ? "expanded" : ""
            }`}
          >
            <button
              type="button"
              className="plan-step-summary"
              title={step.description}
              onClick={() =>
                setExpanded(isExpanded ? null : step.id)
              }
            >
              <div className="plan-dot">
                {step.status === "completed" ? (
                  <Check size={12} />
                ) : step.status === "running" ? (
                  <LoaderCircle size={12} className="spin" />
                ) : (
                  <span>{index + 1}</span>
                )}
              </div>
              <div>
                <strong>{step.title}</strong>
                <small>
                  {step.role_title
                    ? `${step.role_title} · ${step.agent}`
                    : step.agent}
                  {" · "}
                  {planStatusLabel[step.status]}
                </small>
              </div>
              <ChevronRight
                size={13}
                className={`plan-step-chevron ${
                  isExpanded ? "expanded" : ""
                }`}
              />
            </button>
            {isExpanded && (
              <div className="plan-step-detail">
                {workflowRoute && (
                  <section>
                    <span>工作流决策</span>
                    <p>
                      {workflowRoute.route === "direct_validation"
                        ? "验证优先路由"
                        : "标准分析路由"}
                      {" · "}
                      {workflowRoute.confidence || "medium"}
                      {" · "}
                      {workflowRoute.reason || "未记录决策原因"}
                    </p>
                  </section>
                )}
                <section>
                  <span>Agent 正在执行</span>
                  <p>
                    {step.description ||
                      artifact?.role_name ||
                      step.title}
                  </p>
                </section>
                <section>
                  <span>知识库资源</span>
                  <p>
                    {knowledgeEvents.length > 0
                      ? knowledgeEvents
                          .map((event) => event.title)
                          .join(" · ")
                      : "本阶段未查询知识库"}
                  </p>
                </section>
                <section>
                  <span>工具调用</span>
                  <p>
                    {toolEvents.length > 0
                      ? toolEvents
                          .map((event) => event.title)
                          .join(" · ")
                      : "本阶段未调用外部工具"}
                  </p>
                </section>
                <section>
                  <span>发现与证据</span>
                  <p>
                    {artifact
                      ? `输出 ${Object.keys(artifact.outputs).join(" / ")}`
                      : "尚未生成阶段产物"}
                    {stepFindings.length > 0
                      ? ` · ${stepFindings.length} 条发现`
                      : ""}
                  </p>
                </section>
                <section>
                  <span>耗时与模型</span>
                  <p>
                    {step.duration_seconds != null
                      ? `${step.duration_seconds.toFixed(1)} 秒`
                      : "未完成或未记录耗时"}
                    {" · "}
                    {budget?.model_calls_used ?? 0}
                    {" 次模型调用（任务累计） · "}
                    {modelUsage?.total_tokens != null
                      ? `${modelUsage.total_tokens} Tokens`
                      : "Token 未由模型接口返回"}
                  </p>
                </section>
              </div>
            )}
            {index < task.plan.length - 1 && <i />}
          </div>
        );
      })}
    </div>
  );
}

function EventIcon({ type }: { type: TaskEvent["type"] }) {
  if (type === "finding") return <FileSearch size={14} />;
  if (type === "tool") return <Wrench size={14} />;
  if (type === "error") return <XCircle size={14} />;
  if (type === "agent") return <Bot size={14} />;
  return <Activity size={14} />;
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

function InlineApproval({
  approval,
  onDecision,
  onOpenApprovals,
}: {
  approval: Approval;
  onDecision: (
    approvalId: string,
    approved: boolean,
    scope: ApprovalScope,
  ) => Promise<void>;
  onOpenApprovals: () => void;
}) {
  return (
    <div className="conversation-approval-inline">
      <div className="conversation-approval-copy">
        <span className="approval-level-badge">L{approval.level}</span>
        <strong>{approval.action}</strong>
        <code>{approval.target}</code>
        <p>{approval.reason}</p>
      </div>
      <ApprovalActions approvalId={approval.id} onDecision={onDecision} />
      <button
        type="button"
        className="approval-record-link"
        onClick={onOpenApprovals}
      >
        查看完整审批记录
        <ChevronRight size={12} />
      </button>
    </div>
  );
}

function EventRow({
  event,
  approval,
  onDecision,
  onOpenApprovals,
}: {
  event: TaskEvent;
  approval?: Approval;
  onDecision: (
    approvalId: string,
    approved: boolean,
    scope: ApprovalScope,
  ) => Promise<void>;
  onOpenApprovals: () => void;
}) {
  const payload = event.payload ?? {};
  const payloadText = Object.keys(payload).length
    ? JSON.stringify(payload, null, 2)
    : "";
  return (
    <article className={`conversation-event ${event.type}`}>
      <span className="conversation-event-icon">
        <EventIcon type={event.type} />
      </span>
      <div>
        <header>
          <strong>{event.title}</strong>
          <time>{formatDate(event.created_at)}</time>
        </header>
        {event.detail && <p>{localizeEventDetail(event.detail)}</p>}
        {approval && (
          <InlineApproval
            approval={approval}
            onDecision={onDecision}
            onOpenApprovals={onOpenApprovals}
          />
        )}
        {payloadText && (
          <details className="event-payload">
            <summary>查看操作参数与证据</summary>
            <pre>
              {payloadText.length > 4000
                ? `${payloadText.slice(0, 4000)}\n…`
                : payloadText}
            </pre>
          </details>
        )}
      </div>
    </article>
  );
}

function TaskTurn({
  task,
  latest,
  streamConnected,
  onSteerWorker,
  onStopWorker,
  onDecideApproval,
  onAnswerQuestion,
  onRevokeApprovalGrant,
  onReleaseHoneypot,
  approvalGrants,
  onOpenFinding,
  onOpenApprovals,
}: {
  task: TaskDetail;
  latest: boolean;
  streamConnected: boolean;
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
  approvalGrants: ApprovalGrant[];
  onOpenFinding: (finding: Finding) => void;
  onOpenApprovals: () => void;
}) {
  const [workerSteerId, setWorkerSteerId] = useState<string | null>(null);
  const [workerSteerText, setWorkerSteerText] = useState("");
  const [workerBusy, setWorkerBusy] = useState("");
  const [workerError, setWorkerError] = useState("");
  const [grantBusy, setGrantBusy] = useState("");
  const [grantError, setGrantError] = useState("");

  const confirmed = task.findings.filter(
    (finding) => finding.status === "CONFIRMED",
  ).length;
  const needsReview = task.findings.filter(
    (finding) => finding.status === "NEEDS_REVIEW",
  ).length;
  const falsePositive = task.findings.filter(
    (finding) => finding.status === "FALSE_POSITIVE",
  ).length;
  const highRisk = task.findings.filter(
    (finding) =>
      finding.severity === "CRITICAL" || finding.severity === "HIGH",
  ).length;
  const runtime = task.runtime ?? {
    intents: [],
    workers: [],
    tool_decisions: [],
  };
  const visibleIntents = [...runtime.intents].reverse().slice(0, 6);
  const visibleWorkers = [...runtime.workers].reverse().slice(0, 8);
  const visibleDecisions = runtime.tool_decisions.slice(0, 8);
  const pendingApprovals = task.approvals.filter(
    (approval) => approval.status === "PENDING",
  );
  const approvalById = new Map(
    pendingApprovals.map((approval) => [approval.id, approval]),
  );
  const eventApprovalIds = new Set(
    task.events
      .map((event) => event.payload?.approval_id)
      .filter((value): value is string => typeof value === "string"),
  );
  const orphanApprovals = pendingApprovals.filter(
    (approval) => !eventApprovalIds.has(approval.id),
  );
  const liveSummary =
    task.findings.length > 0
      ? `当前共 ${task.findings.length} 条发现：已确认 ${confirmed} 条，待复核 ${needsReview} 条，误报 ${falsePositive} 条，其中高危/严重 ${highRisk} 条。`
      : task.result_summary;

  async function submitWorkerSteering(event: FormEvent) {
    event.preventDefault();
    const message = workerSteerText.trim();
    if (!workerSteerId || message.length < 4 || workerBusy) return;
    setWorkerError("");
    setWorkerBusy(workerSteerId);
    try {
      await onSteerWorker(task.id, workerSteerId, message);
      setWorkerSteerText("");
      setWorkerSteerId(null);
    } catch (caught) {
      setWorkerError(
        caught instanceof Error ? caught.message : "子 Agent 纠偏失败",
      );
    } finally {
      setWorkerBusy("");
    }
  }

  async function stopWorker(workerId: string) {
    if (workerBusy) return;
    setWorkerError("");
    setWorkerBusy(workerId);
    try {
      await onStopWorker(task.id, workerId);
    } catch (caught) {
      setWorkerError(
        caught instanceof Error ? caught.message : "子 Agent 停止失败",
      );
    } finally {
      setWorkerBusy("");
    }
  }

  async function revokeGrant(grantId: string) {
    if (grantBusy) return;
    setGrantError("");
    setGrantBusy(grantId);
    try {
      await onRevokeApprovalGrant(grantId);
    } catch (caught) {
      setGrantError(
        caught instanceof Error ? caught.message : "撤销会话授权失败",
      );
    } finally {
      setGrantBusy("");
    }
  }

  return (
    <div className="conversation-turn">
      <article className="chat-message operator-message">
        <div className="chat-avatar operator-avatar">人</div>
        <div className="chat-bubble operator-bubble">
          <header>
            <strong>操作员</strong>
            <time>{formatDate(task.created_at)}</time>
          </header>
          <p>{task.prompt}</p>
          <footer>
            <span>
              <Target size={12} />
              {task.target}
            </span>
            <span>
              {task.mode === "source"
                ? "源码深挖"
                : task.mode === "autonomous"
                  ? "自主协作"
                  : "主控 Agent"}
            </span>
          </footer>
        </div>
      </article>

      {task.steering.map((message) => (
        <article
          key={message.id}
          className="chat-message operator-message steering-message"
        >
          <div className="chat-avatar operator-avatar">人</div>
          <div className="chat-bubble operator-bubble">
            <header>
              <strong>运行中纠偏</strong>
              <time>{formatDate(message.created_at)}</time>
            </header>
            <p>{message.message}</p>
            <footer>
              <span>
                {message.status === "applied"
                  ? "主控 Agent 已应用"
                  : message.status === "unapplied"
                    ? "任务结束前未应用"
                    : "等待 Planner 读取"}
              </span>
            </footer>
          </div>
        </article>
      ))}

      <article className="chat-message agent-message">
        <div className="chat-avatar agent-avatar">
          <Logo size={28} />
        </div>
        <div className="agent-bubble">
          <header className="agent-message-head">
            <div>
              <strong>墨刃主控 Agent</strong>
              <span className={`task-state ${task.status.toLowerCase()}`}>
                {task.status === "RUNNING" && <i className="pulse-dot" />}
                {taskStatusLabel[task.status]}
              </span>
            </div>
            <span>{task.progress}%</span>
          </header>
          <div className="agent-progress-track">
            <i
              style={{ width: `${task.progress}%` }}
              className={task.status.toLowerCase()}
            />
          </div>

          {task.status === "FAILED" && (
            <div className="failure-card conversation-failure">
              <CircleAlert size={18} />
              <div>
                <strong>任务没有完成，现场已保留</strong>
                <p>{task.error}</p>
              </div>
            </div>
          )}

          <ProtectionBanners
            coverage={task.coverage}
            onReleaseHoneypot={
              extractProtection(task.coverage).honeypotActive
                ? () => onReleaseHoneypot(task.id)
                : undefined
            }
          />

          <p className={`agent-conclusion ${task.status.toLowerCase()}`}>
            {liveSummary ||
              (task.status === "RUNNING"
                ? "主控 Agent 正在组织子 Agent 执行，并持续记录可复核证据。"
                : task.result_summary ||
                  "本轮任务已结束；可以继续输入新的验证方向进行深挖。")}
          </p>

          {latest && approvalGrants.length > 0 && (
            <section className="conversation-grant-strip">
              <div>
                <ShieldCheck size={15} />
                <span>
                  <strong>本会话审批授权生效中</strong>
                  <small>
                    授权范围与硬拒绝规则仍会执行，可随时撤销。
                  </small>
                </span>
              </div>
              <div className="conversation-grant-actions">
                {approvalGrants.map((grant) => (
                  <button
                    key={grant.id}
                    type="button"
                    className="btn btn-small btn-ghost"
                    disabled={grantBusy === grant.id}
                    onClick={() => void revokeGrant(grant.id)}
                  >
                    {grantBusy === grant.id
                      ? "撤销中…"
                      : `撤销${grant.scope === "conversation" ? "全部审批" : "同类审批"}授权`}
                  </button>
                ))}
              </div>
              {grantError && (
                <div className="approval-decision-error">
                  <CircleAlert size={13} />
                  {grantError}
                </div>
              )}
            </section>
          )}

          {latest &&
            orphanApprovals.map((approval) => (
              <InlineApproval
                key={approval.id}
                approval={approval}
                onDecision={onDecideApproval}
                onOpenApprovals={onOpenApprovals}
              />
            ))}

          {latest &&
            (task.questions ?? [])
              .filter((question) => question.status === "PENDING")
              .map((question) => (
                <OperatorQuestionCard
                  key={question.id}
                  question={question}
                  onAnswer={onAnswerQuestion}
                />
              ))}

          {task.status === "AWAITING_APPROVAL" &&
            latest &&
            pendingApprovals.length === 0 && (
              <button className="btn btn-gold" onClick={onOpenApprovals}>
                <ShieldCheck size={14} />
                打开审批记录
              </button>
            )}

          <details className="agent-operation-panel" hidden>
            <summary>
              <span>
                <TerminalSquare size={14} />
                进度与操作详情
              </span>
              <em>
                {task.plan.length} 阶段 · {task.events.length} 条记录
              </em>
            </summary>

            {task.plan.length > 0 ? (
              <PlanRail task={task} />
            ) : (
              <p className="agent-empty-note">主控 Agent 正在生成执行计划…</p>
            )}

            {task.todos.length > 0 && (
              <div className="agent-runtime-section">
                <h4>规划待办 {task.todos.length}</h4>
                <ul className="conversation-todo-list">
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
              </div>
            )}

            {(runtime.intents.length > 0 ||
              runtime.workers.length > 0 ||
              runtime.tool_decisions.length > 0) && (
              <div className="agent-runtime-section">
                <header>
                  <div>
                    <h4>Planner × Worker 协作</h4>
                    <small>
                      {runtime.intents.length} Intent · {runtime.workers.length}{" "}
                      Worker
                    </small>
                  </div>
                  <span className="honest-badge">事件驱动</span>
                </header>
                {workerError && (
                  <div className="inline-error">{workerError}</div>
                )}
                <div className="conversation-runtime-grid">
                  <div>
                    <h5>Intent 队列</h5>
                    {visibleIntents.length > 0 ? (
                      <div className="conversation-runtime-list">
                        {visibleIntents.map((intent) => (
                          <article key={intent.id}>
                            <span
                              className={`runtime-status ${intent.status.toLowerCase()}`}
                            >
                              {runtimeStatusLabel[intent.status] ??
                                intent.status}
                            </span>
                            <div>
                              <strong>{intent.objective}</strong>
                              <small>
                                {intent.agent} ·{" "}
                                {intentSourceLabel[intent.source] ??
                                  intent.source}{" "}
                                · {intent.paths.length} 条路径
                              </small>
                            </div>
                          </article>
                        ))}
                      </div>
                    ) : (
                      <p className="agent-empty-note">尚未派发 Intent。</p>
                    )}
                  </div>
                  <div>
                    <h5>子 Agent 控制</h5>
                    {visibleWorkers.length > 0 ? (
                      <div className="conversation-runtime-list">
                        {visibleWorkers.map((worker) => {
                          const active = ["PENDING", "RUNNING"].includes(
                            worker.status,
                          );
                          return (
                            <article
                              key={worker.id}
                              className={worker.status.toLowerCase()}
                            >
                              <div className="conversation-worker-copy">
                                <span
                                  className={`runtime-status ${worker.status.toLowerCase()}`}
                                >
                                  {runtimeStatusLabel[worker.status] ??
                                    worker.status}
                                </span>
                                <div>
                                  <strong>
                                    {worker.agent} ·{" "}
                                    {worker.objective || "受控检查"}
                                  </strong>
                                  <small>{worker.paths.length} 条路径</small>
                                </div>
                              </div>
                              {active && (
                                <div className="conversation-worker-actions">
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-small"
                                    disabled={workerBusy === worker.id}
                                    onClick={() =>
                                      setWorkerSteerId((current) =>
                                        current === worker.id
                                          ? null
                                          : worker.id,
                                      )
                                    }
                                  >
                                    <Sparkles size={12} />
                                    纠偏
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-danger btn-small"
                                    disabled={workerBusy === worker.id}
                                    onClick={() => void stopWorker(worker.id)}
                                  >
                                    {workerBusy === worker.id ? "处理中" : "停止"}
                                  </button>
                                </div>
                              )}
                              {workerSteerId === worker.id && (
                                <form
                                  className="conversation-worker-form"
                                  onSubmit={(event) =>
                                    void submitWorkerSteering(event)
                                  }
                                >
                                  <input
                                    value={workerSteerText}
                                    onChange={(event) =>
                                      setWorkerSteerText(event.target.value)
                                    }
                                    placeholder="只调整这个子 Agent 的后续路径…"
                                    aria-label={`纠偏 ${worker.agent}`}
                                    autoFocus
                                  />
                                  <button
                                    className="btn btn-gold btn-small"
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
                      <p className="agent-empty-note">
                        当前没有可控制的子 Agent。
                      </p>
                    )}
                  </div>
                </div>
                {visibleDecisions.length > 0 && (
                  <details className="conversation-guard-trail">
                    <summary>
                      工具门禁决策 {runtime.tool_decisions.length}
                    </summary>
                    <div>
                      {visibleDecisions.map((decision) => (
                        <article key={decision.id}>
                          <span
                            className={`guard-decision ${decision.decision}`}
                          >
                            {guardDecisionLabel[decision.decision] ??
                              decision.decision}
                          </span>
                          <strong>{decision.tool_id}</strong>
                          <small>
                            L{decision.action_level} ·{" "}
                            {decision.reason || decision.rule}
                          </small>
                        </article>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            )}

            <div className="agent-events-block">
              <h4>执行事件 {task.events.length}</h4>
              <div className="conversation-event-list">
                {task.events.map((event) => {
                  const approvalId =
                    typeof event.payload?.approval_id === "string"
                      ? event.payload.approval_id
                      : "";
                  return (
                    <EventRow
                      key={event.id}
                      event={event}
                      approval={approvalById.get(approvalId)}
                      onDecision={onDecideApproval}
                      onOpenApprovals={onOpenApprovals}
                    />
                  );
                })}
                {task.events.length === 0 && (
                  <p className="agent-empty-note">等待首批执行事件。</p>
                )}
                {task.status === "RUNNING" && (
                  <div className="thinking-row">
                    <span />
                    <span />
                    <span />
                    {streamConnected
                      ? "主控 Agent 正在根据最新事件继续规划"
                      : "实时连接重连中，已保存的记录仍可见"}
                  </div>
                )}
              </div>
            </div>
          </details>

          {task.findings.length > 0 && (
            <div className="conversation-findings">
              <header>
                <strong>本轮发现</strong>
                <span>
                  {task.findings.length} 条 · {needsReview} 条待复核
                </span>
              </header>
              {task.findings.map((finding) => (
                <button
                  key={finding.id}
                  className="finding-preview"
                  onClick={() => onOpenFinding(finding)}
                >
                  <span
                    className={`severity-line ${finding.severity.toLowerCase()}`}
                  />
                  <div className="finding-preview-copy">
                    <div>
                      <span
                        className={`severity-badge ${finding.severity.toLowerCase()}`}
                      >
                        {severityMeta[String(finding.severity || "").trim().toUpperCase() as keyof typeof severityMeta]?.label ?? finding.severity}
                      </span>
                      <span
                        className={`status-badge ${finding.status.toLowerCase()}`}
                      >
                        {findingStatusLabel[finding.status]}
                      </span>
                    </div>
                    <strong>{finding.title}</strong>
                    <small>
                      <code>{finding.endpoint}</code>
                      <span>{finding.cwe || finding.category}</span>
                    </small>
                  </div>
                  <ChevronRight size={15} />
                </button>
              ))}
            </div>
          )}

          {task.findings.length === 0 && task.status === "COMPLETED" && (
            <div className="agent-empty-findings">
              <CircleCheck size={16} />
              <span>本轮覆盖未形成发现，覆盖边界已保留。</span>
            </div>
          )}

          <footer className="agent-message-footer">
            <span>
              <Clock3 size={12} />
              {formatDate(task.started_at)} —{" "}
              {task.finished_at ? formatDate(task.finished_at) : "执行中"}
            </span>
            <span>
              <Bot size={12} />
              {task.model_used ? task.model_used : "本地确定性基线"}
            </span>
          </footer>
        </div>
      </article>
    </div>
  );
}

export function ConversationExecutionCard({
  task,
  streamConnected,
}: {
  task: TaskDetail;
  streamConnected: boolean;
}) {
  const runtime = task.runtime ?? {
    intents: [],
    workers: [],
    tool_decisions: [],
  };
  const activeWorkers = runtime.workers.filter((worker) =>
    ["PENDING", "RUNNING"].includes(worker.status),
  ).length;
  const recentEvents = [...task.events].slice(-6).reverse();

  return (
    <aside className="conversation-execution-side">
      <header className="conversation-execution-head">
        <div>
          <span className="eyebrow">EXECUTION</span>
          <h2>执行进度</h2>
        </div>
        <span className={`task-state ${task.status.toLowerCase()}`}>
          {task.status === "RUNNING" && <i className="pulse-dot" />}
          {taskStatusLabel[task.status]}
        </span>
      </header>
      <div className="conversation-execution-progress">
        <div>
          <strong>{task.progress}%</strong>
          <span>{task.phase || "—"}</span>
        </div>
        <div className="agent-progress-track">
          <i
            style={{ width: `${task.progress}%` }}
            className={task.status.toLowerCase()}
          />
        </div>
      </div>
      <div className="conversation-execution-stats">
        <span>{task.plan.length} 阶段</span>
        <span>{task.events.length} 事件</span>
        <span>{runtime.workers.length} Worker</span>
        <span>{activeWorkers} 活跃</span>
      </div>
      <div className="conversation-execution-body">
        {task.plan.length > 0 ? (
          <PlanRail task={task} />
        ) : (
          <p className="agent-empty-note">主控 Agent 正在生成执行计划…</p>
        )}

        {task.todos.length > 0 && (
          <section className="conversation-execution-block">
            <h3>规划待办 {task.todos.length}</h3>
            <ul className="conversation-todo-list">
              {task.todos.slice(0, 6).map((todo) => (
                <li key={todo.id} className={todo.status.toLowerCase()}>
                  <i />
                  <span>{todo.content}</span>
                  <em>{todo.status.toLowerCase() === "completed" ? "已完成" : "待执行"}</em>
                </li>
              ))}
            </ul>
          </section>
        )}

        {runtime.workers.length > 0 && (
          <section className="conversation-execution-block">
            <h3>Worker 状态</h3>
            <div className="conversation-runtime-list">
              {[...runtime.workers].slice(-5).reverse().map((worker) => (
                <article key={worker.id}>
                  <span className={`runtime-status ${worker.status.toLowerCase()}`}>
                    {runtimeStatusLabel[worker.status] ?? worker.status}
                  </span>
                  <div>
                    <strong>{worker.agent}</strong>
                    <small>{worker.objective || "受控检查"}</small>
                  </div>
                </article>
              ))}
            </div>
          </section>
        )}

        <section className="conversation-execution-block">
          <h3>最近事件</h3>
          <div className="conversation-execution-events">
            {recentEvents.map((event) => (
              <article key={event.id}>
                <span className={`event-dot ${event.type}`} />
                <div>
                  <strong>{event.title}</strong>
                  <small>{formatDate(event.created_at)}</small>
                </div>
              </article>
            ))}
            {recentEvents.length === 0 && (
              <p className="agent-empty-note">等待首批执行事件。</p>
            )}
            {task.status === "RUNNING" && (
              <div className="thinking-row">
                <span />
                <span />
                <span />
                {streamConnected ? "正在根据最新事件继续规划" : "实时连接重连中"}
              </div>
            )}
          </div>
        </section>
      </div>
    </aside>
  );
}

export function ConversationRun({
  conversation,
  streamConnected,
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
}: ConversationRunProps) {
  const feedRef = useRef<HTMLDivElement>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState("");
  const [error, setError] = useState("");
  const [qaMessages, setQaMessages] = useState<TaskQaMessage[]>([]);
  const [selectedComposerMode, setSelectedComposerMode] =
    useState<ComposerMode>("ask");
  const head = conversation[conversation.length - 1];
  const latestEventCount = head?.events.length ?? 0;
  const headRunning = head ? runningStatuses.has(head.status) : false;

  useEffect(() => {
    feedRef.current?.scrollTo({
      top: feedRef.current.scrollHeight,
      behavior: "smooth",
    });
  }, [
    conversation.length,
    latestEventCount,
    head?.status,
    qaMessages.length,
    busy,
  ]);

  useEffect(() => {
    setSelectedComposerMode(headRunning ? "ask" : "continue");
  }, [head?.id, headRunning]);

  useEffect(() => {
    if (!head?.id) return;
    let disposed = false;
    endpoints
      .taskQa(head.id)
      .then((items) => {
        if (!disposed) setQaMessages(items);
      })
      .catch(() => {
        if (!disposed) setQaMessages([]);
      });
    return () => {
      disposed = true;
    };
  }, [head?.id]);

  if (!head) return null;

  const steerable = steerableModes.has(head.mode);
  const running = runningStatuses.has(head.status);
  const hasCodexThread =
    head.engine === "codex" &&
    Boolean(
      (head.coverage as Record<string, unknown> | undefined)?.codex_thread_id,
    );
  const confirmed = head.findings.filter(
    (finding) => finding.status === "CONFIRMED",
  ).length;
  const highRisk = head.findings.filter(
    (finding) =>
      finding.severity === "CRITICAL" || finding.severity === "HIGH",
  ).length;

  const composerModes: Array<{ mode: ComposerMode; label: string }> = running
    ? steerable
      ? [
          { mode: "ask", label: "提问 · 只读" },
          { mode: "queue", label: "纠偏 · 排队" },
          { mode: "steer", label: "纠偏 · 打断" },
        ]
      : [{ mode: "ask", label: "提问 · 只读" }]
    : steerable
      ? [
          {
            mode: "continue",
            label: hasCodexThread ? "继续对话" : "继续深挖",
          },
          { mode: "ask", label: "提问 · 只读" },
        ]
      : [{ mode: "ask", label: "提问 · 只读" }];
  const composerMode: ComposerMode = composerModes.some(
    (option) => option.mode === selectedComposerMode,
  )
    ? selectedComposerMode
    : composerModes[0].mode;
  const composerCopy: Record<ComposerMode, string> = {
    ask: "只读问答：基于当前任务快照回答，不影响任务执行",
    queue: "补充指令会排队，等当前轮结束后生效",
    steer: "补充指令会打断当前轮并注入主 Agent",
    continue: hasCodexThread
      ? "继续和 Codex 主 Agent 对话"
      : "基于本轮结论继续深挖同一目标",
  };
  const composerPlaceholder: Record<ComposerMode, string> = {
    ask: "问一个与任务进度无关的问题，例如：API Recon 为什么返回 403？",
    queue: "例如：停止重复目录枚举，优先检查刚发现接口的认证与越权边界…",
    steer: "例如：停止重复目录枚举，优先检查刚发现接口的认证与越权边界…",
    continue: hasCodexThread
      ? "继续和 Codex 主 Agent 对话，例如：再确认 /users/v1/_debug 现在是否仍泄露明文口令…"
      : "例如：复核待确认发现，沿认证上下文继续验证越权与业务逻辑…",
  };
  const composerSendLabel: Record<ComposerMode, string> = {
    ask: "只读提问",
    queue: "发送运行中纠偏",
    steer: "发送运行中纠偏",
    continue: hasCodexThread ? "继续对话" : "继续深挖",
  };
  const minMessageLength = composerMode === "ask" ? 2 : 4;

  async function submitMessage(event: FormEvent) {
    event.preventDefault();
    const cleaned = message.trim();
    if (cleaned.length < minMessageLength || busy) return;
    setBusy(true);
    setError("");
    try {
      if (composerMode === "ask") {
        const result = await endpoints.askTask(head.id, cleaned);
        setQaMessages(result.messages);
      } else if (composerMode === "queue" || composerMode === "steer") {
        await onSteerTask(
          head.id,
          cleaned,
          composerMode === "queue" ? "queue" : "immediate",
        );
      } else {
        if (hasCodexThread) {
          await onSendTaskMessage(head.id, cleaned);
        } else {
          await onContinueTask(head.id, cleaned);
        }
      }
      setMessage("");
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "指令提交失败，请检查服务端状态。",
      );
    } finally {
      setBusy(false);
    }
  }

  async function runAction(
    key: string,
    action: () => Promise<void>,
    fallback: string,
  ) {
    if (actionBusy) return;
    setActionBusy(key);
    setError("");
    try {
      await action();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : fallback);
    } finally {
      setActionBusy("");
    }
  }

  return (
    <div className="conversation-run animate-in">
      <header className="conversation-head">
        <div>
          <span className="eyebrow">MAIN AGENT CONVERSATION</span>
          <h1>主控 Agent 对话</h1>
          <p>
            <Target size={13} />
            {head.target}
            <span>{conversation.length} 轮</span>
            <span>
              {head.findings.length} 发现 · {confirmed} 已确认 · {highRisk} 高危
            </span>
          </p>
        </div>
        <div className="conversation-head-actions">
          {running && (
            <button
              className="btn btn-danger"
              disabled={actionBusy === "cancel"}
              onClick={() =>
                void runAction(
                  "cancel",
                  () => onCancel(head.id),
                  "取消任务失败",
                )
              }
            >
              {actionBusy === "cancel" ? "正在取消…" : "取消任务"}
            </button>
          )}
          {head.status === "COMPLETED" && (
            <>
              <div className="export-group">
                <a
                  className="btn btn-ghost"
                  href={`/api/tasks/${head.id}/report?format=md`}
                >
                  <Download size={14} />
                  Markdown
                </a>
                <a
                  className="btn btn-ghost"
                  href={`/api/tasks/${head.id}/report?format=json`}
                >
                  JSON
                </a>
                <a
                  className="btn btn-ghost"
                  href={`/api/tasks/${head.id}/report?format=sarif`}
                >
                  SARIF
                </a>
              </div>
              <button
                className="btn btn-ghost"
                disabled={actionBusy === "retest"}
                onClick={() =>
                  void runAction(
                    "retest",
                    () => onRetest(head.id),
                    "复测创建失败",
                  )
                }
              >
                <RefreshCw
                  size={14}
                  className={actionBusy === "retest" ? "spin" : ""}
                />
                复测
              </button>
            </>
          )}
        </div>
      </header>

      <section className="conversation-surface">
        <div className="conversation-feed" ref={feedRef}>
          {conversation.map((task, index) => (
            <TaskTurn
              key={task.id}
              task={task}
              latest={index === conversation.length - 1}
              streamConnected={streamConnected}
              onSteerWorker={onSteerWorker}
              onStopWorker={onStopWorker}
              onDecideApproval={onDecideApproval}
              onAnswerQuestion={onAnswerQuestion}
              onRevokeApprovalGrant={onRevokeApprovalGrant}
              onReleaseHoneypot={onReleaseHoneypot}
              approvalGrants={
                index === conversation.length - 1
                  ? task.approval_grants
                  : []
              }
              onOpenFinding={onOpenFinding}
              onOpenApprovals={onOpenApprovals}
            />
          ))}
          {(qaMessages.length > 0 || (busy && composerMode === "ask")) && (
            <section className="qa-inline">
              <header className="qa-inline-head">
                <Sparkles size={13} />
                <span>只读问答</span>
                <em>基于任务快照 · 不影响任务</em>
              </header>
              {qaMessages.map((item) => (
                <article key={item.id} className={`qa-message ${item.role}`}>
                  <header>
                    <strong>
                      {item.role === "operator" ? "只读提问" : "只读回答"}
                    </strong>
                    <time>{formatDate(item.created_at)}</time>
                  </header>
                  <p>{item.content}</p>
                </article>
              ))}
              {busy && composerMode === "ask" && (
                <article className="qa-message assistant pending">
                  <header>
                    <strong>只读回答</strong>
                  </header>
                  <p>正在基于任务快照回答…</p>
                </article>
              )}
            </section>
          )}
        </div>

        {error && (
          <div className="inline-error conversation-inline-error">
            <CircleAlert size={15} />
            {error}
          </div>
        )}

        <form className="conversation-composer" onSubmit={submitMessage}>
          <div className="conversation-composer-head">
            <span>
              <Sparkles size={14} />
              {composerCopy[composerMode]}
            </span>
            <span
              className="composer-mode-toggle"
              role="group"
              aria-label="输入模式"
            >
              {composerModes.map((option) => (
                <button
                  key={option.mode}
                  type="button"
                  className={composerMode === option.mode ? "active" : ""}
                  aria-pressed={composerMode === option.mode}
                  onClick={() => setSelectedComposerMode(option.mode)}
                >
                  {option.label}
                </button>
              ))}
            </span>
          </div>
          <textarea
            rows={3}
            value={message}
            onChange={(event) => setMessage(event.target.value)}
            onKeyDown={(event) => {
              if (
                event.key === "Enter" &&
                !event.shiftKey &&
                !event.nativeEvent.isComposing
              ) {
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }
            }}
            title="回车发送，Shift+回车换行"
            disabled={busy}
            placeholder={composerPlaceholder[composerMode]}
          />
          <div className="conversation-composer-bottom">
            <div className="conversation-suggestions">
              {composerMode !== "ask" &&
                followupSuggestions.map((suggestion) => (
                  <button
                    key={suggestion}
                    type="button"
                    disabled={busy}
                    onClick={() => setMessage(suggestion)}
                  >
                    {suggestion}
                  </button>
                ))}
            </div>
            <button
              type="submit"
              className="send-btn"
              disabled={
                busy || message.trim().length < minMessageLength
              }
              aria-label={composerSendLabel[composerMode]}
              title={composerSendLabel[composerMode]}
            >
              {busy ? (
                <LoaderCircle size={18} className="spin" />
              ) : (
                <ArrowUp size={18} />
              )}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
