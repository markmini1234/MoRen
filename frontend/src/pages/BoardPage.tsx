import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Bot,
  Braces,
  Check,
  CircleDot,
  Database,
  FileText,
  Fingerprint,
  GitBranch,
  Network,
  Radar,
  SearchCode,
  ShieldCheck,
  Target,
  Workflow,
} from "lucide-react";
import { endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate, getTaskStatusLabel } from "../labels";
import type {
  AssetInventory,
  CoverageCellDetail,
  CoverageMatrix,
  Finding,
  FingerprintObservation,
  Hypothesis,
  LearningRecord,
  PlanStep,
  Task,
  TaskDetail,
  TaskKnowledgeMatch,
} from "../types";

interface BoardPageProps {
  tasks: Task[];
  activeTask: TaskDetail | null;
  onSelectTask: (id: string) => void;
  onOpenTask: () => void;
  onOpenFinding: (finding: Finding) => void;
  embedded?: boolean;
}

const boardStageIcons: Record<string, typeof Radar> = {
  orchestrator: Bot,
  recon: Radar,
  vulnerability_analysis: SearchCode,
  vulnerability_research: Database,
  exploit_validation: Braces,
  evidence_verifier: ShieldCheck,
  finding_reporter: FileText,
};

const nodeKindLabel: Record<string, string> = {
  goal: "目标",
  intent: "意图",
  fact: "事实",
  finding: "发现",
  hint: "线索",
};

const assetKindLabel: Record<string, string> = {
  domain: "域名",
  host: "主机",
  ip: "IP 地址",
  service: "服务",
  web_asset: "Web 资产",
  endpoint: "端点",
  source_repository: "源码仓库",
  source_file: "源码文件",
  asset: "资产",
};

const assetRelationLabel: Record<string, string> = {
  hosts: "承载",
  exposes: "暴露",
  contains_file: "包含文件",
};

const knowledgeKindLabel: Record<string, string> = {
  cwe: "漏洞知识",
  vulnerability: "漏洞情报",
  fingerprint: "指纹",
  rule: "检测规则",
  validator: "验证器",
  playbook: "Playbook",
};

function AgentNode({
  step,
  label,
  icon: Icon,
  top,
}: {
  step?: PlanStep;
  label: string;
  icon: typeof Radar;
  top: number;
}) {
  const status = step?.status ?? "pending";
  return (
    <div
      className={`graph-node agent-node ${status}`}
      style={{ top }}
      title={step?.description || step?.title}
    >
      <span className="node-icon">
        <Icon size={17} />
      </span>
      <div>
        <strong>{label}</strong>
        <small>
          {step?.agent ? `${step.agent} · ` : ""}
          {status === "completed"
            ? "已完成"
            : status === "running"
              ? "执行中"
              : status === "failed"
                ? "失败"
                : "等待调度"}
        </small>
      </div>
      {status === "completed" && <Check size={14} className="node-check" />}
    </div>
  );
}

export function BoardPage({
  tasks,
  activeTask,
  onSelectTask,
  onOpenTask,
  onOpenFinding,
  embedded = false,
}: BoardPageProps) {
  const { lang, t } = useI18n();
  const taskStatusLabel = getTaskStatusLabel(lang);
  const [fingerprints, setFingerprints] = useState<FingerprintObservation[]>([]);
  const [knowledgeMatches, setKnowledgeMatches] = useState<TaskKnowledgeMatch[]>([]);
  const [hypotheses, setHypotheses] = useState<Hypothesis[]>([]);
  const [learningRecords, setLearningRecords] = useState<LearningRecord[]>([]);
  const [coverageMatrix, setCoverageMatrix] = useState<CoverageMatrix | null>(null);
  const [coverageScope, setCoverageScope] = useState<"task" | "organization">(
    "task",
  );
  const [coverageAssetType, setCoverageAssetType] = useState("all");
  const [selectedMatrixAsset, setSelectedMatrixAsset] = useState("");
  const [coverageCellTarget, setCoverageCellTarget] = useState<{
    asset: string;
    assetLabel: string;
    domain: string;
    domainLabel: string;
  } | null>(null);
  const [coverageCellDetail, setCoverageCellDetail] =
    useState<CoverageCellDetail | null>(null);
  const [coverageCellError, setCoverageCellError] = useState("");
  const [coverageCellLoading, setCoverageCellLoading] = useState(false);
  const [assetInventory, setAssetInventory] = useState<AssetInventory | null>(null);
  const [assetInventoryError, setAssetInventoryError] = useState("");
  const [knowledgeError, setKnowledgeError] = useState("");
  const [fingerprintBusy, setFingerprintBusy] = useState("");
  const [hypothesisBusy, setHypothesisBusy] = useState("");
  const graph = activeTask?.attack_graph;
  const stageArtifacts = activeTask?.stage_artifacts ?? [];
  const assets = graph?.assets ?? [];
  const coverageRows = (coverageMatrix?.assets ?? []).filter(
    (row) =>
      coverageAssetType === "all" ||
      (row.asset_type ?? "asset") === coverageAssetType,
  );
  const coverageAssetTypes = Array.from(
    new Set(
      (coverageMatrix?.assets ?? []).map(
        (row) => row.asset_type ?? "asset",
      ),
    ),
  );
  const assetById = Object.fromEntries(assets.map((asset) => [asset.id, asset]));
  const stepById = Object.fromEntries((activeTask?.plan ?? []).map((step) => [step.id, step]));
  const planSteps = activeTask?.plan ?? [];
  const nonOrchestratorSteps = planSteps.filter(
    (step) =>
      step.id !== "authorize" &&
      step.role_id !== "orchestrator" &&
      step.agent !== "Orchestrator",
  );
  const visiblePlanSteps =
    nonOrchestratorSteps.length > 0
      ? nonOrchestratorSteps
      : planSteps.filter((step) => step.id !== "authorize");
  const activeAgentSteps = visiblePlanSteps.map((step, index) => ({
    id: step.id,
    label: step.role_title ?? step.agent,
    icon: boardStageIcons[step.role_id ?? ""] ?? Radar,
    dependsOn: step.depends_on ?? [],
    top: 24 + index * 92,
  }));
  const summaryTop = Math.max(300, 24 + activeAgentSteps.length * 92);
  const canvasHeight = summaryTop + 96;

  useEffect(() => {
    const organizationId = activeTask?.organization_id;
    if (!organizationId) {
      setAssetInventory(null);
      return;
    }
    let cancelled = false;
    endpoints
      .assets(organizationId)
      .then((data) => {
        if (cancelled) return;
        setAssetInventory(data);
        setAssetInventoryError("");
      })
      .catch((caught) => {
        if (cancelled) return;
        setAssetInventoryError(
          caught instanceof Error ? caught.message : "资产台账加载失败",
        );
      });
    return () => {
      cancelled = true;
    };
  }, [activeTask?.organization_id, activeTask?.status]);

  useEffect(() => {
    const organizationId = activeTask?.organization_id;
    if (!organizationId) {
      setCoverageMatrix(null);
      return;
    }
    let cancelled = false;
    const request =
      coverageScope === "organization"
        ? endpoints.organizationCoverageMatrix(organizationId)
        : endpoints.taskCoverageMatrix(activeTask.id);
    request
      .then((matrix) => {
        if (!cancelled) setCoverageMatrix(matrix);
      })
      .catch(() => {
        if (!cancelled) setCoverageMatrix(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTask?.id, activeTask?.organization_id, coverageScope]);

  useEffect(() => {
    if (!coverageCellTarget || !activeTask) {
      setCoverageCellDetail(null);
      return;
    }
    let cancelled = false;
    setCoverageCellLoading(true);
    setCoverageCellError("");
    endpoints
      .coverageCellDetail({
        taskId:
          coverageScope === "task" ? activeTask.id : undefined,
        organizationId:
          coverageScope === "organization"
            ? activeTask.organization_id
            : undefined,
        asset: coverageCellTarget.asset,
        domain: coverageCellTarget.domain,
      })
      .then((detail) => {
        if (!cancelled) setCoverageCellDetail(detail);
      })
      .catch((caught) => {
        if (!cancelled) {
          setCoverageCellDetail(null);
          setCoverageCellError(
            caught instanceof Error
              ? caught.message
              : "覆盖明细加载失败",
          );
        }
      })
      .finally(() => {
        if (!cancelled) setCoverageCellLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [
    activeTask,
    coverageCellTarget,
    coverageScope,
  ]);
  const coreTop = Math.max(214, Math.round((summaryTop - 76) / 2));
  const dependencyPaths = activeAgentSteps.flatMap((step, index) => {
    const previous = activeAgentSteps[index - 1];
    if (!previous || !step.dependsOn.includes(previous.id)) return [];
    return [
      `M852 ${previous.top + 58} C884 ${previous.top + 70} 884 ${step.top - 14} 852 ${step.top}`,
    ];
  });

  useEffect(() => {
    if (
      !activeTask ||
      !["COMPLETED", "FAILED", "CANCELLED"].includes(activeTask.status)
    ) {
      setFingerprints([]);
      setKnowledgeMatches([]);
      setHypotheses([]);
      setLearningRecords([]);
      return;
    }
    let current = true;
    setKnowledgeError("");
    void Promise.all([
      endpoints.taskFingerprints(activeTask.id),
      endpoints.taskKnowledgeMatches(activeTask.id),
      endpoints.taskHypotheses(activeTask.id),
      endpoints.taskLearning(activeTask.id),
    ])
      .then(([observations, matches, hypothesisRows, learningRows]) => {
        if (!current) return;
        setFingerprints(observations);
        setKnowledgeMatches(matches);
        setHypotheses(hypothesisRows);
        setLearningRecords(learningRows);
      })
      .catch((caught) => {
        if (current) {
          setKnowledgeError(
            caught instanceof Error ? caught.message : "目标指纹与知识匹配加载失败",
          );
        }
      });
    return () => {
      current = false;
    };
  }, [activeTask]);

  async function reviewFingerprint(
    id: string,
    status: "confirmed" | "rejected",
  ) {
    if (!activeTask) return;
    setFingerprintBusy(id);
    setKnowledgeError("");
    try {
      await endpoints.reviewFingerprint(id, { status });
      const [observations, matches, hypothesisRows, learningRows] = await Promise.all([
        endpoints.taskFingerprints(activeTask.id),
        endpoints.taskKnowledgeMatches(activeTask.id),
        endpoints.taskHypotheses(activeTask.id),
        endpoints.taskLearning(activeTask.id),
      ]);
      setFingerprints(observations);
      setKnowledgeMatches(matches);
      setHypotheses(hypothesisRows);
      setLearningRecords(learningRows);
    } catch (caught) {
      setKnowledgeError(
        caught instanceof Error ? caught.message : "指纹状态更新失败",
      );
    } finally {
      setFingerprintBusy("");
    }
  }

  async function reviewHypothesis(
    id: string,
    status: "accepted" | "rejected" | "tested",
  ) {
    setHypothesisBusy(id);
    setKnowledgeError("");
    try {
      const updated = await endpoints.updateHypothesis(id, { status });
      setHypotheses((current) =>
        current.map((item) => (item.id === id ? updated : item)),
      );
    } catch (caught) {
      setKnowledgeError(
        caught instanceof Error ? caught.message : "漏洞假设状态更新失败",
      );
    } finally {
      setHypothesisBusy("");
    }
  }

  return (
    <div className={embedded ? "board-embedded" : "page-shell animate-in"}>
      {!embedded && (
        <PageHeader
        eyebrow={t("攻击面关系图", "ATTACK SURFACE GRAPH")}
        title={t("协作画板", "Collaboration Board")}
        description={t(
          "把目标、Agent 分工、执行阶段与证据节点放在同一张图上，快速看清任务走到了哪里。",
          "Visualize targets, agent roles, stages, and evidence nodes on a single board.",
        )}
        actions={
          <div className="board-actions">
            <button className="btn btn-ghost" onClick={onOpenTask}>
              <ArrowLeft size={14} />
              {t("返回任务", "Back to Task")}
            </button>
            {tasks.length > 0 && (
              <label className="filter-field board-selector">
                <CircleDot size={14} />
                <select
                  value={activeTask?.id ?? ""}
                  onChange={(event) => onSelectTask(event.target.value)}
                  aria-label={t("选择画板任务", "Select task")}
                >
                  <option value="">{t("选择一个任务", "Select a task")}</option>
                  {tasks.map((task) => (
                    <option key={task.id} value={task.id}>
                      {taskStatusLabel[task.status]} · {task.target.replace(/^https?:\/\//, "")}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        }
        />
      )}

      {embedded && (
        <div className="board-actions board-actions-inline">
          <button className="btn btn-ghost" onClick={onOpenTask}>
            <ArrowLeft size={14} />
            {t("返回任务", "Back to Task")}
          </button>
          {tasks.length > 0 && (
            <label className="filter-field board-selector">
              <CircleDot size={14} />
              <select
                value={activeTask?.id ?? ""}
                onChange={(event) => onSelectTask(event.target.value)}
                aria-label={t("选择画板任务", "Select task")}
              >
                <option value="">{t("选择一个任务", "Select a task")}</option>
                {tasks.map((task) => (
                  <option key={task.id} value={task.id}>
                    {taskStatusLabel[task.status]} · {task.target.replace(/^https?:\/\//, "")}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
      )}

      {!activeTask ? (
        <section className="panel board-empty">
          <div className="board-empty-art">
            <Network size={46} />
            <i />
            <i />
            <i />
          </div>
          <h2>{t("还没有选中的任务", "No task selected")}</h2>
          <p>{t("创建一次授权任务，或在下面打开最近任务，画板会根据 Agent 执行记录自动生成。", "Create an authorized task or open a recent run below to render the board.")}</p>
          {tasks.length > 0 && (
            <div className="board-recent-list">
              {tasks.slice(0, 5).map((task) => (
                <button key={task.id} onClick={() => onSelectTask(task.id)}>
                  <span className={`recent-dot ${task.status.toLowerCase()}`} />
                  <span>
                    <strong>{task.prompt}</strong>
                    <small>
                      {task.status} · {formatDate(task.created_at)}
                    </small>
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      ) : (
        <>
          <section className="board-summary">
            <div>
              <span>当前目标</span>
              <strong>
                <Target size={15} />
                {activeTask.target}
              </strong>
            </div>
            <div>
              <span>执行阶段</span>
              <strong>
                <Braces size={15} />
                {activeTask.progress}% · {taskStatusLabel[activeTask.status]}
              </strong>
            </div>
            <div>
              <span>全局资产</span>
              <strong>
                <Database size={15} />
                {assets.length} 个去重资产
              </strong>
            </div>
            <div>
              <span>探索节点 / 锚点</span>
              <strong>
                <GitBranch size={15} />
                {graph?.nodes.length ?? 0} 个节点 · {graph?.anchors.length ?? 0} 个锚点
              </strong>
            </div>
          </section>

          {coverageMatrix && coverageMatrix.assets.length > 0 && (
            <section className="panel coverage-matrix-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">ASSET × PROBLEM DOMAIN</span>
                  <h2>问题域覆盖矩阵</h2>
                </div>
                <div className="coverage-matrix-actions">
                  <div className="coverage-scope-toggle">
                    <button
                      type="button"
                      className={coverageScope === "task" ? "active" : ""}
                      onClick={() => setCoverageScope("task")}
                    >
                      当前任务
                    </button>
                    <button
                      type="button"
                      className={
                        coverageScope === "organization" ? "active" : ""
                      }
                      onClick={() => setCoverageScope("organization")}
                    >
                      组织历史
                    </button>
                  </div>
                  <span className="honest-badge">
                    发现 {coverageMatrix.summary.finding ?? 0} · 已测{" "}
                    {coverageMatrix.summary.tested} · 未测{" "}
                    {coverageMatrix.summary.untested}
                    {coverageMatrix.summary.not_applicable
                      ? ` · 不适用 ${coverageMatrix.summary.not_applicable}`
                      : ""}
                  </span>
                </div>
              </header>
              <p className="dual-graph-intro">
                只表示当前任务是否对某资产的某个问题域取得过发现或明确覆盖，未测不等于安全。规划器可据此优先补齐缺口。
              </p>
              <div className="coverage-matrix-scroll">
                <div className="coverage-matrix-toolbar">
                  <div className="coverage-type-filter">
                    <button
                      type="button"
                      className={coverageAssetType === "all" ? "active" : ""}
                      onClick={() => setCoverageAssetType("all")}
                    >
                      全部 {coverageMatrix.assets.length}
                    </button>
                    {coverageAssetTypes.map((kind) => (
                      <button
                        key={kind}
                        type="button"
                        className={
                          coverageAssetType === kind ? "active" : ""
                        }
                        onClick={() => setCoverageAssetType(kind)}
                      >
                        {assetKindLabel[kind] ?? kind}{" "}
                        {coverageMatrix.assets.filter(
                          (row) => (row.asset_type ?? "asset") === kind,
                        ).length}
                      </button>
                    ))}
                  </div>
                  {selectedMatrixAsset && (
                    <span className="coverage-selection-note">
                      已联动资产：{selectedMatrixAsset}
                    </span>
                  )}
                </div>
                <table className="coverage-matrix">
                  <thead>
                    <tr>
                      <th>资产</th>
                      {coverageMatrix.domains.map((domain) => (
                        <th key={domain.id} title={domain.description}>
                          {domain.label}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {coverageRows.map((assetRow) => (
                      <tr
                        key={assetRow.asset}
                        className={
                          selectedMatrixAsset === assetRow.asset
                            ? "selected"
                            : ""
                        }
                        onClick={() =>
                          setSelectedMatrixAsset(
                            selectedMatrixAsset === assetRow.asset
                              ? ""
                              : assetRow.asset,
                          )
                        }
                      >
                        <th title={assetRow.asset}>
                          <span className="coverage-asset-kind">
                            {assetKindLabel[assetRow.asset_type ?? "asset"] ??
                              assetRow.asset_type ??
                              "资产"}
                          </span>
                          {assetRow.asset_label ?? assetRow.asset}
                        </th>
                        {coverageMatrix.domains.map((domain) => {
                          const cell = assetRow.cells[domain.id];
                          return (
                            <td
                              key={domain.id}
                              className={`coverage-cell ${cell?.status ?? "untested"}`}
                              onClick={(event) => {
                                event.stopPropagation();
                                setSelectedMatrixAsset(assetRow.asset);
                                setCoverageCellTarget({
                                  asset: assetRow.asset,
                                  assetLabel:
                                    assetRow.asset_label ?? assetRow.asset,
                                  domain: domain.id,
                                  domainLabel: domain.label,
                                });
                              }}
                              title={
                                cell?.status === "finding"
                                  ? `已有 ${cell.findings} 条相关发现`
                                  : cell?.status === "tested"
                                    ? `已测 · 置信度 ${cell.confidence || "medium"}`
                                    : cell?.status === "needs_review"
                                      ? "有覆盖记录，但证据仍需复核"
                                    : cell?.status === "not_applicable"
                                      ? "该资产无此攻击面（不适用）"
                                    : "尚未测试"
                              }
                            >
                              {cell?.status === "finding"
                                ? `发现 ${cell.findings}`
                                : cell?.status === "tested"
                                  ? "已测"
                                  : cell?.status === "needs_review"
                                    ? "待复核"
                                  : cell?.status === "not_applicable"
                                    ? "不适用"
                                  : "未测"}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                    {coverageRows.length === 0 && (
                      <tr>
                        <td colSpan={coverageMatrix.domains.length + 1}>
                          当前资产类型没有覆盖记录
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <section className="panel graph-panel">
            <div className="graph-scroll">
              <div className="graph-canvas" style={{ height: canvasHeight }}>
                <svg
                  className="graph-lines"
                  viewBox={`0 0 1150 ${canvasHeight}`}
                  aria-hidden="true"
                >
                  <defs>
                    <linearGradient id="lineGold" x1="0" y1="0" x2="1" y2="0">
                      <stop stopColor="#745A2D" />
                      <stop offset="1" stopColor="#D1A957" />
                    </linearGradient>
                  </defs>
                  <path
                    d={`M235 ${coreTop + 34} C285 ${coreTop + 34} 292 ${coreTop + 34} 340 ${coreTop + 34}`}
                    className="flow-line"
                  />
                  {activeAgentSteps.map((step) => (
                    <path
                      key={`flow-${step.id}`}
                      d={`M585 ${coreTop + 34} C650 ${coreTop + 34} 650 ${step.top + 30} 745 ${step.top + 30}`}
                      className="flow-line"
                    />
                  ))}
                  {dependencyPaths.map((path, index) => (
                    <path
                      key={`dependency-${index}`}
                      d={path}
                      className="flow-line dashed"
                    />
                  ))}
                </svg>

                <div
                  className="graph-node target-node"
                  style={{ top: coreTop + 20 }}
                >
                  <span className="node-icon">
                    <Target size={18} />
                  </span>
                  <div>
                    <small>授权目标</small>
                    <strong>{activeTask.target.replace(/^https?:\/\//, "")}</strong>
                    <em>{activeTask.scope_snapshot.length} 条范围快照</em>
                  </div>
                </div>

                <div
                  className={`graph-node core-node ${activeTask.status.toLowerCase()}`}
                  style={{ top: coreTop }}
                >
                  <span className="core-glow" />
                  <span className="node-icon">
                    <Bot size={22} />
                  </span>
                  <div>
                    <small>ORCHESTRATOR</small>
                    <strong>主控 Agent</strong>
                    <em>授权校验 · 动态规划 · 结果合并</em>
                  </div>
                </div>

                {activeAgentSteps.map((agent) => (
                  <AgentNode
                    key={agent.id}
                    step={stepById[agent.id]}
                    label={agent.label}
                    icon={agent.icon}
                    top={agent.top}
                  />
                ))}

                <div
                  className="graph-node evidence-node"
                  style={{ top: summaryTop }}
                >
                  <span className="node-icon">
                    <Fingerprint size={18} />
                  </span>
                  <div>
                    <small>EVIDENCE CLUSTER</small>
                    <strong>{activeTask.findings.length} 条结构化证据</strong>
                    <em>
                      {activeTask.findings.filter((finding) => finding.status === "CONFIRMED").length}{" "}
                      条已确认
                    </em>
                  </div>
                </div>

                <div
                  className="graph-node evidence-node detail"
                  style={{ top: summaryTop }}
                >
                  <span className="node-icon">
                    <FileText size={17} />
                  </span>
                  <div>
                    <small>REPORT</small>
                    <strong>{activeTask.status === "COMPLETED" ? "报告可导出" : "等待汇总"}</strong>
                    <em>{activeTask.model_used || "Native 基线"}</em>
                  </div>
                </div>
              </div>
            </div>
            <footer className="graph-legend">
              <span>
                <i className="legend-dot completed" />
                已完成
              </span>
              <span>
                <i className="legend-dot running" />
                执行中
              </span>
              <span>
                <i className="legend-dot pending" />
                等待
              </span>
              <span className="legend-note">节点状态直接由任务事件驱动，不是演示动画。</span>
            </footer>
          </section>

          {graph && (
            <section className="panel dual-graph-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">DUAL GRAPH</span>
                  <h2>资产图 × 探索图</h2>
                </div>
                <span className="honest-badge">
                  {graph.asset_edges.length} 条资产关系 · {graph.anchors.length} 个锚点
                </span>
              </header>
              <p className="dual-graph-intro">
                资产图跨任务保存目标事实；探索图保存目标、意图、事实和发现。锚点把“测过什么”与“具体资产”连起来。
              </p>
              <div className="dual-graph-grid">
                <div className="dual-layer asset-ledger-layer">
                  <header>
                    <GitBranch size={15} />
                    <strong>探索图</strong>
                    <span>{graph.nodes.length} 个节点</span>
                  </header>
                  <div className="exploration-node-list">
                    {graph.nodes.slice(0, 8).map((node) => (
                      <article key={node.id}>
                        <i>{nodeKindLabel[node.kind] ?? node.kind}</i>
                        <div>
                          <strong>{node.label}</strong>
                          <small>
                            {graph.edges.filter((edge) => edge.target_node === node.id).length} 条入边
                          </small>
                        </div>
                      </article>
                    ))}
                    {graph.nodes.length === 0 && <span>任务执行后将生成探索节点</span>}
                  </div>
                </div>
                <div className="dual-layer">
                  <header>
                    <Database size={15} />
                    <strong>资产图</strong>
                    <span>{assets.length} 个去重资产</span>
                  </header>
                  <div className="asset-graph-list">
                    {assets.slice(0, 8).map((asset) => (
                      <article
                        key={asset.id}
                        className={
                          selectedMatrixAsset &&
                          (asset.natural_key === selectedMatrixAsset ||
                            asset.label === selectedMatrixAsset)
                            ? "matrix-linked"
                            : ""
                        }
                      >
                        <i>{assetKindLabel[asset.kind] ?? asset.kind}</i>
                        <div>
                          <strong>{asset.label}</strong>
                          <small>
                            {graph.anchors.filter((anchor) => anchor.asset_id === asset.id).length} 个任务锚点
                          </small>
                        </div>
                      </article>
                    ))}
                    {assets.length === 0 && <span>尚未沉淀资产</span>}
                  </div>
                  {graph.asset_edges.length > 0 && (
                    <div className="asset-edge-list">
                      {graph.asset_edges.slice(0, 6).map((edge) => (
                        <span key={edge.id}>
                          {assetById[edge.source_asset_id]?.label ?? "资产"}
                          <em>{assetRelationLabel[edge.relation] ?? edge.relation}</em>
                          {assetById[edge.target_asset_id]?.label ?? "资产"}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div className="dual-layer">
                  <header>
                    <Database size={15} />
                    <strong>组织资产台账</strong>
                    <span>{assetInventory?.total ?? 0} 个资产</span>
                  </header>
                  <div className="asset-graph-list">
                    {assetInventory?.items.slice(0, 10).map((asset) => (
                      <article key={asset.id}>
                        <i>{assetKindLabel[asset.kind] ?? asset.kind}</i>
                        <div>
                          <strong>{asset.label}</strong>
                          <small>
                            {asset.task_count} 个任务 ·{" "}
                            {asset.sources.length > 0
                              ? asset.sources.join(" / ")
                              : "任务资产图"}
                          </small>
                        </div>
                      </article>
                    ))}
                    {!assetInventory && !assetInventoryError && (
                      <span>正在加载组织资产台账…</span>
                    )}
                    {assetInventoryError && (
                      <span>{assetInventoryError}</span>
                    )}
                    {assetInventory?.items.length === 0 && (
                      <span>尚未沉淀跨任务资产</span>
                    )}
                  </div>
                </div>
                <div className="dual-layer asset-ledger-layer">
                  <header>
                    <Workflow size={15} />
                    <strong>Agent 输入 / 输出</strong>
                    <span>{stageArtifacts.length} 个阶段产物</span>
                  </header>
                  <div className="stage-artifact-list">
                    {stageArtifacts.map((artifact) => (
                      <article key={artifact.id}>
                        <div className="stage-artifact-head">
                          <strong>{artifact.role_name}</strong>
                          <i>{artifact.stage_id}</i>
                          <small>{artifact.status}</small>
                        </div>
                        <div className="stage-artifact-io">
                          <span>
                            输入 ·{" "}
                            {artifact.input_refs.length > 0
                              ? artifact.input_refs
                                  .map((ref) => ref.type)
                                  .join(" / ")
                              : "无"}
                          </span>
                          <span>
                            输出 ·{" "}
                            {Object.keys(artifact.outputs).join(" / ")}
                          </span>
                        </div>
                      </article>
                    ))}
                    {stageArtifacts.length === 0 && (
                      <span>任务执行后将生成阶段产物</span>
                    )}
                  </div>
                </div>
              </div>
            </section>
          )}

          {(fingerprints.length > 0 || knowledgeError) && (
            <section className="panel fingerprint-match-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">FINGERPRINT × KNOWLEDGE</span>
                  <h2>目标指纹与知识匹配</h2>
                </div>
                <span className="honest-badge">
                  {fingerprints.length} 个指纹 · {knowledgeMatches.length} 条候选知识
                </span>
              </header>
              <p className="dual-graph-intro">
                指纹来自响应头、框架识别和源码依赖清单，均为候选事实；版本范围匹配只用于排序和后续测试建议，不自动确认漏洞。
              </p>
              {knowledgeError && <div className="form-error">{knowledgeError}</div>}
              {fingerprints.length > 0 && (
                <div className="fingerprint-grid">
                  {fingerprints.slice(0, 12).map((observation) => (
                    <article key={observation.id}>
                      <header>
                        <Fingerprint size={14} />
                        <strong>{observation.product}</strong>
                        <span className={`knowledge-status ${observation.status}`}>
                          {observation.status === "confirmed"
                            ? "已确认"
                            : observation.status === "rejected"
                              ? "已拒绝"
                              : "候选"}
                        </span>
                      </header>
                      <p>
                        {observation.version ? `版本 ${observation.version}` : "版本未知"}
                        {" · "}
                        置信度 {Math.round(observation.confidence * 100)}%
                      </p>
                      <small>
                        {observation.source_tool} · {observation.asset_label}
                      </small>
                      {observation.status === "candidate" && (
                        <footer>
                          <button
                            className="btn btn-small btn-ghost"
                            disabled={fingerprintBusy === observation.id}
                            onClick={() =>
                              void reviewFingerprint(observation.id, "confirmed")
                            }
                          >
                            确认指纹
                          </button>
                          <button
                            className="btn btn-small btn-ghost"
                            disabled={fingerprintBusy === observation.id}
                            onClick={() =>
                              void reviewFingerprint(observation.id, "rejected")
                            }
                          >
                            拒绝
                          </button>
                        </footer>
                      )}
                    </article>
                  ))}
                </div>
              )}
              {knowledgeMatches.length > 0 && (
                <div className="knowledge-match-list">
                  {knowledgeMatches.slice(0, 12).map((match, index) => (
                    <article
                      key={`${match.observation.id}-${match.knowledge_item.id}-${index}`}
                    >
                      <div>
                        <span>
                          {knowledgeKindLabel[match.knowledge_item.kind] ??
                            match.knowledge_item.kind}
                        </span>
                        <strong>{match.knowledge_item.title}</strong>
                        <small>
                          {match.observation.product}
                          {match.observation.version ? ` ${match.observation.version}` : ""}
                          {" → "}
                          {match.version_match === "matched" ? "版本匹配" : "版本待确认"}
                        </small>
                      </div>
                      <div className="knowledge-match-basis">
                        {match.match_basis.map((basis) => (
                          <i key={basis}>{basis.replaceAll("_", " ")}</i>
                        ))}
                        <b>{Math.round(match.confidence * 100)}%</b>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          )}

          {hypotheses.length > 0 && (
            <section className="panel hypothesis-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">HYPOTHESIS QUEUE</span>
                  <h2>漏洞假设队列</h2>
                </div>
                <span className="honest-badge">{hypotheses.length} 条可解释假设</span>
              </header>
              <p className="dual-graph-intro">
                假设由目标指纹、版本范围和 Active 知识确定性排序；它只表示值得验证的方向，不等于漏洞结论。
              </p>
              <div className="hypothesis-list">
                {hypotheses.slice(0, 10).map((hypothesis) => (
                  <article key={hypothesis.id}>
                    <div className="hypothesis-head">
                      <div>
                        <span
                          className={`hypothesis-status ${hypothesis.status}`}
                        >
                          {hypothesis.status === "proposed"
                            ? "待决定"
                            : hypothesis.status === "accepted"
                              ? "接受并测试"
                              : hypothesis.status === "rejected"
                                ? "已拒绝"
                                : "已测试"}
                        </span>
                        <strong>{hypothesis.title}</strong>
                      </div>
                      <div>
                        <b>{Math.round(hypothesis.priority_score * 100)}</b>
                        <small>优先级</small>
                      </div>
                    </div>
                    <p>{hypothesis.description}</p>
                    <div className="hypothesis-scores">
                      {Object.entries(hypothesis.scoring).map(([name, value]) => (
                        <span key={name}>
                          {name}
                          <b>{Math.round(value * 100)}</b>
                        </span>
                      ))}
                    </div>
                    {hypothesis.counter_evidence.length > 0 && (
                      <div className="hypothesis-counter">
                        <small>反向证据</small>
                        {hypothesis.counter_evidence.map((item) => (
                          <span key={item}>{item}</span>
                        ))}
                      </div>
                    )}
                    <div className="hypothesis-next">
                      <small>下一步</small>
                      {hypothesis.next_steps.slice(0, 3).map((step) => (
                        <span key={step}>{step}</span>
                      ))}
                    </div>
                    <footer>
                      <small>
                        置信度 {Math.round(hypothesis.confidence * 100)}%
                        {hypothesis.reviewed_by
                          ? ` · ${hypothesis.reviewed_by}`
                          : ""}
                      </small>
                      <div>
                        {hypothesis.status === "proposed" && (
                          <>
                            <button
                              className="btn btn-small btn-ghost"
                              disabled={hypothesisBusy === hypothesis.id}
                              onClick={() =>
                                void reviewHypothesis(hypothesis.id, "rejected")
                              }
                            >
                              拒绝
                            </button>
                            <button
                              className="btn btn-small btn-gold"
                              disabled={hypothesisBusy === hypothesis.id}
                              onClick={() =>
                                void reviewHypothesis(hypothesis.id, "accepted")
                              }
                            >
                              接受并测试
                            </button>
                          </>
                        )}
                        {hypothesis.status === "accepted" && (
                          <button
                            className="btn btn-small btn-ghost"
                            disabled={hypothesisBusy === hypothesis.id}
                            onClick={() =>
                              void reviewHypothesis(hypothesis.id, "tested")
                            }
                          >
                            标记已测试
                          </button>
                        )}
                      </div>
                    </footer>
                  </article>
                ))}
              </div>
            </section>
          )}

          {learningRecords.length > 0 && (
            <section className="panel learning-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">LEARNING RECORD</span>
                  <h2>任务复盘与自进化草案</h2>
                </div>
                <span className="honest-badge">
                  {learningRecords[0].payload.suggestions?.length ?? 0} 条 Draft 建议
                </span>
              </header>
              <p className="dual-graph-intro">{learningRecords[0].summary}</p>
              <div className="learning-metrics">
                <span>
                  <b>{learningRecords[0].payload.findings?.total ?? 0}</b>
                  Finding
                </span>
                <span>
                  <b>{learningRecords[0].payload.hypotheses?.total ?? 0}</b>
                  漏洞假设
                </span>
                <span>
                  <b>{learningRecords[0].payload.coverage_gaps?.length ?? 0}</b>
                  覆盖限制
                </span>
                <span>
                  <b>{learningRecords[0].payload.suggestions?.length ?? 0}</b>
                  Draft 建议
                </span>
              </div>
              {(learningRecords[0].payload.coverage_gaps?.length ?? 0) > 0 && (
                <div className="learning-gaps">
                  <small>覆盖缺口</small>
                  {learningRecords[0].payload.coverage_gaps?.slice(0, 5).map((gap) => (
                    <span key={gap}>{gap}</span>
                  ))}
                </div>
              )}
              {(learningRecords[0].payload.suggestions?.length ?? 0) > 0 && (
                <div className="learning-suggestion-list">
                  {learningRecords[0].payload.suggestions?.map((suggestion) => (
                    <article key={suggestion.external_id}>
                      <div>
                        <span>{suggestion.kind} · {suggestion.suggestion_type}</span>
                        <strong>{suggestion.title}</strong>
                        <p>{suggestion.rationale}</p>
                      </div>
                      <em>{suggestion.status === "draft" ? "Draft 待审核" : suggestion.status}</em>
                    </article>
                  ))}
                </div>
              )}
              <small className="learning-note">
                学习引擎不会自动修改 Active 规则、指纹或 Playbook；建议必须进入知识中枢人工审核。
              </small>
            </section>
          )}

          {activeTask.findings.length > 0 && (
            <section className="panel board-findings">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">LINKED FINDINGS</span>
                  <h2>漏洞关联路径</h2>
                </div>
              </header>
              <div className="board-finding-grid">
                {activeTask.findings.map((finding) => (
                  <button key={finding.id} onClick={() => onOpenFinding(finding)}>
                    <span className={`severity-line ${finding.severity.toLowerCase()}`} />
                    <div>
                      <strong>{finding.title}</strong>
                      <small>
                        {finding.endpoint} · {finding.cwe}
                      </small>
                    </div>
                    <em>{finding.status}</em>
                  </button>
                ))}
              </div>
            </section>
          )}
        </>
      )}
      {coverageCellTarget && (
        <Modal
          title={`${coverageCellTarget.assetLabel} · ${coverageCellTarget.domainLabel}`}
          eyebrow="COVERAGE CELL"
          onClose={() => setCoverageCellTarget(null)}
          wide
        >
          <div className="coverage-cell-detail">
            {coverageCellLoading && (
              <p className="coverage-detail-loading">正在加载覆盖明细…</p>
            )}
            {coverageCellError && (
              <div className="form-error">{coverageCellError}</div>
            )}
            {coverageCellDetail && (
              <>
                <div className="coverage-detail-summary">
                  <div>
                    <span>状态</span>
                    <strong>
                      {coverageCellDetail.status === "finding"
                        ? `发现 ${coverageCellDetail.findings.length}`
                        : coverageCellDetail.status === "tested"
                          ? "已测"
                          : coverageCellDetail.status === "needs_review"
                            ? "待复核"
                            : "未测"}
                    </strong>
                  </div>
                  <div>
                    <span>置信度</span>
                    <strong>{coverageCellDetail.confidence || "未知"}</strong>
                  </div>
                  <div>
                    <span>覆盖记录</span>
                    <strong>{coverageCellDetail.coverage_entries.length}</strong>
                  </div>
                  <div>
                    <span>请求摘要</span>
                    <strong>{coverageCellDetail.request_count}</strong>
                  </div>
                </div>

                <section className="coverage-detail-section">
                  <h3>覆盖记录</h3>
                  {coverageCellDetail.coverage_entries.length === 0 ? (
                    <p>该资产在当前范围内没有对应覆盖记录。</p>
                  ) : (
                    coverageCellDetail.coverage_entries.map((entry) => (
                      <article key={entry.id}>
                        <header>
                          <strong>{entry.category}</strong>
                          <span>{entry.outcome}</span>
                          <small>
                            {entry.task_id} · {formatDate(entry.created_at)}
                          </small>
                        </header>
                        {entry.limitation && <p>{entry.limitation}</p>}
                        {entry.requests.length > 0 && (
                          <pre>
                            {JSON.stringify(entry.requests, null, 2)}
                          </pre>
                        )}
                        {entry.evidence_ref && (
                          <small>证据引用：{entry.evidence_ref}</small>
                        )}
                      </article>
                    ))
                  )}
                </section>

                <section className="coverage-detail-section">
                  <h3>关联发现</h3>
                  {coverageCellDetail.findings.length === 0 ? (
                    <p>当前没有关联发现。</p>
                  ) : (
                    coverageCellDetail.findings.map((finding) => (
                      <article key={finding.id}>
                        <header>
                          <strong>{finding.title}</strong>
                          <span>{finding.severity}</span>
                          <small>{finding.status}</small>
                        </header>
                        <p>
                          {finding.cwe || "无 CWE"} · {finding.endpoint}
                        </p>
                        <small>
                          {typeof finding.evidence.verification === "string"
                            ? finding.evidence.verification
                            : "查看证据详情"}
                        </small>
                      </article>
                    ))
                  )}
                </section>
              </>
            )}
          </div>
        </Modal>
      )}
    </div>
  );
}
