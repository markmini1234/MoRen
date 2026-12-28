import { useEffect, useState } from "react";
import {
  BookOpen,
  Blocks,
  Bot,
  Box,
  CheckCircle2,
  CircleDashed,
  Cpu,
  ExternalLink,
  FileText,
  Gauge,
  PlugZap,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Wrench,
} from "lucide-react";
import { endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type {
  AgentCapability,
  AgentCapabilityCatalog,
  McpCatalogItem,
  McpServer,
  ToolInfo,
} from "../types";

interface ToolsPageProps {
  tools: ToolInfo[];
}

const kindMeta = {
  agent: { label: "Agent", icon: Bot },
  tool: { label: "工具", icon: Wrench },
  external: { label: "外部扫描器", icon: Box },
  model: { label: "模型", icon: Blocks },
};

const statusLabel = {
  available: "可用",
  unconfigured: "待配置",
  detected: "已检测",
  not_installed: "未安装",
};

const installLabel = {
  quick_connect: "一键接入",
  external_setup: "外部配置",
  sandbox_required: "需要沙箱",
};

const mcpCategoryLabel: Record<string, string> = {
  documentation: "文档检索",
  research: "代码研究",
  developer: "开发协作",
  browser: "浏览器",
  filesystem: "文件系统",
  knowledge: "知识库",
  custom: "自定义",
};

const mcpTransportLabel: Record<string, string> = {
  streamable_http: "Streamable HTTP",
  stdio_or_http: "stdio / HTTP",
  stdio: "stdio",
};

const externalRunnerIds = new Set(["zap", "strix", "shannon", "pentagi"]);

const capabilityRiskLabel = {
  low: "低影响",
  medium: "中等影响",
  high: "高影响",
};

const mcpAgentOptions: Array<{ key: string; label: string }> = [
  { key: "orchestrator", label: "主控 Agent" },
  { key: "recon", label: "Recon 侦察" },
  { key: "vulnerability_analysis", label: "漏洞分析" },
  { key: "vulnerability_research", label: "漏洞研究" },
  { key: "exploit_validation", label: "利用验证" },
  { key: "evidence_verifier", label: "证据复核" },
  { key: "finding_reporter", label: "报告输出" },
];

export function ToolsPage({ tools }: ToolsPageProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"runtime" | "skills" | "prompts" | "mcp">("runtime");
  const [catalog, setCatalog] = useState<McpCatalogItem[]>([]);
  const [servers, setServers] = useState<McpServer[]>([]);
  const [stdioEnabled, setStdioEnabled] = useState(false);
  const [mcpError, setMcpError] = useState("");
  const [busyId, setBusyId] = useState("");
  const [customOpen, setCustomOpen] = useState(false);
  const [customName, setCustomName] = useState("");
  const [customTransport, setCustomTransport] = useState<"streamable_http" | "stdio">(
    "streamable_http",
  );
  const [customEndpoint, setCustomEndpoint] = useState("");
  const [customBearerEnv, setCustomBearerEnv] = useState("");
  const [customHeaders, setCustomHeaders] = useState([{ key: "", value: "" }]);
  const [customEnvHeaders, setCustomEnvHeaders] = useState([{ key: "", value: "" }]);
  const [customStdioCommand, setCustomStdioCommand] = useState("");
  const [customStdioArgs, setCustomStdioArgs] = useState("");
  const [customStdioImage, setCustomStdioImage] = useState("");
  const [customDescription, setCustomDescription] = useState("");
  const [creating, setCreating] = useState(false);
  const [capabilityCatalog, setCapabilityCatalog] =
    useState<AgentCapabilityCatalog | null>(null);
  const [capabilityQuery, setCapabilityQuery] = useState("");
  const [capabilityError, setCapabilityError] = useState("");
  const [capabilityBusyId, setCapabilityBusyId] = useState("");
  const [selectedCapability, setSelectedCapability] =
    useState<AgentCapability | null>(null);
  const [bindingServer, setBindingServer] = useState<McpServer | null>(null);
  const [bindingAgentKeys, setBindingAgentKeys] = useState<string[]>([]);
  const [bindingSkillKeys, setBindingSkillKeys] = useState<string[]>([]);
  const [bindingDeferred, setBindingDeferred] = useState(false);
  const [bindingBusy, setBindingBusy] = useState(false);

  async function loadMcp() {
    try {
      const data = await endpoints.mcpCatalog();
      setCatalog(data.catalog);
      setServers(data.servers);
      setStdioEnabled(data.stdio_enabled);
      setMcpError("");
    } catch (caught) {
      setMcpError(caught instanceof Error ? caught.message : "MCP 市场加载失败");
    }
  }

  useEffect(() => {
    if (tab === "mcp" && catalog.length === 0) void loadMcp();
  }, [tab, catalog.length]);

  async function loadCapabilities() {
    try {
      setCapabilityCatalog(await endpoints.agentCapabilities());
      setCapabilityError("");
    } catch (caught) {
      setCapabilityError(
        caught instanceof Error ? caught.message : "技能与提示词加载失败",
      );
    }
  }

  useEffect(() => {
    if ((tab === "skills" || tab === "prompts") && !capabilityCatalog) {
      void loadCapabilities();
    }
  }, [tab, capabilityCatalog]);

  async function toggleCapability(capability: AgentCapability) {
    setCapabilityBusyId(capability.id);
    try {
      const updated = await endpoints.toggleAgentCapability(
        capability.id,
        !capability.enabled,
      );
      setCapabilityCatalog((current) =>
        current
          ? {
              ...current,
              items: current.items.map((item) =>
                item.id === updated.id ? updated : item,
              ),
              counts: {
                ...current.counts,
                [updated.kind]: {
                  total: current.counts[updated.kind].total,
                  enabled:
                    current.counts[updated.kind].enabled +
                    (updated.enabled ? 1 : -1),
                },
              },
            }
          : current,
      );
      setSelectedCapability((current) =>
        current?.id === updated.id ? updated : current,
      );
      setCapabilityError("");
    } catch (caught) {
      setCapabilityError(
        caught instanceof Error ? caught.message : "启用状态更新失败",
      );
    } finally {
      setCapabilityBusyId("");
    }
  }

  async function runMcp(id: string, action: () => Promise<unknown>) {
    setBusyId(id);
    try {
      await action();
      await loadMcp();
    } catch (caught) {
      setMcpError(caught instanceof Error ? caught.message : "MCP 操作失败");
    } finally {
      setBusyId("");
    }
  }

  async function openBinding(server: McpServer) {
    setBindingServer(server);
    setBindingAgentKeys(server.agent_keys ?? []);
    setBindingSkillKeys(server.skill_keys ?? []);
    setBindingDeferred(Boolean(server.deferred));
    if (!capabilityCatalog) await loadCapabilities();
  }

  async function saveBinding() {
    if (!bindingServer) return;
    setBindingBusy(true);
    try {
      await endpoints.updateMcpBinding(bindingServer.id, {
        agent_keys: bindingAgentKeys,
        skill_keys: bindingSkillKeys,
        deferred: bindingDeferred,
      });
      setBindingServer(null);
      await loadMcp();
      setMcpError("");
    } catch (caught) {
      setMcpError(caught instanceof Error ? caught.message : "MCP 绑定保存失败");
    } finally {
      setBindingBusy(false);
    }
  }

  async function quickConnect(item: McpCatalogItem) {
    await runMcp(item.id, async () => {
      const server = await endpoints.addMcpServer({
        name: item.name,
        endpoint: item.endpoint,
        description: item.description,
        category: item.category,
        enabled: true,
      });
      await endpoints.refreshMcpServer(server.id);
    });
  }

  async function addCustom(event: React.FormEvent) {
    event.preventDefault();
    setCreating(true);
    try {
      const headers = Object.fromEntries(
        customHeaders
          .map((row) => [row.key.trim(), row.value.trim()] as const)
          .filter(([key, value]) => key && value),
      );
      const envHeaders = Object.fromEntries(
        customEnvHeaders
          .map((row) => [row.key.trim(), row.value.trim()] as const)
          .filter(([key, value]) => key && value),
      );
      const server = await endpoints.addMcpServer({
        name: customName.trim(),
        transport: customTransport,
        endpoint: customTransport === "streamable_http" ? customEndpoint.trim() : "",
        bearer_token_env:
          customTransport === "streamable_http" ? customBearerEnv.trim() : "",
        headers: customTransport === "streamable_http" ? headers : {},
        env_headers: customTransport === "streamable_http" ? envHeaders : {},
        stdio_command:
          customTransport === "stdio" ? customStdioCommand.trim() : "",
        stdio_args:
          customTransport === "stdio"
            ? customStdioArgs
                .split("\n")
                .map((item) => item.trim())
                .filter(Boolean)
            : [],
        stdio_image:
          customTransport === "stdio" ? customStdioImage.trim() : "",
        description: customDescription.trim(),
        category: "custom",
        enabled: true,
      });
      await endpoints.refreshMcpServer(server.id);
      setCustomOpen(false);
      setCustomName("");
      setCustomEndpoint("");
      setCustomBearerEnv("");
      setCustomHeaders([{ key: "", value: "" }]);
      setCustomEnvHeaders([{ key: "", value: "" }]);
      setCustomStdioCommand("");
      setCustomStdioArgs("");
      setCustomStdioImage("");
      setCustomDescription("");
      await loadMcp();
    } catch (caught) {
      setMcpError(caught instanceof Error ? caught.message : "MCP 服务登记失败");
    } finally {
      setCreating(false);
    }
  }

  const visibleTools = tools.filter((tool) => !externalRunnerIds.has(tool.id));
  const runtimeCount = visibleTools.filter(
    (tool) => tool.status === "available",
  ).length;
  const capabilityKind = tab === "prompts" ? "prompt" : "skill";
  const visibleCapabilities = (capabilityCatalog?.items ?? []).filter((item) => {
    if (item.kind !== capabilityKind) return false;
    const needle = capabilityQuery.trim().toLowerCase();
    if (!needle) return true;
    return [
      item.name,
      item.description,
      item.category,
      item.source_names.join(" "),
      JSON.stringify(item.content),
    ].some((value) => value.toLowerCase().includes(needle));
  });
  const selectedContent = (selectedCapability?.content ?? {}) as {
    steps?: string[];
    required_evidence?: string[];
    stop_conditions?: string[];
    role?: string;
    instructions?: string[];
    output_contract?: string;
    guardrails?: string[];
  };

  return (
    <>
      <div className="page-shell animate-in">
        <PageHeader
          eyebrow={t("能力与 MCP", "CAPABILITIES & MCP")}
          title={t("技能·工具", "Skills & Tools")}
          description={t(
            "统一管理原生运行能力、开源技能包、提示词包与 MCP 市场；模型和预算在底部“设置”管理。",
            "Manage native runtime capabilities, skills, prompt packs, and MCP servers; configure models and budgets in Settings.",
          )}
        />

        <div className="page-tabs" role="tablist" aria-label={t("技能与工具视图", "Skills & Tools view")}>
          <button
            role="tab"
            aria-selected={tab === "runtime"}
            className={tab === "runtime" ? "active" : ""}
            onClick={() => setTab("runtime")}
          >
            {t("运行能力", "Runtime")}
            <em>{visibleTools.length}</em>
          </button>
          <button
            role="tab"
            aria-selected={tab === "mcp"}
            className={tab === "mcp" ? "active" : ""}
            onClick={() => setTab("mcp")}
          >
            {t("MCP 市场", "MCP Market")}
            <em>{servers.length || t("新", "New")}</em>
          </button>
          <button
            role="tab"
            aria-selected={tab === "skills"}
            className={tab === "skills" ? "active" : ""}
            onClick={() => setTab("skills")}
          >
            {t("技能管理", "Skills")}
            <em>{capabilityCatalog?.counts.skill.total ?? "…"}</em>
          </button>
          <button
            role="tab"
            aria-selected={tab === "prompts"}
            className={tab === "prompts" ? "active" : ""}
            onClick={() => setTab("prompts")}
          >
            {t("提示词管理", "Prompts")}
            <em>{capabilityCatalog?.counts.prompt.total ?? "…"}</em>
          </button>
        </div>

        {tab === "runtime" && (
          <>
            <section className="tool-summary">
              <div>
                <span className="eyebrow">FIRST-PARTY RUNTIME</span>
                <h2>{t("原生核心与可选适配器", "Native Core & Optional Adapters")}</h2>
                <p>
                  {t(
                    "这里只展示执行能力与健康状态；模型供应商、API Key 和预算不属于工具目录。",
                    "Displays execution capabilities and health; model providers, API keys, and budgets live in Settings.",
                  )}
                </p>
              </div>
              <div className="tool-summary-stats">
                <strong>{runtimeCount}</strong>
                <span>{t("项直接可用", "ready")}</span>
                <small>{t(`共登记 ${visibleTools.length} 项`, `${visibleTools.length} registered`)}</small>
              </div>
            </section>

            <div className="tool-grid">
              {visibleTools.map((tool) => {
                const meta = kindMeta[tool.kind] ?? kindMeta.tool;
                const Icon = meta.icon;
                const available = tool.status === "available";
                const adapterStatus =
                  tool.status === "detected" &&
                  [
                    "semgrep",
                    "nuclei",
                    "nmap",
                    "codeql",
                    "zap",
                    "strix",
                    "shannon",
                    "pentagi",
                  ].includes(tool.id)
                    ? "已检测 · 已接入"
                    : statusLabel[tool.status];
                return (
                  <article key={tool.id} className={`tool-card ${tool.status}`}>
                    <header>
                      <span className="tool-icon">
                        <Icon size={19} />
                      </span>
                      <span className={`tool-status ${tool.status}`}>
                        {available ? <CheckCircle2 size={13} /> : <CircleDashed size={13} />}
                        {adapterStatus}
                      </span>
                    </header>
                    <small>{meta.label}</small>
                    <h3>{tool.name}</h3>
                    <p>{tool.description}</p>
                    <code title={tool.detail}>{tool.detail}</code>
                  </article>
                );
              })}
            </div>

            <section className="panel borrowed-panel">
              <header className="panel-head">
                <div>
                  <span className="eyebrow">DESIGN REFERENCES</span>
                  <h2>开源项目能力吸收</h2>
                </div>
                <span className="honest-badge">源码内化与行为对齐</span>
              </header>
              <div className="borrowed-grid">
                <article>
                  <div className="borrowed-head">
                    <Gauge size={19} />
                    <div>
                      <strong>Strix</strong>
                      <small>Apache-2.0</small>
                    </div>
                  </div>
                  <p>吸收严格发现结构、输出限额、去重、覆盖记录与高风险动作护栏。</p>
                  <span>已转化为原生证据协议与审计边界</span>
                  <a href="https://github.com/usestrix/strix" target="_blank" rel="noreferrer">
                    查看源码 <ExternalLink size={12} />
                  </a>
                </article>
                <article>
                  <div className="borrowed-head">
                    <ShieldCheck size={19} />
                    <div>
                      <strong>Shannon</strong>
                      <small>AGPL-3.0 · 仅方法参考</small>
                    </div>
                  </div>
                  <p>吸收阶段流水线、独立验证、结果对账与“失败不能伪装为无发现”。</p>
                  <span>代码独立实现，未复制 AGPL 源文件</span>
                  <a href="https://github.com/KeygraphHQ/shannon" target="_blank" rel="noreferrer">
                    查看源码 <ExternalLink size={12} />
                  </a>
                </article>
                <article>
                  <div className="borrowed-head">
                    <Cpu size={19} />
                    <div>
                      <strong>PentAGI</strong>
                      <small>MIT</small>
                    </div>
                  </div>
                  <p>吸收工具注册/执行器、结构化 Agent 结果、调用日志与持久化记忆思路。</p>
                  <span>首轮接入保持无 Shell 的轻量执行面</span>
                  <a href="https://github.com/vxcontrol/pentagi" target="_blank" rel="noreferrer">
                    查看源码 <ExternalLink size={12} />
                  </a>
                </article>
              </div>
            </section>
          </>
        )}

        {(tab === "skills" || tab === "prompts") && (
          <section className="capability-console">
            <div className="tool-summary capability-summary">
              <div>
                <span className="eyebrow">
                  {tab === "skills" ? "AGENT SKILLS" : "PROMPT PACKS"}
                </span>
                <h2>{tab === "skills" ? "技能管理" : "提示词管理"}</h2>
                <p>
                  已从 {capabilityCatalog?.sources.length ?? 0} 个上游项目整理能力包。
                  启用项会按任务类型和证据关键词进入 Agent 上下文，停用后不会注入。
                </p>
              </div>
              <div className="tool-summary-stats">
                <strong>
                  {capabilityCatalog?.counts[capabilityKind].enabled ?? "…"}
                </strong>
                <span>项已启用</span>
                <small>
                  共 {capabilityCatalog?.counts[capabilityKind].total ?? "…"} 项
                </small>
              </div>
            </div>

            <div className="capability-toolbar">
              <label className="search-field capability-search">
                <Search size={15} />
                <input
                  value={capabilityQuery}
                  onChange={(event) => setCapabilityQuery(event.target.value)}
                  placeholder={
                    tab === "skills"
                      ? "搜索技能名称、漏洞类别或来源项目"
                      : "搜索提示词角色、用途或来源项目"
                  }
                  aria-label={
                    tab === "skills" ? "搜索技能管理" : "搜索提示词管理"
                  }
                />
              </label>
              <button
                className="btn btn-ghost btn-small"
                type="button"
                onClick={() => void loadCapabilities()}
              >
                <RefreshCw size={13} />
                刷新能力包
              </button>
            </div>

            {capabilityError && (
              <div className="form-error">
                <CircleDashed size={15} />
                {capabilityError}
              </div>
            )}

            <div className="capability-grid">
              {visibleCapabilities.map((capability) => (
                <article
                  key={capability.id}
                  className={`panel capability-card ${capability.enabled ? "enabled" : "disabled"}`}
                >
                  <header>
                    <span className="capability-icon">
                      {capability.kind === "skill" ? (
                        <BookOpen size={18} />
                      ) : (
                        <FileText size={18} />
                      )}
                    </span>
                    <div>
                      <small>
                        {capability.category} · {capability.risk_level === "high"
                          ? "高影响"
                          : capability.risk_level === "medium"
                            ? "中等影响"
                            : "低影响"}
                      </small>
                      <h3>{capability.name}</h3>
                    </div>
                    <span
                      className={`capability-state ${capability.enabled ? "enabled" : "disabled"}`}
                    >
                      {capability.enabled ? "已启用" : "已停用"}
                    </span>
                  </header>
                  <p>{capability.description}</p>
                  <div className="capability-sources">
                    {capability.source_names.map((source) => (
                      <span key={source}>{source}</span>
                    ))}
                  </div>
                  <footer>
                    <small>
                      {capability.license} · v{capability.version}
                    </small>
                    <div>
                      <button
                        className="btn btn-small btn-ghost"
                        type="button"
                        onClick={() => setSelectedCapability(capability)}
                      >
                        查看内容
                      </button>
                      <button
                        className={`btn btn-small ${capability.enabled ? "btn-ghost" : "btn-gold"}`}
                        type="button"
                        disabled={capabilityBusyId === capability.id}
                        onClick={() => void toggleCapability(capability)}
                      >
                        {capabilityBusyId === capability.id
                          ? "保存中…"
                          : capability.enabled
                            ? "停用"
                            : "启用"}
                      </button>
                    </div>
                  </footer>
                </article>
              ))}
            </div>

            {capabilityCatalog && visibleCapabilities.length === 0 && (
              <div className="knowledge-source-empty">
                <Search size={24} />
                <strong>没有匹配的能力包</strong>
                <p>调整关键词后重试；能力包来源于已核对许可证的上游项目。</p>
              </div>
            )}
          </section>
        )}

        {tab === "mcp" && (
          <>
            <section className="tool-summary">
              <div>
                <span className="eyebrow">MODEL CONTEXT PROTOCOL</span>
                <h2>MCP 市场</h2>
                <p>
                  {stdioEnabled
                    ? "完整 MCP 模式：支持 Streamable HTTP 与受限 STDIO 沙箱，包括连接检测、工具发现、启停、任务内只读调用和审计。"
                    : "当前轻量模式仅支持 Streamable HTTP MCP：提供连接检测、工具发现、启停、任务内只读调用和审计；STDIO 需 Docker，不在此模式开放。"}
                  仅 MCP 明确声明 readOnlyHint=true 的工具可被 Agent 调用；该声明是服务端提示，不是安全保证，请只接入可信服务。
                </p>
              </div>
              <button className="btn btn-gold" onClick={() => setCustomOpen(true)}>
                <Plus size={15} />
                登记自定义端点
              </button>
            </section>

            {mcpError && <div className="form-error">{mcpError}</div>}

            {servers.length > 0 && (
              <section className="panel mcp-installed-panel">
                <header className="panel-head">
                  <div>
                    <span className="eyebrow">CONNECTED SERVERS</span>
                    <h2>已接入 MCP 服务</h2>
                  </div>
                  <span className="honest-badge">{servers.length} 个</span>
                </header>
                <div className="mcp-server-grid">
                  {servers.map((server) => (
                    <article key={server.id} className={`mcp-server-card ${server.status}`}>
                      <header>
                        <span className="mcp-icon">
                          <PlugZap size={17} />
                        </span>
                        <div>
                          <strong>{server.name}</strong>
                          <small>
                            {mcpTransportLabel[server.transport] ?? server.transport} ·{" "}
                            {server.transport === "stdio"
                              ? server.stdio_command
                              : server.endpoint}
                          </small>
                        </div>
                        <i className={`mcp-state ${server.status}`}>
                          {server.status === "connected"
                            ? "已连接"
                            : server.status === "error"
                              ? "连接失败"
                              : "未检测"}
                        </i>
                      </header>
                      {server.transport === "streamable_http" && (
                        <div className="mcp-auth-summary">
                          {server.bearer_token_env && (
                            <span>Bearer：{server.bearer_token_env}</span>
                          )}
                          {server.header_names.map((name) => (
                            <span key={name}>标头：{name}</span>
                          ))}
                          {Object.entries(server.env_headers).map(([header, env]) => (
                            <span key={header}>
                              {header} ← {env}
                            </span>
                          ))}
                        </div>
                      )}
                      <div className="mcp-tools">
                        {server.discovered_tools.length > 0 ? (
                          server.discovered_tools.slice(0, 5).map((tool) => (
                            <code
                              key={tool.name}
                              className={
                                tool.effective_read_only ? "readonly" : ""
                              }
                              title={
                                tool.effective_read_only
                                  ? "只读或知识库白名单工具，可在任务中由 Agent 选择调用"
                                  : "未声明为只读，任务中的 Agent 不会调用"
                              }
                            >
                              {tool.name}
                              {tool.effective_read_only && <em>只读</em>}
                            </code>
                          ))
                        ) : (
                          <span>尚未发现工具</span>
                        )}
                      </div>
                      {server.last_error && <p>{server.last_error}</p>}
                      <footer>
                        <small>
                          {server.last_checked_at
                            ? `检测于 ${formatDate(server.last_checked_at)}`
                            : "等待连接检测"}
                        </small>
                        <div>
                          <button
                            className="icon-btn"
                            onClick={() =>
                              void runMcp(server.id, () =>
                                endpoints.refreshMcpServer(server.id),
                              )
                            }
                            disabled={busyId === server.id}
                            title="刷新工具"
                          >
                            <RefreshCw size={14} className={busyId === server.id ? "spin" : ""} />
                          </button>
                          <button
                            className="icon-btn"
                            onClick={() =>
                              void runMcp(server.id, () =>
                                endpoints.toggleMcpServer(server.id, !server.enabled),
                              )
                            }
                            title={server.enabled ? "停用" : "启用"}
                          >
                            {server.enabled ? "ON" : "OFF"}
                          </button>
                          <button
                            className="icon-btn"
                            onClick={() =>
                              void runMcp(server.id, () =>
                                endpoints.deleteMcpServer(server.id),
                              )
                            }
                            title="移除"
                          >
                            <Trash2 size={14} />
                          </button>
                          <button
                            className="icon-btn"
                            onClick={() => void openBinding(server)}
                            title="绑定 Agent 与技能（延迟解锁）"
                          >
                            <Bot size={14} />
                          </button>
                        </div>
                      </footer>
                    </article>
                  ))}
                </div>
              </section>
            )}

            <div className="mcp-catalog-grid">
              {catalog.map((item) => (
                <article key={item.id} className="panel mcp-catalog-card">
                  <header>
                    <span className="mcp-icon">
                      <Blocks size={18} />
                    </span>
                    <div>
                      <small>{mcpCategoryLabel[item.category] ?? item.category}</small>
                      <h3>{item.name}</h3>
                    </div>
                    <span className={`mcp-mode ${item.install_mode}`}>
                      {installLabel[item.install_mode]}
                    </span>
                  </header>
                  <p>{item.description}</p>
                  <div className="mcp-transport">
                    <code>{mcpTransportLabel[item.transport] ?? item.transport}</code>
                    {item.endpoint && <code>{item.endpoint}</code>}
                  </div>
                  <footer>
                    <a href={item.official_url} target="_blank" rel="noreferrer">
                      官方说明 <ExternalLink size={12} />
                    </a>
                    {item.install_mode === "quick_connect" ? (
                      <button
                        className="btn btn-small btn-gold"
                        onClick={() => void quickConnect(item)}
                        disabled={busyId === item.id || servers.some((s) => s.endpoint === item.endpoint)}
                      >
                        {busyId === item.id ? "正在连接…" : "一键接入"}
                      </button>
                    ) : (
                      <span className="mcp-gated">
                        {item.install_mode === "external_setup"
                          ? "需按官方说明配置端点"
                          : "STDIO 需完整 MCP 模式"}
                      </span>
                    )}
                  </footer>
                </article>
              ))}
            </div>
          </>
        )}
      </div>

      {selectedCapability && (
        <Modal
          title={selectedCapability.name}
          eyebrow={
            selectedCapability.kind === "skill"
              ? "AGENT SKILL"
              : "PROMPT PACK"
          }
          onClose={() => setSelectedCapability(null)}
          wide
        >
          <div className="capability-detail">
            <div className="capability-detail-meta">
              <span>{selectedCapability.category}</span>
              <span>
                {capabilityRiskLabel[selectedCapability.risk_level]}
              </span>
              <span>{selectedCapability.license}</span>
              <span>v{selectedCapability.version}</span>
            </div>
            {(selectedCapability.roles.length > 0 ||
              selectedCapability.stages.length > 0) && (
              <div className="capability-detail-meta">
                {selectedCapability.roles.map((role) => (
                  <span key={`role-${role}`}>角色 · {role}</span>
                ))}
                {selectedCapability.stages.map((stage) => (
                  <span key={`stage-${stage}`}>阶段 · {stage}</span>
                ))}
              </div>
            )}
            <p>{selectedCapability.description}</p>
            <div className="capability-detail-sources">
              {selectedCapability.source_names.map((source, index) => (
                <a
                  key={source}
                  href={selectedCapability.source_urls[index]}
                  target="_blank"
                  rel="noreferrer"
                >
                  {source} <ExternalLink size={11} />
                </a>
              ))}
            </div>

            {selectedCapability.kind === "skill" ? (
              <>
                <section>
                  <h4>执行步骤</h4>
                  <ol>
                    {(selectedContent.steps ?? []).map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </section>
                <section>
                  <h4>必需证据</h4>
                  <ul>
                    {(selectedContent.required_evidence ?? []).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </section>
                <section>
                  <h4>停止条件</h4>
                  <ul>
                    {(selectedContent.stop_conditions ?? []).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </section>
              </>
            ) : (
              <>
                <section>
                  <h4>角色</h4>
                  <p>{selectedContent.role}</p>
                </section>
                <section>
                  <h4>行为约束</h4>
                  <ol>
                    {(selectedContent.instructions ?? []).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ol>
                </section>
                <section>
                  <h4>输出契约</h4>
                  <p>{selectedContent.output_contract}</p>
                </section>
                <section>
                  <h4>安全边界</h4>
                  <ul>
                    {(selectedContent.guardrails ?? []).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </section>
              </>
            )}

            <footer>
              <span>
                {selectedCapability.enabled
                  ? "当前会按任务相关性进入 Agent 上下文"
                  : "当前已停用，不会注入 Agent 上下文"}
              </span>
              <button
                className={`btn ${selectedCapability.enabled ? "btn-ghost" : "btn-gold"}`}
                type="button"
                disabled={capabilityBusyId === selectedCapability.id}
                onClick={() => void toggleCapability(selectedCapability)}
              >
                {capabilityBusyId === selectedCapability.id
                  ? "保存中…"
                  : selectedCapability.enabled
                    ? "停用能力包"
                    : "启用能力包"}
              </button>
            </footer>
          </div>
        </Modal>
      )}

      {customOpen && (
        <Modal
          title="连接至自定义 MCP"
          eyebrow="MCP CUSTOM CONNECTION"
          onClose={() => setCustomOpen(false)}
          wide
        >
          <form className="form-stack" onSubmit={addCustom}>
            <label className="field">
              <span>名称</span>
              <input value={customName} onChange={(event) => setCustomName(event.target.value)} autoFocus />
            </label>
            <div className="field">
              <span>类型</span>
              {stdioEnabled ? (
                <div className="mcp-type-switch">
                  <button
                    type="button"
                    className={customTransport === "stdio" ? "active" : ""}
                    onClick={() => setCustomTransport("stdio")}
                  >
                    STDIO
                  </button>
                  <button
                    type="button"
                    className={customTransport === "streamable_http" ? "active" : ""}
                    onClick={() => setCustomTransport("streamable_http")}
                  >
                    流式 HTTP
                  </button>
                </div>
              ) : (
                <div className="mcp-lightweight-mode">
                  Streamable HTTP · 轻量模式
                </div>
              )}
            </div>
            {customTransport === "streamable_http" ? (
              <>
                <label className="field">
                  <span>URL</span>
                  <input
                    value={customEndpoint}
                    onChange={(event) => setCustomEndpoint(event.target.value)}
                    placeholder="https://mcp.example.com/mcp"
                  />
                </label>
                <label className="field">
                  <span>Bearer 令牌环境变量</span>
                  <input
                    value={customBearerEnv}
                    onChange={(event) => setCustomBearerEnv(event.target.value)}
                    placeholder="MCP_BEARER_TOKEN"
                  />
                  <small>只保存环境变量名称，运行时由服务端读取并将令牌放入 Authorization 头。</small>
                </label>
                <div className="field">
                  <span>标头</span>
                  <div className="mcp-header-rows">
                    {customHeaders.map((row, index) => (
                      <div className="mcp-header-row" key={index}>
                        <input
                          value={row.key}
                          placeholder="键"
                          onChange={(event) =>
                            setCustomHeaders((rows) =>
                              rows.map((item, itemIndex) =>
                                itemIndex === index
                                  ? { ...item, key: event.target.value }
                                  : item,
                              ),
                            )
                          }
                        />
                        <input
                          value={row.value}
                          placeholder="值"
                          onChange={(event) =>
                            setCustomHeaders((rows) =>
                              rows.map((item, itemIndex) =>
                                itemIndex === index
                                  ? { ...item, value: event.target.value }
                                  : item,
                              ),
                            )
                          }
                        />
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() =>
                            setCustomHeaders((rows) =>
                              rows.length === 1
                                ? [{ key: "", value: "" }]
                                : rows.filter((_, itemIndex) => itemIndex !== index),
                            )
                          }
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    ))}
                  </div>
                  <button
                    className="mcp-add-row"
                    type="button"
                    onClick={() =>
                      setCustomHeaders((rows) => [...rows, { key: "", value: "" }])
                    }
                  >
                    + 添加标头
                  </button>
                </div>
                <div className="field">
                  <span>来自环境变量的标头</span>
                  <div className="mcp-header-rows">
                    {customEnvHeaders.map((row, index) => (
                      <div className="mcp-header-row" key={index}>
                        <input
                          value={row.key}
                          placeholder="键"
                          onChange={(event) =>
                            setCustomEnvHeaders((rows) =>
                              rows.map((item, itemIndex) =>
                                itemIndex === index
                                  ? { ...item, key: event.target.value }
                                  : item,
                              ),
                            )
                          }
                        />
                        <input
                          value={row.value}
                          placeholder="环境变量，例如 MCP_API_KEY"
                          onChange={(event) =>
                            setCustomEnvHeaders((rows) =>
                              rows.map((item, itemIndex) =>
                                itemIndex === index
                                  ? { ...item, value: event.target.value }
                                  : item,
                              ),
                            )
                          }
                        />
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() =>
                            setCustomEnvHeaders((rows) =>
                              rows.length === 1
                                ? [{ key: "", value: "" }]
                                : rows.filter((_, itemIndex) => itemIndex !== index),
                            )
                          }
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    ))}
                  </div>
                  <button
                    className="mcp-add-row"
                    type="button"
                    onClick={() =>
                      setCustomEnvHeaders((rows) => [...rows, { key: "", value: "" }])
                    }
                  >
                    + 添加变量
                  </button>
                </div>
              </>
            ) : (
              <>
                <label className="field">
                  <span>命令</span>
                  <input
                    value={customStdioCommand}
                    onChange={(event) => setCustomStdioCommand(event.target.value)}
                    placeholder="npx"
                  />
                </label>
                <label className="field">
                  <span>参数（每行一个）</span>
                  <textarea
                    rows={4}
                    value={customStdioArgs}
                    onChange={(event) => setCustomStdioArgs(event.target.value)}
                    placeholder={"-y\n@modelcontextprotocol/server-filesystem\n/workspace"}
                  />
                </label>
                <label className="field">
                  <span>沙箱镜像（可选）</span>
                  <input
                    value={customStdioImage}
                    onChange={(event) => setCustomStdioImage(event.target.value)}
                    placeholder="node:22-alpine / 自定义无凭据镜像"
                  />
                  <small>仅在 Docker 容器中运行：无网络、只读根文件系统、丢弃全部能力、限制内存/CPU/PID；不会自动拉取镜像。</small>
                </label>
              </>
            )}
            <label className="field">
              <span>说明</span>
              <input
                value={customDescription}
                onChange={(event) => setCustomDescription(event.target.value)}
              />
            </label>
            <div className="callout callout-gold">
              <ShieldCheck size={18} />
              <p>
                {customTransport === "streamable_http"
                  ? "保存后立即执行 initialize 与 tools/list。固定标头只返回掩码，环境变量在服务端解析。"
                  : "保存后会使用 Docker 隔离沙箱执行 initialize 与 tools/list；Docker 或镜像不可用时明确失败，不退化为宿主机命令。"}
              </p>
            </div>
            <div className="modal-actions">
              <button className="btn btn-ghost" type="button" onClick={() => setCustomOpen(false)}>
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  creating ||
                  !customName.trim() ||
                  (customTransport === "streamable_http"
                    ? !customEndpoint.trim()
                    : !customStdioCommand.trim())
                }
              >
                {creating
                  ? "正在连接…"
                  : customTransport === "stdio"
                    ? "保存 STDIO 配置"
                    : "登记并检测"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {bindingServer && (
        <Modal
          title={`绑定：${bindingServer.name}`}
          eyebrow="MCP BINDING"
          onClose={() => setBindingServer(null)}
          wide
        >
          <div className="form-stack">
            <div className="field">
              <span>可见 Agent</span>
              <div className="binding-option-grid">
                {mcpAgentOptions.map((option) => (
                  <label key={option.key} className="check-field">
                    <input
                      type="checkbox"
                      checked={bindingAgentKeys.includes(option.key)}
                      onChange={(event) =>
                        setBindingAgentKeys((current) =>
                          event.target.checked
                            ? [...current, option.key]
                            : current.filter((item) => item !== option.key),
                        )
                      }
                    />
                    {option.label}
                  </label>
                ))}
              </div>
              <small>
                不勾选任何 Agent 表示对所有 Agent 可见；勾选后只有这些 Agent 才能看到该 MCP。
              </small>
            </div>

            <label className="check-field">
              <input
                type="checkbox"
                checked={bindingDeferred}
                onChange={(event) => setBindingDeferred(event.target.checked)}
              />
              延迟解锁（默认隐藏，技能被调用后才出现在候选工具里）
            </label>

            {bindingDeferred && (
              <div className="field">
                <span>解锁技能</span>
                <div className="binding-skill-list">
                  {(capabilityCatalog?.items ?? [])
                    .filter((item) => item.kind === "skill")
                    .map((item) => (
                      <label key={item.id} className="check-field">
                        <input
                          type="checkbox"
                          checked={bindingSkillKeys.includes(item.name)}
                          onChange={(event) =>
                            setBindingSkillKeys((current) =>
                              event.target.checked
                                ? [...current, item.name]
                                : current.filter((value) => value !== item.name),
                            )
                          }
                        />
                        {item.name}
                      </label>
                    ))}
                  {(capabilityCatalog?.items ?? []).filter(
                    (item) => item.kind === "skill",
                  ).length === 0 && <small>尚未加载到技能包。</small>}
                </div>
                <small>
                  延迟解锁必须至少绑定一个技能，否则该 MCP 不会进入任何任务的候选工具。
                </small>
              </div>
            )}

            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setBindingServer(null)}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="button"
                disabled={
                  bindingBusy ||
                  (bindingDeferred && bindingSkillKeys.length === 0)
                }
                onClick={() => void saveBinding()}
              >
                {bindingBusy ? "保存中…" : "保存绑定"}
              </button>
            </div>
          </div>
        </Modal>
      )}

    </>
  );
}
