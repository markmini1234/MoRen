import { useCallback, useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  CircleAlert,
  Container,
  Database,
  Download,
  HardDriveDownload,
  PackageCheck,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
import { ApiError, endpoints } from "../api";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type { KnowledgePack, KnowledgePackJob, KnowledgePackStatus } from "../types";

const kindLabels: Record<string, string> = {
  fingerprint: "指纹库",
  mixed: "核心知识（混合）",
  vulnerability: "漏洞情报",
  payload: "Payload",
  playbook: "Playbook",
  rule: "规则",
  cwe: "CWE",
  validator: "验证器",
};

const packStatusLabel: Record<KnowledgePack["status"], { zh: string; en: string }> = {
  missing: { zh: "未安装", en: "Not installed" },
  installed: { zh: "已安装", en: "Installed" },
  update_available: { zh: "可更新", en: "Update available" },
};

const toolStatusLabel: Record<string, { zh: string; en: string }> = {
  available: { zh: "可用", en: "Available" },
  detected: { zh: "已检测", en: "Detected" },
  unconfigured: { zh: "待配置", en: "Unconfigured" },
  not_installed: { zh: "未安装", en: "Not installed" },
  missing: { zh: "未安装", en: "Missing" },
};

const jobStatusLabel: Record<string, string> = {
  queued: "排队中",
  running: "安装中",
  completed: "已完成",
  failed: "失败",
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GiB`;
}

function formatNumber(value: number): string {
  return value.toLocaleString("zh-CN");
}

export function EnvironmentPage() {
  const { lang, t } = useI18n();
  const [status, setStatus] = useState<KnowledgePackStatus | null>(null);
  const [manifestDraft, setManifestDraft] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const pollTimer = useRef<number | null>(null);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const next = await endpoints.knowledgePackStatus();
      setStatus(next);
      setManifestDraft((current) => current || next.default_manifest_url);
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "数据与环境状态加载失败");
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      if (pollTimer.current !== null) window.clearTimeout(pollTimer.current);
    };
  }, [load]);

  const activeJob = status?.jobs.find(
    (job) => job.status === "queued" || job.status === "running",
  );
  const activeJobId = activeJob?.id ?? "";

  useEffect(() => {
    if (!activeJobId) return;
    let disposed = false;

    async function poll() {
      try {
        const job = await endpoints.knowledgePackJob(activeJobId);
        if (disposed) return;
        if (job.status === "completed") {
          setMessage(
            `知识包“${job.pack_id}”安装完成：新增 ${job.result?.inserted ?? 0} 条，更新 ${job.result?.updated ?? 0} 条，跳过 ${job.result?.skipped ?? 0} 条。`,
          );
          await load(true);
          return;
        }
        if (job.status === "failed") {
          setError(`知识包安装失败：${job.error || "未知错误"}`);
          await load(true);
          return;
        }
        setStatus((current) =>
          current
            ? {
                ...current,
                jobs: current.jobs.map((item) => (item.id === job.id ? job : item)),
              }
            : current,
        );
        pollTimer.current = window.setTimeout(() => void poll(), 800);
      } catch (caught) {
        if (disposed) return;
        setError(caught instanceof Error ? caught.message : "知识包安装进度获取失败");
        pollTimer.current = window.setTimeout(() => void poll(), 1500);
      }
    }

    pollTimer.current = window.setTimeout(() => void poll(), 800);
    return () => {
      disposed = true;
      if (pollTimer.current !== null) window.clearTimeout(pollTimer.current);
    };
  }, [activeJobId, load]);

  async function saveManifest(event: React.FormEvent) {
    event.preventDefault();
    const value = manifestDraft.trim();
    if (!value) {
      setError("请填写知识包清单地址（index.json URL 或本地目录）");
      return;
    }
    setBusy("manifest");
    setError("");
    setMessage("");
    try {
      await endpoints.updateKnowledgePackManifest(value);
      setMessage("知识包清单地址已保存并验证。");
      await load(true);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "清单地址保存失败");
    } finally {
      setBusy("");
    }
  }

  async function installPack(pack: KnowledgePack) {
    setBusy(`install:${pack.id}`);
    setError("");
    setMessage("");
    try {
      const job = await endpoints.installKnowledgePack(pack.id);
      setStatus((current) =>
        current ? { ...current, jobs: [job, ...current.jobs].slice(0, 10) } : current,
      );
      if (job.status === "completed") {
        setMessage(
          `知识包“${job.pack_id}”安装完成：新增 ${job.result?.inserted ?? 0} 条，更新 ${job.result?.updated ?? 0} 条，跳过 ${job.result?.skipped ?? 0} 条。`,
        );
        await load(true);
      } else if (job.status === "failed") {
        setError(`知识包安装失败：${job.error || "未知错误"}`);
        await load(true);
      } else {
        setMessage(`已开始下载并安装“${pack.name}”。`);
      }
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "知识包安装启动失败");
    } finally {
      setBusy("");
    }
  }

  const sandbox = status?.environment.sandbox;
  const tools = status?.environment.tools ?? [];
  const knowledge = status?.knowledge;
  const packs = status?.packs ?? [];
  const pendingPacks = packs.filter((pack) => pack.status !== "installed");

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("数据与环境", "DATA & RUNTIME")}
        title={t("数据与环境", "Data & Runtime")}
        description={t(
          "代码随 Git 更新；知识包、工具链和 Docker 沙箱按需下载。这里集中展示本机已具备的能力与缺口。",
          "Code ships with Git; knowledge packs, toolchain and the Docker sandbox are installed on demand. This page shows what is ready locally.",
        )}
        actions={
          <button
            className="btn btn-ghost btn-small"
            type="button"
            disabled={loading}
            onClick={() => void load()}
          >
            <RefreshCw size={14} />
            {loading ? t("刷新中…", "Refreshing…") : t("刷新状态", "Refresh")}
          </button>
        }
      />

      {error && (
        <div className="form-error" style={{ marginBottom: 12 }}>
          <CircleAlert size={15} />
          {error}
        </div>
      )}
      {message && (
        <div className="form-success" style={{ marginBottom: 12 }}>
          <CheckCircle2 size={15} />
          {message}
        </div>
      )}

      <section className="env-overview">
        <article className="panel env-stat">
          <Database size={18} />
          <span>{t("知识条目", "Knowledge items")}</span>
          <strong>{formatNumber(knowledge?.items ?? 0)}</strong>
          <small>
            {Object.entries(knowledge?.by_kind ?? {})
              .sort(([, left], [, right]) => right - left)
              .slice(0, 4)
              .map(([kind, count]) => `${kindLabels[kind] ?? kind} ${formatNumber(count)}`)
              .join(" · ") || t("尚无知识条目", "No knowledge yet")}
          </small>
        </article>
        <article className="panel env-stat">
          <PackageCheck size={18} />
          <span>{t("可执行指纹匹配器", "Fingerprint matchers")}</span>
          <strong>{formatNumber(status?.fingerprint_matchers ?? 0)}</strong>
          <small>{t("来自已启用指纹条目自动生成", "Generated from active fingerprint items")}</small>
        </article>
        <article className="panel env-stat">
          <Container size={18} />
          <span>{t("Docker 研究沙箱", "Docker sandbox")}</span>
          <strong>
            {sandbox?.status === "ready"
              ? t("已就绪", "Ready")
              : sandbox?.docker_running
                ? t("缺少镜像", "Image missing")
                : t("不可用", "Unavailable")}
          </strong>
          <small>{sandbox?.detail ?? t("正在检测…", "Checking…")}</small>
        </article>
        <article className="panel env-stat">
          <Wrench size={18} />
          <span>{t("工具链", "Toolchain")}</span>
          <strong>
            {tools.filter((tool) => tool.available).length} / {tools.length || 9}
          </strong>
          <small>{t("已检测到可用工具", "Tools detected as available")}</small>
        </article>
      </section>

      <section className="panel env-panel">
        <header className="panel-head">
          <div>
            <span className="eyebrow">KNOWLEDGE PACKS</span>
            <h2>{t("知识包下载与更新", "Knowledge Packs")}</h2>
          </div>
          <span className="env-badge">
            {!status?.default_manifest_url
              ? t("未配置清单", "No manifest")
              : packs.length === 0
                ? t("清单中没有知识包", "No packs")
              : pendingPacks.length > 0
              ? t(`${pendingPacks.length} 个可安装/更新`, `${pendingPacks.length} available`)
              : t("全部已安装", "All installed")}
          </span>
        </header>
        <p className="env-intro">
          {t(
            "知识包与当前代码版本解耦，包含指纹、Payload、Playbook、漏洞情报和规则。下载后校验 sha256 并幂等导入，不会覆盖你手工上传的条目。",
            "Packs are decoupled from code releases and include fingerprints, payloads, playbooks, advisories and rules. Downloads are sha256-verified and imported idempotently.",
          )}
        </p>
        <form className="env-manifest-form" onSubmit={saveManifest}>
          <label className="field">
            <span>{t("知识包清单地址", "Manifest URL")}</span>
            <input
              value={manifestDraft}
              onChange={(event) => setManifestDraft(event.target.value)}
              placeholder="https://github.com/<owner>/<repo>/releases/download/knowledge-packs-v1/index.json"
            />
          </label>
          <button
            className="btn btn-gold"
            type="submit"
            disabled={busy === "manifest"}
          >
            {busy === "manifest" ? t("验证中…", "Validating…") : t("保存并拉取清单", "Save & Fetch")}
          </button>
        </form>
        {status?.manifest_url_source === "env" && (
          <div className="callout callout-gold">
            <ShieldCheck size={15} />
            <p>
              {t(
                "当前清单地址由环境变量 AIPENTEST_KNOWLEDGE_PACK_URL 指定，界面保存的地址不会生效。",
                "The manifest URL is pinned by AIPENTEST_KNOWLEDGE_PACK_URL; values saved here will not take effect.",
              )}
            </p>
          </div>
        )}
        {status?.manifest_error && (
          <div className="form-error">
            <CircleAlert size={15} />
            {status.manifest_error}
          </div>
        )}
        {packs.length > 0 ? (
          <div className="env-pack-list">
            {packs.map((pack) => (
              <article key={pack.id} className={`env-pack-row ${pack.status}`}>
                <div className="env-pack-main">
                  <span className="env-pack-kind">{kindLabels[pack.kind] ?? pack.kind}</span>
                  <strong>{pack.name}</strong>
                  <small>
                    v{pack.version} · {formatNumber(pack.item_count)} {t("条", "items")} ·{" "}
                    {formatBytes(pack.size)}
                    {pack.installed_version ? ` · 已装 v${pack.installed_version}` : ""}
                  </small>
                  {pack.description && <p>{pack.description}</p>}
                </div>
                <div className="env-pack-action">
                  <span className={`env-pack-status ${pack.status}`}>
                    {t(packStatusLabel[pack.status].zh, packStatusLabel[pack.status].en)}
                  </span>
                  {pack.status !== "installed" && (
                    <button
                      className="btn btn-gold btn-small"
                      type="button"
                      disabled={Boolean(activeJob) || busy === `install:${pack.id}`}
                      onClick={() => void installPack(pack)}
                    >
                      <Download size={13} />
                      {pack.status === "update_available"
                        ? t("更新", "Update")
                        : t("下载安装", "Install")}
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        ) : (
          <div className="env-empty">
            <HardDriveDownload size={26} />
            <strong>{t("尚未配置可用的知识包清单", "No manifest configured")}</strong>
            <p>
              {t(
                "在上方填写 index.json 地址即可列出可下载的知识包；也可以在命令行执行 scripts/install-knowledge-packs.sh --local-dir <目录> --all 离线安装。",
                "Enter an index.json URL above to list packs, or run scripts/install-knowledge-packs.sh --local-dir <dir> --all for offline installs.",
              )}
            </p>
          </div>
        )}
        {status?.jobs && status.jobs.length > 0 && (
          <div className="env-job-list">
            <span className="eyebrow">RECENT JOBS</span>
            {status.jobs.slice(0, 4).map((job: KnowledgePackJob) => (
              <div key={job.id} className={`env-job-row ${job.status}`}>
                <div>
                  <strong>{job.pack_id}</strong>
                  <small>
                    {jobStatusLabel[job.status] ?? job.status}
                    {job.item_count > 0
                      ? ` · ${formatNumber(job.processed)} / ${formatNumber(job.item_count)}`
                      : ""}
                  </small>
                </div>
                {job.status === "failed" ? (
                  <span className="env-job-error">{job.error}</span>
                ) : (
                  <progress
                    max={job.item_count || 1}
                    value={Math.min(job.processed, job.item_count || 1)}
                  />
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="env-columns">
        <section className="panel env-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">RESEARCH SANDBOX</span>
              <h2>{t("Docker 离线研究沙箱", "Offline Research Sandbox")}</h2>
            </div>
          </header>
          <div className={`env-sandbox-state ${sandbox?.status ?? ""}`}>
            <Container size={20} />
            <div>
              <strong>{sandbox?.image ?? "aipentest/sandbox:payload"}</strong>
              <small>{sandbox?.detail ?? t("正在检测…", "Checking…")}</small>
            </div>
          </div>
          {sandbox?.status !== "ready" && (
            <div className="env-command">
              <Terminal size={14} />
              <code>
                ./scripts/fetch-sandbox-vendor.sh &amp;&amp; docker build -t
                aipentest/sandbox:payload docker/sandbox
              </code>
            </div>
          )}
          <p className="env-intro">
            {t(
              "沙箱只在无网、只读、非 root 容器中解析压缩包、图片、JS 与二进制载荷；主平台与漏洞发现引擎不依赖 Docker 即可运行。",
              "The sandbox parses archives, images, JS and binary payloads inside a networkless, read-only, non-root container. The platform itself runs without Docker.",
            )}
          </p>
        </section>

        <section className="panel env-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">TOOLCHAIN</span>
              <h2>{t("安全工具链", "Security Toolchain")}</h2>
            </div>
          </header>
          <div className="env-tool-list">
            {tools.map((tool) => (
              <div key={tool.id} className={`env-tool-row ${tool.available ? "ok" : "missing"}`}>
                <i />
                <strong>{tool.name}</strong>
                <span>
                  {t(
                    toolStatusLabel[tool.status]?.zh ?? tool.status,
                    toolStatusLabel[tool.status]?.en ?? tool.status,
                  )}
                </span>
              </div>
            ))}
          </div>
          <div className="env-command">
            <Terminal size={14} />
            <code>./scripts/install-toolchain.sh --all</code>
          </div>
        </section>
      </div>

      {status?.installed && status.installed.length > 0 && (
        <section className="panel env-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">INSTALLED</span>
              <h2>{t("已安装记录", "Installed Packs")}</h2>
            </div>
          </header>
          <div className="env-installed-list">
            {status.installed.map((item) => (
              <div key={String(item.id)}>
                <strong>{String(item.name ?? item.id)}</strong>
                <span>v{String(item.version ?? "")}</span>
                <small>{formatDate(String(item.installed_at ?? ""), lang)}</small>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
