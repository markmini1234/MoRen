import { useState } from "react";
import {
  Archive,
  CheckCircle2,
  CircleDashed,
  FileCode2,
  Play,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { ApiError } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type { Organization, SourceSnapshot, ToolInfo } from "../types";

interface SourcesPageProps {
  organization?: Organization;
  sources: SourceSnapshot[];
  tools: ToolInfo[];
  onRegisterSource: (payload: {
    organization_id: string;
    name: string;
    path: string;
  }) => Promise<SourceSnapshot>;
  onCreateSourceTask: (
    sourceId: string,
    prompt: string,
    mcpEnabled: boolean,
  ) => Promise<void>;
}

const defaultSourcePrompt =
  "审计源码快照中的不安全代码模式、硬编码凭证、命令执行、动态 SQL 与调试配置，优先给出可复核文件位置。";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

export function SourcesPage({
  organization,
  sources,
  tools,
  onRegisterSource,
  onCreateSourceTask,
}: SourcesPageProps) {
  const { t } = useI18n();
  const [registerOpen, setRegisterOpen] = useState(false);
  const [sourceName, setSourceName] = useState("");
  const [sourcePath, setSourcePath] = useState("");
  const [registerError, setRegisterError] = useState("");
  const [registering, setRegistering] = useState(false);
  const [auditingSource, setAuditingSource] = useState<SourceSnapshot | null>(null);
  const [auditPrompt, setAuditPrompt] = useState(defaultSourcePrompt);
  const [auditUseMcp, setAuditUseMcp] = useState(false);
  const [auditError, setAuditError] = useState("");
  const [startingAudit, setStartingAudit] = useState(false);

  const semgrep = tools.find((tool) => tool.id === "semgrep");
  const totalFiles = sources.reduce((total, source) => total + source.file_count, 0);
  const totalBytes = sources.reduce((total, source) => total + source.total_bytes, 0);

  async function register(event: React.FormEvent) {
    event.preventDefault();
    if (!organization) return;
    setRegisterError("");
    setRegistering(true);
    try {
      await onRegisterSource({
        organization_id: organization.id,
        name: sourceName.trim(),
        path: sourcePath.trim(),
      });
      setRegisterOpen(false);
      setSourceName("");
      setSourcePath("");
    } catch (caught) {
      setRegisterError(caught instanceof ApiError ? caught.message : "源码快照登记失败");
    } finally {
      setRegistering(false);
    }
  }

  async function startAudit(event: React.FormEvent) {
    event.preventDefault();
    if (!auditingSource || auditPrompt.trim().length < 8) return;
    setAuditError("");
    setStartingAudit(true);
    try {
      await onCreateSourceTask(auditingSource.id, auditPrompt.trim(), auditUseMcp);
      setAuditingSource(null);
    } catch (caught) {
      setAuditError(caught instanceof ApiError ? caught.message : "源码审计任务创建失败");
    } finally {
      setStartingAudit(false);
    }
  }

  return (
    <>
      <div className="page-shell animate-in">
        <PageHeader
          eyebrow={t("源码安全审计", "SOURCE AUDIT")}
          title={t("源码审计", "Source Audit")}
          description={t(
            "登记隔离源码快照，运行本地规则与可选 Semgrep，并将文件位置、脱敏证据和覆盖限制统一归档。",
            "Register isolated source snapshots, run local rules and optional Semgrep, and archive file locations with redacted evidence.",
          )}
          actions={
            <button
              className="btn btn-gold"
              onClick={() => setRegisterOpen(true)}
              disabled={!organization}
            >
              <Plus size={15} />
              {t("登记源码快照", "Register Snapshot")}
            </button>
          }
        />

        <section className="tool-summary">
          <div>
            <span className="eyebrow">READ-ONLY SOURCE PIPELINE</span>
            <h2>{t("源码只读快照，不执行仓库代码", "Read-Only Source Snapshots, Never Executed")}</h2>
            <p>
              {t(
                "Native Source Rules 始终运行；检测到 Semgrep 时额外加载平台内置本地规则。未安装或未执行的工具会明确写入覆盖限制。",
                "Native Source Rules always run; local Semgrep rules load automatically when Semgrep is available.",
              )}
            </p>
          </div>
          <div className="tool-summary-stats">
            <strong>{sources.length}</strong>
            <span>{t("个源码快照", "snapshots")}</span>
            <small>
              {t(`${totalFiles} 文件`, `${totalFiles} files`)} · {formatBytes(totalBytes)}
            </small>
          </div>
        </section>

        <section className="source-capabilities">
          <article className="available">
            <span className="tool-icon">
              <FileCode2 size={18} />
            </span>
            <div>
              <strong>Native Source Rules</strong>
              <small>硬编码凭证 · 危险执行 · 动态 SQL · TLS · 调试配置</small>
            </div>
            <span className="tool-status available">
              <CheckCircle2 size={13} />
              可用
            </span>
          </article>
          <article className={semgrep?.status === "detected" ? "available" : ""}>
            <span className="tool-icon">
              <ShieldCheck size={18} />
            </span>
            <div>
              <strong>Semgrep 本地规则</strong>
              <small>
                {semgrep?.status === "detected"
                  ? "可执行文件已检测，自动加载内置 semgrep.yml"
                  : "未安装；源码任务仍可运行，但会记录 Semgrep 覆盖限制"}
              </small>
            </div>
            <span className={`tool-status ${semgrep?.status ?? "not_installed"}`}>
              {semgrep?.status === "detected" ? (
                <CheckCircle2 size={13} />
              ) : (
                <CircleDashed size={13} />
              )}
              {semgrep?.status === "detected" ? "已接入" : "未安装"}
            </span>
          </article>
        </section>

        <section className="panel source-audit-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">REGISTERED SNAPSHOTS</span>
              <h2>已登记源码快照</h2>
            </div>
            <span className="honest-badge">{sources.length} 个</span>
          </header>

          {!organization ? (
            <div className="source-empty">
              <FileCode2 size={28} />
              <p>请先在侧栏选择授权单位，再登记该单位的本地源码目录或 ZIP。</p>
            </div>
          ) : sources.length === 0 ? (
            <div className="source-empty">
              <FileCode2 size={28} />
              <strong>当前单位还没有源码快照</strong>
              <p>登记本地目录或 ZIP 后，平台会复制到专用工作区并生成不可越界的只读审计副本。</p>
              <button
                className="btn btn-small btn-gold"
                onClick={() => setRegisterOpen(true)}
              >
                <Plus size={13} />
                登记第一个快照
              </button>
            </div>
          ) : (
            <div className="source-grid">
              {sources.map((source) => (
                <article key={source.id} className="source-card">
                  <header>
                    <span className="source-kind">
                      {source.kind === "zip" ? <Archive size={17} /> : <FileCode2 size={17} />}
                    </span>
                    <div>
                      <strong>{source.name}</strong>
                      <small>{source.id}</small>
                    </div>
                  </header>
                  <div className="source-stats">
                    <span>
                      <b>{source.file_count}</b> 文件
                    </span>
                    <span>
                      <b>{formatBytes(source.total_bytes)}</b> 快照
                    </span>
                    <span>
                      <b>{source.skipped_count}</b> 跳过
                    </span>
                  </div>
                  <code title={source.original_path}>{source.original_path}</code>
                  <footer>
                    <small>{formatDate(source.created_at)}</small>
                    <button
                      className="btn btn-small btn-gold"
                      onClick={() => {
                        setAuditPrompt(defaultSourcePrompt);
                        setAuditingSource(source);
                      }}
                    >
                      <Play size={12} />
                      开始审计
                    </button>
                  </footer>
                </article>
              ))}
            </div>
          )}
        </section>
      </div>

      {registerOpen && organization && (
        <Modal
          title="登记源码快照"
          eyebrow="READ-ONLY SOURCE SNAPSHOT"
          onClose={() => setRegisterOpen(false)}
        >
          <form className="form-stack" onSubmit={register}>
            <div className="callout callout-gold">
              <ShieldCheck size={18} />
              <p>
                仅支持本地目录或 ZIP。快照复制到当前单位工作区，跳过符号链接、依赖目录和大文件，不执行仓库代码。
              </p>
            </div>
            <label className="field">
              <span>快照名称</span>
              <input
                value={sourceName}
                onChange={(event) => setSourceName(event.target.value)}
                placeholder="例如：支付服务 v1.4.2"
                autoFocus
              />
            </label>
            <label className="field">
              <span>本地目录或 ZIP 路径</span>
              <input
                value={sourcePath}
                onChange={(event) => setSourcePath(event.target.value)}
                placeholder="/Users/you/code/payment-service 或 /tmp/source.zip"
              />
              <small>路径在本机解析并复制，不会把原始目录挂载给模型或外部工具。</small>
            </label>
            {registerError && <div className="form-error">{registerError}</div>}
            <div className="modal-actions">
              <button className="btn btn-ghost" type="button" onClick={() => setRegisterOpen(false)}>
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={registering || !sourceName.trim() || !sourcePath.trim()}
              >
                {registering ? "正在创建安全快照…" : "登记并锁定快照"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {auditingSource && (
        <Modal
          title={`创建源码审计：${auditingSource.name}`}
          eyebrow="SOURCE AUDIT TASK"
          onClose={() => setAuditingSource(null)}
        >
          <form className="form-stack" onSubmit={startAudit}>
            <div className="callout callout-gold">
              <FileCode2 size={18} />
              <p>
                任务会运行 Native Source Rules；检测到 Semgrep 时加载平台内置本地规则。AI 只补充复核依据，不修改确认状态。
              </p>
            </div>
            <label className="field">
              <span>审计要求</span>
              <textarea
                rows={5}
                value={auditPrompt}
                onChange={(event) => setAuditPrompt(event.target.value)}
              />
            </label>
            <label className="check-field">
              <input
                type="checkbox"
                checked={auditUseMcp}
                onChange={(event) => setAuditUseMcp(event.target.checked)}
              />
              <span>允许 Agent 调用 MCP 只读工具，补充漏洞方法论与复核线索</span>
            </label>
            {auditError && <div className="form-error">{auditError}</div>}
            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setAuditingSource(null)}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={startingAudit || auditPrompt.trim().length < 8}
              >
                {startingAudit ? "正在创建任务…" : "启动源码审计"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}
