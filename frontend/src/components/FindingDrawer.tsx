import { useEffect, useRef, useState, type ChangeEvent } from "react";
import {
  Camera,
  Check,
  Copy,
  FileWarning,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { api, ApiError, endpoints } from "../api";
import { useI18n } from "../i18n";
import { formatDate, getFindingStatusLabel, getSeverityMeta } from "../labels";
import type {
  Finding,
  FindingAttachment,
  FindingStatus,
  TrafficExchange,
} from "../types";
import { TrafficViewer } from "./TrafficViewer";

interface FindingDrawerProps {
  finding: Finding;
  onClose: () => void;
  onUpdateStatus: (id: string, status: FindingStatus) => Promise<void>;
}

const actions: Array<{ status: FindingStatus; zh: string; en: string; className: string }> = [
  { status: "CONFIRMED", zh: "确认风险", en: "Confirm", className: "btn-danger" },
  { status: "NEEDS_REVIEW", zh: "待人工复核", en: "Needs Review", className: "btn-ghost" },
  { status: "FALSE_POSITIVE", zh: "标记误报", en: "False Positive", className: "btn-ghost" },
  { status: "FIXED", zh: "修复已复测", en: "Verified Fixed", className: "btn-success" },
];

const EVIDENCE_FIELDS: Array<[string, string]> = [
  ["method", "方法"],
  ["url", "URL"],
  ["status", "状态码"],
  ["content_type", "Content-Type"],
  ["content_length", "响应长度"],
  ["verification", "验证说明"],
  ["evidence_kind", "证据类型"],
  ["payload_domain", "载荷域"],
  ["error_signature", "错误特征"],
  ["differential_kind", "差分类型"],
  ["signature", "规则签名"],
  ["file", "代码文件"],
  ["line", "行号"],
  ["engine", "引擎"],
  ["tool", "工具"],
  ["rule", "规则"],
  ["cvss", "CVSS"],
];

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function textValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value, null, 2);
}

function verdictLabel(verdict: unknown): string {
  switch (String(verdict ?? "")) {
    case "confirmed":
      return "支持确认";
    case "refuted":
      return "反驳";
    case "inconclusive":
      return "证据不足";
    default:
      return textValue(verdict);
  }
}

function gateLabel(status: unknown): string {
  switch (String(status ?? "")) {
    case "verified":
      return "门禁通过";
    case "needs_review":
      return "待人工复核";
    case "pending":
      return "待复核";
    default:
      return textValue(status) || "未判定";
  }
}

function StructuredEvidence({ evidence }: { evidence: Record<string, unknown> }) {
  const fields = EVIDENCE_FIELDS.filter(([key]) => textValue(evidence[key]).trim() !== "");
  const gate = asRecord(evidence.independent_verification);
  const roleValidation = asRecord(evidence.role_validation);
  const semantic =
    asRecord(evidence.semantic_validation) ?? asRecord(gate?.semantic_validation);
  const replay =
    asRecord(evidence.independent_replay) ??
    asRecord(semantic?.independent_replay);
  const effect = asRecord(evidence.effect_validation);

  return (
    <>
      {(gate || roleValidation || semantic || replay || effect) && (
        <div className="evidence-gates">
          {gate && (
            <article className="evidence-gate">
              <header>
                <strong>独立证据门禁</strong>
                <span className={`gate-pill ${String(gate.status ?? "").toLowerCase()}`}>
                  {gateLabel(gate.status)}
                </span>
              </header>
              <p>{textValue(gate.reason) || "未记录判定说明"}</p>
              <small>
                判定：{verdictLabel(gate.verdict)} · 生产者：{textValue(gate.producer) || "—"}
              </small>
            </article>
          )}
          {roleValidation && (
            <article className="evidence-gate">
              <header>
                <strong>Validation 角色裁决</strong>
                <span className={`gate-pill ${String(roleValidation.verdict ?? "").toLowerCase()}`}>
                  {verdictLabel(roleValidation.verdict)}
                </span>
              </header>
              <p>{textValue(roleValidation.reason) || "无补充说明"}</p>
              {roleValidation.cwe ? <small>CWE：{textValue(roleValidation.cwe)}</small> : null}
            </article>
          )}
          {semantic && (
            <article className="evidence-gate">
              <header>
                <strong>语义复核</strong>
                <span className={`gate-pill ${semantic.allowed ? "verified" : "needs_review"}`}>
                  {semantic.applicable === false ? "不适用" : semantic.allowed ? "通过" : "未通过"}
                </span>
              </header>
              <p>{textValue(semantic.error) || "语义校验未报告问题"}</p>
              {semantic.comparator_version ? (
                <small>比较器：{textValue(semantic.comparator_version)}</small>
              ) : null}
            </article>
          )}
          {replay && Object.keys(replay).length > 0 && (
            <article className="evidence-gate">
              <header>
                <strong>Verifier 独立重放</strong>
                <span className={`gate-pill ${String(replay.status ?? "").toLowerCase()}`}>
                  {gateLabel(replay.status)}
                </span>
              </header>
              <p>{textValue(replay.reason) || "无重放说明"}</p>
            </article>
          )}
          {effect && (
            <article className="evidence-gate">
              <header>
                <strong>效果验证</strong>
                <span className={`gate-pill ${effect.matched ? "verified" : "needs_review"}`}>
                  {effect.matched ? "已复现" : "未复现"}
                </span>
              </header>
              <p>{textValue(effect.reason) || "无效果说明"}</p>
            </article>
          )}
        </div>
      )}
      {fields.length > 0 && (
        <dl className="evidence-grid">
          {fields.map(([key, label]) => (
            <div key={key}>
              <dt>{label}</dt>
              <dd>{textValue(evidence[key])}</dd>
            </div>
          ))}
        </dl>
      )}
      <details className="evidence-raw">
        <summary>原始证据 JSON</summary>
        <pre className="evidence-code">{JSON.stringify(evidence, null, 2)}</pre>
      </details>
    </>
  );
}

export function FindingDrawer({ finding: initialFinding, onClose, onUpdateStatus }: FindingDrawerProps) {
  const [finding, setFinding] = useState(initialFinding);
  const [updating, setUpdating] = useState(false);
  const { lang, t } = useI18n();
  const severityMeta = getSeverityMeta(lang);
  const findingStatusLabel = getFindingStatusLabel(lang);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [traffic, setTraffic] = useState<TrafficExchange[]>([]);
  const [openExchange, setOpenExchange] = useState("");
  const [attachments, setAttachments] = useState<FindingAttachment[]>([]);
  const [uploading, setUploading] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const screenshotAllowed =
    finding.severity === "HIGH" || finding.severity === "CRITICAL";

  useEffect(() => {
    setFinding(initialFinding);
  }, [initialFinding]);

  useEffect(() => {
    let active = true;
    setTraffic([]);
    void api<TrafficExchange[]>(`/api/findings/${initialFinding.id}/traffic`)
      .then((items) => {
        if (active) setTraffic(items);
      })
      .catch((caught) => {
        if (active) {
          setError(caught instanceof Error ? caught.message : "流量证据加载失败");
        }
      });
    return () => {
      active = false;
    };
  }, [initialFinding.id]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  useEffect(() => {
    let active = true;
    setAttachments([]);
    void endpoints
      .findingAttachments(initialFinding.id)
      .then((items) => {
        if (active) setAttachments(items);
      })
      .catch((caught) => {
        if (active) {
          setError(caught instanceof Error ? caught.message : "截图证据加载失败");
        }
      });
    return () => {
      active = false;
    };
  }, [initialFinding.id]);

  async function changeStatus(status: FindingStatus) {
    if (status === finding.status) return;
    setUpdating(true);
    setError("");
    try {
      await onUpdateStatus(finding.id, status);
      setFinding({ ...finding, status });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "状态更新失败");
    } finally {
      setUpdating(false);
    }
  }

  async function copyEvidence() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(finding.evidence, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      setError("复制失败，请手动选择证据 JSON。");
    }
  }

  async function uploadScreenshot(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setUploading(true);
    setError("");
    try {
      const contentBase64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const result = String(reader.result ?? "");
          resolve(result.includes(",") ? result.split(",", 2)[1] : "");
        };
        reader.onerror = () => reject(new Error("读取截图文件失败"));
        reader.readAsDataURL(file);
      });
      if (!contentBase64) throw new Error("读取截图文件失败");
      const record = await endpoints.addFindingAttachment(finding.id, {
        filename: file.name,
        content_type: file.type,
        content_base64: contentBase64,
        caption: "",
      });
      setAttachments((items) => [...items, record]);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "截图上传失败");
    } finally {
      setUploading(false);
    }
  }

  async function removeScreenshot(attachmentId: string) {
    setError("");
    try {
      await endpoints.deleteAttachment(attachmentId);
      setAttachments((items) => items.filter((item) => item.id !== attachmentId));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "截图删除失败");
    }
  }

  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <aside
        className="finding-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={finding.title}
        onMouseDown={(event) => event.stopPropagation()}
      >
        <header className="drawer-head">
          <div className={`severity-orb ${finding.severity.toLowerCase()}`}>
            <ShieldAlert size={20} />
          </div>
          <div className="drawer-title">
            <div className="drawer-tags">
              <span className={`severity-badge ${String(finding.severity || "medium").trim().toLowerCase()}`}>
                {(severityMeta[String(finding.severity || "").trim().toUpperCase() as keyof typeof severityMeta]?.label ?? finding.severity)} · {String(finding.severity || "").trim()}
              </span>
              <span className={`status-badge ${finding.status.toLowerCase()}`}>
                {findingStatusLabel[finding.status]}
              </span>
            </div>
            <h2>{lang === "en" ? finding.title_en || finding.title : finding.title_zh || finding.title}</h2>
            <p>
              {finding.cwe || t("未映射 CWE", "Unmapped CWE")} · {finding.endpoint} · {formatDate(finding.created_at, lang)}
            </p>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label={t("关闭", "Close")}>
            <X size={19} />
          </button>
        </header>

        <div className="drawer-scroll">
          <section className="detail-section">
            <h3>{t("影响分析", "Impact Analysis")}</h3>
            <p>{finding.impact}</p>
          </section>
          <section className="detail-section">
            <h3>{t("修复建议", "Remediation")}</h3>
            <p>{finding.remediation}</p>
          </section>
          {finding.reproduction?.steps?.length ? (
            <section className="detail-section">
              <h3>{t("复现步骤", "Reproduction Steps")}</h3>
              {finding.reproduction.entry_point && (
                <p>
                  <strong>{t("入口点：", "Entry point: ")}</strong>
                  {finding.reproduction.entry_point}
                </p>
              )}
              {finding.reproduction.prerequisites?.length ? (
                <div className="reproduction-block">
                  <strong>{t("前置条件", "Prerequisites")}</strong>
                  <ul>
                    {finding.reproduction.prerequisites.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
              <div className="reproduction-steps">
                {finding.reproduction.steps.map((step, index) => (
                  <article key={`${index}-${step.exchange_id ?? "step"}`}>
                    <header>
                      <b>{t(`步骤 ${index + 1}`, `Step ${index + 1}`)}</b>
                      {step.exchange_id && <code>{step.exchange_id}</code>}
                    </header>
                    {step.request && <pre>{step.request}</pre>}
                    {step.response && <pre>{step.response}</pre>}
                    {step.expected && <p><strong>{t("预期：", "Expected: ")}</strong>{step.expected}</p>}
                    {step.proves && <p><strong>{t("证明：", "Proves: ")}</strong>{step.proves}</p>}
                  </article>
                ))}
              </div>
              {finding.reproduction.provenance && (
                <p>
                  <strong>{t("来源链：", "Provenance: ")}</strong>
                  {finding.reproduction.provenance}
                </p>
              )}
            </section>
          ) : null}
          <section className="detail-section">
            <div className="section-heading-row">
              <h3>{t("可复核证据", "Verifiable Evidence")}</h3>
              <button className="text-btn" onClick={copyEvidence}>
                {copied ? <Check size={13} /> : <Copy size={13} />}
                {copied ? t("已复制", "Copied") : t("复制 JSON", "Copy JSON")}
              </button>
            </div>
            <div className="evidence-meta">
              <span>{t(`来源 ${finding.source}`, `Source ${finding.source}`)}</span>
              <span>{t(`资产 ${finding.asset}`, `Asset ${finding.asset}`)}</span>
              <span>{t(`指纹 ${finding.fingerprint.slice(0, 12)}`, `Fingerprint ${finding.fingerprint.slice(0, 12)}`)}</span>
            </div>
            <StructuredEvidence evidence={finding.evidence} />
          </section>
          {screenshotAllowed && (
            <section className="detail-section">
              <div className="section-heading-row">
                <h3>{t("截图证据", "Screenshots")}</h3>
                <input
                  ref={fileInput}
                  type="file"
                  accept="image/png,image/jpeg,image/gif,image/webp"
                  hidden
                  onChange={uploadScreenshot}
                />
                <button
                  className="text-btn"
                  disabled={uploading}
                  onClick={() => fileInput.current?.click()}
                >
                  <Camera size={13} />
                  {uploading ? t("上传中…", "Uploading…") : t("上传截图", "Upload")}
                </button>
              </div>
              <p className="screenshot-note">
                {t(
                  "仅高危/严重漏洞支持截图归档，截图会作为附件写入导出报告。",
                  "Available for High/Critical findings; attached to exported reports.",
                )}
              </p>
              {attachments.length > 0 ? (
                <div className="screenshot-grid">
                  {attachments.map((item) => (
                    <figure className="screenshot-card" key={item.id}>
                      <img
                        src={item.url}
                        alt={item.caption || item.filename}
                        loading="lazy"
                      />
                      <figcaption>
                        <span>{item.caption || item.filename}</span>
                        <button
                          className="text-btn"
                          aria-label={t("删除截图", "Delete screenshot")}
                          onClick={() => removeScreenshot(item.id)}
                        >
                          <Trash2 size={12} />
                          {t("删除", "Delete")}
                        </button>
                      </figcaption>
                    </figure>
                  ))}
                </div>
              ) : (
                <p className="screenshot-empty">{t("尚未归档截图。", "No screenshots attached.")}</p>
              )}
            </section>
          )}
          {traffic.length > 0 && (
            <section className="detail-section">
              <h3>{t("绑定流量证据", "Bound HTTP Traffic")}</h3>
              <div className="traffic-binding-list">
                {traffic.map((exchange) => (
                  <article key={exchange.binding_id ?? exchange.id}>
                    <header>
                      <i>{exchange.role ?? "supporting"}</i>
                      <span>
                        {exchange.method} {exchange.response_status}
                      </span>
                      <small>{exchange.duration_ms} ms</small>
                      <button
                        className="text-btn traffic-open"
                        onClick={() => setOpenExchange(exchange.id)}
                      >
                        <Search size={12} />
                        {t("查看流量包", "Inspect")}
                      </button>
                    </header>
                    <code>{exchange.url}</code>
                    {exchange.response_preview && (
                      <pre>{exchange.response_preview.slice(0, 1200)}</pre>
                    )}
                  </article>
                ))}
              </div>
            </section>
          )}
          {error && <div className="form-error">{error}</div>}
        </div>

        <footer className="drawer-footer">
          <div>
            <FileWarning size={14} />
            <span>{t("人工状态变更会写入审计日志", "Manual status changes are recorded in the audit log")}</span>
          </div>
          <div className="drawer-actions">
            {actions.map((action) => (
              <button
                key={action.status}
                className={`btn btn-small ${action.className}`}
                disabled={updating || action.status === finding.status}
                onClick={() => changeStatus(action.status)}
              >
                {t(action.zh, action.en)}
              </button>
            ))}
          </div>
        </footer>
      </aside>
      {openExchange && (
        <div
          className="drawer-modal-layer"
          onMouseDown={(event) => event.stopPropagation()}
        >
          <TrafficViewer exchangeId={openExchange} onClose={() => setOpenExchange("")} />
        </div>
      )}
    </div>
  );
}
