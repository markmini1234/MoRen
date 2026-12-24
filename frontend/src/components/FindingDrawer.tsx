import { useEffect, useState } from "react";
import { Check, Copy, FileWarning, ShieldAlert, X } from "lucide-react";
import { api, ApiError } from "../api";
import { findingStatusLabel, formatDate, severityMeta } from "../labels";
import type { Finding, FindingStatus, TrafficExchange } from "../types";

interface FindingDrawerProps {
  finding: Finding;
  onClose: () => void;
  onUpdateStatus: (id: string, status: FindingStatus) => Promise<void>;
}

const actions: Array<{ status: FindingStatus; label: string; className: string }> = [
  { status: "CONFIRMED", label: "确认风险", className: "btn-danger" },
  { status: "NEEDS_REVIEW", label: "待人工复核", className: "btn-ghost" },
  { status: "FALSE_POSITIVE", label: "标记误报", className: "btn-ghost" },
  { status: "FIXED", label: "修复已复测", className: "btn-success" },
];

export function FindingDrawer({ finding: initialFinding, onClose, onUpdateStatus }: FindingDrawerProps) {
  const [finding, setFinding] = useState(initialFinding);
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [traffic, setTraffic] = useState<TrafficExchange[]>([]);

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
              <span className={`severity-badge ${finding.severity.toLowerCase()}`}>
                {severityMeta[finding.severity].label} · {finding.severity}
              </span>
              <span className={`status-badge ${finding.status.toLowerCase()}`}>
                {findingStatusLabel[finding.status]}
              </span>
            </div>
            <h2>{finding.title}</h2>
            <p>
              {finding.cwe || "未映射 CWE"} · {finding.endpoint} · {formatDate(finding.created_at)}
            </p>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="关闭">
            <X size={19} />
          </button>
        </header>

        <div className="drawer-scroll">
          <section className="detail-section">
            <h3>影响分析</h3>
            <p>{finding.impact}</p>
          </section>
          <section className="detail-section">
            <h3>修复建议</h3>
            <p>{finding.remediation}</p>
          </section>
          {finding.reproduction?.steps?.length ? (
            <section className="detail-section">
              <h3>复现步骤</h3>
              {finding.reproduction.entry_point && (
                <p>
                  <strong>入口点：</strong>
                  {finding.reproduction.entry_point}
                </p>
              )}
              {finding.reproduction.prerequisites?.length ? (
                <div className="reproduction-block">
                  <strong>前置条件</strong>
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
                      <b>步骤 {index + 1}</b>
                      {step.exchange_id && <code>{step.exchange_id}</code>}
                    </header>
                    {step.request && <pre>{step.request}</pre>}
                    {step.response && <pre>{step.response}</pre>}
                    {step.expected && <p><strong>预期：</strong>{step.expected}</p>}
                    {step.proves && <p><strong>证明：</strong>{step.proves}</p>}
                  </article>
                ))}
              </div>
              {finding.reproduction.provenance && (
                <p>
                  <strong>来源链：</strong>
                  {finding.reproduction.provenance}
                </p>
              )}
            </section>
          ) : null}
          <section className="detail-section">
            <div className="section-heading-row">
              <h3>可复核证据</h3>
              <button className="text-btn" onClick={copyEvidence}>
                {copied ? <Check size={13} /> : <Copy size={13} />}
                {copied ? "已复制" : "复制 JSON"}
              </button>
            </div>
            <div className="evidence-meta">
              <span>来源 {finding.source}</span>
              <span>资产 {finding.asset}</span>
              <span>指纹 {finding.fingerprint.slice(0, 12)}</span>
            </div>
            <pre className="evidence-code">{JSON.stringify(finding.evidence, null, 2)}</pre>
          </section>
          {traffic.length > 0 && (
            <section className="detail-section">
              <h3>绑定流量证据</h3>
              <div className="traffic-binding-list">
                {traffic.map((exchange) => (
                  <article key={exchange.binding_id ?? exchange.id}>
                    <header>
                      <i>{exchange.role ?? "supporting"}</i>
                      <span>
                        {exchange.method} {exchange.response_status}
                      </span>
                      <small>{exchange.duration_ms} ms</small>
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
            <span>人工状态变更会写入审计日志</span>
          </div>
          <div className="drawer-actions">
            {actions.map((action) => (
              <button
                key={action.status}
                className={`btn btn-small ${action.className}`}
                disabled={updating || action.status === finding.status}
                onClick={() => changeStatus(action.status)}
              >
                {action.label}
              </button>
            ))}
          </div>
        </footer>
      </aside>
    </div>
  );
}
