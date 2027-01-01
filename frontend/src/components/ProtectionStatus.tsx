import { useState } from "react";
import { Loader2, Shield, ShieldAlert, ShieldCheck, Unlock } from "lucide-react";
import { useI18n } from "../i18n";

interface WafCoverage {
  present?: boolean;
  blocked?: boolean;
  vendor?: string;
  label?: string;
  confidence?: number;
  evidence?: string[];
  signals?: string[];
}

interface HoneypotCoverage {
  suspected?: boolean;
  score?: number;
  signals?: string[];
  quarantined_assets?: string[];
  threshold?: number;
  manual_override?: string;
  manual_override_note?: string;
}

export function extractProtection(coverage?: Record<string, unknown>) {
  const wafRaw = coverage?.waf;
  const hpRaw = coverage?.honeypot;
  const waf =
    wafRaw && typeof wafRaw === "object" ? (wafRaw as WafCoverage) : null;
  const honeypot =
    hpRaw && typeof hpRaw === "object" ? (hpRaw as HoneypotCoverage) : null;

  const wafActive = Boolean(waf && (waf.present || waf.blocked));
  const honeypotReleased = Boolean(
    honeypot && honeypot.manual_override === "released",
  );
  const honeypotActive = Boolean(
    honeypot && honeypot.suspected && !honeypotReleased,
  );

  const wafLabel =
    waf?.label ||
    (waf?.vendor && waf.vendor !== "none" ? waf.vendor : "") ||
    "WAF";
  const wafSignals = (
    Array.isArray(waf?.evidence) && waf.evidence.length > 0
      ? waf.evidence
      : Array.isArray(waf?.signals)
        ? waf.signals
        : []
  ).map(String);

  const honeypotScore = Math.round(Number(honeypot?.score ?? 0));
  const honeypotSignals = Array.isArray(honeypot?.signals)
    ? honeypot.signals.map(String)
    : [];

  return {
    wafActive,
    wafBlocked: Boolean(waf?.blocked),
    wafLabel,
    wafConfidence:
      typeof waf?.confidence === "number" ? waf.confidence : undefined,
    wafSignals,
    honeypotActive,
    honeypotReleased,
    honeypotScore,
    honeypotSignals,
    honeypotThreshold: Math.round(Number(honeypot?.threshold ?? 50)),
    honeypotOverrideNote: String(honeypot?.manual_override_note || ""),
  };
}

export function ProtectionBanners({
  coverage,
  onReleaseHoneypot,
}: {
  coverage?: Record<string, unknown>;
  onReleaseHoneypot?: () => Promise<void>;
}) {
  const { t } = useI18n();
  const [releasing, setReleasing] = useState(false);
  const [releaseError, setReleaseError] = useState("");
  const info = extractProtection(coverage);
  if (!info.wafActive && !info.honeypotActive && !info.honeypotReleased) {
    return null;
  }

  async function handleRelease() {
    if (!onReleaseHoneypot || releasing) return;
    const confirmed = window.confirm(
      t(
        "确认目标不是蜜罐并解除隔离？解除后引擎将恢复发送登录、POST/PUT 写探针与载荷验证，不再限速。",
        "Confirm this target is not a honeypot and release quarantine? Login, mutating probes, and payload verification will be allowed again without rate limits.",
      ),
    );
    if (!confirmed) return;
    setReleasing(true);
    setReleaseError("");
    try {
      await onReleaseHoneypot();
    } catch (caught) {
      setReleaseError(
        caught instanceof Error
          ? caught.message
          : t("解除隔离失败", "Failed to release quarantine"),
      );
    } finally {
      setReleasing(false);
    }
  }

  return (
    <div className="protection-banner-stack">
      {info.honeypotActive && (
        <div className="protection-banner honeypot" role="alert">
          <ShieldAlert size={17} />
          <div>
            <strong>
              {t(
                `疑似蜜罐 · 已自动进入只读隔离模式（评分 ${info.honeypotScore}/100）`,
                `Suspected Honeypot · Auto Read-Only Quarantine (Score ${info.honeypotScore}/100)`,
              )}
            </strong>
            <p>
              {info.honeypotSignals.length > 0
                ? t(
                    `命中信号：${info.honeypotSignals.slice(0, 5).join("、")}。正在阻止写探针、登录、文件上传与 WAF 变异重试（限速 1 秒/请求，超时 5 秒）。若这是测试靶场或已知非蜜罐目标，可直接解除。`,
                    `Signals: ${info.honeypotSignals.slice(0, 5).join(", ")}. Mutating probes, login, uploads, and WAF mutations are blocked (1s interval, 5s timeout). If this is a lab or known non-honeypot target, you can release quarantine below.`,
                  )
                : t(
                    "正在阻止写探针、登录与文件上传，并限制请求速率。若这是测试靶场或已知非蜜罐目标，可直接解除隔离。",
                    "Mutating probes, login, and uploads are blocked with strict rate limits. If this is a lab or known non-honeypot target, you can release quarantine below.",
                  )}
            </p>
            {onReleaseHoneypot && (
              <div className="protection-banner-actions">
                <button
                  type="button"
                  className="btn btn-small protection-release-btn"
                  disabled={releasing}
                  onClick={() => void handleRelease()}
                >
                  {releasing ? (
                    <Loader2 size={14} className="spin" />
                  ) : (
                    <Unlock size={14} />
                  )}
                  {releasing
                    ? t("正在解除隔离…", "Releasing…")
                    : t("确认非蜜罐，解除隔离", "Not a Honeypot · Release Quarantine")}
                </button>
                {releaseError && (
                  <span className="protection-release-error">{releaseError}</span>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {info.honeypotReleased && (
        <div className="protection-banner honeypot-released" role="status">
          <ShieldCheck size={16} />
          <div>
            <strong>
              {t(
                `已人工解除蜜罐隔离（原评分 ${info.honeypotScore}/100）`,
                `Honeypot Quarantine Released Manually (Score ${info.honeypotScore}/100)`,
              )}
            </strong>
            <p>
              {t(
                "后续探测与写后验证按正常策略放行；后续循环不会自动恢复隔离状态。",
                "Probing and verification follow normal policy; background updates will not re-enable quarantine for this task.",
              )}
            </p>
          </div>
        </div>
      )}

      {info.wafActive && (
        <div className="protection-banner waf" role="status">
          <Shield size={16} />
          <div>
            <strong>
              {info.wafBlocked
                ? t(
                    `检测到 WAF 防护：${info.wafLabel}（已触发拦截，启用有界变异探针）`,
                    `WAF Detected: ${info.wafLabel} (Blocked — Bounded Mutation Active)`,
                  )
                : t(
                    `检测到 WAF 防护：${info.wafLabel}`,
                    `WAF Detected: ${info.wafLabel}`,
                  )}
            </strong>
            {(info.wafSignals.length > 0 || info.wafConfidence !== undefined) && (
              <p>
                {info.wafConfidence !== undefined
                  ? t(
                      `置信度 ${Math.round(info.wafConfidence * 100)}%`,
                      `Confidence ${Math.round(info.wafConfidence * 100)}%`,
                    )
                  : ""}
                {info.wafConfidence !== undefined && info.wafSignals.length > 0
                  ? " · "
                  : ""}
                {info.wafSignals.length > 0
                  ? t(
                      `指纹特征：${info.wafSignals.slice(0, 4).join("、")}`,
                      `Signals: ${info.wafSignals.slice(0, 4).join(", ")}`,
                    )
                  : ""}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function ProtectionTags({
  coverage,
}: {
  coverage?: Record<string, unknown>;
}) {
  const { t } = useI18n();
  const info = extractProtection(coverage);
  if (!info.wafActive && !info.honeypotActive && !info.honeypotReleased) {
    return null;
  }

  return (
    <>
      {info.honeypotActive && (
        <i className="mode-tag protection-tag honeypot">
          {t(`蜜罐隔离 ${info.honeypotScore}/100`, `Honeypot ${info.honeypotScore}/100`)}
        </i>
      )}
      {!info.honeypotActive && info.honeypotReleased && (
        <i className="mode-tag protection-tag released">
          {t("蜜罐隔离已解除", "Honeypot Released")}
        </i>
      )}
      {info.wafActive && (
        <i className="mode-tag protection-tag waf">
          {`WAF: ${info.wafLabel}`}
        </i>
      )}
    </>
  );
}
