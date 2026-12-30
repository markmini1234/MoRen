import { Shield, ShieldAlert } from "lucide-react";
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
}

export function extractProtection(coverage?: Record<string, unknown>) {
  const wafRaw = coverage?.waf;
  const hpRaw = coverage?.honeypot;
  const waf =
    wafRaw && typeof wafRaw === "object" ? (wafRaw as WafCoverage) : null;
  const honeypot =
    hpRaw && typeof hpRaw === "object" ? (hpRaw as HoneypotCoverage) : null;

  const wafActive = Boolean(waf && (waf.present || waf.blocked));
  const honeypotActive = Boolean(honeypot && honeypot.suspected);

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
    honeypotScore,
    honeypotSignals,
  };
}

export function ProtectionBanners({
  coverage,
}: {
  coverage?: Record<string, unknown>;
}) {
  const { t } = useI18n();
  const info = extractProtection(coverage);
  if (!info.wafActive && !info.honeypotActive) return null;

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
                    `命中信号：${info.honeypotSignals.slice(0, 5).join("、")}。已自动阻止利用与状态变更探针及自动重放，请人工复核目标真实性。`,
                    `Signals: ${info.honeypotSignals.slice(0, 5).join(", ")}. Exploit, mutating probes, and auto-replay are blocked; verify target authenticity manually.`,
                  )
                : t(
                    "已自动阻止利用与状态变更探针及自动重放，请人工复核目标真实性。",
                    "Exploit, mutating probes, and auto-replay are automatically blocked; verify target authenticity manually.",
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
  if (!info.wafActive && !info.honeypotActive) return null;

  return (
    <>
      {info.honeypotActive && (
        <i className="mode-tag protection-tag honeypot">
          {t(`蜜罐隔离 ${info.honeypotScore}/100`, `Honeypot ${info.honeypotScore}/100`)}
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
