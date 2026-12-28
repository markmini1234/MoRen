import type { AppLang } from "./i18n";
import type { FindingStatus, Severity, TaskStatus } from "./types";

export const severityMeta: Record<Severity, { label: string; short: string }> = {
  CRITICAL: { label: "严重", short: "S0" },
  HIGH: { label: "高危", short: "S1" },
  MEDIUM: { label: "中危", short: "S2" },
  LOW: { label: "低危", short: "S3" },
  INFO: { label: "信息", short: "S4" },
};

export const severityMetaEn: Record<Severity, { label: string; short: string }> = {
  CRITICAL: { label: "Critical", short: "S0" },
  HIGH: { label: "High", short: "S1" },
  MEDIUM: { label: "Medium", short: "S2" },
  LOW: { label: "Low", short: "S3" },
  INFO: { label: "Info", short: "S4" },
};

export function getSeverityMeta(lang: AppLang): Record<Severity, { label: string; short: string }> {
  return lang === "en" ? severityMetaEn : severityMeta;
}

export const findingStatusLabel: Record<FindingStatus, string> = {
  CONFIRMED: "已确认",
  NEEDS_REVIEW: "待复核",
  FALSE_POSITIVE: "误报",
  FIXED: "已复测",
};

export const findingStatusLabelEn: Record<FindingStatus, string> = {
  CONFIRMED: "Confirmed",
  NEEDS_REVIEW: "Needs Review",
  FALSE_POSITIVE: "False Positive",
  FIXED: "Verified Fixed",
};

export function getFindingStatusLabel(lang: AppLang): Record<FindingStatus, string> {
  return lang === "en" ? findingStatusLabelEn : findingStatusLabel;
}

export const taskStatusLabel: Record<TaskStatus, string> = {
  QUEUED: "排队中",
  RUNNING: "执行中",
  COMPLETED: "已完成",
  FAILED: "已失败",
  AWAITING_APPROVAL: "等待审批",
  CANCELLED: "已取消",
};

export const taskStatusLabelEn: Record<TaskStatus, string> = {
  QUEUED: "Queued",
  RUNNING: "Running",
  COMPLETED: "Completed",
  FAILED: "Failed",
  AWAITING_APPROVAL: "Awaiting Approval",
  CANCELLED: "Cancelled",
};

export function getTaskStatusLabel(lang: AppLang): Record<TaskStatus, string> {
  return lang === "en" ? taskStatusLabelEn : taskStatusLabel;
}

export function formatDate(value: string | null | undefined, lang: AppLang = "zh"): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(lang === "en" ? "en-US" : "zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}
