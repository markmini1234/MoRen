import {
  ArrowUpCircle,
  BookOpen,
  ChevronDown,
  CircleUserRound,
  ClipboardCheck,
  Database,
  FileCode2,
  FileSearch,
  Languages,
  ListTodo,
  MessageSquareText,
  Pencil,
  Plus,
  Settings,
  TimerReset,
  Wrench,
  ServerCog,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { Organization, Overview, ViewId } from "../types";
import { Logo } from "./Logo";

interface NavItemDef {
  id: ViewId;
  zh: string;
  en: string;
  icon: typeof MessageSquareText;
}

const primaryNav: NavItemDef[] = [
  { id: "chat", zh: "对话", en: "Workspace", icon: MessageSquareText },
  { id: "tasks", zh: "任务", en: "Tasks", icon: ListTodo },
  { id: "sources", zh: "源码审计", en: "Source Audit", icon: FileCode2 },
  { id: "findings", zh: "成果与资产", en: "Findings & Assets", icon: FileSearch },
  { id: "organizations", zh: "单位与授权", en: "Organizations", icon: CircleUserRound },
  { id: "tools", zh: "技能·工具", en: "Skills & Tools", icon: Wrench },
  { id: "approvals", zh: "审批与审计", en: "Approvals & Audit", icon: ClipboardCheck },
];

const resourceNav: NavItemDef[] = [
  { id: "intel", zh: "知识中枢", en: "Knowledge Hub", icon: Database },
  { id: "environment", zh: "数据与环境", en: "Data & Runtime", icon: ServerCog },
  { id: "automation", zh: "自动化", en: "Automation", icon: TimerReset },
];

interface SidebarProps {
  view: ViewId;
  organizations: Organization[];
  selectedOrgId: string;
  overview: Overview;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onNavigate: (view: ViewId) => void;
  onSelectOrg: (id: string) => void;
  onCreateOrg: () => void;
  onEditOrg: () => void;
  repoUpdates: number;
}

export function Sidebar({
  view,
  organizations,
  selectedOrgId,
  overview,
  mobileOpen,
  onCloseMobile,
  onNavigate,
  onSelectOrg,
  onCreateOrg,
  onEditOrg,
  repoUpdates,
}: SidebarProps) {
  const { lang, toggleLang, t } = useI18n();
  const selectedOrg = organizations.find((org) => org.id === selectedOrgId);

  function navigate(nextView: ViewId) {
    onNavigate(nextView);
    onCloseMobile();
  }

  return (
    <>
      {mobileOpen && (
        <button
          className="sidebar-scrim"
          onClick={onCloseMobile}
          aria-label={t("关闭导航", "Close navigation")}
        />
      )}
      <aside className={`sidebar ${mobileOpen ? "is-open" : ""}`}>
        <div className="brand">
          <Logo size={36} />
          <div>
            <strong>{t("墨刃", "MoRen")}</strong>
            <span>{t("AI 攻防协同平台", "AI Pentest Platform")}</span>
          </div>
        </div>

        <div className="selector-stack">
          <div className="selector-row">
            <label className="selector selector-growth" htmlFor="org-select">
              <CircleUserRound size={16} className="selector-icon" />
              <span className="selector-copy">
                <small>
                  {t("授权单位", "Organization")}
                  {selectedOrg && (
                    <button
                      className="inline-edit"
                      type="button"
                      onClick={(event) => {
                        event.preventDefault();
                        onEditOrg();
                      }}
                      aria-label={t("编辑授权单位", "Edit organization")}
                    >
                      <Pencil size={10} />
                    </button>
                  )}
                </small>
                <select
                  id="org-select"
                  value={selectedOrgId}
                  onChange={(event) => onSelectOrg(event.target.value)}
                  aria-label={t("选择授权单位", "Select organization")}
                >
                  {!selectedOrg && (
                    <option value="">{t("请选择授权单位", "Select organization")}</option>
                  )}
                  {organizations.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.name}
                    </option>
                  ))}
                </select>
              </span>
              <ChevronDown size={14} />
            </label>
            <button
              className="add-org-btn"
              onClick={onCreateOrg}
              aria-label={t("新建授权单位", "New organization")}
            >
              <Plus size={15} />
            </button>
          </div>
        </div>

        <div className="nav-caption">{t("工作台", "Workspace")}</div>
        <nav className="nav-list" aria-label={t("主功能导航", "Primary navigation")}>
          {primaryNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""}`}
                onClick={() => navigate(item.id)}
              >
                <Icon size={16} />
                <span>{t(item.zh, item.en)}</span>
                {item.id === "findings" && overview.findings_total > 0 && (
                  <em>{overview.findings_total}</em>
                )}
                {item.id === "tasks" && overview.tasks_running > 0 && (
                  <em>{overview.tasks_running}</em>
                )}
              </button>
            );
          })}
        </nav>

        <div className="nav-divider" />
        <div className="nav-caption">{t("资源", "Resources")}</div>
        <nav className="nav-list compact" aria-label={t("资源导航", "Resource navigation")}>
          {resourceNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""}`}
                onClick={() => navigate(item.id)}
              >
                <Icon size={16} />
                <span>{t(item.zh, item.en)}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />
        {repoUpdates > 0 && (
          <button
            type="button"
            className="sidebar-repo-update"
            onClick={() => navigate("settings")}
          >
            <ArrowUpCircle size={15} />
            {t(`${repoUpdates} 项更新`, `${repoUpdates} updates`)}
          </button>
        )}
        <div className="nav-divider" />
        <div className="sidebar-footer">
          <button onClick={() => navigate("settings")}>
            <Settings size={14} />
            {t("设置", "Settings")}
          </button>
          <button onClick={() => navigate("help")}>
            <BookOpen size={14} />
            {t("帮助", "Help")}
          </button>
          <button
            type="button"
            onClick={toggleLang}
            title={t("切换为英文界面", "Switch to Chinese")}
            aria-label={t("切换系统语言", "Switch language")}
          >
            <Languages size={14} />
            {lang === "zh" ? "EN" : "中文"}
          </button>
        </div>
        <div className={`license-pill ${selectedOrg ? "authorized" : ""}`}>
          <i />
          {selectedOrg
            ? t(`已授权 · ${selectedOrg.name}`, `Authorized · ${selectedOrg.name}`)
            : t("未授权 · 请先配置单位", "Unauthorized · Configure Org")}
        </div>
      </aside>
    </>
  );
}
