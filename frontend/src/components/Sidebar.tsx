import {
  BookOpen,
  ChevronDown,
  CircleUserRound,
  ClipboardCheck,
  Database,
  FileCode2,
  FileSearch,
  ListTodo,
  MessageSquareText,
  Pencil,
  Plus,
  Settings,
  TimerReset,
  Wrench,
} from "lucide-react";
import type { Organization, Overview, ViewId } from "../types";
import { Logo } from "./Logo";

const primaryNav: Array<{ id: ViewId; label: string; icon: typeof MessageSquareText }> = [
  { id: "chat", label: "对话", icon: MessageSquareText },
  { id: "tasks", label: "任务", icon: ListTodo },
  { id: "sources", label: "源码审计", icon: FileCode2 },
  { id: "findings", label: "成果与资产", icon: FileSearch },
  { id: "organizations", label: "单位与授权", icon: CircleUserRound },
  { id: "tools", label: "技能·工具", icon: Wrench },
  { id: "approvals", label: "审批与审计", icon: ClipboardCheck },
];

const resourceNav: Array<{ id: ViewId; label: string; icon: typeof Database }> = [
  { id: "intel", label: "知识中枢", icon: Database },
  { id: "automation", label: "自动化", icon: TimerReset },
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
}: SidebarProps) {
  const selectedOrg = organizations.find((org) => org.id === selectedOrgId);

  function navigate(nextView: ViewId) {
    onNavigate(nextView);
    onCloseMobile();
  }

  return (
    <>
      {mobileOpen && <button className="sidebar-scrim" onClick={onCloseMobile} aria-label="关闭导航" />}
      <aside className={`sidebar ${mobileOpen ? "is-open" : ""}`}>
        <div className="brand">
          <Logo size={36} />
          <div>
            <strong>墨刃</strong>
            <span>AI 攻防协同平台</span>
          </div>
        </div>

        <div className="selector-stack">
          <div className="selector-row">
            <label className="selector selector-growth" htmlFor="org-select">
              <CircleUserRound size={16} className="selector-icon" />
              <span className="selector-copy">
                <small>
                  授权单位
                  {selectedOrg && (
                    <button
                      className="inline-edit"
                      type="button"
                      onClick={(event) => {
                        event.preventDefault();
                        onEditOrg();
                      }}
                      aria-label="编辑授权单位"
                    >
                      <Pencil size={10} />
                    </button>
                  )}
                </small>
                <select
                  id="org-select"
                  value={selectedOrgId}
                  onChange={(event) => onSelectOrg(event.target.value)}
                  aria-label="选择授权单位"
                >
                  {!selectedOrg && <option value="">请选择授权单位</option>}
                  {organizations.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.name}
                    </option>
                  ))}
                </select>
              </span>
              <ChevronDown size={14} />
            </label>
            <button className="add-org-btn" onClick={onCreateOrg} aria-label="新建授权单位">
              <Plus size={15} />
            </button>
          </div>
        </div>

        <div className="nav-caption">工作台</div>
        <nav className="nav-list" aria-label="主功能导航">
          {primaryNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""}`}
                onClick={() => navigate(item.id)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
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
        <div className="nav-caption">资源</div>
        <nav className="nav-list compact" aria-label="资源导航">
          {resourceNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${view === item.id ? "active" : ""}`}
                onClick={() => navigate(item.id)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />
        <div className="nav-divider" />
        <div className="sidebar-footer">
          <button onClick={() => navigate("settings")}>
            <Settings size={14} />
            设置
          </button>
          <button onClick={() => navigate("help")}>
            <BookOpen size={14} />
            帮助
          </button>
          <small>v0.1.0</small>
        </div>
        <div className={`license-pill ${selectedOrg ? "authorized" : ""}`}>
          <i />
          {selectedOrg ? `已授权 · ${selectedOrg.name}` : "未授权 · 请先配置单位"}
        </div>
      </aside>
    </>
  );
}
