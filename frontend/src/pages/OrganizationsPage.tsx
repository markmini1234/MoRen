import { useState } from "react";
import {
  Building2,
  Check,
  Edit3,
  FolderLock,
  GitCompareArrows,
  KeyRound,
  Plus,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { ApiError } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type { AuthProfile, Organization } from "../types";

interface OrganizationsPageProps {
  organizations: Organization[];
  selectedOrgId: string;
  authProfiles: AuthProfile[];
  onSelect: (id: string) => void;
  onCreate: () => void;
  onEdit: (organization: Organization) => void;
  onDelete: (id: string) => Promise<void>;
  onRegisterAuthProfile: (payload: {
    organization_id: string;
    name: string;
    role: string;
    headers: Record<string, string>;
    login_path?: string;
    login_method?: "POST" | "PUT" | "PATCH";
    login_body?: Record<string, unknown>;
    login_content_type?: "application/json" | "application/x-www-form-urlencoded";
  }) => Promise<AuthProfile>;
  onDeleteAuthProfile: (id: string) => Promise<void>;
  onCreateAccessCheck: (payload: {
    organization_id: string;
    target: string;
    path: string;
    high_profile_id: string;
    low_profile_id: string;
    expect_low_denied: boolean;
  }) => Promise<void>;
}

export function OrganizationsPage({
  organizations,
  selectedOrgId,
  authProfiles,
  onSelect,
  onCreate,
  onEdit,
  onDelete,
  onRegisterAuthProfile,
  onDeleteAuthProfile,
  onCreateAccessCheck,
}: OrganizationsPageProps) {
  const { lang, t } = useI18n();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrgId,
  );
  const defaultTarget =
    selectedOrganization?.scopes.find((scope) => /^https?:\/\//.test(scope)) ?? "";
  const [profileOpen, setProfileOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Organization | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState("");
  const [profileName, setProfileName] = useState("");
  const [profileRole, setProfileRole] = useState("");
  const [headerName, setHeaderName] = useState("Authorization");
  const [headerValue, setHeaderValue] = useState("");
  const [loginPath, setLoginPath] = useState("");
  const [loginMethod, setLoginMethod] = useState<"POST" | "PUT" | "PATCH">(
    "POST",
  );
  const [loginBody, setLoginBody] = useState("");
  const [loginContentType, setLoginContentType] = useState<
    "application/json" | "application/x-www-form-urlencoded"
  >("application/json");
  const [profileError, setProfileError] = useState("");
  const [profileBusy, setProfileBusy] = useState(false);
  const [accessOpen, setAccessOpen] = useState(false);
  const [target, setTarget] = useState(defaultTarget);
  const [accessPath, setAccessPath] = useState("/admin");
  const [highProfileId, setHighProfileId] = useState(authProfiles[0]?.id ?? "");
  const [lowProfileId, setLowProfileId] = useState(authProfiles[1]?.id ?? "");
  const [expectLowDenied, setExpectLowDenied] = useState(true);
  const [accessError, setAccessError] = useState("");
  const [accessBusy, setAccessBusy] = useState(false);

  async function submitProfile(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedOrganization) return;
    setProfileError("");
    setProfileBusy(true);
    try {
      let parsedLoginBody: Record<string, unknown> = {};
      if (loginBody.trim()) {
        try {
          const parsed = JSON.parse(loginBody);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("登录请求体必须是 JSON 对象");
          }
          parsedLoginBody = parsed;
        } catch (caught) {
          throw new ApiError(
            caught instanceof Error ? caught.message : "登录请求体不是合法 JSON",
            400,
          );
        }
      }
      await onRegisterAuthProfile({
        organization_id: selectedOrganization.id,
        name: profileName.trim(),
        role: profileRole.trim(),
        headers: { [headerName.trim()]: headerValue.trim() },
        login_path: loginPath.trim(),
        login_method: loginMethod,
        login_body: parsedLoginBody,
        login_content_type: loginContentType,
      });
      setProfileOpen(false);
      setProfileName("");
      setProfileRole("");
      setHeaderName("Authorization");
      setHeaderValue("");
      setLoginPath("");
      setLoginMethod("POST");
      setLoginBody("");
      setLoginContentType("application/json");
    } catch (caught) {
      setProfileError(caught instanceof ApiError ? caught.message : "认证身份保存失败");
    } finally {
      setProfileBusy(false);
    }
  }

  function openAccessCheck() {
    setTarget(defaultTarget);
    setAccessPath("/admin");
    setHighProfileId(authProfiles[0]?.id ?? "");
    setLowProfileId(authProfiles[1]?.id ?? "");
    setExpectLowDenied(true);
    setAccessError("");
    setAccessOpen(true);
  }

  async function submitAccessCheck(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedOrganization) return;
    setAccessError("");
    setAccessBusy(true);
    try {
      await onCreateAccessCheck({
        organization_id: selectedOrganization.id,
        target: target.trim(),
        path: accessPath.trim(),
        high_profile_id: highProfileId,
        low_profile_id: lowProfileId,
        expect_low_denied: expectLowDenied,
      });
      setAccessOpen(false);
    } catch (caught) {
      setAccessError(caught instanceof ApiError ? caught.message : "越权对比任务创建失败");
    } finally {
      setAccessBusy(false);
    }
  }

  return (
    <>
      <div className="page-shell animate-in">
        <PageHeader
          eyebrow={t("范围与工作区", "SCOPES & WORKSPACE")}
          title={t("单位与授权", "Organizations & Authorization")}
          description={t(
            "每个单位绑定授权依据、目标范围、独立工作目录和本地认证身份；L2 对比必须由操作员显式创建任务。",
            "Each organization binds written authorization, target scopes, isolated workspaces, and local auth identities.",
          )}
          actions={
            <button className="btn btn-gold" onClick={onCreate}>
              <Plus size={15} />
              {t("新建授权单位", "New Organization")}
            </button>
          }
        />

        <div className="org-grid">
          {organizations.map((organization) => {
            const active = organization.id === selectedOrgId;
            return (
              <article key={organization.id} className={`org-card ${active ? "active" : ""}`}>
                <header>
                  <div className="org-icon">
                    <Building2 size={20} />
                  </div>
                  <div>
                    <span className="eyebrow">{active ? "CURRENT UNIT" : "AUTHORIZED UNIT"}</span>
                    <h2>{organization.name}</h2>
                  </div>
                  <div className="org-card-actions" style={{ display: "inline-flex", gap: 4 }}>
                    <button
                      className="icon-btn"
                      onClick={() => onEdit(organization)}
                      aria-label={t("编辑单位", "Edit organization")}
                      title={t("编辑单位", "Edit organization")}
                    >
                      <Edit3 size={16} />
                    </button>
                    <button
                      className="icon-btn"
                      disabled={organizations.length <= 1}
                      onClick={() => {
                        setDeleteError("");
                        setDeleteTarget(organization);
                      }}
                      aria-label={t("移除单位", "Remove organization")}
                      title={
                        organizations.length <= 1
                          ? t("至少保留一个授权单位", "At least one organization must remain")
                          : t("移除单位", "Remove organization")
                      }
                    >
                      <Trash2 size={16} />
                    </button>
                  </div>
                </header>

                <div className="org-auth">
                  <ShieldCheck size={15} />
                  <div>
                    <small>{t("书面授权依据", "Authorization Ref")}</small>
                    <strong>{organization.authorization_ref}</strong>
                  </div>
                </div>

                <div className="org-section">
                  <span>{t("授权目标范围", "Authorized Scopes")}</span>
                  <div className="scope-tags">
                    {organization.scopes.map((scope) => (
                      <code key={scope}>{scope}</code>
                    ))}
                  </div>
                </div>

                <div className="org-section">
                  <span>{t("专用工作目录", "Workspace Directory")}</span>
                  <div className="workspace-path">
                    <FolderLock size={14} />
                    <code>{organization.workspace_path}</code>
                  </div>
                </div>

                <footer>
                  <small>{t(`更新于 ${formatDate(organization.updated_at, lang)}`, `Updated ${formatDate(organization.updated_at, lang)}`)}</small>
                  {active ? (
                    <span className="active-unit-badge">
                      <Check size={13} />
                      {t("当前已启用", "Active")}
                    </span>
                  ) : (
                    <button
                      className="btn btn-small btn-gold"
                      onClick={() => onSelect(organization.id)}
                    >
                      {t("切换到此单位", "Switch")}
                    </button>
                  )}
                </footer>
              </article>
            );
          })}
        </div>

        <section className="panel auth-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">IDENTITIES & L2 COMPARISON</span>
              <h2>{t("认证身份与 L2 越权对比", "Auth Identities & L2 Access Check")}</h2>
            </div>
            <div className="auth-actions">
              <button
                className="btn btn-ghost"
                onClick={() => setProfileOpen(true)}
                disabled={!selectedOrganization}
              >
                <Plus size={14} />
                {t("添加认证身份", "Add Identity")}
              </button>
              <button
                className="btn btn-gold"
                onClick={openAccessCheck}
                disabled={!selectedOrganization || authProfiles.length < 2}
              >
                <GitCompareArrows size={14} />
                {t("新建越权对比", "New Access Check")}
              </button>
            </div>
          </header>
          {!selectedOrganization ? (
            <div className="source-empty">
              <KeyRound size={28} />
              <p>{t("请先选择授权单位，再为该单位添加高权限与低权限测试身份。", "Select an organization before adding test identities.")}</p>
            </div>
          ) : authProfiles.length === 0 ? (
            <div className="source-empty">
              <KeyRound size={28} />
              <strong>{t("当前单位还没有认证身份", "No auth identities configured")}</strong>
              <p>
                {t(
                  "仅允许 Authorization、Cookie 和 X-* 认证头；密钥只保存在本机数据库，接口只返回掩码。",
                  "Only Authorization, Cookie, and X-* headers are allowed; secrets stay in local SQLite and are masked in API responses.",
                )}
              </p>
            </div>
          ) : (
            <div className="auth-profile-grid">
              {authProfiles.map((profile) => (
                <article key={profile.id} className="auth-profile-card">
                  <header>
                    <span className="auth-profile-icon">
                      <KeyRound size={17} />
                    </span>
                    <div>
                      <strong>{profile.name}</strong>
                      <small>{profile.role}</small>
                    </div>
                    <button
                      className="icon-btn"
                      onClick={() => {
                        if (window.confirm(`确认删除认证身份“${profile.name}”？`)) {
                          void onDeleteAuthProfile(profile.id);
                        }
                      }}
                      aria-label="删除认证身份"
                    >
                      <Trash2 size={14} />
                    </button>
                  </header>
                  <div className="auth-mask-list">
                    {profile.header_names.map((name) => (
                      <span key={name}>
                        <b>{name}</b>
                        <code>{profile.masked_headers[name]}</code>
                      </span>
                    ))}
                  </div>
                  {profile.login_path && (
                    <small>
                      登录入口：{profile.login_path} · {profile.login_method}
                    </small>
                  )}
                </article>
              ))}
            </div>
          )}
          <div className="auth-notice">
            <ShieldCheck size={14} />
            L2 对比只对操作员指定的单个路径执行两次同源 GET；不保存响应体或凭证，不自动跟随重定向。
          </div>
        </section>

        <section className="panel policy-panel">
          <div>
            <span className="eyebrow">BOUNDARY GUARANTEES</span>
            <h2>范围边界如何生效</h2>
          </div>
          <div className="policy-grid">
            <article>
              <b>01</b>
              <strong>创建时校验一次</strong>
              <p>URL、域名、通配域名与 CIDR 在入库前解析为明确授权对象，格式无效直接拒绝。</p>
            </article>
            <article>
              <b>02</b>
              <strong>每次请求再校验</strong>
              <p>模型只能提出站内相对路径；工具执行器发出请求前仍会校验 URL 是否在任务快照内。</p>
            </article>
            <article>
              <b>03</b>
              <strong>不跟随跨域重定向</strong>
              <p>响应重定向只作为证据保存，不自动追踪，避免探测路径被目标引向授权范围之外。</p>
            </article>
          </div>
        </section>
      </div>

      {profileOpen && selectedOrganization && (
        <Modal title="添加认证身份" eyebrow="LOCAL AUTH PROFILE" onClose={() => setProfileOpen(false)}>
          <form className="form-stack" onSubmit={submitProfile}>
            <div className="callout callout-gold">
              <KeyRound size={18} />
              <p>认证头只保存在本机 SQLite；API 仅返回名称和掩码。该身份只能用于已授权单位。</p>
            </div>
            <label className="field">
              <span>身份名称</span>
              <input
                value={profileName}
                onChange={(event) => setProfileName(event.target.value)}
                placeholder="例如：普通用户 A"
                autoFocus
              />
            </label>
            <label className="field">
              <span>角色 / 权限说明</span>
              <input
                value={profileRole}
                onChange={(event) => setProfileRole(event.target.value)}
                placeholder="例如：viewer / 低权限"
              />
            </label>
            <label className="field">
              <span>认证头名称</span>
              <input
                value={headerName}
                onChange={(event) => setHeaderName(event.target.value)}
                placeholder="Authorization / Cookie / X-API-Key"
              />
              <small>仅允许 Authorization、Cookie 和 X-* 请求头。</small>
            </label>
            <label className="field">
              <span>认证头值</span>
              <input
                type="password"
                value={headerValue}
                onChange={(event) => setHeaderValue(event.target.value)}
                placeholder="Bearer … / session=… / API Key"
                autoComplete="new-password"
              />
            </label>
            <label className="field">
              <span>登录路径（可选）</span>
              <input
                value={loginPath}
                onChange={(event) => setLoginPath(event.target.value)}
                placeholder="例如：/users/v1/login"
              />
              <small>填写后任务启动时会先登录，把返回的 Cookie/Authorization 注入后续请求。</small>
            </label>
            <div className="field-grid">
              <label className="field">
                <span>登录方法</span>
                <select
                  value={loginMethod}
                  onChange={(event) =>
                    setLoginMethod(
                      event.target.value as "POST" | "PUT" | "PATCH",
                    )
                  }
                >
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                  <option value="PATCH">PATCH</option>
                </select>
              </label>
              <label className="field">
                <span>登录请求体类型</span>
                <select
                  value={loginContentType}
                  onChange={(event) =>
                    setLoginContentType(
                      event.target.value as
                        | "application/json"
                        | "application/x-www-form-urlencoded",
                    )
                  }
                >
                  <option value="application/json">JSON</option>
                  <option value="application/x-www-form-urlencoded">
                    Form
                  </option>
                </select>
              </label>
            </div>
            <label className="field">
              <span>登录请求体（可选 JSON/表单对象）</span>
              <textarea
                rows={4}
                value={loginBody}
                onChange={(event) => setLoginBody(event.target.value)}
                placeholder='例如：{"username":"demo","password":"demo"}'
              />
              <small>只保存在本机数据库，不返回给模型，也不显示在 API 响应里。</small>
            </label>
            {profileError && <div className="form-error">{profileError}</div>}
            <div className="modal-actions">
              <button className="btn btn-ghost" type="button" onClick={() => setProfileOpen(false)}>
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  profileBusy ||
                  !profileName.trim() ||
                  !profileRole.trim() ||
                  !headerName.trim() ||
                  !headerValue.trim()
                }
              >
                {profileBusy ? "正在保存…" : "保存认证身份"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {accessOpen && selectedOrganization && (
        <Modal
          title="新建 L2 越权对比"
          eyebrow="AUTHORIZED ACCESS COMPARISON"
          onClose={() => setAccessOpen(false)}
        >
          <form className="form-stack" onSubmit={submitAccessCheck}>
            <div className="callout callout-gold">
              <GitCompareArrows size={18} />
              <p>
                创建该任务即表示操作员授权对指定路径执行两次 GET。任务会记录高、低权限状态与响应摘要，不保存响应体。
              </p>
            </div>
            <label className="field">
              <span>授权目标入口</span>
              <input
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder="https://staging.example.com/app"
              />
            </label>
            <label className="field">
              <span>受保护路径</span>
              <input
                value={accessPath}
                onChange={(event) => setAccessPath(event.target.value)}
                placeholder="/admin"
              />
            </label>
            <div className="field-grid">
              <label className="field">
                <span>高权限基线</span>
                <select value={highProfileId} onChange={(event) => setHighProfileId(event.target.value)}>
                  {authProfiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name} · {profile.role}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>低权限身份</span>
                <select value={lowProfileId} onChange={(event) => setLowProfileId(event.target.value)}>
                  {authProfiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name} · {profile.role}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label className="check-field">
              <input
                type="checkbox"
                checked={expectLowDenied}
                onChange={(event) => setExpectLowDenied(event.target.checked)}
              />
              <span>业务策略要求低权限身份禁止访问该路径</span>
            </label>
            {accessError && <div className="form-error">{accessError}</div>}
            <div className="modal-actions">
              <button className="btn btn-ghost" type="button" onClick={() => setAccessOpen(false)}>
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  accessBusy ||
                  !target.trim() ||
                  !accessPath.trim() ||
                  !highProfileId ||
                  !lowProfileId ||
                  highProfileId === lowProfileId
                }
              >
                {accessBusy ? "正在创建任务…" : "授权并启动 L2 对比"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {deleteTarget && (
        <Modal
          title={`移除授权单位 · ${deleteTarget.name}`}
          onClose={() => {
            if (!deleteBusy) setDeleteTarget(null);
          }}
        >
          <div className="form-stack">
            <p style={{ margin: 0, lineHeight: 1.6 }}>
              此操作将永久删除授权单位 <strong>{deleteTarget.name}</strong>，以及该单位下的所有任务记录、漏洞发现、认证身份、源码快照与专用工作目录，且无法撤销。
            </p>
            {deleteError && <div className="form-error">{deleteError}</div>}
            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                disabled={deleteBusy}
                onClick={() => setDeleteTarget(null)}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="button"
                disabled={deleteBusy}
                onClick={async () => {
                  setDeleteBusy(true);
                  setDeleteError("");
                  try {
                    await onDelete(deleteTarget.id);
                    setDeleteTarget(null);
                  } catch (caught) {
                    setDeleteError(
                      caught instanceof ApiError || caught instanceof Error
                        ? caught.message
                        : "移除授权单位失败",
                    );
                  } finally {
                    setDeleteBusy(false);
                  }
                }}
              >
                {deleteBusy ? "正在移除…" : "确认移除"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
