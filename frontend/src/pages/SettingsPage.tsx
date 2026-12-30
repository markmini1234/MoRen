import { useEffect, useState } from "react";
import {
  Activity,
  Bot,
  BrainCircuit,
  CheckCircle2,
  CircleAlert,
  ExternalLink,
  GitCommitHorizontal,
  Github,
  KeyRound,
  Languages,
  Pencil,
  Plus,
  Radio,
  RefreshCw,
  Sparkles,
  Trash2,
} from "lucide-react";
import { ApiError, endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n, type AppLang } from "../i18n";
import { formatDate } from "../labels";
import {
  getThemeMode,
  setThemeMode,
  type ThemeMode,
} from "../theme";
import type {
  BackupInfo,
  ModelProfile,
  ModelSettings,
  RepositoryUpdateStatus,
} from "../types";

const themeOptions: Array<{ mode: ThemeMode; zh: string; en: string; noteZh: string; noteEn: string }> = [
  { mode: "light", zh: "白昼模式", en: "Daylight", noteZh: "米白底 · 黑线网格 · 亮橙焦点", noteEn: "Warm paper · Swiss grid · Accent" },
  { mode: "dark", zh: "暗夜模式", en: "Dark", noteZh: "原深色界面 · 低光环境", noteEn: "Deep obsidian · Low-light UI" },
  { mode: "warm", zh: "暖金白昼", en: "Warm Gold", noteZh: "暖米白底 · 香槟金 · 与暗夜同构", noteEn: "Cream paper · Champagne gold" },
];

const langOptions: Array<{ code: AppLang; title: string; noteZh: string; noteEn: string }> = [
  {
    code: "zh",
    title: "简体中文",
    noteZh: "界面与漏洞清单统一采用中文规范命名",
    noteEn: "Chinese UI & Chinese vulnerability naming standard",
  },
  {
    code: "en",
    title: "English",
    noteZh: "界面与漏洞清单统一采用英文规范命名",
    noteEn: "English UI & English vulnerability naming standard",
  },
];

interface SettingsPageProps {
  settings: ModelSettings;
  onSave: (payload: {
    model_base_url: string;
    model_name: string;
    model_api_key: string | null;
    engine: "native";
    max_http_requests: number;
    max_runtime_seconds: number;
    max_model_calls: number;
    worker_count?: number;
    auto_approve_session?: boolean;
    codex_timeout_seconds?: number;
  }) => Promise<ModelSettings>;
  onRefresh: () => Promise<void>;
}

export function SettingsPage({ settings, onSave, onRefresh }: SettingsPageProps) {
  const { lang, setLang, t } = useI18n();
  const [themeMode, setThemeModeState] = useState<ThemeMode>(() => getThemeMode());
  const [profiles, setProfiles] = useState<ModelProfile[]>([]);
  const [profileModal, setProfileModal] = useState<{
    open: boolean;
    profile: ModelProfile | null;
  }>({ open: false, profile: null });
  const [profileName, setProfileName] = useState("");
  const [profileBaseUrl, setProfileBaseUrl] = useState("");
  const [profileModelName, setProfileModelName] = useState("");
  const [profileApiKey, setProfileApiKey] = useState("");
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileBusy, setProfileBusy] = useState("");
  const [profileMessage, setProfileMessage] = useState("");
  const [profileError, setProfileError] = useState("");
  const [maxRequests, setMaxRequests] = useState(settings.max_http_requests);
  const [maxRuntime, setMaxRuntime] = useState(settings.max_runtime_seconds);
  const [maxModelCalls, setMaxModelCalls] = useState(settings.max_model_calls);
  const [workerCount, setWorkerCount] = useState(settings.worker_count ?? 2);
  const [codexTimeout, setCodexTimeout] = useState(
    settings.codex_timeout_seconds ?? 3600,
  );
  const [autoApprove, setAutoApprove] = useState(
    settings.auto_approve_session !== 0,
  );
  const [budgetSaving, setBudgetSaving] = useState(false);
  const [budgetMessage, setBudgetMessage] = useState("");
  const [budgetError, setBudgetError] = useState("");
  const [backups, setBackups] = useState<BackupInfo[]>([]);
  const [schemaVersions, setSchemaVersions] = useState({ current: 0, latest: 0 });
  const [backupBusy, setBackupBusy] = useState("");
  const [backupMessage, setBackupMessage] = useState("");
  const [backupError, setBackupError] = useState("");
  const [repoUpdate, setRepoUpdate] = useState<RepositoryUpdateStatus | null>(null);
  const [repoUpdateBusy, setRepoUpdateBusy] = useState(false);
  const [repoUpdateError, setRepoUpdateError] = useState("");

  useEffect(() => {
    setMaxRequests(settings.max_http_requests);
    setMaxRuntime(settings.max_runtime_seconds);
    setMaxModelCalls(settings.max_model_calls);
    setWorkerCount(settings.worker_count ?? 2);
    setCodexTimeout(settings.codex_timeout_seconds ?? 3600);
    setAutoApprove(settings.auto_approve_session !== 0);
  }, [settings]);

  useEffect(() => {
    void endpoints
      .modelProfiles()
      .then(setProfiles)
      .catch((caught) => {
        setProfileError(
          caught instanceof Error ? caught.message : "模型列表加载失败",
        );
      });
  }, []);

  useEffect(() => {
    void Promise.all([endpoints.backups(), endpoints.databaseStatus()])
      .then(([backupRows, versions]) => {
        setBackups(backupRows);
        setSchemaVersions({
          current: versions.schema_version,
          latest: versions.latest_schema_version,
        });
      })
      .catch((caught) => {
        setBackupError(caught instanceof Error ? caught.message : "数据库状态加载失败");
      });
  }, []);

  useEffect(() => {
    let active = true;
    void endpoints
      .repoUpdateStatus()
      .then((status) => {
        if (active) setRepoUpdate(status);
      })
      .catch((caught) => {
        if (active) {
          setRepoUpdateError(
            caught instanceof Error ? caught.message : "仓库更新状态加载失败",
          );
        }
      });
    return () => {
      active = false;
    };
  }, []);

  function openCreateProfile() {
    setProfileName("");
    setProfileBaseUrl("");
    setProfileModelName("");
    setProfileApiKey("");
    setProfileError("");
    setProfileModal({ open: true, profile: null });
  }

  function chooseTheme(mode: ThemeMode) {
    setThemeMode(mode);
    setThemeModeState(mode);
  }

  function openEditProfile(profile: ModelProfile) {
    setProfileName(profile.name);
    setProfileBaseUrl(profile.model_base_url);
    setProfileModelName(profile.model_name);
    setProfileApiKey("");
    setProfileError("");
    setProfileModal({ open: true, profile });
  }

  async function reloadProfiles() {
    const rows = await endpoints.modelProfiles();
    setProfiles(rows);
    await onRefresh();
  }

  async function saveProfile(event: React.FormEvent) {
    event.preventDefault();
    setProfileSaving(true);
    setProfileError("");
    setProfileMessage("");
    try {
      if (profileModal.profile) {
        await endpoints.updateModelProfile(profileModal.profile.id, {
          name: profileName.trim(),
          model_base_url: profileBaseUrl.trim(),
          model_name: profileModelName.trim(),
          model_api_key: profileApiKey.trim() || null,
        });
        setProfileMessage("模型配置已更新。");
      } else {
        await endpoints.createModelProfile({
          name: profileName.trim(),
          model_base_url: profileBaseUrl.trim(),
          model_name: profileModelName.trim(),
          model_api_key: profileApiKey.trim(),
        });
        setProfileMessage("模型已添加。");
      }
      setProfileModal({ open: false, profile: null });
      await reloadProfiles();
    } catch (caught) {
      setProfileError(caught instanceof ApiError ? caught.message : "模型保存失败");
    } finally {
      setProfileSaving(false);
    }
  }

  async function activateProfile(id: string) {
    setProfileBusy(`activate:${id}`);
    setProfileError("");
    setProfileMessage("");
    try {
      await endpoints.activateModelProfile(id);
      await reloadProfiles();
      setProfileMessage("默认模型已切换，新任务将使用该模型。");
    } catch (caught) {
      setProfileError(caught instanceof ApiError ? caught.message : "默认模型切换失败");
    } finally {
      setProfileBusy("");
    }
  }

  async function testProfile(id: string) {
    setProfileBusy(`test:${id}`);
    setProfileError("");
    setProfileMessage("");
    try {
      const result = await endpoints.testModelProfile(id);
      await reloadProfiles();
      setProfileMessage(
        `连接成功：往返 ${Math.round(result.latency_ms)} ms，已更新健康分。`,
      );
    } catch (caught) {
      await reloadProfiles().catch(() => undefined);
      setProfileError(caught instanceof ApiError ? caught.message : "模型连接测试失败");
    } finally {
      setProfileBusy("");
    }
  }

  async function probeAllProfiles() {
    setProfileBusy("probe-all");
    setProfileError("");
    setProfileMessage("");
    try {
      const result = await endpoints.probeAllModelProfiles();
      await reloadProfiles();
      const okCount = result.results.filter((item) => item.status === "ok").length;
      setProfileMessage(
        `已探测 ${result.results.length} 个模型，${okCount} 个可用；故障切换将优先选择健康分高、延迟低的模型。`,
      );
    } catch (caught) {
      setProfileError(caught instanceof ApiError ? caught.message : "模型健康探测失败");
    } finally {
      setProfileBusy("");
    }
  }

  async function removeProfile(profile: ModelProfile) {
    if (!window.confirm(`确认删除模型配置“${profile.name}”？`)) return;
    setProfileBusy(`delete:${profile.id}`);
    setProfileError("");
    setProfileMessage("");
    try {
      await endpoints.deleteModelProfile(profile.id);
      await reloadProfiles();
      setProfileMessage(
        profile.is_active ? "模型已删除，系统已自动选择剩余模型。" : "模型已删除。",
      );
    } catch (caught) {
      setProfileError(caught instanceof ApiError ? caught.message : "模型删除失败");
    } finally {
      setProfileBusy("");
    }
  }

  async function saveBudget(event: React.FormEvent) {
    event.preventDefault();
    setBudgetSaving(true);
    setBudgetError("");
    setBudgetMessage("");
    try {
      await onSave({
        model_base_url: settings.model_base_url,
        model_name: settings.model_name,
        model_api_key: null,
        engine: "native",
        max_http_requests: maxRequests,
        max_runtime_seconds: maxRuntime,
        max_model_calls: maxModelCalls,
        worker_count: workerCount,
        codex_timeout_seconds: codexTimeout,
        auto_approve_session: autoApprove,
      });
      setBudgetMessage("任务默认预算已保存，将用于后续新任务。");
    } catch (caught) {
      setBudgetError(caught instanceof ApiError ? caught.message : "预算保存失败");
    } finally {
      setBudgetSaving(false);
    }
  }

  async function createDatabaseBackup() {
    setBackupBusy("create");
    setBackupError("");
    setBackupMessage("");
    try {
      const created = await endpoints.createBackup();
      setBackups(await endpoints.backups());
      setBackupMessage(`已创建备份：${created.filename}`);
    } catch (caught) {
      setBackupError(caught instanceof ApiError ? caught.message : "备份创建失败");
    } finally {
      setBackupBusy("");
    }
  }

  async function restoreDatabaseBackup(filename: string) {
    if (!window.confirm(`确认恢复备份“${filename}”？当前数据库会先自动创建安全备份。`)) {
      return;
    }
    setBackupBusy(filename);
    setBackupError("");
    setBackupMessage("");
    try {
      const result = await endpoints.restoreBackup(filename);
      setBackups(await endpoints.backups());
      setBackupMessage(
        `已恢复 ${result.restored}；恢复前数据已备份为 ${result.safety_backup}。`,
      );
    } catch (caught) {
      setBackupError(caught instanceof ApiError ? caught.message : "备份恢复失败");
    } finally {
      setBackupBusy("");
    }
  }

  async function checkRepositoryUpdate() {
    setRepoUpdateBusy(true);
    setRepoUpdateError("");
    try {
      const status = await endpoints.checkRepoUpdate();
      setRepoUpdate(status);
      window.dispatchEvent(
        new CustomEvent("aipentest:repo-update", { detail: status }),
      );
    } catch (caught) {
      setRepoUpdateError(
        caught instanceof ApiError ? caught.message : "GitHub 更新检查失败",
      );
    } finally {
      setRepoUpdateBusy(false);
    }
  }

  return (
    <div className="page-shell animate-in">
      <PageHeader
        eyebrow={t("模型与运行", "SETTINGS")}
        title={t("模型与运行设置", "Settings & Runtime")}
        description={t(
          "模型负责动态规划和报告摘要；证据确认、范围校验与工具边界始终由本地运行时掌控。",
          "Models assist with planning and summaries; evidence verification, scope checks, and tool guardrails are enforced locally.",
        )}
      />

      <div className="settings-grid">
        <div className="settings-main">
        <section className="panel appearance-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">LANGUAGE</span>
              <h2>{t("系统语言", "System Language")}</h2>
            </div>
            <span className="appearance-current">
              {t("当前：", "Current: ")}
              {lang === "en" ? "English" : "简体中文"}
            </span>
          </header>
          <p className="appearance-intro">
            {t(
              "切换全局界面语言；成果与资产中的漏洞命名规范将同步切换为中文或英文规范。",
              "Switch global UI language; vulnerability naming in Findings & Assets automatically follows the selected language.",
            )}
          </p>
          <div className="appearance-options">
            {langOptions.map((option) => (
              <button
                key={option.code}
                type="button"
                className={`appearance-option ${lang === option.code ? "active" : ""}`}
                aria-pressed={lang === option.code}
                onClick={() => setLang(option.code)}
              >
                <span className="appearance-copy">
                  <strong>
                    <Languages size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
                    {option.title}
                  </strong>
                  <small>{t(option.noteZh, option.noteEn)}</small>
                </span>
                {lang === option.code && (
                  <span className="appearance-check">{t("已选择", "Active")}</span>
                )}
              </button>
            ))}
          </div>
        </section>

        <section className="panel appearance-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">APPEARANCE</span>
              <h2>{t("外观主题", "Appearance")}</h2>
            </div>
            <span className="appearance-current">
              {t("当前：", "Current: ")}
              {(() => {
                const cur = themeOptions.find((option) => option.mode === themeMode);
                return cur ? t(cur.zh, cur.en) : "";
              })()}
            </span>
          </header>
          <p className="appearance-intro">
            {t(
              "主题只改变界面观感，不影响任务执行、证据留存与报告内容。偏好仅保存在本机浏览器。",
              "Themes only change visual styling and do not affect execution, evidence, or reports. Saved locally in your browser.",
            )}
          </p>
          <div className="appearance-options">
            {themeOptions.map((option) => (
              <button
                key={option.mode}
                type="button"
                className={`appearance-option ${
                  themeMode === option.mode ? "active" : ""
                }`}
                aria-pressed={themeMode === option.mode}
                onClick={() => chooseTheme(option.mode)}
              >
                <span
                  className={`appearance-thumb thumb-${option.mode}`}
                  aria-hidden="true"
                >
                  <i />
                  <b />
                  <em />
                </span>
                <span className="appearance-copy">
                  <strong>{t(option.zh, option.en)}</strong>
                  <small>{t(option.noteZh, option.noteEn)}</small>
                </span>
                {themeMode === option.mode && (
                  <span className="appearance-check">{t("已选择", "Active")}</span>
                )}
              </button>
            ))}
          </div>
        </section>
        <section className="panel model-profiles-panel">
          <header className="panel-head">
            <div>
              <span className="eyebrow">MODEL PROFILES</span>
              <h2>{t("模型列表", "Model Profiles")}</h2>
            </div>
            <div className="model-profile-actions">
              <button
                className="btn btn-small btn-ghost"
                type="button"
                disabled={Boolean(profileBusy) || profiles.length === 0}
                onClick={() => void probeAllProfiles()}
              >
                <Activity size={14} />
                {profileBusy === "probe-all" ? t("探测中…", "Probing…") : t("探测全部并排序", "Probe All")}
              </button>
              <button className="btn btn-gold btn-small" type="button" onClick={openCreateProfile}>
                <Plus size={14} />
                {t("添加模型", "Add Model")}
              </button>
            </div>
          </header>
          <p className="model-profiles-intro">
            {t(
              "可保存多个 OpenAI-compatible 模型。默认模型用于新任务；密钥仅保存在本机 SQLite，列表只返回掩码。",
              "Store multiple OpenAI-compatible models. The default profile is used for new tasks; API keys are stored locally in SQLite and masked in responses.",
            )}
          </p>
          {profileMessage && (
            <div className="form-success">
              <CheckCircle2 size={15} />
              {profileMessage}
            </div>
          )}
          {profileError && (
            <div className="form-error">
              <CircleAlert size={15} />
              {profileError}
            </div>
          )}
          {profiles.length > 0 ? (
            <div className="model-profile-list">
              {profiles.map((profile) => (
                <article
                  key={profile.id}
                  className={`model-profile-card ${profile.is_active ? "active" : ""}`}
                >
                  <div className="model-profile-head">
                    <span className="model-profile-icon">
                      <Sparkles size={16} />
                    </span>
                    <div>
                      <strong>{profile.name}</strong>
                      <small>{profile.model_name}</small>
                    </div>
                    {profile.is_active && (
                      <span className="model-active-badge">
                        <Radio size={11} />
                        默认模型
                      </span>
                    )}
                  </div>
                  <div className="model-profile-meta">
                    <span>
                      <b>Base URL</b>
                      <code>{profile.model_base_url}</code>
                    </span>
                    <span>
                      <b>API Key</b>
                      <code>
                        {profile.has_api_key ? profile.api_key_masked : "未配置"}
                      </code>
                    </span>
                    <span>
                      <b>连接状态</b>
                      <em className={`model-test-state ${profile.last_test_status}`}>
                        {profile.last_test_status === "ok"
                          ? "连接正常"
                          : profile.last_test_status === "error"
                            ? "连接失败"
                            : "尚未测试"}
                      </em>
                    </span>
                    <span>
                      <b>健康度</b>
                      <code>
                        {profile.last_latency_ms > 0
                          ? `${Math.round(profile.health_score)} 分 · ${profile.last_latency_ms} ms`
                          : profile.health_score > 0
                            ? `${Math.round(profile.health_score)} 分`
                            : "未探测"}
                      </code>
                    </span>
                  </div>
                  {profile.last_test_error && (
                    <p className="model-test-error">{profile.last_test_error}</p>
                  )}
                  <footer>
                    <small>
                      {profile.last_tested_at
                        ? `测试于 ${formatDate(profile.last_tested_at)}`
                        : `更新于 ${formatDate(profile.updated_at)}`}
                    </small>
                    <div>
                      {!profile.is_active && (
                        <button
                          className="btn btn-small btn-ghost"
                          type="button"
                          disabled={Boolean(profileBusy)}
                          onClick={() => void activateProfile(profile.id)}
                        >
                          {profileBusy === `activate:${profile.id}` ? "切换中…" : "设为默认"}
                        </button>
                      )}
                      <button
                        className="btn btn-small btn-ghost"
                        type="button"
                        disabled={Boolean(profileBusy)}
                        onClick={() => void testProfile(profile.id)}
                      >
                        {profileBusy === `test:${profile.id}` ? "测试中…" : "测试连接"}
                      </button>
                      <button
                        className="icon-btn"
                        type="button"
                        title="编辑模型"
                        onClick={() => openEditProfile(profile)}
                      >
                        <Pencil size={14} />
                      </button>
                      <button
                        className="icon-btn"
                        type="button"
                        title="删除模型"
                        disabled={Boolean(profileBusy)}
                        onClick={() => void removeProfile(profile)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </footer>
                </article>
              ))}
            </div>
          ) : (
            <div className="model-profile-empty">
              <KeyRound size={26} />
              <strong>还没有模型配置</strong>
              <p>添加一个 OpenAI-compatible 模型后，可在自主规划、源码调查和报告摘要中使用。</p>
              <button className="btn btn-gold" type="button" onClick={openCreateProfile}>
                <Plus size={14} />
                添加第一个模型
              </button>
            </div>
          )}
        </section>

        <form className="panel settings-form budget-form" onSubmit={saveBudget}>
          <header className="panel-head">
            <div>
              <span className="eyebrow">TASK BUDGET</span>
              <h2>{t("任务默认预算", "Default Task Budget")}</h2>
            </div>
          </header>
          <div className="budget-grid field-grid">
            <label className="field">
              <span>{t("最大 HTTP 请求数", "Max HTTP Requests")}</span>
              <input
                type="number"
                min={0}
                value={maxRequests}
                onChange={(event) => setMaxRequests(Number(event.target.value))}
              />
            </label>
            <label className="field">
              <span>{t("最大运行秒数", "Max Runtime (s)")}</span>
              <input
                type="number"
                min={0}
                value={maxRuntime}
                onChange={(event) => setMaxRuntime(Number(event.target.value))}
              />
            </label>
            <label className="field">
              <span>{t("最大模型调用次数", "Max Model Calls")}</span>
              <input
                type="number"
                min={0}
                value={maxModelCalls}
                onChange={(event) => setMaxModelCalls(Number(event.target.value))}
              />
            </label>
            <label className="field">
              <span>{t("并行 Worker 数", "Parallel Workers")}</span>
              <input
                type="number"
                min={1}
                max={4}
                value={workerCount}
                onChange={(event) =>
                  setWorkerCount(
                    Math.max(1, Math.min(4, Number(event.target.value) || 1)),
                  )
                }
              />
            </label>
            <label className="field">
              <span>{t("Codex 单轮时长（秒）", "Codex Pass Timeout (s)")}</span>
              <input
                type="number"
                min={60}
                max={21600}
                value={codexTimeout}
                onChange={(event) =>
                  setCodexTimeout(
                    Math.max(60, Math.min(21600, Number(event.target.value) || 3600)),
                  )
                }
              />
            </label>
          </div>
          <small>
            {t(
              "0 表示不限制；新建任务默认使用不限预算，只有显式填写正数时才作为上限。并行 Worker 数范围 1–4，默认 2；Codex 单轮时长范围 60–21600 秒，默认 3600，超时后会自动转入下一轮补测而不是直接结束。",
              "0 means unlimited. Parallel workers range 1–4 (default 2). Codex pass timeout ranges 60–21600s (default 3600s).",
            )}
          </small>
          <label className="field" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input
              type="checkbox"
              checked={autoApprove}
              onChange={(event) => setAutoApprove(event.target.checked)}
            />
            <span>
              {t(
                "会话内自动放行 L3 审批（关闭则写操作需人工批准；硬拒绝规则始终生效）",
                "Auto-approve L3 actions within session (hard deny rules always apply)",
              )}
            </span>
          </label>
          {budgetMessage && (
            <div className="form-success">
              <CheckCircle2 size={15} />
              {budgetMessage}
            </div>
          )}
          {budgetError && (
            <div className="form-error">
              <CircleAlert size={15} />
              {budgetError}
            </div>
          )}
          <div className="modal-actions settings-actions">
            <button className="btn btn-gold" type="submit" disabled={budgetSaving}>
              {budgetSaving ? t("正在保存…", "Saving…") : t("保存预算设置", "Save Budget")}
            </button>
          </div>
        </form>
        </div>

        <aside className="settings-aside">
          <section className="panel repo-update-card">
            <header className="panel-head">
              <div>
                <span className="eyebrow">GITHUB UPDATES</span>
                <h3>{t("仓库更新提醒", "Repository Updates")}</h3>
              </div>
              {repoUpdate?.update_available ? (
                <span className="repo-update-badge">
                  ↑ {t(`${repoUpdate.commits_behind} 项更新`, `${repoUpdate.commits_behind} updates`)}
                </span>
              ) : repoUpdate?.status === "up_to_date" ? (
                <span className="repo-update-badge current">
                  {t("已是最新", "Up to date")}
                </span>
              ) : null}
            </header>
            <p className="repo-update-intro">
              {t(
                "比较当前运行代码与 GitHub 分支；不会自动拉取或覆盖本地代码。默认仅在点击检查时访问 GitHub。",
                "Compares the running code with the GitHub branch without changing local files. GitHub is contacted only when you click Check.",
              )}
            </p>
            <div className="repo-update-connector">
              <Github size={15} />
              <a
                href={repoUpdate?.repository_url || "https://github.com/markmini1234/MoRen"}
                target="_blank"
                rel="noreferrer"
              >
                {repoUpdate?.repository || "markmini1234/MoRen"}
                <ExternalLink size={12} />
              </a>
              <span>{repoUpdate?.branch || "main"}</span>
            </div>
            {repoUpdate?.current_commit_short && (
              <div className="repo-update-local">
                <GitCommitHorizontal size={14} />
                <span>
                  {t("当前", "Current")} <code>{repoUpdate.current_commit_short}</code>
                </span>
                <small>{repoUpdate.current_commit_subject || "—"}</small>
              </div>
            )}
            {repoUpdate?.status === "update_available" ||
            repoUpdate?.status === "diverged" ? (
              <div className="repo-update-summary">
                <strong>{repoUpdate.detail}</strong>
                {repoUpdate.latest_commit_url && (
                  <a
                    href={repoUpdate.latest_commit_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {repoUpdate.latest_commit_short || t("查看提交", "View commit")}
                    <ExternalLink size={11} />
                  </a>
                )}
              </div>
            ) : (
              repoUpdate?.detail && (
                <p className="repo-update-detail">{repoUpdate.detail}</p>
              )
            )}
            {repoUpdate && repoUpdate.commits.length > 0 && (
              <ul className="repo-update-list">
                {repoUpdate.commits.slice(0, 4).map((commit) => (
                  <li key={commit.sha}>
                    <a href={commit.url} target="_blank" rel="noreferrer">
                      <code>{commit.short_sha}</code>
                      <span>{commit.subject}</span>
                    </a>
                  </li>
                ))}
              </ul>
            )}
            {repoUpdate?.update_available && (
              <div className="repo-update-command">
                <span>{t("更新命令", "Update command")}</span>
                <code>git pull --ff-only && ./scripts/setup.sh</code>
              </div>
            )}
            {repoUpdate?.checked_at && (
              <small className="repo-update-checked">
                {t("上次检查", "Last checked")} {formatDate(repoUpdate.checked_at, lang)}
              </small>
            )}
            {repoUpdateError && (
              <small className="backup-error">{repoUpdateError}</small>
            )}
            <div className="repo-update-actions">
              <button
                className="btn btn-ghost btn-small"
                type="button"
                disabled={repoUpdateBusy}
                onClick={() => void checkRepositoryUpdate()}
              >
                <RefreshCw size={13} />
                {repoUpdateBusy
                  ? t("检查中…", "Checking…")
                  : t("检查更新", "Check for updates")}
              </button>
              <a
                className="btn btn-ghost btn-small"
                href={
                  repoUpdate?.compare_url ||
                  repoUpdate?.repository_url ||
                  "https://github.com/markmini1234/MoRen"
                }
                target="_blank"
                rel="noreferrer"
              >
                {t("查看 GitHub", "Open GitHub")}
                <ExternalLink size={12} />
              </a>
            </div>
          </section>

          <section className="panel runtime-card">
            <div className="runtime-icon">
              <Bot size={22} />
            </div>
            <span className="eyebrow">NATIVE RUNTIME</span>
            <h2>{t("无需额外引擎即可运行", "Zero External Engine Required")}</h2>
            <p>
              {t(
                "Native Agent 负责授权复核、阶段编排、并行探针与证据落库，不依赖 Docker 或外部渗透平台。",
                "Native Agent handles scope checks, stage orchestration, parallel probing, and evidence persistence locally.",
              )}
            </p>
            <ul>
              <li>
                <Sparkles size={14} />
                {t("未配置模型：使用确定性基线规划", "No model: deterministic baseline planning")}
              </li>
              <li>
                <BrainCircuit size={14} />
                {t("配置模型：动态提出站内检查路径", "With model: dynamic in-scope path planning")}
              </li>
              <li>
                <CheckCircle2 size={14} />
                {t("模型不能确认漏洞或修改状态", "Models cannot self-confirm findings or alter status")}
              </li>
            </ul>
          </section>

          <section className="panel footprint-card">
            <span className="eyebrow">LOCAL FOOTPRINT</span>
            <h3>{t("轻量运行边界", "Local Footprint")}</h3>
            <div>
              <span>{t("存储", "Storage")}</span>
              <strong>{t("SQLite · 单文件", "SQLite · Single File")}</strong>
            </div>
            <div>
              <span>{t("实时通信", "Streaming")}</span>
              <strong>{t("SSE · 单进程", "SSE · Single Process")}</strong>
            </div>
            <div>
              <span>{t("工具动作", "Probing")}</span>
              <strong>{t("同源 HTTP · 并发 4", "In-Scope HTTP · 4x")}</strong>
            </div>
            <div>
              <span>{t("最近更新", "Updated")}</span>
              <strong>{formatDate(settings.updated_at, lang)}</strong>
            </div>
          </section>

          <section className="panel footprint-card backup-card">
            <span className="eyebrow">DATABASE BACKUP</span>
            <h3>{t("数据库与备份", "Database & Backups")}</h3>
            <div>
              <span>{t("Schema 版本", "Schema Version")}</span>
              <strong>
                v{schemaVersions.current} / v{schemaVersions.latest}
              </strong>
            </div>
            <button
              className="btn btn-ghost btn-small"
              onClick={() => void createDatabaseBackup()}
              disabled={backupBusy !== ""}
            >
              {backupBusy === "create" ? t("正在备份…", "Backing up…") : t("立即创建备份", "Create Backup")}
            </button>
            {backups.slice(0, 3).map((backup) => (
              <div key={backup.filename}>
                <span title={backup.filename}>{backup.filename}</span>
                <button
                  className="text-btn"
                  disabled={backupBusy !== ""}
                  onClick={() => void restoreDatabaseBackup(backup.filename)}
                >
                  {backupBusy === backup.filename ? t("恢复中", "Restoring") : t("恢复", "Restore")}
                </button>
              </div>
            ))}
            {backupMessage && <small className="backup-success">{backupMessage}</small>}
            {backupError && <small className="backup-error">{backupError}</small>}
          </section>
        </aside>
      </div>

      {profileModal.open && (
        <Modal
          title={profileModal.profile ? "编辑模型" : "添加模型"}
          eyebrow="MODEL PROFILE"
          onClose={() => setProfileModal({ open: false, profile: null })}
        >
          <form className="form-stack" onSubmit={saveProfile}>
            <label className="field">
              <span>配置名称</span>
              <input
                value={profileName}
                onChange={(event) => setProfileName(event.target.value)}
                placeholder="例如：DeepSeek Coder"
                autoFocus
              />
            </label>
            <label className="field">
              <span>接口 Base URL</span>
              <input
                value={profileBaseUrl}
                onChange={(event) => setProfileBaseUrl(event.target.value)}
                placeholder="https://api.openai.com/v1"
              />
              <small>必须兼容 /chat/completions；保存前会校验 URL 安全边界。</small>
            </label>
            <label className="field">
              <span>模型名称</span>
              <input
                value={profileModelName}
                onChange={(event) => setProfileModelName(event.target.value)}
                placeholder="例如：deepseek-chat / qwen3-coder"
              />
            </label>
            <label className="field">
              <span>API Key</span>
              <div className="input-with-icon">
                <KeyRound size={15} />
                <input
                  type="password"
                  value={profileApiKey}
                  onChange={(event) => setProfileApiKey(event.target.value)}
                  placeholder={
                    profileModal.profile?.has_api_key
                      ? `已保存 ${profileModal.profile.api_key_masked}，留空保持不变`
                      : "保存到本机数据目录"
                  }
                  autoComplete="new-password"
                />
              </div>
            </label>
            {profileError && (
              <div className="form-error">
                <CircleAlert size={15} />
                {profileError}
              </div>
            )}
            <div className="modal-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => setProfileModal({ open: false, profile: null })}
              >
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  profileSaving ||
                  !profileName.trim() ||
                  !profileBaseUrl.trim() ||
                  !profileModelName.trim() ||
                  (!profileModal.profile && !profileApiKey.trim())
                }
              >
                {profileSaving
                  ? "正在保存…"
                  : profileModal.profile
                    ? "保存修改"
                    : "添加模型"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
