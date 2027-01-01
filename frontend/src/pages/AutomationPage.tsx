import { useEffect, useState } from "react";
import {
  Pause,
  Play,
  Plus,
  RefreshCw,
  TimerReset,
  Trash2,
} from "lucide-react";
import { endpoints } from "../api";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { useI18n } from "../i18n";
import { formatDate } from "../labels";
import type { ModelSettings, Organization, Schedule, SourceSnapshot, Task } from "../types";

interface AutomationPageProps {
  organization?: Organization;
  sources: SourceSnapshot[];
  tasks: Task[];
  settings: ModelSettings;
}

export function AutomationPage({
  organization,
  sources,
  tasks,
  settings,
}: AutomationPageProps) {
  const { t } = useI18n();
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [mode, setMode] = useState<"web" | "source">("web");
  const [prompt, setPrompt] = useState("");
  const [target, setTarget] = useState(
    organization?.scopes.find((scope) => /^https?:\/\//.test(scope)) ?? "",
  );
  const [sourceId, setSourceId] = useState(sources[0]?.id ?? "");
  const [intervalMinutes, setIntervalMinutes] = useState(60);
  const [runNow, setRunNow] = useState(true);
  const [busy, setBusy] = useState(false);

  async function load(organizationId = organization?.id) {
    if (!organizationId) {
      setSchedules([]);
      setError("");
      return;
    }
    try {
      setSchedules(await endpoints.schedules(organizationId));
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "自动化计划加载失败");
    }
  }

  useEffect(() => {
    setSchedules([]);
    void load(organization?.id);
  }, [organization?.id]);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    if (!organization) return;
    setBusy(true);
    try {
      await endpoints.createSchedule({
        organization_id: organization.id,
        name: name.trim(),
        mode,
        prompt: prompt.trim(),
        target: mode === "web" ? target.trim() : null,
        source_id: mode === "source" ? sourceId : null,
        interval_minutes: intervalMinutes,
        run_now: runNow,
        budget: {
          max_http_requests: settings.max_http_requests,
          max_runtime_seconds: settings.max_runtime_seconds,
          max_model_calls: settings.max_model_calls,
        },
      });
      setOpen(false);
      setName("");
      setPrompt("");
      await load(organization.id);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "自动化计划创建失败");
    } finally {
      setBusy(false);
    }
  }

  async function runAction(action: () => Promise<unknown>) {
    try {
      await action();
      await load();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "自动化操作失败");
    }
  }

  const active = schedules.filter((schedule) => schedule.enabled).length;
  const failed = schedules.filter((schedule) => schedule.last_error).length;

  return (
    <>
      <div className="page-shell animate-in">
        <PageHeader
          eyebrow={t("持续评估", "CONTINUOUS ASSESSMENT")}
          title={t("自动化", "Automation")}
          description={t(
            "按固定间隔重新创建已授权任务；上一轮未完成时跳过，不并发叠加，也不会扩大单位授权范围。",
            "Re-run authorized tasks on a fixed schedule; skips if the previous run is still active and never expands scope.",
          )}
          actions={
            <button
              className="btn btn-gold"
              onClick={() => {
                setTarget(
                  organization?.scopes.find((scope) => /^https?:\/\//.test(scope)) ?? "",
                );
                setSourceId(sources[0]?.id ?? "");
                setOpen(true);
              }}
              disabled={!organization}
            >
              <Plus size={15} />
              {t("新建计划", "New Schedule")}
            </button>
          }
        />

        <section className="task-metric-grid automation-metrics">
          <article>
            <span>{t("全部计划", "Total Schedules")}</span>
            <strong>{schedules.length}</strong>
          </article>
          <article className="completed">
            <span>{t("已启用", "Enabled")}</span>
            <strong>{active}</strong>
          </article>
          <article className="running">
            <span>{t("每轮预算", "Per-Run Budget")}</span>
            <strong>
              {settings.max_http_requests === 0
                ? t("不限", "Unlimited")
                : settings.max_http_requests}
            </strong>
          </article>
          <article className="failed">
            <span>{t("最近失败", "Recent Errors")}</span>
            <strong>{failed}</strong>
          </article>
        </section>

        {error && <div className="form-error">{error}</div>}

        <section className="panel tasks-panel">
          {schedules.length === 0 ? (
            <div className="empty-state">
              <TimerReset size={34} />
              <strong>{t("还没有自动化计划", "No schedules yet")}</strong>
              <p>{t("创建计划后，本地调度器每 15 秒检查一次到期任务。", "Once created, the local scheduler checks due tasks every 15 seconds.")}</p>
            </div>
          ) : (
            <div className="schedule-list">
              {schedules.map((schedule) => {
                const task = tasks.find((item) => item.id === schedule.last_task_id);
                return (
                  <article key={schedule.id} className={schedule.enabled ? "" : "paused"}>
                    <span className="schedule-icon">
                      <TimerReset size={18} />
                    </span>
                    <div className="schedule-copy">
                      <div>
                        <strong>{schedule.name}</strong>
                        <i className={schedule.enabled ? "on" : ""}>
                          {schedule.enabled ? "运行中" : "已暂停"}
                        </i>
                        <em>{schedule.mode === "source" ? "源码" : "Web"}</em>
                      </div>
                      <code>{schedule.target}</code>
                      <small>
                        每 {schedule.interval_minutes} 分钟 · 下次 {formatDate(schedule.next_run_at)}
                        {task ? ` · 最近任务 ${task.status}` : ""}
                      </small>
                      {schedule.last_error && <p>{schedule.last_error}</p>}
                    </div>
                    <div className="schedule-actions">
                      <button
                        className="icon-btn"
                        title="立即运行"
                        onClick={() =>
                          void runAction(() => endpoints.runScheduleNow(schedule.id))
                        }
                      >
                        <Play size={14} />
                      </button>
                      <button
                        className="icon-btn"
                        title={schedule.enabled ? "暂停" : "启用"}
                        onClick={() =>
                          void runAction(() =>
                            endpoints.toggleSchedule(schedule.id, !schedule.enabled),
                          )
                        }
                      >
                        {schedule.enabled ? <Pause size={14} /> : <RefreshCw size={14} />}
                      </button>
                      <button
                        className="icon-btn"
                        title="删除"
                        onClick={() => {
                          if (window.confirm(`确认删除计划“${schedule.name}”？`)) {
                            void runAction(() => endpoints.deleteSchedule(schedule.id));
                          }
                        }}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {open && organization && (
        <Modal title="新建自动化计划" eyebrow="LOCAL SCHEDULE" onClose={() => setOpen(false)}>
          <form className="form-stack" onSubmit={create}>
            <label className="field">
              <span>计划名称</span>
              <input value={name} onChange={(event) => setName(event.target.value)} autoFocus />
            </label>
            <div className="field-grid">
              <label className="field">
                <span>任务类型</span>
                <select
                  value={mode}
                  onChange={(event) => setMode(event.target.value as "web" | "source")}
                >
                  <option value="web">Web 授权目标</option>
                  <option value="source">源码快照</option>
                </select>
              </label>
              <label className="field">
                <span>间隔（分钟）</span>
                <input
                  type="number"
                  min={5}
                  max={10080}
                  value={intervalMinutes}
                  onChange={(event) => setIntervalMinutes(Number(event.target.value))}
                />
              </label>
            </div>
            {mode === "web" ? (
              <label className="field">
                <span>授权目标入口</span>
                <input value={target} onChange={(event) => setTarget(event.target.value)} />
              </label>
            ) : (
              <label className="field">
                <span>源码快照</span>
                <select value={sourceId} onChange={(event) => setSourceId(event.target.value)}>
                  {sources.map((source) => (
                    <option key={source.id} value={source.id}>
                      {source.name} · {source.file_count} 文件
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="field">
              <span>测试指令</span>
              <textarea
                rows={4}
                value={prompt}
                onChange={(event) => setPrompt(event.target.value)}
                placeholder="描述每轮任务的测试重点…"
              />
            </label>
            <label className="check-field">
              <input
                type="checkbox"
                checked={runNow}
                onChange={(event) => setRunNow(event.target.checked)}
              />
              <span>创建后立即执行首轮</span>
            </label>
            <div className="modal-actions">
              <button className="btn btn-ghost" type="button" onClick={() => setOpen(false)}>
                取消
              </button>
              <button
                className="btn btn-gold"
                type="submit"
                disabled={
                  busy ||
                  !name.trim() ||
                  prompt.trim().length < 8 ||
                  (mode === "web" ? !target.trim() : !sourceId)
                }
              >
                {busy ? "正在创建…" : "保存自动化计划"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}
