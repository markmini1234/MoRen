import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CircleAlert, Menu, RefreshCw, ShieldCheck, X } from "lucide-react";
import { ApiError, endpoints } from "./api";
import { useI18n } from "./i18n";
import { FindingDrawer } from "./components/FindingDrawer";
import { Logo } from "./components/Logo";
import { OrgModal } from "./components/OrgModal";
import { Sidebar } from "./components/Sidebar";
import { AutomationPage } from "./pages/AutomationPage";
import { FindingsPage } from "./pages/FindingsPage";
import { EnvironmentPage } from "./pages/EnvironmentPage";
import { KnowledgePage } from "./pages/KnowledgePage";
import { ApprovalsPage, HelpPage } from "./pages/MorePages";
import { OrganizationsPage } from "./pages/OrganizationsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SourcesPage } from "./pages/SourcesPage";
import { TasksPage } from "./pages/TasksPage";
import { ToolsPage } from "./pages/ToolsPage";
import { Workbench } from "./pages/Workbench";
import type {
  ApprovalScope,
  AuthProfile,
  BootstrapData,
  Finding,
  FindingStatus,
  ModelSettings,
  Organization,
  TaskDetail,
  ViewId,
} from "./types";

const views: ViewId[] = [
  "chat",
  "tasks",
  "sources",
  "findings",
  "approvals",
  "intel",
  "organizations",
  "tools",
  "environment",
  "automation",
  "help",
  "settings",
];

function initialView(): ViewId {
  const hash = window.location.hash.replace(/^#\/?/, "");
  if (hash === "board") return "findings";
  return views.includes(hash as ViewId) ? (hash as ViewId) : "chat";
}

function persistSelectedOrganization(bootstrap: BootstrapData): string {
  const preferred = window.localStorage.getItem("aipentest.selectedOrg") ?? "";
  const valid = bootstrap.organizations.some((organization) => organization.id === preferred);
  const next = valid ? preferred : (bootstrap.organizations[0]?.id ?? "");
  if (next) window.localStorage.setItem("aipentest.selectedOrg", next);
  return next;
}

export default function App() {
  const { t } = useI18n();
  const [boot, setBoot] = useState<BootstrapData | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [fatalError, setFatalError] = useState("");
  const [view, setView] = useState<ViewId>(initialView);
  const [selectedOrgId, setSelectedOrgId] = useState(
    () => window.localStorage.getItem("aipentest.selectedOrg") ?? "",
  );
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [activeTask, setActiveTask] = useState<TaskDetail | null>(null);
  const [conversation, setConversation] = useState<TaskDetail[]>([]);
  const [streamConnected, setStreamConnected] = useState(false);
  const [orgModal, setOrgModal] = useState<{ open: boolean; organization: Organization | null }>({
    open: false,
    organization: null,
  });
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [repoUpdates, setRepoUpdates] = useState(0);
  const [toast, setToast] = useState<{ message: string; error?: boolean } | null>(null);
  const selectedOrgIdRef = useRef(selectedOrgId);
  const refreshVersionRef = useRef(0);

  const applyOrganization = useCallback((organizationId: string) => {
    selectedOrgIdRef.current = organizationId;
    setSelectedOrgId(organizationId);
    if (organizationId) {
      window.localStorage.setItem("aipentest.selectedOrg", organizationId);
    } else {
      window.localStorage.removeItem("aipentest.selectedOrg");
    }
  }, []);

  const refreshData = useCallback(
    async (organizationId?: string) => {
      const requestedOrganizationId =
        organizationId ?? selectedOrgIdRef.current;
      const version = ++refreshVersionRef.current;
      if (requestedOrganizationId) {
        const [bootstrap, scopedFindings] = await Promise.all([
          endpoints.bootstrap(requestedOrganizationId),
          endpoints.findings(requestedOrganizationId),
        ]);
        if (version !== refreshVersionRef.current) return;
        applyOrganization(requestedOrganizationId);
        setBoot(bootstrap);
        setFindings(scopedFindings);
        return;
      }

      const [bootstrap, allFindings] = await Promise.all([
        endpoints.bootstrap(),
        endpoints.findings(),
      ]);
      if (version !== refreshVersionRef.current) return;
      const nextOrganizationId = persistSelectedOrganization(bootstrap);
      applyOrganization(nextOrganizationId);
      if (
        nextOrganizationId &&
        nextOrganizationId !== bootstrap.organization_id
      ) {
        const [scopedBootstrap, scopedFindings] = await Promise.all([
          endpoints.bootstrap(nextOrganizationId),
          endpoints.findings(nextOrganizationId),
        ]);
        if (version !== refreshVersionRef.current) return;
        setBoot(scopedBootstrap);
        setFindings(scopedFindings);
        return;
      }
      setBoot(bootstrap);
      setFindings(allFindings);
    },
    [applyOrganization],
  );

  const refreshDataSafely = useCallback(async (organizationId?: string) => {
    try {
      await refreshData(organizationId);
    } catch (caught) {
      setToast({
        message: caught instanceof Error ? `状态刷新失败：${caught.message}` : "状态刷新失败",
        error: true,
      });
    }
  }, [refreshData]);

  useEffect(() => {
    let disposed = false;
    void fetch("/api/session", { credentials: "same-origin" })
      .then(async (response) => {
        if (!response.ok) throw new Error("无法建立本地会话");
        await refreshData("");
      })
      .catch((caught) => {
        if (!disposed) {
          setFatalError(caught instanceof Error ? caught.message : "无法连接本地 API");
        }
      });
    return () => {
      disposed = true;
    };
  }, [refreshData]);

  useEffect(() => {
    function onHashChange() {
      const hash = window.location.hash.replace(/^#\/?/, "");
      if (hash === "board") {
        setView("findings");
        return;
      }
      if (views.includes(hash as ViewId)) setView(hash as ViewId);
    }
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    let active = true;
    void endpoints
      .repoUpdateStatus()
      .then((status) => {
        if (active) {
          setRepoUpdates(
            status.update_available ? Math.max(0, status.commits_behind) : 0,
          );
        }
      })
      .catch(() => undefined);
    function applyUpdateStatus(event: Event) {
      const detail = (event as CustomEvent<{ commits_behind?: number; update_available?: boolean }>).detail;
      setRepoUpdates(detail?.update_available ? Math.max(0, detail.commits_behind ?? 0) : 0);
    }
    window.addEventListener("aipentest:repo-update", applyUpdateStatus);
    return () => {
      active = false;
      window.removeEventListener("aipentest:repo-update", applyUpdateStatus);
    };
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 3200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (!activeTaskId) {
      setActiveTask(null);
      setConversation([]);
      setStreamConnected(false);
      return;
    }
    let disposed = false;
    let syncVersion = 0;
    let syncTimer: number | null = null;
    let pendingRelatedRefresh = false;
    setStreamConnected(false);

    async function syncTask(refreshRelated: boolean) {
      const version = ++syncVersion;
      try {
        const thread = await endpoints.taskConversation(activeTaskId!);
        const detail = thread.find((item) => item.id === activeTaskId);
        if (!detail) throw new ApiError("会话中未找到当前任务", 404);
        if (disposed || version !== syncVersion) return;
        setConversation(thread);
        setActiveTask(detail);
        if (refreshRelated) await refreshDataSafely();
      } catch (caught) {
        if (disposed) return;
        setStreamConnected(false);
        setToast({
          message: caught instanceof Error ? `任务状态同步失败：${caught.message}` : "任务状态同步失败",
          error: true,
        });
      }
    }

    function scheduleSync(refreshRelated: boolean) {
      pendingRelatedRefresh = pendingRelatedRefresh || refreshRelated;
      if (syncTimer !== null) return;
      syncTimer = window.setTimeout(() => {
        syncTimer = null;
        const shouldRefreshRelated = pendingRelatedRefresh;
        pendingRelatedRefresh = false;
        void syncTask(shouldRefreshRelated);
      }, 120);
    }

    void syncTask(false);

    const source = new EventSource(`/api/tasks/${activeTaskId}/events/stream`);
    source.onopen = () => {
      if (!disposed) setStreamConnected(true);
    };
    source.onerror = () => {
      if (!disposed) setStreamConnected(false);
    };
    source.addEventListener("task-update", (rawEvent) => {
      let message: { event: TaskDetail["events"][number] };
      try {
        message = JSON.parse((rawEvent as MessageEvent).data) as {
          event: TaskDetail["events"][number];
        };
      } catch {
        setToast({ message: "实时事件格式异常，已保留当前任务现场", error: true });
        return;
      }
      const event = message.event;
      setActiveTask((current) => {
        if (!current || current.id !== activeTaskId) return current;
        if (current.events.some((existing) => existing.id === event.id)) return current;
        return { ...current, events: [...current.events, event] };
      });
      scheduleSync(["finding", "status", "error"].includes(event.type));
    });
    source.addEventListener("done", () => {
      source.close();
      if (!disposed) {
        if (syncTimer !== null) {
          window.clearTimeout(syncTimer);
          syncTimer = null;
        }
        setStreamConnected(false);
        void syncTask(false);
        void refreshDataSafely();
      }
    });

    return () => {
      disposed = true;
      if (syncTimer !== null) window.clearTimeout(syncTimer);
      source.close();
    };
  }, [activeTaskId, activeTask?.status, refreshDataSafely]);

  const selectedOrganization = useMemo(
    () => boot?.organizations.find((organization) => organization.id === selectedOrgId),
    [boot?.organizations, selectedOrgId],
  );
  const organizationOverview = useMemo(
    () => boot?.organization_overviews?.[selectedOrgId] ?? boot?.overview,
    [boot?.organization_overviews, boot?.overview, selectedOrgId],
  );
  const organizationTasks = useMemo(
    () => boot?.tasks.filter((task) => task.organization_id === selectedOrgId) ?? [],
    [boot?.tasks, selectedOrgId],
  );
  const organizationActiveTask = useMemo(
    () =>
      activeTask && activeTask.organization_id === selectedOrgId
        ? activeTask
        : null,
    [activeTask, selectedOrgId],
  );
  const organizationFindings = useMemo(
    () =>
      findings.filter((finding) => finding.organization_id === selectedOrgId),
    [findings, selectedOrgId],
  );

  function navigate(nextView: ViewId) {
    setView(nextView);
    window.history.replaceState(null, "", `#/${nextView}`);
    window.dispatchEvent(new Event("hashchange"));
  }

  function selectOrganization(id: string) {
    setActiveTaskId(null);
    setActiveTask(null);
    setConversation([]);
    setSelectedFinding(null);
    applyOrganization(id);
    void refreshDataSafely(id);
  }

  function taskBudget() {
    return {
      max_http_requests: boot?.settings.max_http_requests ?? 0,
      max_runtime_seconds: boot?.settings.max_runtime_seconds ?? 0,
      max_model_calls: boot?.settings.max_model_calls ?? 0,
    };
  }

  async function saveOrganization(payload: {
    name: string;
    authorization_ref: string;
    scopes: string[];
  }) {
    const saved = orgModal.organization
      ? await endpoints.updateOrganization(orgModal.organization.id, payload)
      : await endpoints.createOrganization(payload);
    selectOrganization(saved.id);
    setOrgModal({ open: false, organization: null });
    setToast({ message: orgModal.organization ? "授权范围已更新" : "授权单位与工作目录已创建" });
  }

  async function createTask(
    prompt: string,
    mode: "web" | "autonomous" = "web",
    mcpEnabled = false,
    apiReconEnabled = true,
    domainReconEnabled = true,
    pathReconEnabled = true,
    authProfileIds: string[] = [],
    engine: "native" | "agent_loop" | "codex" = "native",
  ) {
    if (!selectedOrgId) throw new ApiError("请先选择授权单位", 400);
    const task = await endpoints.createTask({
      organization_id: selectedOrgId,
      prompt,
      engine,
      mode,
      mcp_enabled: mcpEnabled,
      api_recon_enabled: apiReconEnabled,
      domain_recon_enabled: domainReconEnabled,
      path_recon_enabled: pathReconEnabled,
      auth_profile_ids: authProfileIds,
      budget: taskBudget(),
    });
    setActiveTaskId(task.id);
    setActiveTask(task);
    setConversation([task]);
    navigate("chat");
    void refreshDataSafely();
  }

  async function registerSource(payload: {
    organization_id: string;
    name: string;
    path: string;
  }) {
    const source = await endpoints.registerSource(payload);
    await refreshDataSafely();
    setToast({ message: `源码快照“${source.name}”已登记` });
    return source;
  }

  async function createSourceTask(
    sourceId: string,
    prompt: string,
    mcpEnabled = false,
  ) {
    if (!selectedOrgId) throw new ApiError("请先选择授权单位", 400);
    const task = await endpoints.createTask({
      organization_id: selectedOrgId,
      prompt,
      engine: "native",
      mode: "source",
      source_id: sourceId,
      mcp_enabled: mcpEnabled,
      api_recon_enabled: false,
      domain_recon_enabled: false,
      path_recon_enabled: false,
      budget: taskBudget(),
    });
    setActiveTaskId(task.id);
    setActiveTask(task);
    setConversation([task]);
    navigate("chat");
    void refreshDataSafely();
  }

  async function retestTask(taskId: string) {
    const task = await endpoints.retestTask(taskId);
    setActiveTaskId(task.id);
    setActiveTask(task);
    setConversation([task]);
    navigate("chat");
    void refreshDataSafely();
  }

  async function cancelTask(taskId: string) {
    const task = await endpoints.cancelTask(taskId);
    setActiveTask(task);
    setConversation(await endpoints.taskConversation(taskId));
    void refreshDataSafely();
  }

  async function releaseHoneypot(taskId: string) {
    await endpoints.releaseHoneypotQuarantine(taskId);
    setActiveTask(await endpoints.task(taskId));
    setConversation(await endpoints.taskConversation(taskId));
    void refreshDataSafely();
  }

  async function steerTask(
    taskId: string,
    message: string,
    mode: "immediate" | "queue" = "immediate",
  ) {
    await endpoints.steerTask(taskId, message, mode);
    const [detail, thread] = await Promise.all([
      endpoints.task(taskId),
      endpoints.taskConversation(taskId),
    ]);
    setActiveTask(detail);
    setConversation(thread);
    void refreshDataSafely();
  }

  async function sendTaskMessage(taskId: string, message: string) {
    await endpoints.sendTaskMessage(taskId, message);
    const [detail, thread] = await Promise.all([
      endpoints.task(taskId),
      endpoints.taskConversation(taskId),
    ]);
    setActiveTask(detail);
    setConversation(thread);
    void refreshDataSafely();
  }

  async function continueTask(taskId: string, message: string) {
    const task = await endpoints.continueTask(taskId, message);
    setActiveTaskId(task.id);
    setActiveTask(task);
    setConversation(await endpoints.taskConversation(task.id));
    navigate("chat");
    void refreshDataSafely();
  }

  async function steerWorker(taskId: string, workerId: string, message: string) {
    await endpoints.steerWorker(taskId, workerId, message);
    setActiveTask(await endpoints.task(taskId));
    setConversation(await endpoints.taskConversation(taskId));
    void refreshDataSafely();
  }

  async function stopWorker(taskId: string, workerId: string) {
    await endpoints.stopWorker(taskId, workerId);
    setActiveTask(await endpoints.task(taskId));
    setConversation(await endpoints.taskConversation(taskId));
    void refreshDataSafely();
  }

  async function decideTaskApproval(
    approvalId: string,
    approved: boolean,
    scope: ApprovalScope,
  ) {
    await endpoints.decideApproval(approvalId, { approved, scope });
    if (!activeTaskId) {
      await refreshDataSafely();
      return;
    }
    const [detail, thread] = await Promise.all([
      endpoints.task(activeTaskId),
      endpoints.taskConversation(activeTaskId),
    ]);
    setActiveTask(detail);
    setConversation(thread);
    void refreshDataSafely();
  }

  async function answerOperatorQuestion(
    questionId: string,
    answer: string,
  ) {
    await endpoints.answerOperatorQuestion(questionId, answer);
    if (!activeTaskId) {
      await refreshDataSafely();
      return;
    }
    const [detail, thread] = await Promise.all([
      endpoints.task(activeTaskId),
      endpoints.taskConversation(activeTaskId),
    ]);
    setActiveTask(detail);
    setConversation(thread);
    void refreshDataSafely();
  }

  async function revokeTaskApprovalGrant(grantId: string) {
    await endpoints.revokeApprovalGrant(grantId);
    if (!activeTaskId) {
      await refreshDataSafely();
      return;
    }
    setConversation(await endpoints.taskConversation(activeTaskId));
    void refreshDataSafely();
  }

  async function registerAuthProfile(payload: {
    organization_id: string;
    name: string;
    role: string;
    headers: Record<string, string>;
    login_path?: string;
    login_method?: "POST" | "PUT" | "PATCH";
    login_body?: Record<string, unknown>;
    login_content_type?: "application/json" | "application/x-www-form-urlencoded";
  }): Promise<AuthProfile> {
    const profile = await endpoints.createAuthProfile(payload);
    await refreshDataSafely();
    setToast({ message: `认证身份“${profile.name}”已保存` });
    return profile;
  }

  async function deleteOrganization(id: string) {
    await endpoints.deleteOrganization(id);
    const selectedDeleted = selectedOrgIdRef.current === id;
    const remaining = (boot?.organizations ?? []).filter((org) => org.id !== id);
    const nextOrganizationId = selectedDeleted
      ? (remaining[0]?.id ?? "")
      : undefined;
    if (selectedDeleted) {
      setActiveTaskId(null);
      setActiveTask(null);
      setConversation([]);
      setSelectedFinding(null);
      applyOrganization(nextOrganizationId ?? "");
    }
    await refreshDataSafely(nextOrganizationId);
    setToast({ message: "授权单位已移除" });
  }

  async function deleteAuthProfile(id: string) {
    await endpoints.deleteAuthProfile(id);
    await refreshDataSafely();
    setToast({ message: "认证身份已删除" });
  }

  async function createAccessCheck(payload: {
    organization_id: string;
    target: string;
    path: string;
    high_profile_id: string;
    low_profile_id: string;
    expect_low_denied: boolean;
  }) {
    const task = await endpoints.createAccessCheck({ ...payload, budget: taskBudget() });
    setActiveTaskId(task.id);
    setActiveTask(task);
    navigate("chat");
    void refreshDataSafely();
  }

  async function validateScope() {
    const health = await fetch("/api/health").then(async (response) => {
      if (!response.ok) throw new ApiError("本地服务健康检查失败", response.status);
      return (await response.json()) as { ok: boolean };
    });
    if (!health.ok) throw new ApiError("本地服务未就绪", 503);
    await refreshData();
    setToast({ message: "授权范围与本地工作区校验通过" });
  }

  async function updateFindingStatus(id: string, status: FindingStatus) {
    const updated = await endpoints.updateFinding(id, status);
    setFindings((current) => current.map((finding) => (finding.id === id ? updated : finding)));
    setActiveTask((current) =>
      current
        ? {
            ...current,
            findings: current.findings.map((finding) => (finding.id === id ? updated : finding)),
          }
        : current,
    );
    setSelectedFinding(updated);
    void refreshDataSafely();
  }

  async function saveSettings(payload: {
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
  }): Promise<ModelSettings> {
    const saved = await endpoints.saveSettings(payload);
    setBoot((current) => (current ? { ...current, settings: saved } : current));
    void refreshDataSafely();
    return saved;
  }

  if (fatalError) {
    return (
      <div className="boot-screen">
        <Logo size={48} />
        <h1>无法连接 Agent 服务</h1>
        <p>{fatalError}</p>
        <button className="btn btn-gold" onClick={() => window.location.reload()}>
          <RefreshCw size={15} />
          重新加载
        </button>
      </div>
    );
  }

  if (!boot) {
    return (
      <div className="boot-screen">
        <Logo size={48} />
        <div className="boot-loader" />
        <p>{t("正在校验授权工作区并加载执行记录…", "Verifying authorized workspace and loading records…")}</p>
      </div>
    );
  }

  let content: React.ReactNode;
  if (view === "chat") {
    content = (
      <Workbench
        organization={selectedOrganization}
        settings={boot.settings}
        authProfiles={boot.auth_profiles.filter(
          (profile) => profile.organization_id === selectedOrgId,
        )}
        tasks={organizationTasks}
        activeTask={organizationActiveTask}
        conversation={conversation}
        streamConnected={streamConnected}
        onOpenOrgModal={() =>
          setOrgModal({ open: true, organization: selectedOrganization ?? null })
        }
        onValidateScope={validateScope}
        onCreateTask={createTask}
        onSelectTask={(taskId) => {
          if (
            !taskId ||
            organizationTasks.some((task) => task.id === taskId)
          ) {
            setActiveTaskId(taskId || null);
          }
        }}
        onNewTask={() => {
          setActiveTaskId(null);
          setActiveTask(null);
          setConversation([]);
        }}
        onRetest={retestTask}
        onCancel={cancelTask}
        onSteerTask={steerTask}
        onSendTaskMessage={sendTaskMessage}
        onContinueTask={continueTask}
        onSteerWorker={steerWorker}
        onStopWorker={stopWorker}
        onDecideApproval={decideTaskApproval}
        onAnswerQuestion={answerOperatorQuestion}
        onRevokeApprovalGrant={revokeTaskApprovalGrant}
        onReleaseHoneypot={releaseHoneypot}
        onOpenApprovals={() => navigate("approvals")}
        onOpenFinding={setSelectedFinding}
        onOpenSettings={() => navigate("settings")}
      />
    );
  } else if (view === "tasks") {
    content = (
      <TasksPage
        organizationId={selectedOrgId}
        tasks={organizationTasks}
        overview={organizationOverview ?? boot.overview}
        onOpenTask={(id) => {
          setActiveTaskId(id);
          navigate("chat");
        }}
        onNewTask={() => {
          setActiveTaskId(null);
          setActiveTask(null);
          setConversation([]);
          navigate("chat");
        }}
      />
    );
  } else if (view === "sources") {
    content = (
      <SourcesPage
        organization={selectedOrganization}
        sources={boot.sources.filter((source) => source.organization_id === selectedOrgId)}
        tools={boot.tools}
        onRegisterSource={registerSource}
        onCreateSourceTask={createSourceTask}
      />
    );
  } else if (view === "findings") {
    content = (
      <FindingsPage
        organizationId={selectedOrgId}
        findings={organizationFindings}
        overview={organizationOverview ?? boot.overview}
        activeTask={organizationActiveTask}
        tasks={organizationTasks}
        onSelectTaskForBoard={(taskId) => {
          if (
            !taskId ||
            organizationTasks.some((task) => task.id === taskId)
          ) {
            setActiveTaskId(taskId || null);
          }
        }}
        onOpenTask={() => navigate("chat")}
        onOpenFinding={setSelectedFinding}
        onSelectTask={(taskId) => {
          setActiveTaskId(taskId);
          navigate("chat");
        }}
      />
    );
  } else if (view === "approvals") {
    content = <ApprovalsPage organizationId={selectedOrgId} />;
  } else if (view === "intel") {
    content = <KnowledgePage />;
  } else if (view === "environment") {
    content = <EnvironmentPage />;
  } else if (view === "organizations") {
    content = (
      <OrganizationsPage
        organizations={boot.organizations}
        selectedOrgId={selectedOrgId}
        onSelect={selectOrganization}
        onCreate={() => setOrgModal({ open: true, organization: null })}
        onEdit={(organization) => setOrgModal({ open: true, organization })}
        onDelete={deleteOrganization}
        authProfiles={boot.auth_profiles.filter(
          (profile) => profile.organization_id === selectedOrgId,
        )}
        onRegisterAuthProfile={registerAuthProfile}
        onDeleteAuthProfile={deleteAuthProfile}
        onCreateAccessCheck={createAccessCheck}
      />
    );
  } else if (view === "tools") {
    content = <ToolsPage tools={boot.tools} />;
  } else if (view === "automation") {
    content = (
      <AutomationPage
        organization={selectedOrganization}
        sources={boot.sources.filter((source) => source.organization_id === selectedOrgId)}
        tasks={organizationTasks}
        settings={boot.settings}
      />
    );
  } else if (view === "help") {
    content = <HelpPage />;
  } else {
    content = (
      <SettingsPage
        settings={boot.settings}
        onSave={saveSettings}
        onRefresh={async () => {
          await refreshData();
        }}
      />
    );
  }

  return (
    <div className="app-shell">
      <Sidebar
        view={view}
        organizations={boot.organizations}
        selectedOrgId={selectedOrgId}
        overview={organizationOverview ?? boot.overview}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        onNavigate={navigate}
        onSelectOrg={selectOrganization}
        onCreateOrg={() => setOrgModal({ open: true, organization: null })}
        repoUpdates={repoUpdates}
        onEditOrg={() =>
          setOrgModal({ open: true, organization: selectedOrganization ?? null })
        }
      />
      <main className="main-stage">
        <header className="mobile-bar">
          <button className="icon-btn" onClick={() => setMobileOpen(true)} aria-label={t("打开导航", "Open navigation")}>
            <Menu size={19} />
          </button>
          <div className="mobile-brand">
            <Logo size={26} />
            <strong>{t("墨刃 · AI 攻防协同平台", "MoRen · AI Pentest Platform")}</strong>
          </div>
          <span className={selectedOrganization ? "mobile-ok" : "mobile-warn"}>
            {selectedOrganization ? <ShieldCheck size={15} /> : <CircleAlert size={15} />}
          </span>
        </header>
        {content}
      </main>

      {orgModal.open && (
        <OrgModal
          key={orgModal.organization?.id ?? "new"}
          organization={orgModal.organization}
          onClose={() => setOrgModal({ open: false, organization: null })}
          onSave={saveOrganization}
        />
      )}
      {selectedFinding && (
        <FindingDrawer
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onUpdateStatus={updateFindingStatus}
        />
      )}
      {toast && (
        <div className={`toast ${toast.error ? "error" : ""}`}>
          {toast.error ? <X size={15} /> : <ShieldCheck size={15} />}
          {toast.message}
        </div>
      )}
    </div>
  );
}
