import { expect, test } from "@playwright/test";

test.describe.serial("AIPentest product flows", () => {
  test("demo task completes with findings and exports", async ({ page }) => {
    test.setTimeout(120_000);
    await page.goto("/");
    await expect(page.locator(".hero-title")).toBeVisible();
    await expect(page.locator(".conversation-session-rail")).toBeVisible();
    await expect(page.locator(".conversation-session-rail")).toContainText("会话");
    await expect(page.getByLabel("允许 Agent 调用 MCP 只读工具")).toBeDisabled();
    await expect(page.getByLabel("启用 API Recon 静态脚本采集")).toBeChecked();
    // 演示任务固定走 legacy 编排：确定性场景基线，不依赖模型响应速度。
    await page.evaluate(async () => {
      const bootstrap = await (await fetch("/api/bootstrap")).json();
      const organization = bootstrap.organizations[0];
      const response = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          organization_id: organization.id,
          prompt: `审计 ${organization.scopes[0]} 的敏感文件暴露、调试接口与 Web 配置风险，优先寻找可复核的直接证据。`,
          engine: "native",
          mode: "web",
          mcp_enabled: false,
          api_recon_enabled: true,
          domain_recon_enabled: true,
          path_recon_enabled: true,
          codex_orchestration: "legacy",
        }),
      });
      if (!response.ok) throw new Error(await response.text());
    });
    await page.reload();
    await expect(page.locator(".conversation-session-item")).toHaveCount(1);
    await page.locator(".conversation-session-item").first().click();
    await expect(page.locator(".conversation-run")).toBeVisible();
    await expect(page.locator(".conversation-turn .task-state.completed")).toBeVisible({
      timeout: 60_000,
    });
    await expect(page.locator(".conversation-turn .finding-preview")).toHaveCount(7);
    await expect(page.locator(".conversation-execution-side")).toContainText("执行进度");
    await expect(page.locator(".conversation-execution-side")).toContainText("最近事件");
    await expect(page.locator('.conversation-head .export-group a[href*="format=md"]')).toBeVisible();
    await expect(page.locator('.conversation-head .export-group a[href*="format=json"]')).toBeVisible();
    await expect(page.locator('.conversation-head .export-group a[href*="format=sarif"]')).toBeVisible();
    await expect(page.getByRole("tab", { name: "会话" })).toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "总览" }).click();
    await expect(page.locator(".task-detail-pane")).toContainText("任务内 Agent / Worker");
    await page.getByRole("tab", { name: "发现" }).click();
    await expect(page.locator(".task-detail-finding").first()).toBeVisible();
    await page.getByRole("tab", { name: "复测" }).click();
    await expect(page.locator(".task-detail-pane")).toContainText("复测记录");
    await page.getByRole("tab", { name: "覆盖" }).click();
    await expect(page.locator(".task-detail-pane")).toContainText("问题域覆盖");
    await page.getByRole("tab", { name: "报告" }).click();
    await expect(page.locator(".task-detail-pane")).toContainText("任务报告");
    await page.getByRole("tab", { name: "会话" }).click();
    await page.locator(".finding-preview").first().click();
    await expect(page.locator(".traffic-binding-list article")).not.toHaveCount(0);
    await page.getByRole("button", { name: "关闭" }).click();
    await page.getByRole("tab", { name: "原始执行轨" }).click();
    await expect(page.locator(".task-run")).toBeVisible();
    await expect(page.locator(".runtime-loop-panel")).toContainText("事件驱动运行时");
    await expect(page.locator(".runtime-loop-panel")).toContainText("工具门禁决策");
    await page.getByRole("button", { name: "返回对话" }).click();
    await expect(page.locator(".conversation-run")).toBeVisible();
    await page.goto("/#/findings");
    await page.getByRole("tab", { name: "协作画板" }).click();
    await expect(page.locator(".dual-graph-panel")).toContainText("资产图 × 探索图");
    await expect(page.locator(".coverage-matrix-panel")).toContainText("问题域覆盖矩阵");
    await expect(page.locator(".agent-node")).toHaveCount(6);
    await expect(page.locator(".agent-node").filter({ hasText: "漏洞分析" })).toBeVisible();
    await expect(page.locator(".asset-graph-list article").first()).toBeVisible();
    await expect(page.locator(".fingerprint-match-panel")).toBeVisible();
    await expect(page.locator(".fingerprint-grid")).toContainText("LabOrigin");
    await expect(page.locator(".learning-panel")).toBeVisible();
    await expect(page.locator(".learning-suggestion-list")).toContainText("Draft");
  });

  test("source snapshot registers and runs native analysis", async ({ page }) => {
    await page.goto("/#/sources");
    await page.getByRole("button", { name: /登记.*快照/ }).first().click();
    await page.getByPlaceholder(/例如：支付服务/).fill("E2E 原生源码样例");
    await page
      .getByPlaceholder(/\/Users\/you\/code/)
      .fill("/tmp/aipentest-e2e-source");
    await page.getByRole("button", { name: "登记并锁定快照" }).click();
    await expect(page.locator(".source-card")).toHaveCount(1);
    await page.getByRole("button", { name: "开始审计" }).click();
    await page.getByRole("button", { name: "启动源码审计" }).click();
    await expect(page.locator(".conversation-turn .task-state.completed")).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.locator(".finding-preview").first()).toBeVisible();
    await page.goto("/#/tasks");
    await expect(page.locator(".mode-tag").filter({ hasText: "源码" })).toBeVisible();
  });

  test("MCP market and model separation are visible", async ({ page }) => {
    await page.goto("/#/tools");
    await expect(page.locator(".page-tabs")).toContainText("运行能力");
    await expect(page.locator(".page-tabs")).toContainText("MCP 市场");
    await expect(page.locator(".page-tabs")).toContainText("技能管理");
    await expect(page.locator(".page-tabs")).toContainText("提示词管理");
    await expect(page.getByText("OpenAI Compatible Model")).toHaveCount(0);
    await page.getByRole("tab", { name: /技能管理/ }).click();
    await expect(page.locator(".capability-card").first()).toBeVisible();
    await page.getByLabel("搜索技能管理").fill("源码审计完整性闭环");
    await expect(page.locator(".capability-card")).toContainText("BaaRai/ARTEX");
    await page.getByLabel("搜索技能管理").fill("");
    await page.locator(".capability-card").first().getByRole("button", { name: "查看内容" }).click();
    await expect(page.locator(".capability-detail")).toContainText("执行步骤");
    await page.getByRole("button", { name: "关闭" }).click();
    await page.getByRole("tab", { name: /提示词管理/ }).click();
    await expect(page.locator(".capability-card").first()).toContainText("提示词");
    await page.getByRole("tab", { name: /MCP 市场/ }).click();
    await expect(page.locator(".mcp-catalog-card")).toHaveCount(5);
    await page.getByRole("button", { name: "登记自定义端点" }).click();
    await expect(page.locator(".mcp-type-switch")).toHaveCount(0);
    await expect(page.locator(".mcp-lightweight-mode")).toContainText(
      "Streamable HTTP",
    );
    await expect(page.getByText("Bearer 令牌环境变量")).toBeVisible();
  });

  test("task and finding ledgers use server-side filters and totals", async ({ page }) => {
    await page.goto("/#/tasks");
    const taskResponse = page.waitForResponse(
      (response) =>
        response.url().includes("/api/tasks?") && response.request().method() === "GET",
    );
    await page.getByRole("button", { name: "筛选" }).click();
    const taskResult = await taskResponse;
    expect(taskResult.url()).toContain("organization_id=");
    expect(taskResult.headers()["x-total-count"]).toBe("2");
    await expect(page.locator(".pagination-bar")).toContainText("已加载 2 / 2 条");

    await page.goto("/#/findings");
    const findingResponse = page.waitForResponse(
      (response) =>
        response.url().includes("/api/findings?") && response.request().method() === "GET",
    );
    await page.getByRole("button", { name: "筛选" }).click();
    const findingResult = await findingResponse;
    expect(findingResult.url()).toContain("organization_id=");
    expect(Number(findingResult.headers()["x-total-count"])).toBeGreaterThan(0);
    await expect(page.locator(".pagination-bar")).toContainText("已加载");
  });

  test("conversation sessions follow the selected organization", async ({ page }) => {
    await page.goto("/");
    const initialOrganizationId = await page.getByLabel("选择授权单位").inputValue();
    await expect(page.locator(".conversation-session-item")).toHaveCount(2);

    const isolatedOrganization = await page.evaluate(async () => {
      const response = await fetch("/api/organizations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "会话隔离测试单位",
          authorization_ref: "E2E-ISOLATED-ORG",
          scopes: ["https://scope.example.org"],
        }),
      });
      if (!response.ok) throw new Error(await response.text());
      return (await response.json()) as { id: string };
    });

    await page.reload();
    await expect(page.locator(".conversation-session-item")).toHaveCount(2);
    await page.locator(".conversation-session-item").first().click();
    await expect(page.locator(".conversation-run")).toBeVisible();

    await page.getByLabel("选择授权单位").selectOption(isolatedOrganization.id);
    await expect(page.locator(".hero-title")).toBeVisible();
    await expect(page.locator(".conversation-run")).toHaveCount(0);
    await expect(page.locator(".conversation-session-item")).toHaveCount(0);
    await expect(page.locator(".conversation-session-empty")).toContainText("还没有会话");

    await page.getByLabel("选择授权单位").selectOption(initialOrganizationId);
    await expect(page.locator(".conversation-session-item")).toHaveCount(2);
  });

  test("board task selector is isolated by organization", async ({ page }) => {
    await page.goto("/");
    const units = await page.evaluate(async () => {
      async function createUnit(name: string, authorizationRef: string) {
        const response = await fetch("/api/organizations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            authorization_ref: authorizationRef,
            scopes: ["https://board-isolation.example.org"],
          }),
        });
        if (!response.ok) throw new Error(await response.text());
        return (await response.json()) as { id: string };
      }

      const populated = await createUnit("画板任务单位", "E2E-BOARD-POPULATED");
      const empty = await createUnit("画板空单位", "E2E-BOARD-EMPTY");
      const taskResponse = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          organization_id: populated.id,
          prompt:
            "验证 https://board-isolation.example.org/app 的画板任务选择器只显示当前授权单位任务",
          engine: "native",
          mode: "web",
          mcp_enabled: false,
          api_recon_enabled: false,
          domain_recon_enabled: false,
          path_recon_enabled: false,
        }),
      });
      if (!taskResponse.ok) throw new Error(await taskResponse.text());
      const task = (await taskResponse.json()) as { id: string };
      return { populatedId: populated.id, emptyId: empty.id, taskId: task.id };
    });

    await page.reload();
    await page.getByLabel("选择授权单位").selectOption(units.emptyId);
    await expect(page.locator(".conversation-session-empty")).toContainText("还没有会话");
    await page.goto("/#/findings");
    await page.getByRole("tab", { name: "协作画板" }).click();
    await expect(page.locator(".board-selector")).toHaveCount(0);

    await page.getByLabel("选择授权单位").selectOption(units.populatedId);
    await expect(page.locator(".board-selector")).toBeVisible();
    const boardTaskIds = await page
      .locator(".board-selector select option")
      .evaluateAll((options) =>
        options
          .map((option) => (option as HTMLOptionElement).value)
          .filter(Boolean),
      );
    expect(boardTaskIds).toEqual([units.taskId]);
  });

  test("knowledge hub loads structured items and review detail", async ({ page }) => {
    await page.goto("/#/intel");
    await expect(page.getByRole("heading", { name: "知识中枢" })).toBeVisible();
    await expect(page.locator(".knowledge-upload-zone")).toBeVisible();
    // 隔离数据目录只内置 CWE/Payload/Playbook/Rule/Validator，指纹库需另行安装。
    await page.getByRole("tab", { name: /Playbook/ }).click();
    await expect(page.locator(".knowledge-row").first()).toBeVisible();
    await page.locator(".knowledge-row").first().click();
    await expect(page.locator(".knowledge-detail")).toContainText("结构化内容");
    await page.getByRole("button", { name: "关闭" }).click();
    await page.getByRole("tab", { name: /情报源/ }).click();
    await expect(page.getByRole("heading", { name: "情报源" })).toBeVisible();
    await page.getByRole("button", { name: "运行固定评估" }).click();
    await expect(page.locator(".evaluation-run-list")).toContainText("通过");

    await page.route("**/api/knowledge/live-query", async (route) => {
      await route.fulfill({
        json: {
          query: "CVE-2021-44228",
          normalized_cve: "CVE-2021-44228",
          status: "ok",
          results: [
            {
              provider_id: "nvd",
              source: "NVD",
              external_id: "CVE-2021-44228",
              title: "Apache Log4j2 Remote Code Execution",
              summary: "Example live result",
              url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
              severity: "CRITICAL",
              cvss: 10,
              published: "2021-12-10T00:00:00Z",
              updated: "",
              tags: ["CWE-502"],
              data: {},
            },
          ],
          runs: [
            {
              id: "nvd",
              name: "NVD",
              mode: "live",
              status: "ok",
              duration_ms: 120,
              cached: false,
              count: 1,
              error: "",
              reason: "",
            },
          ],
          limitations: [],
          queried_at: "2026-12-19T00:00:00Z",
        },
      });
    });
    await page.getByRole("tab", { name: /实时查询/ }).click();
    await expect(page.locator(".live-registry-count")).toContainText("8 个可查询源");
    await page.getByLabel("实时查询关键词").fill("CVE-2021-44228");
    await page.getByRole("button", { name: "实时查询" }).click();
    await expect(page.locator(".live-run-status")).toContainText("NVD · 已命中 (1)");
    await expect(page.locator(".live-result-card")).toContainText(
      "Apache Log4j2 Remote Code Execution",
    );
  });

  test("approval page explains high-risk attack chain relation review", async ({ page }) => {
    await page.route("**/api/attack-edges?status=NEEDS_REVIEW", async (route) => {
      await route.fulfill({
        json: [
          {
            id: "edge-review-1",
            task_id: "task-review-1",
            relation: "credential_context_for",
            status: "NEEDS_REVIEW",
            source_label: "高危 · 硬编码凭据",
            target_label: "高危 · 命令注入",
            evidence: {
              relation_label: "凭据暴露可能放大后续漏洞",
              question: "硬编码凭据是否可能被命令注入入口读取或复用？",
              reason: "两条发现属于同一资产，但仍需验证凭据可达性。",
              verification_steps: ["确认凭据文件可达", "追踪命令执行路径是否读取该凭据"],
              confirmation_effect:
                "仅保留为候选关系并参与优先级排序，不会把任一发现改为已确认漏洞。",
              rejection_effect: "不再进入攻击链候选。",
              source_finding: {
                id: "finding-secret",
                title: "硬编码凭据",
                severity: "HIGH",
                status: "CONFIRMED",
                endpoint: "config.py",
                cwe: "CWE-798",
              },
              target_finding: {
                id: "finding-rce",
                title: "命令注入",
                severity: "HIGH",
                status: "NEEDS_REVIEW",
                endpoint: "runner.py",
                cwe: "CWE-78",
              },
            },
          },
        ],
      });
    });

    await page.goto("/#/approvals");
    await expect(page.getByRole("heading", { name: "攻击链关系复核" })).toBeVisible();
    await expect(page.locator(".chain-review-list")).toContainText("不是审批漏洞本身");
    await expect(page.locator(".chain-relation-flow")).toContainText("硬编码凭据");
    await expect(page.locator(".chain-relation-flow")).toContainText("命令注入");
    await expect(page.locator(".chain-review-block").first()).toContainText("要确认什么");
    await expect(page.locator(".chain-review-effects")).toContainText("不会把任一发现");
    await expect(page.getByRole("button", { name: "确认此关联" })).toBeVisible();
    await expect(page.getByRole("button", { name: "关系不成立" })).toBeVisible();
  });

  test("conversation approval actions submit the selected scope inline", async ({ page }) => {
    await page.goto("/");
    await page.evaluate(async () => {
      const bootstrap = await fetch("/api/bootstrap").then((response) => response.json());
      const organization = bootstrap.organizations[0];
      const settings = bootstrap.settings;
      const target = organization.scopes.find((scope: string) =>
        scope.startsWith("http"),
      );
      const response = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          organization_id: organization.id,
          prompt: `检查 ${target} 的敏感文件暴露与调试接口`,
          engine: "native",
          mode: "web",
          mcp_enabled: false,
          api_recon_enabled: false,
          budget: {
            max_http_requests: settings.max_http_requests,
            max_runtime_seconds: settings.max_runtime_seconds,
            max_model_calls: settings.max_model_calls,
          },
        }),
      });
      if (!response.ok) throw new Error(await response.text());
    });
    await page.reload();
    await expect(page.locator(".conversation-session-item").first()).toBeVisible();
    const approvalId = "approval-inline-e2e";
    const approvalDraft = {
      id: approvalId,
      action: "POST /api/orders · 请求体字段 quantity",
      reason: "可能修改或污染目标数据，需人工确认：状态变更请求（POST）",
      target: "https://scope.example.org/api/orders",
      level: 3,
      status: "PENDING",
      reviewer: "",
      tool_id: "http-probe",
      risk_class: "state_change:post",
      arguments_hash: "",
      decision_scope: "",
      created_at: new Date().toISOString(),
      decided_at: null,
    };

    await page.route(`**/api/approvals/${approvalId}/decision`, async (route) => {
      await route.fulfill({
        json: {
          id: approvalId,
          task_id: "task-inline-e2e",
          action: "POST /api/orders",
          reason: "可能修改目标数据，需人工确认",
          target: "https://scope.example.org/api/orders",
          level: 3,
          status: "APPROVED",
          reviewer: "本地操作员",
          decision_scope: "similar",
          created_at: new Date().toISOString(),
          decided_at: new Date().toISOString(),
        },
      });
    });
    await page.route("**/api/tasks/*", async (route) => {
      const response = await route.fetch();
      const detail = (await response.json()) as Record<string, unknown>;
      detail.status = "AWAITING_APPROVAL";
      detail.phase = "awaiting-tool-approval";
      detail.approval_grants = [];
      detail.approvals = [
        {
          ...approvalDraft,
          task_id: detail.id,
          project_id: detail.project_id,
          organization_id: detail.organization_id,
          conversation_root_id: detail.id,
        },
      ];
      await route.fulfill({ response, json: detail });
    });
    await page.route("**/api/tasks/*/conversation", async (route) => {
      const response = await route.fetch();
      const thread = (await response.json()) as Array<Record<string, unknown>>;
      const head = thread[thread.length - 1];
      if (!head) {
        await route.fulfill({ response, json: thread });
        return;
      }
      const events = Array.isArray(head.events)
        ? (head.events as Array<Record<string, unknown>>)
        : [];
      head.status = "AWAITING_APPROVAL";
      head.phase = "awaiting-tool-approval";
      head.approval_grants = [];
      head.approvals = [
        {
          ...approvalDraft,
          task_id: head.id,
          project_id: head.project_id,
          organization_id: head.organization_id,
          conversation_root_id: head.id,
        },
      ];
      head.events = [
        ...events,
        {
          id: 9_999_999,
          task_id: head.id,
          type: "status",
          title: "工具调用等待人工审批",
          detail: "http-probe 尚未执行；批准后任务将恢复执行。",
          payload: { tool: "http-probe" },
          created_at: new Date().toISOString(),
        },
      ];
      await route.fulfill({ response, json: thread });
    });

    await page.locator(".conversation-session-item").first().click();
    const approvalCard = page.locator(".conversation-approval-inline");
    await expect(approvalCard).toBeVisible();
    await expect(approvalCard).toContainText("POST /api/orders");
    await expect(approvalCard.getByRole("button", { name: "只同意本次" })).toBeVisible();
    await expect(approvalCard.getByRole("button", { name: "同类全部同意" })).toBeVisible();
    await expect(approvalCard.getByRole("button", { name: "本会话全部同意" })).toBeVisible();

    await approvalCard.getByRole("button", { name: "同类全部同意" }).click();
    await expect(approvalCard.locator(".approval-scope-confirm")).toContainText(
      "同一工具、同一风险类型",
    );
    const responsePromise = page.waitForResponse(
      (response) =>
        response.url().includes(`/api/approvals/${approvalId}/decision`) &&
        response.request().method() === "POST",
    );
    await approvalCard.getByRole("button", { name: "确认同类授权" }).click();
    const decisionResponse = await responsePromise;
    expect(decisionResponse.request().postDataJSON()).toMatchObject({
      approved: true,
      scope: "similar",
    });
    await page.unrouteAll({ behavior: "ignoreErrors" });
  });

  test("settings, dynamic help origin and mobile layout", async ({ page }) => {
    await page.goto("/#/settings");
    await expect(page.getByRole("heading", { name: "模型列表" })).toBeVisible();
    await expect(
      page.locator(".model-profiles-panel").getByRole("button", { name: "添加模型" }),
    ).toBeVisible();
    await expect(page.getByText("仓库更新提醒")).toBeVisible();
    await expect(page.getByRole("button", { name: "检查更新" })).toBeVisible();
    await page
      .locator(".model-profiles-panel")
      .getByRole("button", { name: "添加模型" })
      .click();
    await expect(page.getByPlaceholder("例如：DeepSeek Coder")).toBeVisible();
    await page.getByRole("button", { name: "取消" }).click();
    await expect(page.getByRole("button", { name: "保存预算设置" })).toBeVisible();
    await page.locator(".sidebar-footer button").filter({ hasText: "帮助" }).click();
    await expect(page.locator(".help-layout")).toContainText("http://127.0.0.1:8011");

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/#/tools");
    await page.getByRole("tab", { name: /技能管理/ }).click();
    await expect(page.locator(".capability-card").first()).toBeVisible();
    const dimensions = await page.evaluate(() => ({
      viewport: window.innerWidth,
      content: document.documentElement.scrollWidth,
    }));
    expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
  });
});
