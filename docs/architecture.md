# 架构与开源项目源码阅读记录

本文记录原生 Agent 的设计来源与源码内化边界。项目现按 AGPL-3.0-only 合规开源并用于内部场景；Shannon 与 PentAGI 源码快照固定在 `third_party/`，运行主链仍由轻量的 Python/FastAPI/SQLite 实现，不直接启动上游 Go/TypeScript 重型运行时。

## 阅读基线

以下内容基于 2026-12-17 在 GitHub 拉取的源码：

| 项目 | 仓库 | 阅读提交 | 许可 |
|---|---|---|---|
| Strix | `usestrix/strix` | `9ae36aca3a71f78928dac840468d507785d843b3` | Apache-2.0 |
| Shannon | `KeygraphHQ/shannon` | `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0` | AGPL-3.0 |
| PentAGI | `vxcontrol/pentagi` | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | MIT |
| Hack Skills | `yaklang/hack-skills` | `b10dc8f87bfa323278bceb0260093ffbf819bf3b` | MIT |
| Recon Skills | `uphiago/recon-skills` | `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0` | MIT |

## Strix

重点阅读：

- `strix/agents/factory.py`：根 Agent 与子 Agent 的工具集合构造、输出限额包装；
- `strix/tools/test_objects/tools.py`：测试创建对象的登记与凭证字段清洗；
- `strix/tools/reporting/tool.py`：漏洞报告字段、CVSS/CWE 等结构校验；
- `strix/report/writer.py`：`vulnerabilities.json`、CSV、SARIF 和单条 Markdown 的落盘；
- `strix/core/action_approvals` 相关调用与 `strix/tools/coverage/tools.py`：动作审批与覆盖记录入口。

吸收到本项目：

- 发现必须是结构化对象，而不是模型自由文本；
- 工具结果必须有大小上限和可追溯位置；
- 证据落盘前清洗密钥名相关字段；
- 输入候选按指纹去重；
- L3 动作需要人工审批，L4 默认禁止；
- 没有证据的配置风险不能自动确认。

没有采用：

- Docker 沙箱与完整 Strix CLI；
- Caido、浏览器、Shell 等重型攻击工具；
- 直接复制其 Agent 工厂或提示词。

## Shannon

重点阅读：

- `apps/worker/src/temporal/workflows.ts`：侦察、漏洞分析、利用决策、对账和报告的阶段流水线；
- `apps/worker/src/services/exploitation-checker.ts`：无漏洞队列才跳过利用；校验失败必须抛出，不能伪装成“没有漏洞”；
- `apps/worker/src/collectors/finding-collector.ts`：按模式区分的发现 Schema，所有字段由工具边界校验；
- `apps/worker/src/ai/sast/capella/tools/confinement.ts` 及报告输出相关文件：源码访问约束与结构化交付。

吸收到本项目：

- 先侦察与规划，再执行，再做证据复核，最后生成报告；
- 网络、模型或解析失败会让任务失败并保留现场，不转成空发现成功；
- 分析结果与验证结果分层，模型只能给出候选，不能越过证据门禁；
- 不同类型的发现使用同一个强类型结构和统一状态机；
- 完整任务事件与阶段进度可追踪。

当前内化方式：

- 本项目整体采用 AGPL-3.0-only；
- Shannon 上游固定提交与许可证保存在 `third_party/shannon/`；
- 已把多工具源码发现对账、CWE 分类/优先级映射、证据合并规则与调查输出结构接入 Python 源码任务；
- 仍不直接运行 Temporal 工作流或复制完整 TypeScript 运行时，后续按已验证模块逐批迁移。

## PentAGI

重点阅读：

- `backend/pkg/providers/performers.go`：任务、子任务、报告等 Agent 调用链；
- `backend/pkg/tools/tools.go`：工具 `Handle(...)` 契约、结构化参数与日志提供者；
- `backend/pkg/tools/registry.go`：工具名称、类型、Agent/存储/环境分类与结果限额；
- `backend/pkg/tools/executor.go`：工具调用执行与结果处理入口。

吸收到本项目：

- 工具注册表和统一调用契约；
- 每次调用都进入可查询的事件/审计记录；
- 结构化 Agent 结果优先于自由文本；
- 明确区分信息读取、存储、模型和外部工具；
- 工具执行器是模型与目标之间的隔离边界。

当前内化方式：

- PentAGI 上游固定提交与许可证保存在 `third_party/pentagi/`；
- 已把 Generator/Refiner 的有界子任务模式接入自主协作：首轮事实生成后续子任务、独立 Agent、依赖与预算；
- 暂不引入 Go 微服务体系、PostgreSQL/pgvector、Neo4j 和 Docker 管理器；
- 资产图/探索图与任务黑板使用 SQLite 持久化。

## Artex 运行时

重点阅读：

- `agent/planner.go`：由事件唤醒、持续生成 Intent 的 Planner；
- `agent/worker.go`：Worker 领取单个 Intent、执行工具并写回事实；
- `db/class_coverage.go`：资产 × 问题域覆盖与未测缺口；
- `guard/guard.go`、`intercept/intercept.go`：逐工具 `allow / deny / ask` 决策；
- `agent/tools.go`：运行中纠偏、停止 Worker 与未测资产清单。

当前内化方式：

- `runtime_intents` 持久化 Planner 输出，`claim_runtime_intent()` 以事务方式领取；
- Worker 结果、覆盖缺口和操作员提示重新唤醒 Planner，受模型、请求、时间和轮次预算限制；
- `task_worker_controls` 保存单 Worker 的 `steer / stop`，Worker 在路径边界或取消点响应；
- `tool_guard_decisions` 保存每个工具调用的 `allow / ask / deny`、命中的规则与审批引用。

### Codex 引擎第二期：Intent Planner–Worker 循环（默认）

Codex 引擎（`engine="codex"`）默认走 `backend/app/agent/intent_planner.py` 的持续 Planner–Worker 循环，替换固定域 Worker 一波流。显式设置 `task_config.codex_parallel_workers`（`true` 或域数量）保留旧固定域 Worker 路径用于对比回退；设置 `codex_orchestration="legacy"` 回退单主会话模式。

- **Planner（`run_planner_once`）**：每轮独立 `codex exec --ephemeral` 调用（`planner_no_tools=True`，不挂载 MCP server、关闭 skills 列表与内建 shell，模型默认 `model_reasoning_effort` 取目录支持的 `low` 档），`AIPENTEST_PLANNER=1` 作为兜底标记。输入包含目标/Scope、**全量公开挑战清单（`name`/`solved`/`category`，不截断前 40）**、探索图 Fact/Finding/失败证伪方向、近期 Worker 交卷摘要、门禁拒绝反馈、操作员纠偏与剩余时间/请求预算。输出受 `INTENT_PLANNER_SCHEMA`（`--output-schema` 严格结构化输出）约束：`new_intents`、`stop_intent_ids`、`goal_met`。遇模型上游 429/限流按 20s/40s 有界退避重试（最多 3 次尝试），解析失败亦有限重试，不静默返回空决策。
- **代码门禁（不靠模型自觉）**：
  - `filter_new_intents` 计算语义指纹（`domain | 归一化路径 | 参数集 | 漏洞族 | primary:secondary hash`），比对全量历史 `runtime_intents`（含 `COMPLETED`/`FAILED`/`STOPPED`）：主指纹相同直接拒；同端点同漏洞族且未提供新参数名的重复方向也拒；Scope 外 `target_endpoint` 直接拒；`budget_seconds`/`max_requests` 省略时由 `estimate_intent_budget` 按方法（写方法 +120s）、参数数量（每个 +20s）、漏洞族（sqli/ssti/xxe/cmdi/nosql/race/mass_assignment 等重型 +120s，exposure/redirect/sca 轻型 -60s）与 priority 计算，显式给出时仍钳到 `60..900` / `1..80`，`max_turns` 固定 `25`。
  - `persist_planner_intents` 以语义指纹哈希作为 `idempotency_key` 写入 `runtime_intents`（`source="codex-planner"`），并在 `exploration_nodes` / `exploration_edges` 建立 `parent -> intent`（`derived_from`）关系；创建期再用 `(path, cwe)`（cwe 缺失时退回漏洞族）做一次去重，同端点同 CWE 的第二条 Intent 不再落库。侦察到的入口不再生成 surface Intent，而是由 `record_surface_anchors` 写成 `exploration_nodes kind='fact'`（`payload.role="surface_anchor"`）+ `goal -> fact` 的 `observed` 边，避免大量“探测入口 /x”在收尾时被批量标成 `SKIPPED`。
- **Worker（`run_intent_worker`）**：每个干净 Codex 会话只领 1 条 Intent（`claim_specific_runtime_intent` 绑定真实 `agent_runs.id` 作为 `worker_id`）。Prompt 明确“只完成这一条意图、穷尽合理绕过但不越界、边界外线索写入 `report_fact` 交 Planner”，并按 Intent 的 CWE 自动注入 ≤5 条 `payload` 域知识（`resolve_stage_knowledge(stage="research", domains=("payload",))`，条目标题与来源 id 一并写入 prompt，模型需改写成当前目标的请求）。Worker 可混用受控 MCP 工具与 `sandbox_exec`：Intent Worker 的沙箱默认接入白名单录制代理（仅 Scope `host:port` 可达，`HTTP_PROXY`/`HTTPS_PROXY` 自动注入容器），代理流量落库到 `traffic_exchanges`（带 `worker_id`）并受请求预算与重复 payload 熔断约束；找到突破点后必须回到 `verify_spec` 或 `probe` 做对照验证，再 `report_finding` 携带 `exchange_id` 上报。每个 Worker 结束写回结构化 `Fact`（`report_fact` 写入 `exploration_nodes kind='fact'` 及 `intent -> fact` 的 `yields` 边，模型未写时代码兜底写 `auto_fallback` Fact）与 0~N 条 Finding。
- **硬预算与重复 payload 熔断**：
  - 单 Intent 同时受 `budget_seconds`（`steering_provider` 轮询时间预算）、`max_turns`（按工具调用/模型动作步数计数：进程内一检测到第 25 次 `mcp_tool_call` 立即终止读取并停进程，同时 MCP 网关用 `reserve_intent_tool_call` 原子计数拒绝第 26 次进攻/非收尾工具调用，双重硬门禁；`report_finding`/`report_fact`/`verify_spec`/`finish`/`get_state` 豁免以便交卷）和 `max_requests`（`reserve_intent_requests` 原子预占 `metadata.requests_used`，沙箱代理侧 `max_requests` 同步硬限额）三重硬上限约束，先到先停。
  - 重复 payload 熔断（`payload_repeat_guard` 表持久化计数 + 按 key 进程内锁串行化并发，沙箱代理内存计数）：同一 Worker 对同一 `endpoint + method + 归一化 query/body/files` 连续请求 ≥3 次且响应特征签名一致（状态码 + JSON 骨架/非空桶或正文哈希），第 4 次不再发往目标，直接返回“该 payload 已被服务端原样过滤/忽略（连续 N 次响应一致），禁止重复发送，请改变注入结构或换端点”。空参数 GET 不熔断，`probe_race` 竞态工具跳过自伤熔断但仍扣预算。
- **会话中断恢复与早退纠偏（`run_intent_worker`）**：Worker 主会话因模型上游 429/连接错误（`turn.failed` / `error_detail`）提前退出时，**不进入 settling**（保持进攻工具开放），在单意图时间预算充足且未收到停止指令的前提下退避等待（429 等 15/30/45s，最多 `MAX_UPSTREAM_RECOVERIES=3` 次）后用 `codex exec resume <thread_id>` 在同一上下文恢复探测；正常结束回合但未调用 `finish` 交卷（如只输出计划文字）时，用同一 `resume` 发送继续工作纠偏指令（最多 `MAX_EARLY_EXIT_NUDGES=3` 次），纠偏耗尽才进入收尾。上游异常恢复耗尽或收尾未能优雅交卷时，Intent 与 `agent_runs` 状态明确记为 `FAILED`/`STOPPED` 并写入带真实原因的兜底 Fact，**绝不把 0 请求/未交卷的任务标成 `COMPLETED`**；任务汇总若 Planner 失败或全部 Worker 失败且无确认发现，任务整体状态也标 `FAILED` 并保留现场。
- **模型与并发配置**：任务级可通过 `task_config` 或 `POST /api/tasks` 可选字段指定 `worker_count`（1~4，默认取平台 `settings.worker_count`）、`codex_planner_model`、`codex_worker_model`、`codex_orchestration`（`intent`/`legacy`）。`codex_worker_model` 优先级：`task_config` > `settings.codex_worker_model` > 全局 `model_name`。若上游模型通道有极低 RPM 限制（例如免费通道 4 RPM），多 Worker 并发需指定高限流模型或为 Planner 单独指定 `codex_planner_model`。
- **优雅收尾 Settlement**：预算/回合到限、Planner `stop_intent_ids` 或操作员停止时，先 `mark_worker_settling` 在 `task_worker_controls` 写入 `status='settling'`（`kind` 保持合法枚举），`codex_mcp_server.py` 每次工具调用前查 `get_worker_settling`：settling 期间拒绝 `probe`/`probe_batch`/`probe_race`/`waf_probe`/`sandbox_exec`/`browser_*`/`login` 等进攻工具，只放行 `report_finding`、`report_fact`、`finish`、`get_state` 以及仅限本 Worker/本 Intent 已探测路径的 `verify_spec`。随后通过 `codex exec resume <thread_id>` 在同一上下文发交卷指令，宽限 `SETTLEMENT_GRACE_SECONDS=90` 秒；Worker 调 `finish` 写入 `intent:<id>:handoff` 节点即提前结束宽限，超宽限才终止进程并写兜底 Fact。彻底替代“超时硬杀 → 新会话失忆 → 补报丢失”。

## Hack Skills

- 上游完整快照固定在 `third_party/hack-skills/`，许可证为 MIT；
- 全部 103 个 `SKILL.md` 在数据库初始化时注册为内置技能包，默认启用且可在“技能·工具”页停用；
- 每个技能保留固定 commit 的 GitHub 链接、分类、风险等级、提取步骤、必需证据与停止条件；
- Agent 每次只选择与任务上下文最相关的少量技能，并附带最长 900 字符的相关章节摘录，不把 103 个技能全文一次性注入模型上下文。

## Recon Skills

- 上游完整快照固定在 `third_party/recon-skills/`，许可证为 MIT；
- 按要求导入 `redteam/` 下全部 89 个 `SKILL.md`，默认启用，保留版本、标签、来源 commit 与分类；
- 依据 `metadata.tags`、技能名称和描述进行精确词元匹配，避免通用词覆盖专用技能；
- 与 Hack Skills 共用按任务加载、受控摘录、启停开关和来源追踪机制。

## 原生实现映射

| 参考能力 | 本项目实现 |
|---|---|
| Strix 严格发现结构 | `findings` 表 + `FindingCandidate` + 证据完整性门禁 |
| Strix 工具输出限额 | 单响应 256 KiB、探针并发 4、单请求超 8 秒 |
| Strix 动作护栏 | 同源边界、相对路径模型输出校验、L0/L1 首版上限、审批分级页 |
| Decepticon 角色边界与任务 DAG | 7 个角色注册表、阶段依赖门禁、Fresh Context 子任务输入与 SSE 事件轨 |
| Shannon 阶段流水线 | 分析、研究、受控验证、独立复核与报告分离 |
| Shannon 失败不静默 | 配置模型/网络/解析失败统一 `FAILED`，保留发现与计划 |
| Shannon 验证后报告 | `Evidence Verifier` 独立检查证据字段，`Finding Reporter` 只引用落库结论 |
| PentAGI 工具注册 | `tool_inventory()`、健康状态与内置 `HTTP Evidence Probe` |
| PentAGI 工具执行器 | `tooling.py` 统一 ToolDescriptor/ToolRunResult；Semgrep、Nuclei 与 Native Source Rules 归一化 |
| PentAGI 调用日志 | `task_events` 与 `audit_logs` |
| 多 Agent 结果结构 | 统一角色注册表、`Finding`、带依赖的 `PlanStep`、`TaskEvent` 数据契约 |
| Shannon 仓库路径约束 | `sources.py` 普通文件快照、符号链接与 Zip Slip 拒绝、数量/体积上限 |
| Shannon 独立验证后报告 | 复测指纹对比；仅在对应工具实际执行时把消失项标为 `FIXED` |
| PentAGI 任务/子任务日志 | 预算快照、工具执行、复测差异与认证身份审计分别落库 |
| 多身份授权上下文 | 本地认证身份与 L2 双身份 GET 对比；扫描器输出保持 `NEEDS_REVIEW` |
| Artex 事件驱动 Planner / Worker | `runtime_intents`、`agent_runs`、Worker 逐请求循环与 Planner 重新唤醒 |
| Artex 覆盖缺口规划 | 覆盖矩阵未测缺口进入 Planner 上下文，模型输出映射为 `coverage_gap` Intent |
| Artex Worker 控制 | 单 Worker `steer / stop` API、持久控制命令与路径边界响应 |
| Artex 统一工具门禁 | `evaluate_tool_guard()`、`tool_guard_decisions` 与 `approvals` 审批链 |
| Hack Skills 内置技能包 | 固定 commit 快照 + 103 个内置能力包 + 按任务匹配的受控章节摘录 |
| Recon Skills 内置技能包 | 固定 commit 快照 + 89 个 redteam 技能 + 标签/词元匹配与受控章节摘录 |

## 关键设计决定

### 为什么不直接嵌入 Strix

Strix 是完整 Agent 产品，运行时依赖 Docker 与自己的工具沙箱。直接嵌入会把首版变成两套调度、两套报告、两套模型配置，并增加部署体积。用户要求轻量化时，把其行为模式转化为原生执行链更合适。未来可增加外部 Runner Adapter，但不是首版前提。

### 为什么模型不能确认漏洞

模型擅长根据上下文提出高价值请求，也能解释影响；但模型输出本身不是响应证据。本实现允许模型提出授权范围内的结构化同源 HTTP 请求，工具在边界校验方法、路径、查询参数、Header 与请求体后实际执行。状态修改及风险载荷必须经过人工审批，审批绑定完整请求哈希；批准后按原请求执行，拒绝后跳过当前动作。只有实际响应满足确定性签名且证据字段完整，才能进入 `CONFIRMED`。模型摘要不能改变发现状态。

### 为什么主 Agent 没有通用 Shell

主 Agent 仍不直接开放宿主机 Shell。通用宿主 Shell 会绕过 Scope、HTTP 流量记录和精确审批，并可能读取数据库、密钥或其他任务数据。需要本地命令能力时，Codex 只能调用 `sandbox_exec`：它启动一次性、无网络、非 root、只读根文件的 Docker 容器，只挂载当前任务的可写沙箱目录；源码任务额外只读挂载源码快照。命令、退出码、有限输出和隔离参数都会进入工具执行记录，失败或 Docker 不可用时明确拒绝，不会回退到宿主 Shell。

### 阶段知识路由

- `knowledge_router.py` 是确定性的只读知识入口，不新增模型 Agent；
- 按 `role_id + stage_id` 选择分析、研究、验证和复核需要的知识域，并缓存为同一个紧凑知识包；
- 同一轮 Research 的角色建议与 HTTP planner 复用同一知识包，避免重复查库和提示词漂移；
- 知识包包含 `complete / partial / failed`、知识版本、来源、置信度、证据要求与错误信息，部分失败不会伪装成“无命中”；
- 指纹 matcher 使用持久 FTS 候选索引，只对当前响应可能命中的少量 matcher 做精确求值；部分匹配时保留旧候选并明确记录；
- Codex 主 Agent 通过 `knowledge_query` MCP 工具访问同一知识路由。

## 后续扩展点

1. **外部 Runner Adapter**：在保持统一发现协议的前提下，按任务选择 Strix 等外部引擎。
2. **工具注册协议**：Semgrep、Nuclei 已使用内置本地规则接入；后续加入 ZAP 等工具时继续要求输入 Schema、动作等级和网络范围。
3. **审批执行**：L2 任务授权、L3 精确请求审批；批准后执行原请求，拒绝后跳过，修改请求必须重新审批。
4. **源码分析**：首版已支持只读快照、源码位置证据、Native Source Rules、Semgrep 适配和 AI 上下文复核；后续扩展 CodeQL 与依赖 CVE。
5. **报告格式**：在 Markdown 之上增加 JSON/SARIF/PDF。
