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
