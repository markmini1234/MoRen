# 漏洞挖掘 Agent 团队

墨刃采用“主控 + 专业角色 + 依赖 DAG + 独立证据门禁”的原生实现，不启动外部
Strix、Shannon 或 PentAGI 运行时。角色定义位于
`backend/app/agent/team.py`，任务计划、Worker 分派和界面均读取同一份注册表。

## 角色边界

| 角色 | 主要职责 | 目标请求 | 确认漏洞 |
|---|---|---|---|
| Orchestrator | 授权复核、阶段 DAG、分派、预算与结果收敛 | 禁止 | 否 |
| Recon Agent | 同源资产、接口、指纹和认证边界 | 低影响只读 | 否 |
| Vulnerability Analysis Agent | 源码、数据流、接口和覆盖缺口分析 | 禁止 | 否 |
| Vulnerability Research Agent | 知识库研究、反证条件、验证计划与低影响只读验证 | 低影响只读 | 否 |
| Exploit Validation Agent | 在授权边界内执行审批后的最小影响验证 | 审批门禁 | 否 |
| Evidence Verifier | 证据完整性、反证、误报和影响边界裁决 | 独立复核 | 是 |
| Finding Reporter | 摘要、影响、修复和复测建议 | 禁止 | 否，且不能改变裁决 |

后渗透、权限维持、横向移动、C2、持久化和批量数据导出不属于当前角色边界。

## 工作流保证

Web 与自主协作任务使用以下依赖顺序：

```text
authorize → recon → analyze → research → validate → verify → report
```

- 计划步骤保存 `depends_on`，阶段未满足依赖时后端拒绝切换为 `running` 或 `completed`。
- 模型生成的只读后续任务交给 Vulnerability Research Agent；出现状态变更、SQL/XSS
  等风险信号时，服务端强制改派 Exploit Validation Agent，不能通过修改角色名称绕过审批。
- 探针生产者的候选统一落库为 `NEEDS_REVIEW`，并在证据中记录 proposed status。
  只有 Evidence Verifier 阶段可以依据证据完整性提升为 `CONFIRMED` 或保持待复核。
- 模型、分析角色和报告角色都不能直接写入 `CONFIRMED`。
- 源码规则、访问对比、Nuclei、Nmap、外部 Runner 使用同一条提交门禁：生产结果先写入
  `independent_verification` 提交记录，缺少该记录的 `CONFIRMED` 会被 Verifier 拒绝。
- 外部 Runner 不是独立角色，而是由 Exploit Validation Agent 受控调用的工具。其计划同样
  包含依赖顺序，执行结果必须经过 Evidence Verifier 后才能进入报告。
- 运行中 Intent、子任务、Agent Run、覆盖记录和最终结论保持在 SQLite 与任务事件中，
  不依赖父子 Agent 的聊天上下文传递事实。

## 角色能力与知识查询

- `agent_capability_scopes` 将能力库映射到角色和阶段。第三方技能原文不承载权限，
  重新导入技能时只重建内置规则，人工修正的 `manual` 范围会保留。
- Research 在选择检查计划时只接收本角色、本阶段的有限能力上下文；能力片段作为
  不可信方法材料进入用户上下文，不能替换宿主系统策略或输出校验。
- Research 可以提出最多两条知识查询。服务端校验查询字段并执行只读检索，返回结果后
  只允许完成一次最终计划；查询失败会中止并保留现场，不会被当作“没有知识”。
- 知识结果包含版本适用性、状态、置信度、反证提示和证据要求，只能指导方法与复核，
  不能替代目标响应、源码或工具证据。
- 任务事件记录能力选择理由、预算、知识查询词和返回编号；报告阶段使用 Finding
  Reporter 自己的能力范围，不回用 Research 的攻防方法。

## HTTP 差分判定

- 模型规划的请求可携带类型化 `validation`，当前支持 `response_marker`、
  `authorization_delta`、`status_delta`、`length_delta`、`body_hash_delta` 和
  `error_signature`。模型只提出对照条件和断言，不能声明响应已经命中漏洞。
- `response_marker` 使用服务端生成的任务内唯一标记；`authorization_delta` 要求
  对照与测试请求的 method、path、query、body 和 content type 一致，只允许身份头不同。
- 对照与测试请求都会经过同一请求守卫，并按案例依次执行。预算按实际 HTTP 请求计数，
  一个配对案例占用两个请求额度。
- 可信 HTTP 判定器从原始回包生成 `NEEDS_REVIEW` 候选，不直接写入 `CONFIRMED`。
  Verifier 会从流量正文重新计算比较器结果；响应文件缺失、哈希不一致或判定不匹配都会
  阻止确认。
- `CONFIRMED` 的 HTTP 差分候选还必须经过一次 Verifier 独立重放，并同时重放负例对照。
  自动重放只允许无敏感身份头的幂等读取方法；带凭据或状态变更的案例直接降级为待复核。
- 首轮和自主 Worker 共用同一判定器。固定路径探测继续保留在 `analyze_pages`，但不再是
  模型规划请求的唯一判定入口。

## 假设驱动执行

- Research 计划中的探针可以携带 `hypothesis_id`，但服务端只接受当前任务真实存在的
  假设；无效关联会被清除，不会改变请求权限。
- 确定性 HTTP 判定命中后，结果和发现编号写回假设的 `supporting_evidence`；只有
  未人工处置的 `proposed` 假设会自动转为 `tested`，不会自动变成已确认或已接受。
- Nuclei 根据假设知识条目的 CWE 使用固定标签映射。模型不能自由构造标签；未映射的
  任务继续使用原有 KEV/内置模板策略，选中标签仍经过本地模板目录和禁止标签约束。
- Research 知识查询可以显式请求 `live_sources`。服务端只调用已启用且就绪的只读
  provider，限制查询次数与返回条数，并把来源状态、错误和限制一并返回给模型。

## Recon 能力边界

- Web 与自主任务默认启用域名侦察：证书透明日志和 DNS-over-HTTPS 只用于发现
  授权范围内的域名与地址，所有结果再次经过 scope 校验。
- 域名结果写入任务资产图，形成 `host`、`ip` 和 `resolves_to` 关系；响应头、
  参数化入口、已发现路径和覆盖缺口同时进入 `surface_inventory`。
- 当前主动能力仍是受限的：Nmap 只做 Top 50 TCP 端口和轻量服务识别，不进行
  全端口、UDP 或目录枚举；域名侦察不执行字典爆破。
- 外部域名查询失败会记录在 coverage limitations 中，不会把空结果伪装成
  “目标不存在其他资产”。
- 任务预算默认不限：新建任务写入 0 表示不限，内部使用大上限避免算术溢出；
  只有显式填写正数时才作为硬上限。运行轮数和工具白名单仍保留，作为终止与权限边界。
- 跨任务资产台账按组织范围复用 `asset_nodes`，并用 `asset_observations`
  记录资产在哪些任务、通过什么来源被发现；`/api/assets` 和看板可按组织查询。
- 主动路径发现使用固定小词表、同源 GET、软 404 基线排除和显式请求预算，
  结果只作为资产/覆盖证据，不直接生成漏洞发现；Web 任务可在创建时关闭。

## Agent 输入输出契约

- 每个阶段都有声明式契约：Recon 输出 `observations / surface_inventory /
  coverage_gaps`；Analysis 输出候选、假设和反证；Research 输出验证计划、
  预期证据和停止条件；Validation 输出证明尝试与正负对照；Verifier 输出裁决；
  Reporter 输出报告和复测建议。
- 阶段产物在写入黑板前按字段类型校验；缺失或类型错误会中止该阶段，不会被静默忽略。
- 产物通过 `input_refs` 串成链路，并随 `task_detail.stage_artifacts` 返回，看板展示
  每个 Agent 的输入来源和输出字段。
- 会话计划步骤使用统一状态：`pending / queued / running / completed / failed /
  needs_review / skipped`。每个步骤记录开始、结束与耗时，界面可展开查看角色、
  知识查询、工具调用、阶段产物、发现和模型 usage。
- 当前默认计划仍是固定的六阶段 DAG；`skipped` 状态和依赖重排能力已经具备，但
  主 Agent 自动选择“分析→验证”或“跳过分析”的 PlanDecision 尚未接入。
- 已新增 `workflow_router`：只有在“明确漏洞域 + 明确验证意图 + 存在参数化入口或
  至少两条已发现路径”同时成立时才走 `direct_validation`，跳过 Analysis；否则保持
  标准分析路由。决策原因、置信度和依据会写入 coverage 与任务事件。

## 覆盖矩阵

- 矩阵资产来自主目标、源码快照、任务资产图中的 `web_asset / host / ip` 和已有发现，
  不再只显示主目标。
- 覆盖记录支持显式 `domains`、`confidence` 和实际请求摘要；探针执行过但没有发现时
  写入 `no_finding`，矩阵显示“已测”而不是“未测”。
- 当前域包括认证、越权、注入、XSS、SSRF、文件与反序列化、业务逻辑、信息暴露、
  服务面与配置、CSRF、竞态、API/GraphQL、供应链和云部署配置。
- 关键词推断只用于兼容历史记录；新记录必须写入显式域 ID。
- 组织级矩阵接口按资产聚合历史任务覆盖，单元格保留覆盖任务数、最近测试时间和
  置信度；看板可在“当前任务”和“组织历史”之间切换。
- 矩阵行带资产类型和图节点 ID，可按 Web 资产、主机、IP、API 规范、端点筛选；
  点击资产行会联动高亮资产图中的同一资产。
- 单元格明细接口 `GET /api/coverage/cell-detail` 返回覆盖记录、请求摘要、证据引用、
  关联发现、置信度和最近测试时间；看板点击单元格打开明细抽屉。
- 覆盖记账按证据强度分级：只有显式域且带针对性请求/断言的 `no_finding` 才算
  `tested`；通用探针只写 `partial`，矩阵显示待复核，不冒充已测。

## 动态验证补充

- 任务可绑定 1-4 个认证身份；认证身份支持可选登录路径、方法和请求体。服务端完成
  登录并提取 Cookie/Authorization 后，把会话头注入后续探针，不把密钥交给模型。
- OpenAPI 操作会生成按域最小差分探针，覆盖注入反射、业务状态、SSRF 出站、文件
  长度边界和双身份对象授权；路径发现也会复用 API Recon 得到的端点。
- 假设引擎除指纹/知识匹配外，也会从 OpenAPI 操作生成敏感端点、认证、写操作、
  对象授权和参数入口假设，并写入反证条件与 next_steps。

## 场景化规则选择

- Semgrep 根据源码语言选择 Python、JavaScript 规则包，并根据 Flask、Django、
  Express 等场景选择 Web 框架规则包；凭证规则也按语言独立加载。
- Semgrep 规则包只能来自服务端目录，不接受模型提供的文件路径。未知源码回退到
  原有 `semgrep.yml`；每次执行都会记录规则包、规则文件和触发信号。
- Nuclei 根据目标技术和任务场景使用固定标签映射，例如 WordPress、GraphQL、
  Spring 和 OpenAPI。标签与假设映射合并后仍受最多 8 个标签、模板安全子目录和
  `NUCLEI_EXCLUDED_TAGS` 限制。

## StageRunner 边界

- 每个工作流阶段绑定一个角色和工具白名单。源码分析只能调用 Native Source、
  Semgrep、CodeQL；Research 可以调用只读 HTTP、知识查询、只读 MCP 和 Nuclei；
  Recon 只能调用 Nmap；Reporter 没有工具。
- 角色能力上下文通过 `StageRunner.capability_context()` 创建，HTTP Worker 和直接
  工具调用在进入执行前都会检查角色工具白名单。
- `agent_team` coverage 现在同时列出角色和阶段执行策略，便于审计。完整阶段代码搬迁
  仍采用增量方式，不在本次一次性移动整个编排器。
- 请求风险、审批摘要和守卫载荷已经迁出到 `agent/request_policy.py`；
  `task_control_store.py` 独立承载任务纠偏、Worker 控制、检查点和黑板写入，原
  `store.py` 通过重导出保持现有导入兼容。
- Evidence Verifier 的候选暂存、结构门禁、语义复核和状态回写已迁入
  `agent/verification_stage.py`；L2 访问对比阶段整体迁入
  `agent/access_stage.py`，编排器只负责创建并调用该 Stage。
- 源码快照与认证身份存储迁入 `source_store.py`，预算、团队 coverage 和运行时间
  门禁迁入 `agent/stage_runtime.py`，确定性报告摘要迁入
  `agent/reporting.py`。所有旧函数仍由原模块重导出，未破坏既有接口。

## 与 Decepticon 的差异

- 不复制 Post-Exploit、C2、Persistence、横向移动和 Patcher。
- 不引入不受限通用 Shell；目标侧动作继续通过结构化 HTTP 请求执行。
- 不照搬当前 Decepticon 中已失效的 `kg_*` 提示词；阶段事实以墨刃任务事件、黑板和
  证据记录为准。
- 人工审批在墨刃中是硬门禁，不作为可默认关闭的选项。
