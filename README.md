# 墨刃 · AI 渗透测试平台

一个轻量、可验证、可审计的授权渗透测试工作台。首版不依赖 Docker、PostgreSQL 或外部 Agent 平台，用单个本地服务和 SQLite 完成主控规划、同源侦察、受控证据探针、证据复核、发现管理与报告导出。

## 当前能力

- **主控 Agent + 7 个专业角色**：Orchestrator、Recon、Vulnerability Analysis、Vulnerability Research、Exploit Validation、Evidence Verifier、Finding Reporter 按持久化 DAG 协作；分析角色不发目标请求，利用验证角色不能自我确认，过程实时写入 SSE 事件轨。
- **原生 Strix 能力吸收**：借鉴其严格报告结构、去重、工具输出限额、覆盖记录与高风险动作审批思路，不把 Strix 作为运行依赖。
- **模型可选**：未配置模型时使用确定性基线；配置任何 OpenAI-compatible 模型后，模型可动态提出最多 8 个结构化站内 HTTP 请求，包含方法、查询参数、Header 与请求体，并生成执行摘要。
- **模型列表管理**：设置页可维护多个 OpenAI-compatible 模型档案，支持新增、编辑、连接测试、设为默认和删除；只保留一个默认模型，API Key 仅返回掩码，旧单模型配置会自动迁移为默认档案。
- **范围边界**：每次请求前校验目标是否仍位于任务保存的授权快照内；模型不能提出外站 URL、目录回溯或伪造 Host。查询参数必须使用 `query` 字段。安全读取自动执行；POST/PUT/PATCH/DELETE、语义型 GET 修改动作，以及携带 SQL 注入、XSS、命令/模板注入、路径遍历、NoSQL 注入或 SSRF 载荷的请求必须先进入人工审批。
- **WAF 识别与蜜罐隔离**：侦察阶段识别 Cloudflare、AWS WAF、Akamai、Imperva、ModSecurity、SafeLine 等防护指纹，首页 403 不再直接终止任务；`waf_probe` 按有界变异梯度（双编码、大小写、SQL 注释、HTML 实体、Content-Type 切换）重试，只以到达应用层的响应作为绕过证据。疑似蜜罐（已知指纹、蜜罐响应头、tarpit、全路径同响应）达到阈值后进入隔离模式，自动拒绝利用与状态变更探针及自动重放，仅保留只读复核并写入报告。
- **证据优先**：`CONFIRMED` 必须包含响应状态、URL、响应头签名和验证说明；证据值会脱敏，配置类候选保持 `NEEDS_REVIEW`，全局成果按指纹去重并保留每次任务明细。
- **流量证据与绑定**：原生侦察和同源 HTTP 探针会记录实际方法、URL、状态、耗时、响应哈希、受限响应正文快照和脱敏预览；Finding 可自动或手动绑定 `baseline / proof / verification / supporting` 流量证据，并在详情抽屉查看。
- **统一工具执行层**：支持 Native Web Probe、Native Source Rules、Semgrep、Nuclei、Nmap、CodeQL 与 ZAP 适配器。外部工具统一归一化并记录工具执行、退出码、耗时、二进制来源与覆盖限制；可由项目安装器固定版本托管到本机目录，也可通过环境变量覆盖。
- **受控研究沙箱**：主 Codex 继续禁用 Shell，通过 `sandbox_exec` MCP 工具在一次性 Docker 容器中执行本地分析与 PoC 原型命令。容器默认无网络、非 root、只读根文件系统、丢弃全部能力；只挂载当前任务可写工作目录，源码任务额外只读挂载源码快照。每次命令保存有上限的 stdout、stderr、退出码、耗时、镜像与隔离参数。
- **白盒源码审计**：登记本地目录或 ZIP 后会生成隔离快照，跳过符号链接、依赖目录与大文件；任务执行静态规则、可选的 Semgrep 和 AI 上下文复核，不执行仓库代码。
- **Shannon 源码内化**：Native Source Analysis、Native Source Rules、Semgrep、CodeQL 的候选会统一进入 Shannon 风格对账，按 CWE 映射为 INJECTION/XSS/AUTH/AUTHZ/SSRF/MISC 与 P1-P3，合并同位置重复发现；模型调查只输出攻击路径、置信度和复核步骤，不越过证据门禁。
- **认证身份与 L2 访问对比**：在“单位与授权”中保存本地认证身份，只允许 Authorization、Cookie 与 X-* 认证头；操作员可显式选择高/低权限身份和单个受保护路径执行两次同源 GET，生成待复核的越权候选。
- **预算控制**：在设置中配置默认最大 HTTP 请求数、运行秒数和模型调用次数；新任务固化预算快照并在覆盖记录中写入实际用量。
- **复测与差异**：已完成任务可一键创建同配置复测；新任务完成后对比漏洞指纹，区分持续存在、已修复、新增和因覆盖限制未判定。
- **多格式报告**：任务支持导出 Markdown、结构化 JSON 和 SARIF 2.1.0。
- **MCP 市场**：位于“技能·工具 → MCP 市场”，默认轻量模式只支持 Streamable HTTP 登记、连接检测、工具发现、启停与审计；STDIO 需要 Docker，仅在显式设置 `AIPENTEST_ENABLE_STDIO_MCP=1` 后开放。
- **本地自动化**：按固定间隔创建已授权 Web 或源码任务，上一轮未完成时跳过；预算与授权范围在每次触发时重新校验。
- **原生适配器与 Runner 边界**：Nmap 已支持 Top 50 TCP 端口与轻量服务版本识别，ZAP Baseline 由项目托管 Java 17 与 Python 客户端，Semgrep 使用独立虚拟环境；CodeQL 因 CLI 分发许可限制只支持用户自备路径。外部 Runner 已退出普通产品界面，只保留开发兼容接口和契约测试。
- **MCP 任务内只读调用**：任务显式勾选“MCP 只读”后，模型才会从已连接、已启用且声明 `readOnlyHint=true` 或命中受信任只读工具清单的候选中选择最多 4 次调用，同一 MCP 最多 2 次；目录按服务均衡采样，支持 Zhishiku、Context7、DeepWiki 等来源交叉补充。参数、白名单和结果都有上限，错误与拒绝会留痕。默认 Streamable HTTP 模式不需要 Docker，支持 Bearer 令牌环境变量、固定标头和“标头 ← 环境变量”映射；`readOnlyHint` 是服务端提示而非安全保证，远程服务需由操作员判断是否可信。完整模式中的 STDIO 只能在 Docker 无网络、只读根文件系统、丢弃全部能力的容器中执行，Docker 或镜像缺失时明确拒绝。
- **工具审批门**：所有统一工具调用在执行前经过硬规则与等级校验；元数据地址、递归删除、格式化磁盘、远程管道执行 Shell、权限提升等直接拒绝。默认审批只绑定当前请求的规范化参数哈希；HTTP 请求绑定方法、路径、查询参数、Header、Content-Type 与请求体，变更任一字段仍必须重新审批。对话事件内可直接选择“只同意本次”“本会话同类全部同意”或“本会话全部同意”；同类授权限同一会话、同一工具和同一风险类别，会话授权可随时撤销，且都不能绕过授权范围和硬拒绝规则。批准后按原请求执行，拒绝后跳过该动作并继续其他安全检查，审批、授权与撤销结果同时进入审计。MCP 参数同样经过硬规则检查。
- **静态 API Recon 与 OpenAPI 解析**：Web/自主任务可显式启用 API Recon，同源获取 HTML、JavaScript Chunk 和 OpenAPI/Swagger 文档，提取 HTTP 方法、路径/查询/头/Cookie 参数、请求体字段、调用方式与前端路由；只纳入同源且位于授权范围内的操作，发现的静态 GET 路径按剩余预算进入后续受控探针，接口操作与规范文档同步进入任务资产图。
- **历史数据分页**：任务与去重发现支持 `limit`/`offset` 分页、服务器端状态/等级/关键词筛选与 `X-Total-Count` 总数字段；页面提供“加载更多”，不再默认把历史记录截断在首屏上限。
- **数据库迁移与备份**：Schema 版本、迁移前自动备份、迁移失败自动恢复、手动备份和恢复前安全备份；设置页可查看 Schema 版本并操作备份。
- **Shannon / PentAGI 源码内化**：核心能力已接入 Python 主链；上游 Runner 代码只作为开发对照和可选兼容层，不进入普通任务入口。
- **受控自主协作**：配置模型后可在对话页选择“自主协作（受控）”，主控按角色权限拆分任务：低影响只读验证交给 Vulnerability Research Agent，状态变更或可能产生脏数据的验证强制交给 Exploit Validation Agent 并经过审批；所有路径仍经过授权与预算校验，最终由 Evidence Verifier 独立裁决。
- **PentAGI 子任务内化**：首轮证据写回后，Generator/Refiner 根据事实生成 0-2 个有界后续子任务；每个子任务拥有独立 Agent、目标与同源路径，预算不足或没有新路径时明确停止，不伪造执行。
- **资产图 × 探索图**：资产图跨任务保存并去重主机、Web 资产、端点和源码文件；探索图保存目标、意图、事实与发现的推进关系；锚点把“测过什么”映射到具体资产，并在协作画板展示。
- **Artex 风格运行状态**：规划探针会持久化为任务待办，HTTP 探针完成后逐项回写已完成或跳过；任务失败或取消时未执行待办会明确关闭，不再长期停在待执行。运行中的 Web、自主协作和源码任务可注入操作员提示，提示会进入规划、后续子任务、源码复核或最终摘要，并被标记为已应用。
- **资产 × 问题域覆盖矩阵**：任务详情接口与协作画板提供认证、访问控制、注入、XSS、SSRF、文件与反序列化、业务逻辑、信息暴露、服务面 9 类问题域覆盖；管理接口返回 401/403 时会记录为带抽样限制的认证或授权负向覆盖证据；区分已有发现、明确覆盖与未测缺口，并明确“未测不等于安全”。
- **事件驱动 Planner / Worker 运行时**：Planner 将覆盖缺口、Worker 新事实和操作员提示转成持久 Intent，Worker 逐路径执行并受并发、请求、模型和运行时间预算约束；支持只停止单个 Worker、向单个 Worker 注入纠偏并把剩余计划交回 Planner。工具调用统一经过 `allow / ask / deny` 门禁，决策、规则和审批引用写入任务审计，L3 工具缺少批准时任务进入 `AWAITING_APPROVAL`。
- **漏洞知识中枢基础**：保存知识来源、原始文档、漏洞/CWE/规则/验证器/Playbook 条目、版本、关系和审核记录；支持服务端搜索、类型/状态筛选、JSON 幂等导入，以及 Draft → Approved → Active → Deprecated 的人工审核流转。
- **按需实时情报查询**：知识中枢统一查询 NVD、CISA KEV、FIRST EPSS、CVE Project、GitHub Advisory、OSV、Red Hat Security 和已连接的 Zhishiku MCP；逐源返回状态、耗时与限制，实时结果只作为查询证据，不自动写入或发布为 Active 知识。未提供稳定公开接口的来源明确标记为镜像、需密钥或网页入口。
- **开源能力包库**：从 Strix、Shannon、PentAGI、RAPTOR、HexStrike AI、BaaRai/ARTEX 等 20 个上游项目审计并内化 218 个技能包和 16 个提示词包；其中内置固定 commit 的 Hack Skills 全部 103 个 MIT 技能、Recon Skills `redteam` 目录全部 89 个 MIT 技能，以及由 BaaRai/ARTEX 审计改写的源码审计完整性、证据绑定、LLM/RAG/MCP、Nuclei 复现、补丁根因、第三方代码准入 6 个技能。每项保留来源、许可证和 commit，支持在“技能·工具”页搜索、查看、启用或停用；启用项按任务类型与证据关键词进入 Agent 上下文，只注入匹配技能的受控摘要和全文引用，不一次性注入全部内容。完整审计见 [BaaRai/ARTEX 技能审计](docs/ba-rai-artex-skill-audit.md)。
- **目标指纹与知识匹配**：从响应头、框架识别和 `package.json / requirements.txt / pyproject.toml` 依赖清单生成候选指纹，按产品与版本范围匹配 Active 漏洞知识和关联 Playbook；低置信度或未知版本只返回候选与依据，不自动确认漏洞。
- **规则与验证器治理**：工具执行前检查对应规则是否为 Active，并把规则 ID、版本和状态写入工具覆盖记录；漏洞确认必须通过 Active 证据验证器，验证器停用或证据不完整时自动降级为待人工复核。
- **可解释漏洞假设队列**：结合目标指纹、版本范围、Active 漏洞知识、关联 Playbook、资产可达性和测试成本生成优先级假设；每条假设保存评分拆解、支持/反向证据与下一步建议，并明确保持“待验证”，不会自动成为 Finding。
- **任务复盘与自进化草案**：任务结束后生成 Learning Record，汇总 Finding、假设、指纹、工具结果、覆盖缺口和误报；自动提出的覆盖补齐、误报优化与假设校准建议只能进入知识中枢 Draft，必须人工审核后才能成为 Active。
- **情报 Connector 与知识回归**：支持显式触发的 CISA KEV、NVD 和 JSON 快照 Connector；原始响应落盘并记录哈希，解析结果进入 Draft；内置固定评估集统计 Precision、Recall、误报率并保存历史运行差异。
- **黑金工作台**：对话、任务中心、源码审计、成果与资产、单位与授权、技能·工具、审批与审计、知识中枢均连接真实后端；协作画板从任务详情进入，设置与帮助固定在侧栏底部。
- **轻量部署**：FastAPI + SQLite + React/Vite；本地启动只需一个进程。

本项目按 **AGPL-3.0-only** 合规开源并用于内部场景。Shannon、PentAGI 的上游源码快照、固定提交和许可证记录见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [third_party/README.md](third_party/README.md)。

## 快速开始

环境要求：Node.js 22+、Python 3.11+、[`uv`](https://docs.astral.sh/uv/)。

```bash
./start.sh
```

首次启动会自动安装依赖并构建前端。随后打开 <http://127.0.0.1:8000>。

也可以分开执行：

```bash
./scripts/setup.sh
./start.sh
# 开发模式（FastAPI 热重载 + Vite）
./scripts/dev.sh
```

首次启动会创建一个默认项目和一个“本地授权靶场”单位，授权范围为当前后端端口的 `127.0.0.1` / `localhost`。

### 安装内置工具链

工具二进制下载体积较大，默认不随 Git 仓库提交；安装器把固定版本放入 `${AIPENTEST_DATA_DIR:-data}/toolchain`，运行时不需要联网更新：

```bash
./scripts/install-toolchain.sh --all
./scripts/doctor.sh
```

也可以按需安装 `--nuclei`、`--semgrep`、`--zap`、`--nmap`。安装器会校验固定 SHA256（Python 包锁定版本）、生成 `toolchain.env` 与组件清单；`./start.sh` 会自动发现默认托管目录。每个二进制仍可通过 `AIPENTEST_NUCLEI_BIN`、`AIPENTEST_NMAP_BIN`、`AIPENTEST_SEMGREP_BIN`、`AIPENTEST_ZAP_BIN` 等环境变量单独覆盖，优先级最高。

CodeQL CLI 不包含在安装器中：GitHub 对 CodeQL CLI 的分发和非开源使用有单独许可限制。确需使用时请自行取得合规版本，再设置 `AIPENTEST_CODEQL_BIN`。版本、校验和、模板范围与排错方法见 [工具链说明](docs/toolchain.md)。

### 内置演练

在“对话”页选择“本地授权靶场”，保留默认入口 `127.0.0.1:8000/lab/demo`，然后点击“本地靶场演示”快速指令并发送。任务会检查：

```text
http://127.0.0.1:8000/lab/demo
```

内置靶场只包含平台自带的固定演示数据，不需要启动其他漏洞应用。一次完整检查会生成 7 条发现，其中 `.env`、`.git/config` 和调试接口 3 条具备直接证据，其余 4 条保留为待人工复核。

### 源码审计演练

进入侧栏“源码审计”页：

1. 点击“登记源码快照”，填写本地目录或 ZIP 路径；
2. 平台把普通文件复制到当前授权单位的专用工作区；
3. 点击“开始审计”，任务会运行 Native Source Rules；检测到 Semgrep 时还会加载 `backend/app/agent/rules/semgrep.yml`；
4. 在任务轨迹中查看规则命中、工具执行与覆盖限制，在成果页打开脱敏源码证据。

Semgrep 或 Nuclei 未安装时不会被伪装成成功执行，任务会明确记录“未安装”的覆盖限制并使用已有的原生规则能力。可先运行 `./scripts/install-toolchain.sh --semgrep --nuclei`。外部工具已安装但执行失败时，任务进入 `FAILED` 并保留现场。

## 配置模型

进入“设置”，填写：

- Base URL，例如 `https://api.openai.com/v1` 或兼容网关地址；
- 模型名称；
- API Key。

API Key 只保存在本机 SQLite 中，接口不会回传明文；页面只显示掩码。可先保存再点击“测试已保存连接”。

模型只参与三类工作：

1. 根据侦察结果提出受控站内结构化 HTTP 请求，用于读取、参数差分、认证上下文和受控状态变更验证；
2. 对白盒候选补充“可能成立 / 待复核 / 可能误报”的上下文依据，但不改变确认状态；
3. 根据已落库发现生成摘要与修复优先级。

模型不能直接调用 Shell、确认漏洞、改变发现状态或扩大授权范围。已配置模型若调用失败、返回非法结构或超界路径，任务会明确进入 `FAILED` 并保留现场，不会静默退回成功。

模型与任务预算只位于侧栏底部“设置”，不会出现在“技能·工具”中。

## L2 访问对比

1. 进入“单位与授权”，为当前单位添加至少两个认证身份并填写角色说明；
2. 点击“新建越权对比”，选择授权目标入口、受保护路径、高权限基线和低权限身份；
3. 创建任务即表示操作员明确授权该路径的两次 GET 对比；
4. 高权限未获得 2xx 时任务失败，避免使用无效基线；
5. 高、低权限均获得 2xx 且策略预期低权限应被拒绝时，形成 `NEEDS_REVIEW` 候选；
6. 证据只保存状态、长度和内容哈希，不保存响应体与认证头明文。

## 架构

```text
React / TypeScript
        |
FastAPI API + SSE
        |
NativeOrchestrator
  ├─ Orchestrator / 授权、DAG 计划与分派
  ├─ Recon Agent / 同源侦察、API 与指纹
  ├─ Vulnerability Analysis Agent / 源码、接口与假设
  ├─ Vulnerability Research Agent / 知识库与低影响只读验证
  ├─ Exploit Validation Agent / 审批后的最小影响证明
  ├─ Tool Registry / Semgrep / Nuclei / Native Rules
  ├─ Evidence Verifier / 独立证据裁决
  └─ Finding Reporter / 已验证结论汇总
        |
SQLite + source snapshots + tool executions + Markdown report
```

核心目录：

- `backend/app/agent/orchestrator.py`：阶段编排、事件、证据落库与失败边界；
- `backend/app/agent/team.py`：角色权限、输出契约与版本化工作流 DAG；
- `backend/app/agent/provider.py`：OpenAI-compatible 规划与摘要，包含模型输出安全校验；
- `backend/app/agent/scanner.py`：同源侦察、结构化 HTTP 请求探针、脱敏证据与误报抑制；
- [Agent 团队边界与工作流保证](docs/agent-team.md)。
- `backend/app/agent/tooling.py`：统一工具协议、Native Source Rules、Semgrep/Nuclei 适配器与结果归一化；
- `backend/app/sources.py`：目录/ZIP 快照登记、Zip Slip 防护、文件数量与体积上限；
- `backend/app/scope.py`：授权范围和目标 URL 的唯一边界校验；
- `backend/app/main.py`：REST、SSE、内置授权靶场与静态资源；
- `frontend/src/pages/`：黑金界面与各工作台页面；
- `docs/architecture.md`：三个开源项目的源码阅读记录与能力映射。

## 安全边界

- 安全 GET/HEAD/OPTIONS 读取自动执行；POST/PUT/PATCH/DELETE、语义型 GET 修改动作及 SQL 注入、XSS 等可能污染目标数据的风险载荷必须通过精确到请求参数哈希的人工审批。批准后按原请求执行，拒绝后跳过；L4 主机级破坏不开放。
- 不自动执行登录爆破、拒绝服务或批量破坏性写入；主 Codex 不开放宿主机 Shell。需要本地命令能力时只能调用受控研究沙箱，命令在无网络、只读根文件系统的任务级容器中执行，不能读取其他任务、数据库、密钥或宿主文件。
- 不自动跟随重定向；重定向响应只作为证据保存。
- Semgrep 只加载平台内置规则；Nuclei 使用内置规则与固定版本官方模板中的受限 HTTP 子目录，排除 `dos / fuzz / bruteforce / intrusive / oast` 等标签，禁用重定向、Interactsh 和模板更新，并限制并发与速率。
- 源码快照只接受普通文件；拒绝符号链接、Zip Slip、目录回溯和超大文件，默认不包含依赖目录与版本控制目录。
- 每次任务固定授权范围快照，服务重启时未完成任务会标记失败而不是判定成功。
- URL 入口带路径时按路径前缀授权；域名和通配域名按主机名匹配，CIDR 首版只匹配 IP 字面量。
- 证据会移除敏感值：`.env` 只保存键名与 `KEY=<redacted>`，Cookie 只保存名称和缺少的属性。
- 本地服务默认只绑定 `127.0.0.1`，不应直接暴露到公网。

## 测试

```bash
make test
```

等价于：

```bash
cd backend && uv run pytest -q
cd frontend && npm run build
cd frontend && npm run e2e
cd backend && uv run python -m app.benchmark
```

备份与诊断：

```bash
./scripts/doctor.sh
./scripts/backup.sh
./scripts/restore.sh <backup-filename>
```

## API

启动后可访问：

- Swagger UI：<http://127.0.0.1:8000/docs>
- 健康检查：`GET /api/health`
- 创建任务：`POST /api/tasks`
- 复测任务：`POST /api/tasks/{id}/retest`
- 源码快照：`GET /api/sources`、`POST /api/sources`
- 认证身份：`GET/POST /api/auth-profiles`、`DELETE /api/auth-profiles/{id}`
- L2 访问对比：`POST /api/access-checks`
- 开发兼容接口：`POST /api/external-runs`（不再作为产品主导航入口）
- 自动化计划：`GET/POST /api/schedules`、`PATCH/DELETE /api/schedules/{id}`
- MCP 市场：`GET /api/mcp/catalog`、`POST /api/mcp/servers`、`POST /api/mcp/servers/{id}/refresh`
- 流量证据：`GET /api/traffic`、`GET /api/traffic/{id}`
- Finding 证据绑定：`GET/POST /api/findings/{id}/traffic`
- 知识中枢：`GET /api/knowledge/overview`、`GET/POST /api/knowledge/items`、`POST /api/knowledge/import`、`POST /api/knowledge/items/{id}/review`、`GET/POST /api/knowledge/relations`、`GET /api/knowledge/live-sources`、`POST /api/knowledge/live-query`
- 能力包：`GET /api/agent-capabilities`、`POST /api/agent-capabilities/{id}/enabled`；上游审计记录见 `docs/upstream-capability-audit.md`
- 指纹与匹配：`GET /api/knowledge/fingerprints`、`POST /api/knowledge/fingerprints/{id}/review`、`GET /api/tasks/{id}/fingerprints`、`GET /api/tasks/{id}/knowledge-matches`
- 分类目录：`GET /api/knowledge/vulnerabilities`、`GET /api/knowledge/rules`、`GET /api/knowledge/validators`、`GET /api/knowledge/playbooks`
- 漏洞假设：`GET /api/tasks/{id}/hypotheses`、`POST /api/hypotheses/{id}/status`
- 学习记录：`GET /api/tasks/{id}/learning`、`GET /api/learning`
- 情报 Connector：`GET/POST /api/intel/connectors`、`POST /api/intel/connectors/{id}/run`
- 知识评估：`GET /api/knowledge/evaluations`、`POST /api/knowledge/evaluations/run`
- 任务分页：`GET /api/tasks?limit=30&offset=0&status=&query=`
- 发现分页：`GET /api/findings?limit=50&offset=0&severity=&status=&query=`
  - 分页接口保持返回数组，精确总数位于 `X-Total-Count` 响应头。
- 任务详情：`GET /api/tasks/{id}`
- 问题域覆盖矩阵：`GET /api/tasks/{id}/coverage-matrix`
- 运行中提示注入：`POST /api/tasks/{id}/steering`
- 运行时 Intent / Worker / 工具门禁视图：`GET /api/tasks/{id}/runtime`
- 单个 Worker 纠偏：`POST /api/tasks/{id}/workers/{worker_id}/steer`
- 单个 Worker 停止：`POST /api/tasks/{id}/workers/{worker_id}/stop`
- 实时事件：`GET /api/tasks/{id}/events/stream`（SSE）
- 报告导出：`GET /api/tasks/{id}/report?format=md|json|sarif`
- 发现状态：`PATCH /api/findings/{id}`

## 首版明确未做

- Nuclei 远程模板自动更新与未经审查的任意模板导入；
- 代码依赖漏洞数据库与供应链 CVE 匹配；
- 多目标任务与分布式队列；
- 完全无边界自主协作；当前自主协作模式仍受授权范围、预算和受控工具协议约束；
- 通用插件运行时；
- 登录认证、多用户与团队角色（已明确预留，不在本阶段开发）；
- MCP OAuth 授权码 / PKCE 与远程服务自动安装；
- PDF 报告导出（Markdown、JSON、SARIF 已支持）。

这些能力属于后续阶段；不可用工具和未接入能力会明确显示状态，不伪造执行结果。

## 本地安全加固

- **API 令牌**:首次启动会在 `data/.api_token`(权限 0600)生成令牌。除 `/api/health` 外,所有 `/api/*` 需携带 `X-AIPentest-Token` 头、`Authorization: Bearer` 或 `aipentest_token` Cookie(通过后端提供的前端页面访问时自动下发 HttpOnly + SameSite=Strict Cookie;开发模式由 Vite 代理自动附带)。
- **Host / Origin 校验**:只接受 `localhost`、`127.0.0.1`、`::1`;使用其他域名需设置 `AIPENTEST_ALLOWED_HOSTS=a.example,b.example`。跨站写请求会被拒绝。
- **SSRF 防护**:MCP 端点与模型地址禁止指向链路本地/元数据(169.254.0.0/16 等)和保留地址,默认也禁止内网地址;回环地址(本地模型)允许。确需访问内网时设置 `AIPENTEST_ALLOW_PRIVATE_ENDPOINTS=1`。登记时和每次请求前都会校验。
- **密钥存储**:模型 API Key 与认证身份头仍保存在 SQLite 中(未加密),但数据目录为 0700、数据库文件为 0600。
