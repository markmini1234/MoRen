# 墨刃 · AI 渗透测试平台

> **Native Agent · Evidence First · Authorized Only**

一个轻量、可验证、可审计的授权渗透测试与 AI 攻防协同工作台。首版不依赖 Docker、PostgreSQL 或外部 Agent 平台，使用单个本地服务（FastAPI + SQLite + React/Vite）即可完成主控规划、同源侦察、SPA 浏览器探测、受控证据探针、OOB 盲打回连、白盒源码审计、独立证据复核、漏洞知识中枢、发现管理与多格式报告导出。

本项目按 **AGPL-3.0-only** 开源并用于授权安全测试场景。上游参考项目（Strix、Shannon、PentAGI 等）的源码快照、固定提交和许可证记录见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [third_party/README.md](third_party/README.md)。

---

## 目录

- [核心设计原则](#核心设计原则)
- [核心能力全景](#核心能力全景)
- [系统架构与目录结构](#系统架构与目录结构)
- [工作台页面与主题](#工作台页面与主题)
- [快速开始](#快速开始)
- [内置演练与典型工作流](#内置演练与典型工作流)
- [环境变量与配置](#环境变量与配置)
- [安全边界与本地加固](#安全边界与本地加固)
- [运维脚本、测试与基准](#运维脚本测试与基准)
- [API 概览](#api-概览)
- [首版明确未做](#首版明确未做)
- [进阶文档导航](#进阶文档导航)

---

## 核心设计原则

1. **授权边界硬校验**：每次任务固化授权范围快照，所有网络请求、API Recon、浏览器探测与工具调用均经唯一范围门禁校验，禁止越界目标、目录回溯与伪造 Host。
2. **证据优先（Evidence First）**：`CONFIRMED` 漏洞必须经过独立 `Evidence Verifier` 裁决并绑定脱敏后的原始证据与响应签名；证据不完整或验证器停用时自动降级为 `NEEDS_REVIEW`，绝不把模型猜测包装为确认漏洞。
3. **高危动作人工审批**：安全读取自动执行；状态变更与注入/XSS/SSRF 等风险载荷强制精确绑定规范化参数哈希进入人工审批；主模型禁用宿主机 Shell，L4 主机级破坏永不开放。
4. **失败透明，绝不静默伪造**：外部工具未安装、模型调用失败、结构非法或预算耗尽时，如实记录覆盖限制或标记 `FAILED` 并保留现场，明确贯彻“未测不等于安全”。

---

## 核心能力全景

### 1. 多角色 Agent 协同与运行时
- **主控 Agent + 7 个专业角色**：`Orchestrator`、`Recon`、`Vulnerability Analysis`、`Vulnerability Research`、`Exploit Validation`、`Evidence Verifier`、`Finding Reporter` 按持久化 DAG 协作；分析角色不发目标请求，利用验证角色不能自我确认，过程实时写入 SSE 事件轨。
- **事件驱动 Planner / Worker 运行时**：Planner 将覆盖缺口、Worker 新事实与操作员提示转为持久 `Intent`；Worker 受并发、请求数、模型调用与时间预算约束；支持单 Worker 停止、单 Worker 纠偏并将剩余计划交回 Planner。
- **多波次自主协作（Attack Chain）**：配置模型后可在对话页启用“自主协作（受控）”，按 WaveLane 分派角色（同波次不重复分派相同角色），共享黑板（Blackboard）与任务检查点（Checkpoint），并对攻击链边（Attack Edges）支持人工审核。
- **PentAGI 子任务内化**：首轮证据写回后，Generator/Refiner 根据事实生成 0–2 个有界后续子任务；预算不足或无新路径时明确停止。
- **Artex 风格人机协同**：规划探针持久化为任务待办并逐项回写；运行中支持**操作员提示注入（Steering）**、**操作员问答（Operator Questions）**、**任务内追问（Q&A）**、**任务续跑（Continue）**与**取消（Cancel）**。
- **多模型档案管理与 Codex CLI 接入**：无模型时运行确定性基线；支持维护多个 OpenAI-compatible 模型档案（新增、编辑、连接测试、批量探测、设为默认、删除，API Key 仅返回掩码）；可选通过 `AIPENTEST_CODEX_BIN` 接入受控 Codex CLI（限定 `read-only` / `workspace-write` 沙箱与受控 MCP 工具）。

### 2. 侦察、探测与验证引擎
- **同源侦察与静态 API Recon**：同源采集 HTML、JavaScript Chunk（`js_analysis`）与 OpenAPI/Swagger 规范，提取 HTTP 方法、路径/查询/头/Cookie 参数、请求体字段与前端路由；按剩余预算推进受控探针并写入资产图。
- **受控浏览器探测（Playwright，可选）**：在授权同源范围内仅执行 `GET/HEAD` 只读导航（跨站或写请求在路由层中止），采集渲染后 SPA 路由、运行时 XHR/Fetch 端点、控制台错误、点击劫持头检查与无害 DOM 反射线索；未安装 Playwright 时如实返回 `unavailable`。
- **OOB 盲打回连 Oracle**：内置本地 HTTP 回连监听（`127.0.0.1` 随机端口，外部目标可配回调域名），为盲 SSRF 等无回显漏洞签发唯一 token URL，以真实回连命中作为验证依据。
- **WAF 识别与蜜罐自动隔离**：侦察阶段识别 Cloudflare、AWS WAF、Akamai、Imperva、ModSecurity、SafeLine 等指纹，首页 403 不再直接终止任务；`waf_probe` 按有界变异梯度重试，仅以到达应用层的响应作为绕过证据。疑似蜜罐（指纹、蜜罐头、tarpit、全路径同响应）达阈值后自动进入隔离模式，拒绝利用、状态变更与自动重放。
- **认证身份与 L2 越权访问对比**：在“单位与授权”中维护本地认证身份（仅允许 `Authorization`、`Cookie` 与 `X-*` 头）；显式选择高/低权限身份对受保护路径执行两次同源 GET，生成 `NEEDS_REVIEW` 越权候选，且不保存响应体与认证头明文。

### 3. 白盒源码审计与统一工具层
- **白盒源码审计**：登记本地目录或 ZIP 后生成隔离快照（拒绝符号链接、Zip Slip、依赖目录与大文件）；结合 Native Source Rules、Semgrep 与 AI 上下文复核，不执行仓库代码。
- **Shannon 源码对账内化**：将 Native Source Analysis、Native Source Rules、Semgrep、CodeQL 候选统一按 CWE 映射为 `INJECTION / XSS / AUTH / AUTHZ / SSRF / MISC` 与 `P1–P3`，合并同位置重复发现；模型调查不越过证据门禁。
- **统一工具执行层**：内置 `Native Web Probe`、`Native Source Rules`、`Semgrep`、`Nuclei`、`Nmap`（Top 50 TCP + 轻量版本识别）、`CodeQL`（需用户自备合规 CLI）与 `ZAP Baseline` 适配器；统一归一化结果并记录退出码、耗时、二进制来源与覆盖限制。
- **受控研究沙箱（`sandbox_exec`）**：主模型禁用宿主机 Shell，通过一次性 Docker 容器执行本地分析与 PoC 原型命令；默认无网络、非 root、只读根文件系统、丢弃全部能力，仅挂载当前任务工作目录（源码任务额外只读挂载快照）。
- **MCP 市场与任务内只读调用**：默认轻量模式支持 Streamable HTTP 登记、连接检测、工具发现、启停与审计（STDIO 需 Docker 且显式开启 `AIPENTEST_ENABLE_STDIO_MCP=1`）。任务勾选“MCP 只读”后，最多调用 4 次（单服务最多 2 次）声明 `readOnlyHint=true` 或命中白名单的工具，支持 Zhishiku、Context7、DeepWiki 等来源交叉补充。

### 4. 证据体系、图谱与报告
- **流量证据绑定与脱敏**：记录真实 HTTP 方法、URL、状态码、耗时、响应哈希、受限正文快照与脱敏预览；Finding 支持自动/手动绑定 `baseline / proof / verification / supporting` 四类流量证据，并支持上传附件与维护复现步骤。
- **资产图 × 探索图**：资产图跨任务保存并去重主机、Web 资产、端点与源码文件；探索图记录目标、意图、事实与发现的推进关系，并通过锚点在协作画板中可视化。
- **资产 × 问题域覆盖矩阵**：按认证、访问控制、注入、XSS、SSRF、文件与反序列化、业务逻辑、信息暴露、服务面 9 类问题域展示任务级与组织级覆盖情况，支持单元格下钻；401/403 记录为带抽样限制的负向覆盖证据。
- **复测差异与多格式报告**：已完成任务支持一键同配置复测，对比漏洞指纹区分持续存在、已修复、新增与受限未判定；支持任务级与组织级导出 **Markdown**、**结构化 JSON** 和 **SARIF 2.1.0**。

### 5. 漏洞知识中枢与自进化闭环
- **知识治理流转**：管理知识来源、原始文档、漏洞/CWE、规则、验证器、Playbook 及关系图谱，支持服务端检索、批量审核、JSON 幂等导入，以及 `Draft → Approved → Active → Deprecated` 人工审核流转。
- **按需实时情报查询与 Connector**：统一查询 NVD、CISA KEV、FIRST EPSS、CVE Project、GitHub Advisory、OSV、Red Hat Security 与 Zhishiku MCP（实时结果仅作查询证据，不自动发布为 Active）；支持显式触发的 CISA KEV / NVD / JSON 快照 Connector，原始响应落盘并记录哈希。
- **开源能力包库**：从 Strix、Shannon、PentAGI、RAPTOR、HexStrike AI、BaaRai/ARTEX 等 20 个上游项目审计内化 **218 个技能包**与 **16 个提示词包**（含 Hack Skills 103 个 MIT 技能、Recon Skills `redteam` 89 个 MIT 技能及 6 个审计改写技能），按任务类型与证据关键词按需注入受控摘要。
- **目标指纹、假设队列与任务复盘**：从响应头、框架特征与依赖清单提取指纹并匹配 Active 知识；生成带评分拆解与支持/反向证据的优先级假设（保持待验证）；任务结束后生成 `Learning Record`，自动提出的规则/误报/假设改进仅进入 Draft 等待人工审核；内置知识回归评估集统计 Precision、Recall 与误报率。

### 6. 本地自动化与数据运维
- **本地定时任务**：按固定间隔触发已授权 Web 或源码任务，上一轮未完成自动跳过，每次触发重新校验预算与授权范围。
- **历史分页与筛选**：任务与去重发现支持 `limit / offset` 分页、服务端筛选与 `X-Total-Count` 响应头。
- **Schema 迁移与安全备份**：支持 Schema 版本管理、迁移前自动备份、迁移失败自动恢复，以及界面/脚本/API 手动备份与恢复。

---

## 系统架构与目录结构

![墨刃系统架构图](docs/assets/aipentest-architecture.svg)

```text
React 18 / TypeScript / Vite (12 Views · 3 Themes: Dark / Light / Warm)
        |
FastAPI REST API + SSE Event Stream + Token/Cookie/Origin Guard
        |
NativeOrchestrator & Event-Driven Planner / Worker Runtime
  ├─ Orchestrator           授权快照、DAG 计划、预算控制与波次分派
  ├─ Recon Agent            同源侦察、JS/OpenAPI 解析、Playwright SPA、WAF/蜜罐检测
  ├─ Vuln Analysis Agent    白盒源码审计、Shannon CWE 对账、指纹匹配与假设生成
  ├─ Vuln Research Agent    知识中枢检索、MCP 只读查询、低影响只读验证
  ├─ Exploit Validation     参数哈希审批门禁后的最小影响验证 & OOB Oracle
  ├─ Unified Tool Registry  Native Rules / Semgrep / Nuclei / Nmap / ZAP / CodeQL / sandbox_exec
  ├─ Evidence Verifier      独立证据门禁裁决（CONFIRMED vs NEEDS_REVIEW）
  └─ Finding Reporter       去重归档、复测差异、Learning Record & MD/JSON/SARIF 报告
        |
SQLite (Migrations + Backups) + Isolated Source Snapshots + Traffic Store + Toolchain
```

### 核心目录说明

```text
AIPentest/
├── backend/app/
│   ├── main.py                  # FastAPI 入口、100+ REST/SSE 路由、内置 /lab/demo 靶场
│   ├── config.py / db.py / migrations.py / backup.py   # 配置、SQLite 与迁移备份
│   ├── security.py / scope.py / netguard.py / tool_guard.py / session_auth.py # 安全与授权门禁
│   ├── store.py / asset_store.py / traffic_store.py / source_store.py / attachment_store.py
│   ├── api_recon.py / openapi_spec.py / domain_recon.py / path_recon.py / recon_pipeline.py
│   ├── waf.py / honeypot.py / evidence.py / finding_dedupe.py / coverage_matrix.py / report.py
│   ├── knowledge_*.py / fingerprint_engine.py / hypothesis_engine.py / learning_engine.py
│   ├── connector_engine.py / live_sources.py / mcp_catalog.py / mcp_client.py / mcp_stdio.py
│   ├── scheduler.py / benchmark.py / agent_capabilities.py
│   ├── attack_chain/runtime.py  # 多波次自主协作波次与黑板/检查点运行时
│   ├── source_analysis/         # 白盒源码引擎、Shannon 对账与验证器
│   └── agent/
│       ├── orchestrator.py / team.py / role_agents.py / workflow_router.py / stage_runtime.py
│       ├── provider.py / codex_cli.py / codex_home.py / codex_mcp_server.py
│       ├── scanner.py / baseline_probes.py / browser_probe.py / js_analysis.py / oob_oracle.py
│       ├── http_guard.py / http_verifiers.py / request_policy.py / mcp_policy.py / rule_policy.py
│       ├── tooling.py / external_tools.py / sandbox_exec.py / rules/
│       └── access.py / access_stage.py / verification_stage.py / reporting.py
├── frontend/src/
│   ├── App.tsx / api.ts / theme.ts / types.ts / labels.ts
│   ├── pages/                   # 12 个工作台页面（对话、任务、源码、画板、成果、知识中枢等）
│   └── components/              # 侧栏、Finding 抽屉、流量查看器、审批条、操作员问答卡片等
├── scripts/                     # 安装、开发、诊断、工具链安装、备份恢复与知识库导入脚本
├── docs/                        # 架构、Agent 边界、双图、工具链、沙箱、审计与基准文档
├── third_party/                 # 上游开源参考快照与说明
├── start.sh / Makefile / .env.example
```

---

## 工作台页面与主题

前端共包含 **12 个核心视图**，全部直连后端真实数据，并支持 **黑金（Dark，默认）**、**瑞士浅色（Light）**、**暖纸质（Warm）** 三套主题即时切换：

| 视图路由 | 页面名称 | 主要职责 |
| :--- | :--- | :--- |
| `#chat` | 对话工作台 | 发起授权任务、切换受控自主协作、实时 SSE 轨迹、审批交互、操作员问答与多轮追问 |
| `#tasks` | 任务中心 | 分页任务列表、状态筛选、一键复测、任务详情与报告导出 |
| `#sources` | 源码审计 | 登记目录/ZIP 隔离快照、启动白盒审计、查看脱敏源码证据 |
| `#board` | 协作画板 | 资产图 × 探索图可视化、9 类问题域覆盖矩阵、Worker 运行态控制 |
| `#findings` | 成果与资产 | 全局去重发现分页筛选、Finding 详情抽屉、流量证据绑定、附件与复现步骤 |
| `#approvals` | 审批与审计 | 待审批高危请求、会话级授权管理与撤销、攻击边审核、全量审计日志 |
| `#intel` | 知识中枢 | 漏洞/规则/验证器/Playbook 治理、实时多源情报查询、Connector、指纹与回归评估 |
| `#organizations` | 单位与授权 | 授权单位范围快照管理、本地认证身份管理、发起 L2 越权对比、组织级覆盖与报告 |
| `#tools` | 技能·工具 | 内置工具链状态、218 技能包与 16 提示词包启停、MCP 市场登记与工具发现 |
| `#automation` | 本地自动化 | 定时授权巡检计划的创建、启停、立即执行与删除 |
| `#settings` | 设置 | 多模型档案管理与连接测试、任务预算默认快照、数据库 Schema 与备份恢复 |
| `#help` | 帮助 | 使用指引、安全边界说明与排错入口 |

---

## 快速开始

### 环境要求
- **Node.js 22+**
- **Python 3.11+**
- **[`uv`](https://docs.astral.sh/uv/)**
- *可选*：Docker（仅在启用 `sandbox_exec` 研究沙箱或 STDIO MCP 时需要）、Playwright（仅在启用受控浏览器 SPA 探测时需要）

### 一键启动

```bash
./start.sh
```

首次启动会自动安装依赖并构建前端，随后访问：<http://127.0.0.1:8000>。  
首次启动会自动创建一个默认项目和一个“本地授权靶场”单位（授权范围为当前后端端口的 `127.0.0.1` / `localhost`）。

### 分步与开发模式

```bash
# 仅初始化依赖与前端构建
./scripts/setup.sh

# 启动生产单进程服务
./start.sh

# 开发模式（FastAPI 热重载 + Vite）
./scripts/dev.sh
```

### 安装内置安全工具链

工具二进制体积较大，默认不随 Git 仓库提交；安装器会将固定版本托管至 `${AIPENTEST_DATA_DIR:-data}/toolchain`，运行时无需联网更新：

```bash
./scripts/install-toolchain.sh --all
./scripts/doctor.sh
```

支持按需安装 `--nuclei`、`--semgrep`、`--zap`、`--nmap`。安装器会校验固定 SHA256（Python 包锁定版本）并生成 `toolchain.env`，`./start.sh` 会自动发现托管目录。通过 `AIPENTEST_*_BIN` 环境变量指定的二进制路径优先级最高。

> **CodeQL 说明**：因 GitHub 对 CodeQL CLI 的分发与非开源使用存在单独许可限制，安装器不包含 CodeQL；如需使用，请自行取得合规版本后设置 `AIPENTEST_CODEQL_BIN`。详见 [工具链说明](docs/toolchain.md)。

---

## 内置演练与典型工作流

### 1. 内置授权靶场演练
在“对话”页选择“本地授权靶场”，保留默认入口 `http://127.0.0.1:8000/lab/demo`，点击“本地靶场演示”发送。内置靶场仅包含平台自带的固定演示数据，无需额外启动漏洞应用；一次完整检查会生成 7 条发现，其中 `.env`、`.git/config` 与调试接口 3 条具备直接原始证据，其余 4 条保留为 `NEEDS_REVIEW`。

### 2. 白盒源码审计演练
进入侧栏“源码审计”页：
1. 点击“登记源码快照”，填写本地目录或 ZIP 路径；
2. 平台将普通文件复制到当前授权单位的隔离工作区；
3. 点击“开始审计”，运行 Native Source Rules（检测到 Semgrep 时自动加载 `backend/app/agent/rules/semgrep.yml`）；
4. 在任务轨迹查看规则命中与覆盖限制，在成果页查看脱敏源码证据。

Semgrep 或 Nuclei 未安装时不会被伪装为成功执行，任务会如实记录“未安装”的覆盖限制；已安装但执行失败时，任务进入 `FAILED` 并保留现场。

### 3. 配置模型
进入侧栏底部“设置”，添加 OpenAI-compatible 模型档案（Base URL、模型名、API Key），支持先保存再点击“测试已保存连接”或批量探测。API Key 仅保存在本机 SQLite 中，接口不回传明文。

模型仅参与三类受控工作：
1. 基于侦察事实提出站内结构化 HTTP 请求（最多 8 个/轮），用于读取、参数差分、认证上下文与受控状态变更验证；
2. 为白盒候选补充“可能成立 / 待复核 / 可能误报”的上下文依据，但不能改变确认状态；
3. 基于已落库发现生成执行摘要与修复优先级。

模型**不能**直接调用 Shell、确认漏洞、修改发现状态或扩大授权范围；调用失败、结构非法或返回超界路径时，任务明确进入 `FAILED` 并保留现场。

### 4. L2 越权访问对比
1. 在“单位与授权”中为当前单位添加至少两个认证身份并填写角色说明；
2. 点击“新建越权对比”，选择授权入口、受保护路径、高权限基线和低权限身份；
3. 高权限未返回 `2xx` 时任务直接失败，避免无效基线；
4. 高/低权限均返回 `2xx` 且策略预期低权限应被拒绝时，生成 `NEEDS_REVIEW` 候选；
5. 证据仅记录状态码、长度与内容哈希，不保存响应体与认证头明文。

---

## 环境变量与配置

复制 `.env.example` 为 `.env` 即可按需调整（非空模型默认值会在首次启动时写入 SQLite）：

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `MODEL_BASE_URL` / `MODEL_NAME` / `MODEL_API_KEY` | 空 | 首次启动自动导入的默认 OpenAI-compatible 模型配置 |
| `AIPENTEST_HOST` / `AIPENTEST_PORT` | `127.0.0.1` / `8000` | 本地服务监听地址与端口（不建议直接暴露公网） |
| `AIPENTEST_DATA_DIR` | `./data` | SQLite 数据库、工作区快照、备份与托管工具链根目录 |
| `AIPENTEST_TOOLCHAIN_DIR` | `<DATA_DIR>/toolchain` | 项目托管工具链目录 |
| `AIPENTEST_SEMGREP_BIN` / `AIPENTEST_NUCLEI_BIN` / `AIPENTEST_NMAP_BIN` / `AIPENTEST_ZAP_BIN` / `AIPENTEST_CODEQL_BIN` / `AIPENTEST_CODEX_BIN` | 自动发现 | 覆盖对应工具的二进制路径（最高优先级） |
| `AIPENTEST_NUCLEI_TEMPLATES` / `AIPENTEST_NUCLEI_TAGS` | 托管模板 / `kev` | 自定义 Nuclei 模板目录与标签（逗号分隔或 `*`，仍强制排除破坏性标签） |
| `AIPENTEST_ENABLE_STDIO_MCP` | `0` | 设为 `1` 时开放需要 Docker 隔离的 STDIO MCP 模式 |
| `AIPENTEST_SANDBOX_IMAGE` | 未设置 | `sandbox_exec` 受控研究沙箱使用的本地 Docker 镜像（永不自动拉取） |
| `AIPENTEST_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | 额外允许访问本地服务的 Host 列表（逗号分隔） |
| `AIPENTEST_ALLOW_PRIVATE_ENDPOINTS` | `0` | 设为 `1` 时允许模型或 MCP 端点访问私网地址（默认仅允许公网与回环） |
| `ZHISHIKU_MCP_TOKEN` | 空 | 可选知识库 MCP Bearer 令牌（仅从本地环境读取） |

---

## 安全边界与本地加固

### 渗透执行边界
- **三级工具门禁（`allow / ask / deny`）**：安全 `GET/HEAD/OPTIONS` 自动放行；`POST/PUT/PATCH/DELETE`、语义型 GET 修改动作及 SQLi/XSS/命令注入/模板注入/路径遍历/NoSQLi/SSRF 等载荷强制进入精确到规范化参数哈希的人工审批（变更任一字段需重新审批；支持单次同意、本会话同类同意、本会话全部同意及随时撤销，但均不能绕过授权范围与硬拒绝规则）。
- **硬拒绝红线**：元数据地址（`169.254.0.0/16`）、递归删除、格式化磁盘、远程管道执行 Shell、提权与 L4 主机级破坏一律拒绝；不自动执行登录爆破、DoS 或批量破坏性写入；不自动跟随重定向（重定向响应仅作证据保存）。
- **工具受控运行**：Semgrep 仅加载内置规则；Nuclei 排除 `dos / fuzz / bruteforce / intrusive / oast` 等标签并禁用重定向、Interactsh 与自动更新；源码快照拒绝符号链接、Zip Slip 与超大文件。
- **证据自动脱敏**：`.env` 仅保存键名与 `KEY=<redacted>`，Cookie 仅保存名称与缺失属性。
- **崩溃安全**：每次任务固定授权快照，服务重启时未完成任务自动标记失败而非判定成功。

### 本地服务安全加固
- **API 令牌**：首次启动自动生成 `data/.api_token`（权限 `0600`）。除 `/api/health` 外，所有 `/api/*` 均需携带 `X-AIPentest-Token`、`Authorization: Bearer` 或后端下发的 `aipentest_token`（`HttpOnly + SameSite=Strict`）Cookie。
- **Host / Origin 校验**：默认仅接受 `localhost`、`127.0.0.1`、`::1`，跨站写请求自动拒绝。
- **SSRF 防护**：MCP 端点与模型地址禁止指向链路本地/元数据与保留地址，默认禁止内网地址（本地回环模型允许），登记时与每次请求前双重校验。
- **本地凭据隔离**：数据目录权限 `0700`、数据库文件权限 `0600`。

---

## 运维脚本、测试与基准

### 常用 Make 目标

```bash
make setup            # 安装前后端依赖并构建前端
make build            # 仅构建前端
make test             # 运行后端 pytest + 前端构建检查
make e2e              # 运行前端 Playwright E2E 测试
make benchmark        # 运行内置准确率与覆盖率基准评测
make toolchain        # 安装全部托管工具链
make doctor           # 诊断环境、依赖、数据库与工具链状态
make backup           # 创建 SQLite 安全备份
make dev              # 启动开发热重载模式
make start            # 启动生产单进程服务
```

### 运维与知识库脚本（`scripts/`）

| 脚本 | 用途 |
| :--- | :--- |
| `scripts/setup.sh` / `scripts/dev.sh` / `scripts/doctor.sh` | 环境初始化、开发模式启动、全量环境自检 |
| `scripts/install-toolchain.sh` | 固定版本安全工具链安装与 SHA256 校验 |
| `scripts/backup.sh` / `scripts/restore.sh <filename>` | 数据库手动备份与恢复（恢复前自动生成安全备份） |
| `scripts/ingest_knowledge_corpora.py` / `scripts/ingest_nvd_exploitdb.py` | 离线知识语料与 NVD/Exploit-DB 数据导入 |
| `scripts/import_zhishiku_fingerprints.py` | 从 Zhishiku 导入产品指纹匹配规则 |
| `scripts/backfill_finding_fingerprints.py` / `scripts/backfill_fingerprint_matchers.py` | 历史发现指纹与匹配器回填 |
| `scripts/rollback-ui-dark.sh` | 快速回退前端至黑金默认样式 |

---

## API 概览

启动后可访问交互式 Swagger 文档：<http://127.0.0.1:8000/docs>。

- **系统与会话**：`GET /api/health`、`GET /api/session`、`GET /api/bootstrap`、`GET /api/overview`、`GET /api/system/database`、`GET/POST /api/system/backups`、`POST /api/system/backups/{filename}/restore`
- **单位、资产与身份**：`GET /api/assets`、`POST /api/organizations`、`PUT /api/organizations/{id}`、`GET /api/organizations/{id}/coverage-matrix`、`GET /api/organizations/{id}/findings-report`、`GET/POST /api/auth-profiles`、`DELETE /api/auth-profiles/{id}`、`POST /api/access-checks`
- **任务与对话执行**：`GET/POST /api/tasks`、`GET /api/tasks/{id}`、`GET /api/tasks/{id}/conversation`、`GET /api/tasks/{id}/events/stream`（SSE）、`POST /api/tasks/{id}/message`、`GET/POST /api/tasks/{id}/qa`、`POST /api/tasks/{id}/continue`、`POST /api/tasks/{id}/cancel`、`POST /api/tasks/{id}/retest`、`POST /api/chat`
- **运行时控制与画板**：`GET /api/tasks/{id}/runtime`、`GET /api/tasks/{id}/coverage-matrix`、`GET /api/coverage/cell-detail`、`GET /api/tasks/{id}/exploration-graph`、`POST /api/tasks/{id}/steering`、`POST /api/tasks/{id}/workers/{worker_id}/steer`、`POST /api/tasks/{id}/workers/{worker_id}/stop`、`POST /api/operator-questions/{id}/answer`
- **发现、流量证据与报告**：`GET /api/findings`（支持 `limit/offset/severity/status/query` + `X-Total-Count`）、`GET/PATCH /api/findings/{id}`、`PUT /api/findings/{id}/reproduction`、`GET/POST /api/findings/{id}/traffic`、`GET/POST /api/findings/{id}/attachments`、`GET /api/attachments/{id}/content`、`DELETE /api/attachments/{id}`、`GET /api/traffic`、`GET /api/traffic/{id}`、`GET /api/traffic/{id}/body`、`GET /api/tasks/{id}/report?format=md|json|sarif`
- **源码审计、审批与自动化**：`GET/POST /api/sources`、`GET /api/approvals`、`POST /api/approvals/{id}/decision`、`POST /api/approval-grants/{id}/revoke`、`GET /api/attack-edges`、`POST /api/attack-edges/{id}/review`、`GET /api/audit-logs`、`GET/POST /api/schedules`、`PATCH/DELETE /api/schedules/{id}`、`POST /api/schedules/{id}/run-now`
- **知识中枢、情报与能力包**：`GET /api/knowledge/overview`、`GET/POST /api/knowledge/items`、`POST /api/knowledge/items/{id}/review`、`POST /api/knowledge/items/bulk-review`、`POST /api/knowledge/import`、`GET/POST /api/knowledge/relations`、`GET /api/knowledge/vulnerabilities|rules|validators|playbooks`、`GET /api/knowledge/live-sources`、`POST /api/knowledge/live-query`、`GET/POST /api/knowledge/fingerprints`、`GET /api/tasks/{id}/fingerprints|knowledge-matches|hypotheses|learning`、`POST /api/hypotheses/{id}/status`、`GET/POST /api/intel/connectors`、`POST /api/intel/connectors/{id}/run`、`GET/POST /api/knowledge/evaluations`、`GET /api/agent-capabilities`、`POST /api/agent-capabilities/{id}/enabled`
- **MCP 与模型设置**：`GET /api/mcp/catalog`、`POST /api/mcp/servers`、`PATCH/DELETE /api/mcp/servers/{id}`、`POST /api/mcp/servers/{id}/refresh`、`GET/POST /api/model-profiles`、`PUT/DELETE /api/model-profiles/{id}`、`POST /api/model-profiles/{id}/activate|test`、`POST /api/model-profiles/probe-all`、`GET/PUT /api/settings`、`POST /api/settings/test-model`、`GET /api/tools`
- **开发兼容与内置靶场**：`POST /api/external-runs`（开发兼容接口，不进入产品主导航）、`GET /lab/demo` 及靶场端点

---

## 首版明确未做

- Nuclei 远程模板自动更新与未经审查的任意模板导入；
- 通用代码依赖漏洞数据库与全量供应链 CVE 自动匹配；
- 多目标并发任务与分布式调度队列；
- 完全无边界自主协作（当前自主协作仍受授权快照、预算与受控工具协议约束）；
- 通用第三方插件运行时；
- 多用户登录认证与团队 RBAC 角色体系（已预留结构，不在本阶段启用）；
- MCP OAuth 授权码 / PKCE 与远程服务自动安装；
- PDF 报告导出（当前已支持 Markdown、结构化 JSON、SARIF 2.1.0）。

---

## 进阶文档导航

- [系统架构与上游映射](docs/architecture.md)
- [Agent 团队边界与工作流保证](docs/agent-team.md)
- [资产图 × 探索图双图设计](docs/dual-graph.md)
- [流量证据与绑定规范](docs/traffic-evidence.md)
- [受控研究沙箱说明](docs/research-sandbox.md)
- [MCP 与 Agent 集成设计](docs/mcp-agent-integration.md)
- [内置工具链安装与排错](docs/toolchain.md)
- [漏洞知识中枢演进方案](docs/knowledge-evolution-plan.md)
- [基准评测基线说明](docs/benchmark-baseline.md)
- [BaaRai/ARTEX 技能审计记录](docs/ba-rai-artex-skill-audit.md)
- [上游开源能力包审计记录](docs/upstream-capability-audit.md)
- [外部发现 API 与 Runner 契约](docs/external-discovery-api.md) / [Runner 契约](docs/runner-contracts.md)
