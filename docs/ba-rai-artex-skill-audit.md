# BaaRai/ARTEX 源码与技能审计

## 核验基线

- 仓库：<https://github.com/BaaRai/ARTEX>
- 固定提交：`5265fc1619dff6dcbe8ad6b77ba5f582534f7101`
- 提交时间：2026-12-18（仓库时区）
- 许可证：AGPL-3.0；与本项目 AGPL-3.0-only 的合规方向一致
- 审计范围：仓库根目录、`README.md`、`LICENSE`、`agent/`、`db/`、`guard/`、`intercept/`、`evidence/`、`traffic/`、`server/` 与 `skills/` 下全部 17 个目录

`skills/` 共 17 个技能目录、5,259 行 Markdown。BaaRai/ARTEX 的原生实现使用 Go
Planner/Worker、覆盖前沿、逐工具门禁、流量代理和证据库，并在 Agent 运行时通过
`Skill` 工具按名称加载技能。它不是单个提示词仓库，技能内容与其原生工具名和运行环境
高度绑定。

## 不能直接原样复制的原因

本项目当前采用 SQLite 能力目录和“按任务上下文选择少量能力包”的机制，并非 ARTEX 的
文件系统技能注册表和 `Skill` 工具。若把上游 17 份 Markdown 原样注册，Agent 会看到本项目
不存在的工具名和环境假设，例如：

- `record_fact`、`traffic_search`、`bind_finding_traffic`、`proof_goal`
- `ingest_scan_output`、`ingest_android_surface`、`ingest_bbot`
- `artex-android-surface`、`artex-adb`、`ghidra_*`、`mcp__rea__*`
- `dnslog`、`diff_identity`、`traffic_ai_surface`

因此本批次采用“保留来源和固定提交、提取方法论、改成本项目可执行的约束”的方式。
没有复制或执行上游脚本，也没有把外置 sidecar 当作已安装能力。

## 17 个技能逐项处置

| 上游技能 | 能力重点 | 处置 | 原因 |
|---|---|---|---|
| `ai-app-security` | LLM、RAG、工具链与 MCP 的间接注入、跨租户泄露、确定性回连和逐次授权 | 已内化 | 内容具有明确影响门槛，适合作为本项目 AI 安全技能；已去掉 ARTEX 专用工具名并改用本项目的身份、证据和范围约束 |
| `android-device` | ADB 运行期组件、Provider、WebView、日志和存储证据 | 暂不内置 | 依赖 ARTEX 的单任务 ADB broker、设备绑定和 Android 工作流；本项目没有对应适配器，直接启用会诱导 Agent 假设设备可用 |
| `android-surface` | APK manifest、权限、组件、深链、网络安全配置和离线静态提取 | 暂不内置 | 依赖 `artex-android-surface` 与 `ingest_android_surface`；应先在安卓适配器中实现等价工具，再引入技能 |
| `api-recon` | 前端 JS、chunk、参数调用链、运行时 API 和 WebSocket/SSE 枚举 | 仅参考，不原样引入 | 现有 `third_party/artex-global/skills/api-recon` 已作为参考；BaaRai 版本补充较新，但脚本默认关闭 TLS 校验、关闭 Chromium 沙箱、使用 `--ignore-certificate-errors`，并依赖客户端登录态伪造与 mock，不能直接作为本项目执行器 |
| `api-security` | BOLA/BFLA、JWT/OAuth、GraphQL、WebSocket/SOAP 和速率限制边界 | 仅参考 | 已由 Hack Skills 的 API/Auth/JWT/GraphQL 技能、Recon Skills 的 `hunt-api-misconfig` 和本项目认证授权核心技能覆盖；重复注册会挤占按需选择名额 |
| `bbot-recon` | BBOT 事件图、被动/主动模式和范围距离分流 | 暂不内置 | 依赖固定版本 `bbot`、内置模块和 `ingest_bbot`；在当前轻量模式中不存在，需先增加可选适配器与可用性门禁 |
| `codeaudit` | 全入口清单、共享防御目录、全调用点追踪、跨存储/响应传播、全仓反证与完整性对账 | 已内化 | 相比现有“入口到 sink”基础技能，补充了完整性台账、所有出站参数、调用者回溯和同形模式回归，适合源码审计主链 |
| `edr-bypass-re` | EDR/AV 遥测、用户态 hook、ETW、AMSI 与隔离实验室评估 | 不内置 | 需要专用 Windows 实验环境和红队测试合同，超出当前 Web/源码产品边界，且误触发风险高 |
| `finding-evidence` | 证据绑定、精确引用、状态变化、负证据、复测和不伪造流量 | 已内化 | 与本项目 Finding、流量绑定、响应哈希和复核状态直接对应；已改成现有 Web、源码和工具证据字段 |
| `ghidra` | 通过 Ghidra sidecar 做二进制静态分析 | 暂不内置 | 依赖未配置的 Ghidra 服务及 `ghidra_*` 工具；直接启用会误导 Agent 声称已反编译 |
| `gsc-sast` | 通过 Docker GSC MCP 做 SAST/SCA/secret scan 与 PoC 沙箱验证 | 暂不内置 | 依赖 Docker、GSC 镜像和额外内核权限配置，不符合当前轻量模式和默认隔离边界；未来可作为显式 MCP 能力接入 |
| `nuclei-scan` | 策略门控的模板扫描、危险标签排除、命中降级和独立复现 | 已内化 | 本项目已有受限本地 Nuclei 适配器；已把“模板命中只是线索、未安装/未执行不得算无漏洞、不得启用 OAST/DAST”写入技能步骤 |
| `patch-diff` | 从修复补丁定位新增边界和根因，用未修复/修复版本对照验证 | 已内化 | 上游二进制分支依赖 Ghidra/rea；本项目只保留可用的源码/提交差异方法，明确无法执行时标记静态未验证 |
| `playwright-cli` | Playwright CLI 浏览器会话、网络快照和调试 | 仅参考 | 已在 `third_party/artex-global/skills/playwright-cli` 保留参考版本；本项目浏览器与流量由自身运行时负责，避免重复入口 |
| `rea` | 通过宿主 MCP 对二进制和包做静态结构分析 | 暂不内置 | 依赖外部 `mcp__rea__*` 服务与宿主机路径映射；只有做成显式可选 MCP 依赖后才适合启用 |
| `scopesentry` | ScopeSentry MCP 的项目、任务、模板和资产操作 | 仅参考 | 已在 `third_party/artex-global/skills/scopesentry` 保留；需要用户自行配置 ScopeSentry MCP，不应默认进入 Agent 上下文 |
| `third-party-code-review` | 下载/安装/运行外部代码前的审批、哈希、行为审查和拒绝规则 | 已内化 | 与本项目审批门和供应链风险直接相关；已去掉 ARTEX 固定路径假设，改为平台的来源、哈希、网络、文件、凭据和绕过禁令 |

## 本批次实际新增

在 `backend/app/agent_capabilities.py` 中新增来源 `BaaRai/ARTEX`，并登记 6 个改编技能：

1. `skill-artex-codeaudit` — 源码审计完整性闭环
2. `skill-artex-finding-evidence` — 证据绑定与结论完整性
3. `skill-artex-ai-app-security` — LLM、RAG 与 MCP 边界验证
4. `skill-artex-nuclei-triage` — Nuclei 命中分级与独立复现
5. `skill-artex-patch-recovery` — 补丁差异还原漏洞根因
6. `skill-artex-third-party-review` — 第三方代码与工具准入复核

每个技能保留上游仓库、固定提交、源文件 URL、许可证；内容仅保存改写后的步骤、必需证据
和停止条件，进入现有“技能·工具 → 技能管理”的搜索、启停和按需注入流程。

## 从运行时源码确认的设计取舍

- BaaRai/ARTEX 的技能按名称懒加载，技能清单只有名称进入系统提示；本项目按关键词选择摘要，
  所以不能把过多重复技能常驻，否则会降低选择准确率。
- BaaRai/ARTEX 的扫描和采集工具会把结果先写成事实/覆盖，再由证据门禁决定是否成为 Finding。
  本项目已有相同的“线索不等于确认”方向，因此新增技能只强化证据和停止条件，不引入自动确认。
- BaaRai/ARTEX 的 `api-recon` 参考脚本并非可直接信任的产品代码。脚本中的 TLS 校验关闭、
  浏览器无沙箱、客户端登录态 mock 和宽泛异常吞错均与网络安全及本项目的 fail-closed 约定冲突。
  本次只吸收其“静态 chunk + 运行时参数样本 + 置信度分级”的方法论，不复制脚本。
- 需要外部工具、sidecar 或设备的目标技能保留为后续适配器需求，不能在工具不可用时伪装为已完成。
