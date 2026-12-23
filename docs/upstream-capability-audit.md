# 开源 AI 渗透项目能力审计与内化记录

本批次核对 17 个上游仓库的 README、许可证、提示词、技能、编排与验证代码。
项目采用适配后的工作流和中文提示词，不直接注入未经审核的第三方原始文本。
上游中的“无需确认授权”“绕过安全拒绝”“自动执行攻击命令”等条款未内化，
仍由本项目的授权范围、影响等级、审批门和证据协议控制。

| 项目 | 许可证 | 主要能力 | 内化方向 | 主要上游位置 |
|---|---|---|---|---|
| Strix | Apache-2.0 | 根 Agent 编排、技能动态加载、反证、修复验证 | 主控编排、闭包状态、反证技能、修复技能 | `strix/agents/prompts/*.jinja`、`strix/skills/**/SKILL.md` |
| Shannon | AGPL-3.0 | 白盒源码分析、漏洞类别专项、利用证明 | 源码数据流、认证授权、验证提示词、报告约束 | `apps/worker/prompts/`、`plugins/shannon/skills/shannon/SKILL.md` |
| PentAGI | MIT | 多角色分工、任务生成/修正、长期记忆、经验匿名化 | 任务规划、计划修正、子 Agent、记忆提炼 | `backend/pkg/templates/prompts/` |
| NeuroSploit | MIT | 213 个 Agent playbook、攻击链、独立复验 | 攻击链、漏洞专项、AI/插件安全审计、证据输出 | `agents_md/vulns/`、`agents_md/chains/`、`agents_md/ai/` |
| Pentest Swarm AI | AGPL-3.0 | 黑板协作、信息素调度、非 LLM 验证、检测链 | 多 Agent 协作、攻击链、安全验证边界 | `internal/agent/`、`chains/*.yaml` |
| RAPTOR | MIT | 假设驱动审计、工具落地、A-F 可利用性验证 | 分层验证、反证、源码证据、工具约束 | `.claude/agents/`、`.claude/skills/audit/`、`.claude/skills/exploitability-validation/` |
| RedAmon | MIT | 资产图、白盒假设、社区技能、CodeFix | 攻击面、社区漏洞工作流、源码与实时证据对账、修复 | `agentic/community-skills/`、`agentic/code_intel/prompting.py`、`agentic/cypherfix_codefix/prompts/` |
| HexStrike AI | MIT | MCP 能力层、150+ 工具、选择/参数优化/回退 | 工具选择、参数边界、失败分类与有界回退 | `hexstrike_server.py` 中 decision/optimizer/recovery 模块 |
| Xalgorix | Apache-2.0 | 22 阶段方法论、确定性 verifier、深度优先 | 范围门、验证策略、指令优先级、压缩与收敛 | `internal/agent/agent_prompt.go`、`internal/agent/directives.go`、`internal/tools/skills/data/` |
| Decepticon | Apache-2.0 | 专业角色、验证质量门、技能来源注册 | 独立验证、技能来源和冲突治理、工具质检 | `packages/decepticon/decepticon/agents/`、`packages/decepticon-core/decepticon_core/registry/skills.py` |
| PentestGPT | MIT | Supervisor/Executor、类型化任务、精确收据 | 任务状态机、证据切片、失败不自动重放、恢复 | `pentestgpt_agent/src/pentestgpt_agent/agents.py`、`loop.py`、`memory.py` |
| Pentest Copilot | MIT | 能力注册、浏览器/Burp/Kali、子 Agent | 子 Agent 契约、浏览器流量证据、领域战术 | `backend/src/utils/copilot/prompts.ts`、`backend/src/services/subagent.manager.ts` |
| AI-OPS | MIT | ReAct 白板、技能加载、提示词注册、命令白名单 | 白板式事实、按需技能、防无效循环 | `ai_ops/core/prompt/`、`ai_ops/core/tools/load_skill/bundled/` |
| AutoPentester | MIT | 规划/生成/解析/验证分离、树状任务 | 有界任务树、结果解析、知识库建议 | `pentestgpt/prompts/`、`pentestgpt/utils/agent_factory.py` |
| Nebula | BSD-2-Clause | 策略化范围、命令收据、长期记忆、最小指令 | 范围门、命令收据、记忆、人工审批边界 | `docs/design/`、`src/nebula/v3/harness_instructions.py`、`.agents/skills/` |
| Floki | MIT | Dapr 长流程、事件协作、持久状态 | 检查点、恢复、异步状态机设计参考 | `cookbook/workflows/` |
| TARS | MIT | Web/网络/研究/报告角色和工具适配 | 工具操作角色、报告分工原型 | `tars/agents.py` |
| BaaRai/ARTEX | AGPL-3.0 | Planner/Worker 事件运行时、覆盖前沿、流量证据、源码审计与 AI 安全技能 | 源码审计完整性、证据绑定、LLM/RAG/MCP、Nuclei 复现、补丁根因和第三方代码准入 | `agent/planner.go`、`agent/worker.go`、`db/coverage_frontier.go`、`skills/*/SKILL.md` |

## 内置能力包

当前生成 218 个技能包和 16 个提示词包（其中 192 个来自 Hack Skills / Recon Skills，
26 个为原生适配或上游方法改写），来源锚定在
`backend/app/agent_capabilities.py`。每项都保存：

- 来源项目、源码 URL、许可证和上游 commit；
- 适用任务类型与检索关键词；
- 技能的执行步骤、必需证据和停止条件；
- 提示词的角色、行为约束、输出契约和安全边界；
- 是否启用的运行状态与审计记录。

启用项按 Web/源码任务、阶段关键词和治理类别选择少量进入 Agent 上下文，
不会将所有提示词一次性注入。停用项不会参与后续任务。

BaaRai/ARTEX 的 17 个上游技能已逐项审计：6 个可安全平台化后内置，4 个与现有参考或
技能重复，7 个因需要外部工具、设备、Windows 实验室或会引入不安全默认值而暂不启用。
完整处置见 [ba-rai-artex-skill-audit.md](ba-rai-artex-skill-audit.md)。
