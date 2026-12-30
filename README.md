# 墨刃 (MoRen) · AI 渗透测试平台

> **Native Agent · Evidence First · Authorized Only · Zero Telemetry**

🌐 **官方网站**：[https://mr.bigmouse.me](https://mr.bigmouse.me)  
𝕏 **作者 X (Twitter)**：[@dahaozi130](https://x.com/dahaozi130)  
🔒 **隐私承诺**：[PRIVACY.md](PRIVACY.md)（默认零遥测、零静默上报） · **开源协议**：AGPL-3.0-only

---

**墨刃** 是一个轻量、可验证、可审计的开源 AI 渗透测试工作台。单进程本地运行（FastAPI + SQLite + React），不依赖重型底座，将多引擎 Agent 协同、真实安全工具链与严格证据门禁结合，专为**合法授权**的攻防演练与企业安全评估打造。

![墨刃系统架构图](docs/assets/aipentest-architecture.svg)

## 核心能力

- **三执行引擎 + 7 角色 DAG**：支持 **Codex Lead Agent（默认）/ Agent Loop / Native 流水线** 三引擎与并行问题域 Worker，按持久化 DAG 分工协作；支持运行中纠偏（Steering）、操作员问答与多轮追问。
- **证据优先（Evidence First）**：内置 `VerificationSpec` 多步验证与严格门禁（自动拒绝 `404/410` 及状态不匹配误报）；`CONFIRMED` 发现必须由独立 `Evidence Verifier` 复核并绑定脱敏后的 `baseline / proof / verification` 原始流量，证据不完整自动降级为 `NEEDS_REVIEW`。
- **黑盒 · 白盒 · SPA · OOB 全链路**：覆盖同源侦察、JS/OpenAPI 静态 API Recon、HTML 表单与 `multipart/base64` 文件上传探测、受控 Playwright `browser_verify`、OOB 盲打回连、L2 双身份越权对比，以及隔离快照白盒源码审计与 SCA 自动记录。
- **安全护栏与参数级审批**：任务冻结授权范围快照；安全读取自动放行，状态变更与注入/XSS/SSRF 等风险载荷精确绑定规范化参数哈希进入人工审批；主模型禁用宿主机 Shell，本地命令仅在无网、只读、非 root 的 Docker 沙箱 `sandbox_exec` 中执行；内置 WAF 变异梯度与蜜罐自动隔离。
- **统一工具链与知识中枢**：原生编排 `Nuclei / Semgrep / Nmap / ZAP / CodeQL`、内置 218 个审计内化技能包与 16 个提示词包（支持自定义导入与只读 MCP）；知识中枢支持 NVD / CISA KEV / EPSS / OSV 实时情报查询、TargetContract 与 9 类问题域覆盖矩阵，支持一键复测差异与 **Markdown / JSON / SARIF 2.1.0** 导出。
- **开箱即用 & 零遥测**：支持无模型确定性基线或接入任意 OpenAI-compatible 模型；内置黑金暗夜 / 暖金白昼主题与中英双语 UI；纯本地存储，帮助页可一键生成脱敏诊断信息用于提交 GitHub Issue。

## 快速开始

环境要求：**Node.js 22+**、**Python 3.11+**、[`uv`](https://docs.astral.sh/uv/)（Docker 与 Playwright 仅在启用研究沙箱、STDIO MCP 或浏览器验证时可选）。

```bash
# 1. 克隆仓库
git clone https://github.com/markmini1234/MoRen.git && cd MoRen

# 2. 一键安装依赖、构建前端并启动本地服务（默认 http://127.0.0.1:8000）
./start.sh

# 3. 可选：安装固定版本托管安全工具链（Nuclei / Semgrep / ZAP / Nmap）
./scripts/install-toolchain.sh --all && ./scripts/doctor.sh
```

- **零依赖体验**：首次启动自带「本地授权靶场」（`http://127.0.0.1:8000/lab/demo`），在对话页点击「本地靶场演示」即可跑通完整证据链（3 条 `CONFIRMED` + 4 条 `NEEDS_REVIEW`）。
- **模型配置**：在侧栏底部「设置」添加 OpenAI-compatible 模型档案（API Key 仅保存在本机 SQLite，不回传明文），也可通过复制 `.env.example` 为 `.env` 配置环境变量。
- **API 文档**：启动后访问 <http://127.0.0.1:8000/docs>。

## 常用命令

```bash
make dev         # 开发模式（FastAPI 热重载 + Vite）
make test        # 后端 pytest + 前端构建检查
make e2e         # Playwright 端到端测试
make benchmark   # 准确率与覆盖率基准评测
make backup      # 创建 SQLite 安全备份（恢复：./scripts/restore.sh <file>）
```

## 安全边界与隐私

- **严格授权范围**：每次请求前校验授权快照，禁止越界目标、目录回溯、伪造 Host 与云元数据地址（`169.254.0.0/16`）；不自动跟随重定向，不自动执行爆破、DoS 或 L4 主机破坏。
- **本地加固**：默认仅绑定 `127.0.0.1`；API 令牌 `0600` + `HttpOnly / SameSite=Strict` Cookie；强制 Host / Origin 与 SSRF 内网拦截；证据自动脱敏凭据。
- **零遥测承诺**：除你显式配置的模型 API、授权测试目标与手动触发的情报/MCP 集成外，无任何后台回连。详见 [PRIVACY.md](PRIVACY.md)。

## 进阶文档

详细设计与审计记录请参阅 `docs/` 目录：

- [系统架构与上游映射](docs/architecture.md) · [Agent 团队边界](docs/agent-team.md) · [资产图 × 探索图](docs/dual-graph.md)
- [流量证据规范](docs/traffic-evidence.md) · [受控研究沙箱](docs/research-sandbox.md) · [工具链安装与排错](docs/toolchain.md)
- [MCP 与 Agent 集成](docs/mcp-agent-integration.md) · [漏洞知识中枢演进](docs/knowledge-evolution-plan.md) · [基准评测基线](docs/benchmark-baseline.md)
- [开源能力包审计](docs/upstream-capability-audit.md) · [第三方开源声明](THIRD_PARTY_NOTICES.md)
