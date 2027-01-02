<h1 align="center">墨刃 · MoRen</h1>

<p align="center">
  <b>让 AI 渗透测试，有证据地思考。</b>
</p>

<p align="center">
  开源、零遥测、本地单进程运行的 AI 渗透测试工作台。<br>
  将多引擎 Agent 协同、真实安全工具链与严格证据门禁结合，<br>
  专为合法授权的攻防演练与企业安全评估打造。
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-9a7b4f" alt="License: AGPL-3.0"></a>
  <a href="PRIVACY.md"><img src="https://img.shields.io/badge/telemetry-zero-2e7d5b" alt="Zero Telemetry"></a>
  <a href="https://mr.bigmouse.me"><img src="https://img.shields.io/badge/website-mr.bigmouse.me-1a1917" alt="Website"></a>
  <a href="https://x.com/dahaozi130"><img src="https://img.shields.io/badge/X-@dahaozi130-1a1917" alt="Author X"></a>
</p>

<p align="center">
  <a href="https://mr.bigmouse.me">官方网站</a>&emsp;
  <a href="https://x.com/dahaozi130">作者 X (@dahaozi130)</a>&emsp;
  <a href="#快速开始">快速开始</a>&emsp;
  <a href="PRIVACY.md">零遥测承诺</a>&emsp;
  <a href="docs/architecture.md">架构文档</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/01-home-dark.png">
    <img src="docs/assets/readme/01-home-warm.png" width="100%" alt="墨刃工作台主界面（自动适配 GitHub 暗色/亮色主题）">
  </picture>
</p>

## 工作方式

<table>
  <tr>
    <td width="33%" valign="top">
      <b>1. 划定授权边界</b><br><br>
      选定授权单位并冻结范围快照与预算。所有请求、API Recon、表单上传与浏览器验证都会在唯一边界门禁强制校验，绝不越界。
    </td>
    <td width="33%" valign="top">
      <b>2. 多引擎并行推进</b><br><br>
      内置 <b>Codex Lead（默认）/ Agent Loop / Native</b> 三引擎与并行问题域 Worker，调度 Nuclei、Semgrep、Playwright、OOB Oracle 与 218+ 技能包协同探测。
    </td>
    <td width="33%" valign="top">
      <b>3. 证据裁决与交付</b><br><br>
      高危载荷精确绑定参数哈希等待人工审批；<code>CONFIRMED</code> 必须经 <code>VerificationSpec</code> 与独立 <b>Evidence Verifier</b> 复核，输出脱敏原始流量与 MD / JSON / SARIF 报告。
    </td>
  </tr>
</table>

### 授权范围与端口规则（A 方案）

- **主机级授权**：裸 IP、`/32` 或包含该 IP 的 CIDR 表示授权该主机的全部 TCP 端口；Nmap 只会扫描任务指定的这一台主机，不会扩散扫描整个网段。
- **入口级授权**：`https://host:port/path` 只授权该协议、主机、端口和路径前缀，跨端口或跨路径请求会被拒绝。
- **端口扫描**：IP 目标先做全 TCP 端口发现，再对开放端口做轻量服务识别；域名目标只扫显式授权端口或 Top 50。
- **Web 端口约束**：Nmap 识别出的 Web 端口会写入 `port_scan.web_ports` 与 `services[].web/scheme`。`probe`、`probe_batch`、`probe_race`、`waf_probe`、`login`、`browser_recon`、`browser_verify` 与 `verify_spec` 均支持 `port` / `scheme`，但只允许入口端口或已识别的 Web 端口；非 Web 端口会在发请求前明确拒绝，不会产生 HTTP 流量或虚假证据。
- **透明缺口**：Nmap 未安装或扫描失败时，任务事件与覆盖信息会记录明确错误和安装方式（`brew install nmap` / `sudo apt install -y nmap`），不会把未扫描伪装成已完成。

## 为什么是墨刃

- **有证据才确认，绝不“嘴炮报洞”。** 模型只能提出探针与分析，永远不能把候选直接改写为 `CONFIRMED`。内置 `VerificationSpec` 多步验证门禁（自动拒绝 `404/410` 及状态不匹配误报），每条确认发现必须绑定脱敏后的 `baseline / proof / verification` 原始流量。
- **高危动作你说了算。** 安全读取自动执行；写操作与 SQLi / XSS / SSRF / 上传等高危载荷精确绑定规范化参数哈希，改动任意字段都需重新审批。主模型禁用宿主机 Shell，本地分析命令仅在无网、只读、非 root 的 Docker 沙箱 `sandbox_exec` 中运行；同时内置 **WAF 指纹识别与有界变异**，检测到疑似**蜜罐**时自动进入只读隔离模式并在界面与报告中警示。
- **黑盒、白盒、SPA 与盲打全链路。** 覆盖同源侦察、JS/OpenAPI 静态解析、HTML 表单与 `multipart/base64` 文件上传探测、受控 Playwright `browser_verify`、OOB 盲打回连、L2 双身份越权对比、白盒源码隔离审计与 SCA 自动记录。
- **未测不等于安全，过程完全透明。** 资产图 × 探索图 × 9 类问题域覆盖矩阵清晰呈现已测、发现与缺口；工具未安装或模型报错绝不伪装成功，运行中支持随时纠偏（Steering）与多轮追问。
- **你的数据只留在你的机器。** 单进程 FastAPI + SQLite，无云端账号、无后台埋点（见 [PRIVACY.md](PRIVACY.md)）；帮助页可一键导出脱敏诊断信息用于安全提交 GitHub Issue。

## 界面一览

<table>
  <tr>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/06-execution-dark.png">
        <img src="docs/assets/readme/06-execution-warm.png" width="100%" alt="原始执行轨与证据面板">
      </picture>
      <sub><b>原始执行轨</b> · 阶段 DAG、实时执行轨迹、证据面板与多格式导出</sub>
    </td>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/07-board-dark.png">
        <img src="docs/assets/readme/07-board-warm.png" width="100%" alt="协作画板与资产探索双图">
      </picture>
      <sub><b>协作画板</b> · 多角色编排关系图、证据簇与资产×探索双图</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/02-findings-dark.png">
        <img src="docs/assets/readme/02-findings-warm.png" width="100%" alt="成果与资产台账">
      </picture>
      <sub><b>成果与资产</b> · 指纹去重、脱敏流量绑定与 SARIF 导出</sub>
    </td>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/03-tasks-dark.png">
        <img src="docs/assets/readme/03-tasks-warm.png" width="100%" alt="任务中心与一键复测">
      </picture>
      <sub><b>任务中心</b> · 多引擎追踪、覆盖矩阵与一键复测差异</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/04-knowledge-dark.png">
        <img src="docs/assets/readme/04-knowledge-warm.png" width="100%" alt="漏洞知识中枢">
      </picture>
      <sub><b>知识中枢</b> · NVD / KEV / EPSS 实时查询与规则审核流转</sub>
    </td>
    <td width="50%" align="center">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/05-approvals-dark.png">
        <img src="docs/assets/readme/05-approvals-warm.png" width="100%" alt="审批与审计日志">
      </picture>
      <sub><b>审批与审计</b> · 参数哈希审批门禁与全量操作审计</sub>
    </td>
  </tr>
</table>

## 对比传统方式

| 传统扫描 / 普通套壳 LLM | 使用墨刃 (MoRen) |
|---|---|
| 动辄误报几十条，没有原始报文根本没法复现 | 每条 `CONFIRMED` 绑定脱敏原始流量与独立验证器裁决 |
| 给 AI 开 Shell 怕扫挂业务或越界打到外站 | 冻结授权快照 + 参数哈希人工审批 + 无网只读研究沙箱 |
| 扫完只给一份静态列表，不知道哪些模块根本没测 | 9 类问题域覆盖矩阵 + 资产/探索双图，明确“未测不等于安全” |
| 依赖重型 K8s / PG 集群，或者必须上传数据到第三方云 | 单进程 FastAPI + SQLite 本地运行，零遥测、AGPL-3.0 开源 |
| 修复后重测靠人肉逐条翻历史记录 | 一键同配置复测，按漏洞指纹自动对比已修复/持续存在/新增 |

## 快速开始

环境要求：**Node.js 22+**、**Python 3.11+**、[`uv`](https://docs.astral.sh/uv/)（Docker 与 Playwright 仅在启用研究沙箱、STDIO MCP 或浏览器验证时可选）。

```bash
# 1. 克隆项目
git clone https://github.com/markmini1234/MoRen.git && cd MoRen

# 2. 一键安装依赖、构建前端并启动本地服务（默认 http://127.0.0.1:8000）
./start.sh

# 3. 可选：安装固定版本托管安全工具链（Nuclei / Semgrep / ZAP / Nmap）
./scripts/install-toolchain.sh --all && ./scripts/doctor.sh
```

- **零依赖演练**：首次启动自带本地授权靶场 `http://127.0.0.1:8000/lab/demo`，在对话页点击「本地靶场演示」即可跑通完整证据链（3 条 `CONFIRMED` + 4 条 `NEEDS_REVIEW`）。
- **模型与双语**：在侧栏底部「设置」添加任意 OpenAI-compatible 模型档案（无模型时运行确定性基线）；界面支持 **黑金暗夜 / 暖金白昼** 主题与 **中/英双语** 切换。
- **常用命令**：`make dev`（热重载）· `make test`（单测与构建）· `make e2e` · `make benchmark` · `make backup`。

## 进阶文档

<p>
  <a href="docs/architecture.md">系统架构</a> ·
  <a href="docs/agent-team.md">Agent 团队边界</a> ·
  <a href="docs/dual-graph.md">资产×探索双图</a> ·
  <a href="docs/traffic-evidence.md">流量证据规范</a> ·
  <a href="docs/waf-bypass.md">WAF 指纹与变异</a> ·
  <a href="docs/research-sandbox.md">研究沙箱</a> ·
  <a href="docs/toolchain.md">工具链说明</a> ·
  <a href="docs/knowledge-packs.md">知识包与环境安装</a> ·
  <a href="docs/mcp-agent-integration.md">MCP 集成</a> ·
  <a href="PRIVACY.md">零遥测承诺</a> ·
  <a href="THIRD_PARTY_NOTICES.md">第三方声明</a>
</p>
