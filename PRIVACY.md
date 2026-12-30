# Privacy & Zero-Telemetry Commitment / 隐私与零后门承诺

## 1. Zero Silent Telemetry / 默认零遥测、零静默上报
- **墨刃（AIPentest）不包含任何隐藏遥测、埋点、自动崩溃上报或后台回连逻辑。**
- 所有数据（授权单位、任务记录、HTTP 流量、发现台账、模型 API Key、自定义技能与提示词）均**仅存储在你的本机 SQLite 数据库与本地数据目录**中。

## 2. Explicit Network Boundaries / 明确的网络外联清单
本平台仅会在以下 **3 种由你显式配置或主动触发的场景** 发起网络请求，无任何其他隐式外联：

1. **你配置的 LLM 模型接口**：仅向你在「设置 → 模型列表」或本地 Codex 配置中显式指定的 API Base URL 发送推理请求。
2. **你显式授权的测试目标**：仅向当前授权单位 `scopes` 白名单范围内的目标发起受控探测与验证请求（超出范围的请求会被网关直接拦截）。
3. **你主动启用或点击的外部集成**：例如你在「知识中枢」手动点击采集外部情报源/实时查询，在「设置 → 仓库更新提醒」手动点击「检查更新」访问 GitHub Compare API，或在「技能·工具 → MCP 市场」手动接入的外部 MCP 服务。

仓库更新检查只比较当前提交与 GitHub 分支，不会自动拉取、修改或上传本地代码。WebUI 启动时仅读取本地缓存状态，不发起 GitHub 请求。

## 3. How to Share Feedback Safely / 如何安全地反馈报错与建议
为了在**完全不留后门**的前提下持续改进项目，平台采用 **「本地生成脱敏诊断信息 + 用户审查后手动提交」** 模式：

1. 打开平台左侧「**帮助文档（Help）**」→「**脱敏诊断与社区反馈**」，点击「**生成脱敏诊断信息**」；
2. 该接口（`GET /api/system/diagnostics`）**纯本地只读运行**，仅输出平台版本、OS/Python 版本、数据库 Schema 版本、工具可用性（Docker/Playwright 等布尔值）及自动剥离 URL/IP/路径/密钥后的摘要；
3. 你可以先逐字检查生成的 Markdown 文本确认无任何敏感信息，再手动复制到 GitHub Issue（Bug Report / Feature Request / Usage Feedback）或 Discussions 中。
