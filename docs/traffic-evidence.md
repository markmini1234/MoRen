# 流量记录、证据绑定与审批门

## 流量记录

- 原生 Recon 与 HTTP Evidence Probe 的每个实际响应写入 `traffic_exchanges`。
- 统一侦察链（`run_recon_pipeline`）的首页、robots、favicon、JS、OpenAPI 与主动路径探测同样入库，`tool_id='recon'`；`coverage.recon_traffic.recorded` 记录本轮写入条数，用于核对“侦察请求数 = 入账条数”。
- 元数据包含任务、工具、方法、主机、URL、状态码、安全响应头、正文哈希、大小、耗时、截断标记和安全正文预览。
- 原始响应正文保存在 `data/traffic/<organization>/<task>/<exchange>-response.bin`，目录 0700、文件 0600。
- 响应正文预览会隐藏常见密码、Token、API Key、私钥赋值和 Bearer 凭证；Cookie 与 Authorization 等头不会原文入库。
- 查询接口支持任务、主机和关键词筛选，并返回 `X-Total-Count`。

## Finding 证据绑定

- `finding_traffic_bindings` 将 Finding 与同任务流量交换关联，角色支持 `baseline`、`proof`、`verification`、`supporting`。
- 原生 Web 探针会优先根据 Finding evidence 中的 `request_key`（方法、路径、查询参数、请求头与请求体摘要）绑定精确请求；只有旧证据缺少 `request_key` 时才回退到 URL。确认项使用 `proof`，待复核项使用 `verification`。
- 手动绑定接口拒绝跨任务引用，防止把另一个任务的流量作为本任务证据。
- 同一 Finding、流量和角色重复绑定时更新说明，不生成重复关系。
- MCP `login` 在 `credential_source="guess"`（默认值）且登录成功时自动登记一条 CWE-521 弱口令 Finding（`related_cwe` 含 CWE-798），证据与复现步骤都绑定成功登录的 `exchange_id`，口令只以“首字符 + 掩码”形式入库；`discovered` / `operator` 来源不自动落 Finding。

## 审批门

- 工具执行前统一经过 `tool_guard.py`；硬拒绝规则的优先级高于人工审批。
- 安全 GET/HEAD/OPTIONS 读取自动执行；POST/PUT/PATCH/DELETE、语义型 GET 修改动作及携带 SQL 注入、XSS、命令/模板注入、路径遍历、NoSQL 注入或 SSRF 载荷的请求进入人工审批。
- L3 工具默认必须存在与具体请求参数哈希匹配的已批准审批记录；同一工具的其他 L3 请求不会被顺带放行。审批状态只由审批接口写入。
- 操作员可在对话事件或审批页显式扩大授权：“同类全部同意”仅覆盖当前会话内相同工具和相同风险类别；“本会话全部同意”覆盖当前会话后续 L3 审批。扩大授权会持久化并可撤销，硬拒绝规则、授权范围校验以及此前明确拒绝的动作仍然优先。
- 审批通过后按原结构和原参数执行；审批被拒绝时，当前 HTTP 请求不发送，Worker 继续处理剩余安全检查。请求方法、路径、查询参数、Header、Content-Type 或请求体发生变化时必须重新审批。
- 工具门禁记录风险类别、请求摘要哈希、审批 ID 和最终 `allow / ask / deny` 决策，不把 Authorization/Cookie 的值或原始敏感载荷写入审批摘要。
- 当前硬拒绝包括云元数据/FILE/GOPHER 目标、递归删除、文件系统格式化、原始设备写入、防火墙清空、关机重启、Fork Bomb、全局可写、`sudo`、远程脚本管道 Shell 和元数据访问命令。
- 这是确定性的最低安全边界，不替代容器、工作区隔离和操作员授权范围校验。

## API Recon

- 当前运行路径是独立实现的同源静态 HTML/JavaScript 提取，不直接执行 Artex 的参考脚本。
- 支持递归采集受限数量的同源 JavaScript Chunk，并提取 `fetch`、Axios、XHR、WebSocket、EventSource 等方法与调用方式。
- 支持发现并解析 OpenAPI 3.x 与 Swagger 2.0 文档，包括本地 `$ref`、`servers`、路径/查询/头/Cookie 参数和 JSON、表单、multipart 请求体字段。
- 跨源或不在授权范围内的 OpenAPI Server 与操作不会进入探针清单；写操作仅作为资产和规划信息保存，API Recon 阶段不会自动执行。
- 解析出的接口操作会写入任务资产图，和所属 HTTP 资产、OpenAPI/Swagger 文档资产建立 `exposes`、`publishes`、`defined_in` 关系，并保留方法、参数、请求体字段、来源与置信度。
- 请求数量有上限，每个响应大小有上限，所有 URL 再次经过授权范围校验；不跟随重定向，不关闭 TLS 校验。
- 不绕过登录、不注入 mock/hook、不进行浏览器运行时枚举。动态拼接或服务端生成路由可能无法发现。
