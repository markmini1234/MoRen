# 漏洞知识中枢与自进化引擎开发计划

## 1. 定位与边界

本模块为 AIPentest 提供：

> 目标识别 → 知识关联 → 漏洞假设 → 测试计划 → 受控执行 → 证据验证 → 经验沉淀 → 人工审核 → 能力升级

它不是第三个扫描器，也不代替 Shannon、PentAGI 或原生探针。它负责为现有引擎提供依据、排序和可复用经验。

与附件方案相比，本计划做以下调整：

- 不把 Strix Runner 作为核心执行引擎；原生引擎是主路径。
- P0 继续使用 SQLite，不引入 PostgreSQL、Neo4j 或专用向量数据库。
- 复用现有资产图、探索图、Finding、流量证据、审批和模型档案。
- 保持当前 Finding 状态机，不破坏已有 `NEEDS_REVIEW / CONFIRMED / FALSE_POSITIVE / FIXED`。
- 首期只做可解释的结构化知识、假设和经验沉淀，不自动执行外部 POC。
- CWE 定向召回依赖条目带 `cwe` 列：`app/knowledge_tagging.py` 用 PAT（pattern）规则从标题/摘要/载荷文本推断 CWE，入库时自动补齐，存量用 `python -m app.knowledge_tagging`（`--dry-run` 只统计）回填。

## 2. 总体架构

```text
资产图 / 探索图 / 流量证据 / Finding
               │
               ▼
         Knowledge Hub
 来源 → 文档 → 知识条目 → 关系 → 审核
               │
               ▼
      指纹匹配 + 假设排序
               │
               ▼
  Playbook / 定位到规则 / 验证器 / 后续测试建议
               │
               ▼
  现有 Orchestrator / Tool Guard / 原生引擎
               │
               ▼
  Finding 证据与人工结论
               │
               ▼
       Learning Record → Draft 建议
                           │
                    人工审核 + 回归测试
                           ▼
                       Active 版本
```

## 3. 核心对象

| 对象 | 作用 | 状态 |
|---|---|---|
| 知识来源 | 记录 CVE、GHSA、CWE、厂商公告、内部案例的来源与信任级别 | enabled / disabled |
| 原始文档 | 保存原始内容、URL、哈希、发布时间与解析结果 | imported / parsed / stale |
| 知识条目 | 漏洞、指纹、规则、验证器、Playbook 的统一检索入口 | draft / testing / approved / active / deprecated |
| 知识关系 | `AFFECTS / DETECTED_BY / VERIFIED_BY / SUGGESTS_TEST / DERIVED_FROM` | 可追溯 |
| 指纹观察 | 记录某资产上观察到的产品、版本、证据和置信度 | candidate / confirmed / rejected |
| 漏洞假设 | 某任务中基于资产与知识生成的候选方向 | proposed / accepted / tested / rejected |
| Learning Record | 任务结束后的命中、未命中、误报、覆盖缺口和改进建议 | recorded |
| 审核记录 | 对知识、验证器、规则和草案的批准、拒绝、退回 | immutable |

## 4. 数据模型

首期新增以下表，避免一次性建立 18 张专用表：

- `knowledge_sources`：来源、类型、URL、信任级别、许可说明。
- `knowledge_documents`：原始资料、内容哈希、发布时间、解析器版本。
- `knowledge_items`：统一知识条目，包含 `kind`、编号、标题、摘要、版本、状态、置信度、来源和 `payload_json`。
- `knowledge_relations`：来源类型/ID、关系、目标类型/ID、依据。
- `fingerprint_observations`：任务、资产、产品、版本、证据、置信度。
- `hypotheses`：任务、资产、类型、描述、证据、评分、理由、状态。
- `knowledge_reviews`：对象、决定、审核人、意见、时间。
- `learning_records`：任务、记录类型、结构化结果、建议。
- `knowledge_item_versions`：版本、内容哈希、变更原因和上游版本。

Finding 证据继续使用现有 `findings`、`traffic_exchanges`、`finding_traffic_bindings`，不重复建立证据表。知识条目通过关系表引用 Finding 或流量证据。

## 5. 分阶段计划

### Phase 0：模型与迁移基线（1–2 人日）

- Schema v6：知识表、索引和版本记录。
- 预置少量经过人工确认的 CWE、Playbook 和规则元数据。
- 建立知识导入格式和内容哈希规则。
- 为备份、迁移回滚和幂等导入补测试。

验收：空库可迁移；旧库升级不丢数据；同一文档重复导入不重复入库。

### Phase 1：知识中枢基础（4–6 人日）

- 来源、文档、知识条目、版本和审核的 Store/API。
- 支持 JSON/Markdown 导入。
- 结构化搜索：编号、产品、版本、CWE、类型、状态、来源。
- 扩展“漏洞知识库”页面为知识中枢标签页：总览、漏洞、指纹、规则、验证器、Playbook、来源。
- 所有条目显示来源、版本、状态和审核信息。

验收：导入 50 条受控样例后能按 CVE、CWE、产品和类型检索；每条 Active 记录都有来源和审核记录。

### Phase 2：指纹与知识关联（4–6 人日）

- 从 Recon、源码依赖和响应头生成候选指纹观察。
- 产品/组件、版本范围与漏洞条目匹配。
- 新增 `MATCHES_FINGERPRINT`、`AFFECTS`、`RELATED_CWE` 等关系。
- 每个候选返回匹配依据、版本区间、来源和置信度。

验收：低置信度指纹只生成候选；不会仅凭 Banner 自动确认漏洞；每条匹配可解释。

### Phase 3：Playbook、规则和验证器注册（3–5 人日）

- 注册 Semgrep、CodeQL、Nuclei 规则元数据和本地规则版本。
- Playbook 保存适用场景、步骤、工具、预期证据和停止条件。
- 验证器保存风险级别、参数 Schema、许可、哈希和审核状态。
- 接入 Tool Guard：Draft 不可执行；Approved 还必须满足 Scope 和审批策略。

验收：工具执行记录能关联规则版本；未审核验证器不能进入执行队列；越权和危险参数被阻断。

### Phase 4：漏洞假设引擎（5–7 人日）

- 接入现有资产图、探索图、指纹、历史 Finding 和知识检索。
- 采用可解释规则评分：

```text
Priority = 匹配度 × 证据强度 × 可达性 × 影响 × 可验证性
           - 测试成本 - 风险成本
```

- 每条假设保存支持证据、反向证据、推荐 Playbook、预算和下一步建议。
- 在任务规划阶段生成 0–N 条假设，不自动执行高风险验证。

验收：任务能生成可解释的假设队列；每条假设能回溯到资产、证据和知识条目；假设不会绕过授权与审批。

### Phase 5：任务后学习与自进化草案（4–6 人日）

- 任务结束后生成 Learning Record。
- 汇总假设命中/未命中、规则效率、误报原因、重复测试和覆盖缺口。
- 根据已确认或误报结果生成规则、Playbook、指纹和 Skill 更新草案。
- 草案只能进入 `draft`；目标、结论和代码都不得自动进入 Active。
- 增加审核工作台：批准、拒绝、退回和版本差异。

验收：每个完成或失败的任务都有 Learning Record；所有自动建议都停留在 Draft；没有绕过人工审核的发布路径。

### Phase 6：情报 Connector 与评估（5–8 人日）

- 首先支持本地文件和固定快照导入。
- 再接入可配置的 GHSA、CVE 或 KEV Connector；默认关闭，操作员显式触发。
- 每次采集保存原始文档、时间、许可、哈希和解析器版本。
- 建立知识匹配、假设排序和自进化的固定评估集。
- 可选加入全文检索；向量索引只在结构检索无法满足时再评估。

验收：重复采集不产生重复条目；采集失败保留日志和重试原因；规则或指纹升级前后能运行同一评估集比较。

## 6. 首期 P0 范围

首期只承诺：

- 知识来源、文档、条目、关系和审核。
- 指观察到漏洞候选的关联查询。
- Playbook、规则元数据和验证器状态管理。
- 可解释的漏洞假设队列。
- 任务结束后的 Learning Record 和 Draft 建议。
- 知识中枢 UI 与基础 API。

首期不做：

- 自动下载和执行任意 GitHub POC。
- 自动把 AI 生成内容发布为 Active。
- 大规模爬虫、商业情报订阅、专用漏洞模型训练。
- Neo4j、专用向量数据库和复杂多租户知识共享。

## 7. 建议 API

- `GET /api/knowledge/search`
- `GET /api/knowledge/items`
- `POST /api/knowledge/items`
- `POST /api/knowledge/import`
- `GET /api/knowledge/relations`
- `GET /api/knowledge/sources`
- `GET /api/knowledge/reviews`
- `POST /api/knowledge/reviews`
- `GET /api/tasks/{id}/hypotheses`
- `GET /api/tasks/{id}/learning`
- `POST /api/intel/connectors/{id}/run`

## 8. 评估指标

- 指纹有来源证据的比例。
- 漏洞关联能展示匹配依据的比例。
- 人工审核后的 Finding 确认率与误报率。
- 假设进入测试后产生新证据的比例。
- 同一目标重复检测的比例。
- 情报到可审核草案的处理时间。
- Draft 审核通过率。
- 自动生成建议最终被人工采纳的比例。
- 规则或 Playbook 升级后的固定评估集回归结果。

不能用知识条目数量、CVE 数量或 POC 数量代替质量指标。

## 9. 当前实施进度

- **Phase 0：已完成**。Schema v6 已加入知识来源、文档、条目、版本、关系、审核和索引；初始化时幂等写入内置 CWE、Playbook、规则与验证器元数据。
- **Phase 1：已完成基础闭环**。已实现知识中枢 Store/API、结构化搜索、类型/状态筛选、JSON 幂等导入、版本快照、人工审核流转和知识中枢页面。
- **Phase 2：已完成基础闭环**。已实现响应头、框架识别与源码依赖清单的候选指纹观察；支持产品精确匹配、版本范围判断、关联 Playbook 查询、人工确认/拒绝，并在任务协作画板展示。未知版本只作为候选，不自动确认漏洞。
- **Phase 3：已完成基础闭环**。内置规则覆盖 Native、Semgrep、Nuclei、Nmap、CodeQL、ZAP；执行前检查 Active 规则并在工具覆盖中记录规则版本；验证器注册表控制确认门禁；Playbook 与规则之间已有可查询关系。
- **Phase 4：已完成基础闭环**。新增漏洞假设表与确定性评分引擎；每条假设包含匹配度、证据、可达性、影响、可验证性、成本和风险拆解，保存支持/反向证据及下一步建议；Web 与源码任务可生成假设，协作画板支持接受、拒绝和标记已测试，Python 规划模型会收到最高优先级假设。
- **Phase 5：已完成基础闭环**。任务成功或失败后自动生成结构化 Learning Record；汇总 Finding、假设、指纹、工具执行和覆盖限制；根据覆盖缺口、误报和测试结果生成 Playbook/指纹 Draft 建议，建议进入知识中枢人工审核，不能自动修改 Active 能力。
- **Phase 6：已完成基础闭环**。实现默认不自动运行、由操作员显式触发的 CISA KEV/NVD/JSON 快照 Connector；原始响应文件以 0600 落盘并记录内容哈希，解析结果进入 Draft；固定评估集覆盖产品、版本范围、已修复版本和未知版本，保存 Precision/Recall/误报率与历史差异；知识中枢“情报源”页可管理 Connector 并运行固定评估。
- **下一阶段**：Phase 7（后续增强），接入定时增量采集、更多数据源、规则/验证器沙箱回归和更大规模的公开基准集。
