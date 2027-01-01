# WAF 指纹与有界请求变异

本文说明 `backend/app/waf.py` 的判定口径、变异阶梯与边界。目标是评估目标 WAF
是否真的拦截了攻击载荷，而不是把"绕过"当成结论输出。

## 调用链

- `recon_pipeline` 对首页与关键响应调用 `detect_waf()`，指纹写入 `coverage.waf`；
- `http_validation.evaluate_probe_case()` 在测试请求被拦截时生成最多 4 个建议变体；
- `waf_probe` 工具在基线被拦截后逐个发送变体，最多 10 个，默认 8 个；
- 每次变体请求都走 `_execute_probe_item`，因此复用了 scope 校验、工具门禁、
  请求预算、蜜罐隔离与 `traffic_exchanges` 证据链。

## 指纹

`detect_waf(status, headers, body)` 只依据真实响应分类，输出
`vendor / confidence / present / blocked / block_type`。已覆盖
Cloudflare、AWS WAF、Akamai、Imperva、Sucuri、F5、ModSecurity/CRS、
SafeLine 雷池、阿里云 WAF，以及拦截页品牌文案可识别的腾讯云、华为云、
绿盟、360 网站卫士。

`block_type` 区分 `block / challenge / captcha / rate_limit`：
challenge 与 captcha 一律视为已拦截；429/503 触发限流停止策略。
品牌文案类指纹只在 403/406/429/503 上参与判定，避免把正常页面页脚
当成防护指纹。

## 变异阶梯

| 名称 | 作用 | 生成条件 |
|---|---|---|
| `double_url_encode` | 查询值整体百分号编码，覆盖只解一次的规则 | 始终 |
| `case_swap` | 大小写变换，绕过大小写敏感关键字 | 始终 |
| `sql_comment` | 空白替换为 `/**/` | SQL 载荷 |
| `sql_inline_comment` | 关键字包裹 `/*!50000...*/` | SQL 载荷 |
| `sql_whitespace` | 空格替换为垂直制表符 | SQL 载荷 |
| `cmd_ifs` | 空格替换为 `${IFS}` | 命令注入载荷 |
| `html_entity` | HTML 实体编码 | 始终 |
| `whitespace_swap` | 空格替换为制表符 | 始终 |
| `semicolon_traversal` | `../` → `..;/` | 载荷含 `../` |
| `null_byte_traversal` | `../` → `.\x00./` | 载荷含 `../` |
| `xff_spoof` | `X-Forwarded-For: 127.0.0.1` | 始终 |
| `content_type_form` / `content_type_json` | JSON 与表单互换 | 结构化 body |
| `param_pollution` | 同名参数重复（HPP） | 表单 body |
| `ua_crawler` | UA 伪装 Googlebot | 始终 |
| `forwarded_chain` | XFF 多值 + `X-Real-IP` | 始终 |
| `path_case_swap` | 路径段大小写变换 | 路径含字母 |
| `path_normalization` | 路径段首字符 `%XX` | 路径含字母数字 |
| `path_trailing_slash` | 追加尾斜杠 | 路径不以 `/` 结尾 |

载荷类型由 `HttpRequestSpec.risk_signals` 推断（SQL / 命令注入 / XSS / SSTI）。
SQL 与命令注入专用变形只在对应类型下生成，避免给 XSS 载荷塞 `/**/` 造成
既不像攻击也不像正常请求的噪音。

## 排序

每个变形有基础序号 `VARIANT_RANK`，再叠加两个有限前置：

- 厂商偏好（`VENDOR_PREFERRED_NAMES`）：如 ModSecurity 前置注释类变形，
  Cloudflare 前置双编码，自建 WAF 前置 `X-Forwarded-For`；
- 载荷类型偏好（`PAYLOAD_PREFERRED_NAMES`）。

两个偏好各自只减 2 分，保证 Header/路径类变形不会整体挤到载荷编码之前。
排序稳定，同分按代码内生成顺序。

## 判定口径

`evaluate_waf_attempt()` 把结果分为：

- `waf_blocked`：命中拦截状态码、challenge/captcha 或厂商拦截特征；
- `protocol_rejected`：400/404/405/415，请求没到业务逻辑；
- `block_page_match`：与基线拦截页同文，视为仍被拦截；
- `reached_application`：既不是拦截页也不是协议拒绝，才算 `bypassed=true`。

`bypassed=true` 只说明该请求到达应用层，不说明漏洞成立；后续验证必须引用
`attempts[].exchange_id`。

## 刻意不做

- **`//`、`../` 路径折叠**：`validate_safe_path` 明确禁止连续斜杠与目录回溯，
  这是 scope 安全边界。变异器不生成、也不放宽这类路径。
- **chunked 分块、HTTP/1.0/2 版本混用**：执行器是 httpx，需要另开 raw socket
  探针才有意义，收益集中在少数自研 WAF，暂不纳入。
- **超长 body 截断、分片上传、缓存投毒**：噪音大、易被判定为 DoS，
  且"绕过成功"无法可靠归因。
- **存储型/二次注入拆分**：属于意图组合层，不放进请求变异器。

## 证据

`waf_probe` 返回 `variant_plan`（厂商与本次选中的变形名）、`attempts[]`
（每次的 `variant_id`、`exchange_id`、`outcome`）与 `successful_variant`。
结果同时持久化到 `coverage.waf`，便于报告与复测比对。

## 扩展

- 新增变形：在 `VARIANT_RANK` 登记序号，在 `build_probe_variants` 里 `add()`；
  需要限定载荷类型就在 `transforms` 元组里填 `required_class`。
- 新增厂商：在 `VENDOR_LABELS`、`detect_waf()` 增加特征，必要时在
  `VENDOR_PREFERRED_NAMES` 增加偏好。
- 每次改动都要覆盖 `backend/tests/test_waf.py`：至少验证排序、载荷类型过滤、
  路径不越界三类断言。
