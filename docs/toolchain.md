# 内置安全工具链

墨刃的工具适配器不会把“系统碰巧装了某个命令”当作完整能力。安装器把固定版本、
校验和、运行时依赖和清单集中到项目托管目录，执行器、状态接口与诊断脚本共享同一套
解析结果。

## 安装

```bash
./scripts/install-toolchain.sh --all
./scripts/doctor.sh
```

也可以只安装需要的组件：

```bash
./scripts/install-toolchain.sh --nuclei
./scripts/install-toolchain.sh --semgrep --zap
./scripts/install-toolchain.sh --nmap
```

默认目录是 `${AIPENTEST_DATA_DIR:-<repo>/data}/toolchain`。安装完成后会生成
`toolchain.env`、`bin/` 和按组件记录来源与校验和的 `manifests/`。`./start.sh`
会自动发现默认目录，不需要修改 `.env`。若使用自定义目录：

```bash
export AIPENTEST_TOOLCHAIN_DIR=/absolute/path/to/toolchain
```

## 固定版本

| 组件 | 版本 | 来源 | 安装形态 |
| --- | --- | --- | --- |
| Nuclei | `3.11.1` | ProjectDiscovery 官方发布包 | 单二进制 |
| Nuclei Templates | `10.5.4` / `e7a2f7f0267cc447568b0463bf398a85685e6793` | 官方 GitHub archive | 固定版本模板目录 |
| Semgrep | `1.182.0` | PyPI（最后一个提供 Intel macOS wheel 的固定版本） | 独立 virtualenv |
| OWASP ZAP Core | `2.17.1` | ZAP 官方 Core ZIP | 本地目录 |
| ZAP Python scripts | `2.17.1` | `zaproxy/zaproxy` 固定 tag | `zap-baseline.py` + `zap_common.py` |
| ZAP Python client | `zaproxy==0.6.0`、`PyYAML==6.0.5`、`setuptools==80.9.0` | PyPI | ZAP 专用 virtualenv |
| Temurin JRE | `17.0.21.1+2` | Adoptium 官方发布包 | 本地 Java runtime |
| Nmap | `7.993` | nmap.org 官方 `.tar.bz2` 源码包与 digest | 内置 libpcap 从源码构建 |

安装器对所有直接下载包执行固定 SHA256 校验。Semgrep 与 ZAP Python 依赖由 `uv`
安装并固定直接包版本，不把锁定信息写入含有 API Key 的项目 `.env`。

## 二进制解析顺序

每个工具按以下顺序解析，状态接口与实际执行使用同一个结果：

1. 工具专属覆盖变量，例如 `AIPENTEST_NMAP_BIN`；
2. 显式 `AIPENTEST_TOOLCHAIN_DIR` 下的 `bin/<tool>`；
3. 当前 `PATH`；
4. 默认 `data/toolchain/bin/<tool>`。

工具专属变量一旦设置但路径不存在、不是文件或不可执行，会明确显示为“待配置”，不会
静默回退到另一个版本。支持的环境变量：

```text
AIPENTEST_TOOLCHAIN_DIR
AIPENTEST_SEMGREP_BIN
AIPENTEST_NUCLEI_BIN
AIPENTEST_NMAP_BIN
AIPENTEST_CODEQL_BIN
AIPENTEST_ZAP_BIN
AIPENTEST_STRIX_BIN
SHANNON_CLI_PATH
AIPENTEST_NUCLEI_TEMPLATES
AIPENTEST_NUCLEI_TAGS
```

## 各工具执行边界

### Semgrep

只加载 `backend/app/agent/rules/semgrep.yml`，不执行 `--config auto`，运行时不需要
下载远程规则。安装器创建的独立 virtualenv 不会污染后端依赖。

### Nuclei

安装器从固定 commit 的官方模板库提取目录，但执行器只选择以下 HTTP 子目录：

```text
http/cves
http/exposures
http/exposed-panels
http/misconfiguration
http/technologies
http/vulnerabilities
http/cnvd
http/miscellaneous
http/takeovers
```

同时排除 `dos`、`fuzz`、`fuzzing`、`bruteforce`、`brute-force`、`intrusive`、
`oast`、`default-login`、`credential-stuffing`、`token-spray`、`headless`、
`network`、`dns`、`file`、`ssl`、`cloud` 标签。执行参数继续禁用重定向、
Interactsh 与模板更新，并限制速率、并发、超时和零重试。

自定义模板目录可通过 `AIPENTEST_NUCLEI_TEMPLATES` 指定；标签排除与结果降级仍然
生效。所有模板命中保持 `NEEDS_REVIEW`，不会直接成为 `CONFIRMED`。

官方模板库包含 9,000 多个模板，一次全部加载必然超出任务时限。托管模板库默认只运行
`KEV` 高频利用漏洞模板与平台内置模板，并在任务覆盖信息中明确记录
`selection_mode` 与 `selected_tags`。需要选择性扩大范围时可设置逗号分隔的标签：

```bash
AIPENTEST_NUCLEI_TAGS=kev,exposure ./start.sh
```

设置为 `*` 会运行全部已加载模板，不再附加标签过滤；这会显著增加耗时，并可能在
90 秒工具超时后明确失败，而不会标记为已完成。

### Nmap

端口扫描在任务启动的 recon 阶段执行一次，结果写入 `tool_executions` 与任务事件。
目标是 IP 字面量时做两阶段全 TCP 扫描：

1. `-Pn -sT -p- --min-rate 1000 -T4 --max-retries 1`，300 秒上限，先拿到全部开放端口；
2. 仅在发现开放端口时，对这批端口执行 `-Pn -sT -sV --version-light`，180 秒上限。

域名目标保持 `-p <授权端口>`，没有端口时使用 `--top-ports 50`，单次上限 90 秒。
IP 目标只有被主机级 Scope（裸 IP、`/32` 或包含该 IP 的 CIDR）覆盖时才做全端口扫描；
若 Scope 只授权了某个 URL origin，则只扫描该入口端口，不会扩到整段或整机。
全程使用 TCP connect 扫描，不进行 SYN 特权扫描、NSE 脚本调用。XML 中的 `product`
与 `version` 写入证据的 `service_version`，但版本字符串不能自动证明某个 CVE 可利用。
每个开放端口生成一条 `LOW / NEEDS_REVIEW` 的暴露面发现，单次最多登记 200 条。

服务识别阶段会标记 Web 端口，任务覆盖信息中的 `port_scan.web_ports` 与
`services[].web/scheme` 会透传给 Planner 与 Worker。`probe`、`probe_batch`、
`probe_race`、`waf_probe`、`login`、`browser_recon`、`browser_verify` 和
`verify_spec` 都支持 `port`/`scheme`，但只接受任务入口端口或已识别的 Web 端口；
非 Web 端口会在发请求前被明确拒绝，不会产生 HTTP 流量。

如果未安装 nmap，任务不会静默跳过，也不会把任务标成失败：任务事件会给出
`brew install nmap`、`sudo apt install -y nmap`、`./scripts/install-toolchain.sh --nmap`
和 `AIPENTEST_NMAP_BIN` 四种处理方式，覆盖信息中同时记录端口扫描缺口。扫描超时或
失败时保留 XML 现场并明确记录错误，不会伪装成已完成。

### OWASP ZAP

安装器同时部署 ZAP Core、Java 17 JRE、固定版本脚本与 Python 客户端，包装器显式
设置 `JAVA_HOME`，不依赖机器的旧 Java 或 Docker。

上游 `zap_common.py` 原本默认启动 Docker，并把本地 ZAP 绑定到 `0.0.0.0`。本项目
在安装时追加受控的本地运行时覆盖：从 `AIPENTEST_ZAP_SH` 读取托管 `zap.sh`，把监听
地址限制为 `127.0.0.1`，只接受 `127.0.0.1` 与 Python 客户端使用的内部 Host `zap`，
并关闭启动前的在线客户端版本检查。安装器固定 `setuptools==80.9.0`，保留上游脚本
使用的 `pkg_resources`。执行器传入 `-z -silent`，关闭运行时插件更新。ZAP 仍需要
L2 授权。

### CodeQL

CodeQL 查询仓库与 CodeQL CLI 的许可证不同。GitHub CodeQL Terms and Conditions
限制分享、发布或向第三方分发 CLI，常规分析只允许适用的开源代码场景。因此：

- 安装器不下载、不复制、不提交 CodeQL CLI；
- 平台只从 `AIPENTEST_CODEQL_BIN` 或用户自己的 `PATH` 发现 CodeQL；
- 界面会显示“用户自备 CLI，须遵守 GitHub 许可”；
- 使用私有代码或组织场景前，应自行确认 GitHub Advanced Security 等许可。

## 模板与二进制覆盖

显式覆盖示例：

```bash
AIPENTEST_NMAP_BIN=/opt/nmap/bin/nmap ./start.sh
AIPENTEST_NUCLEI_TEMPLATES=/opt/nuclei-templates ./start.sh
```

覆盖变量不会绕过授权范围、L2 审批、结果 `NEEDS_REVIEW` 降级或 Nuclei 标签排除。

## 诊断与验证

```bash
./scripts/doctor.sh
cd backend && uv run pytest -q tests/test_toolchain.py tests/test_tooling.py tests/test_external_tools.py
```

诊断输出会显示每个工具的状态、实际二进制路径和来源。契约测试使用临时假二进制验证
参数、输出归一化和错误路径；真实工具另由部署环境执行授权目标验证。
