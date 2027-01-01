# 受控研究沙箱

`sandbox_exec` 为 Codex 任务提供本地分析命令能力，但不向模型开放宿主机 Shell。

## 调用边界

```text
Codex（只读宿主沙箱）
  → MCP sandbox_exec
  → 一次性 Docker 容器
       ├─ /workspace：当前任务专属，读写
       ├─ /source：任务源码快照，只读（如有）
       └─ /tmp：128 MiB tmpfs
```

Docker 容器固定使用：

- `--network none`，不能主动连接目标或公网；
- `--read-only`，根文件系统只读；
- `--cap-drop ALL`、`no-new-privileges`、`--ipc none`；
- 当前宿主 UID/GID 运行，非 root；
- 512 MiB 内存、1 CPU、128 个 PID、256 个文件描述符；
- 默认 30 秒超时，单次最多 180 秒；
- 不挂载 Docker Socket、数据库、密钥、其他任务目录或宿主用户目录。

目标 HTTP 请求仍必须走 MCP `probe` / `login`，因为沙箱没有网络，所有请求继续受 Scope、`tool_guard`、审批和流量证据约束。

## 前置条件

必须安装 Docker，并提前准备本地镜像。默认镜像包含离线载荷生成与解析工具：

```sh
./scripts/fetch-sandbox-vendor.sh
docker build -t aipentest/sandbox:payload docker/sandbox
```

可通过 `AIPENTEST_SANDBOX_IMAGE` 指定包含编译器、反编译工具或语言运行时的自定义镜像。平台不会自动拉取镜像；Docker 或镜像缺失时会返回明确的 blocked 结果。

任务启动时主控 Agent 会做一次沙箱预检（`sandbox_status()`，结果缓存 20 秒），把 `docker_installed / docker_running / image_ready / detail` 写成一条 `task_events`，事件标题为“沙箱预检通过”或“沙箱不可用”。预检不通过时 `sandbox_exec` / `sandbox_analyze` 会在审批与容器创建之前直接返回 `sandbox_unavailable=true` 和原因，不会拉起 Docker，也不会在 `tool_executions` 里留下失败记录。

## 审批与证据

- `sandbox_exec` 使用 L3 工具门禁，审批哈希绑定命令正文和超时参数。
- 关闭“会话级自动放行”后，新命令会创建待审批记录；同一命令重试只复用同一审批哈希。
- 每次运行写入 `tool_executions`，并在任务沙箱的 `sandbox/runs/<run_id>.json` 保存命令、镜像、stdout、stderr、退出码、耗时、截断状态和输出哈希。
- 标准输出和标准错误各采集最多 256 KiB，回传给模型的单段文本最多 16,000 字符；超出时标记截断。

该沙箱只增加本地分析与 PoC 原型能力，不等同于已完成的 PoC Author / Runner 闭环，也不会自动确认漏洞。
