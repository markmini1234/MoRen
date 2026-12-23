# 外部 Runner 契约测试

## 默认可重复契约测试

```bash
cd backend
uv run pytest tests/test_runner_contracts.py -q
```

这些测试使用版本化假可执行文件和 MockTransport，验证：

- Strix 无交互参数、`vulnerabilities.json` 解析、退出码 2 和 `NEEDS_REVIEW` 归一化；
- Shannon CLI 调用、SARIF 归集和源码位置保留；
- PentAGI REST Flow 创建、Bearer 令牌、状态轮询和 Flow 覆盖记录。

## 真实 Runner 契约测试

真实测试默认跳过。准备独立授权靶场和所需 Runner 后设置：

```bash
export AIPENTEST_RUN_LIVE_RUNNER_TESTS=1
export AIPENTEST_STRIX_LIVE_TARGET=https://authorized-target.example
export AIPENTEST_SHANNON_LIVE_TARGET=https://authorized-target.example
export AIPENTEST_SHANNON_LIVE_SOURCE=/absolute/path/to/source
export AIPENTEST_PENTAGI_LIVE_TARGET=https://authorized-target.example
cd backend
uv run pytest tests/test_live_runner_contracts.py -q
```

真实测试会产生模型和 Runner 成本，只能对明确授权的测试资产运行。
