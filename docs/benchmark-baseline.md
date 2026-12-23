# 固定源码靶场基准

基准命令：

```bash
cd backend
uv run python -m app.benchmark
```

固定夹具：`backend/benchmarks/fixtures/source_app`

当前基线（仅代表该小型固定夹具，不代表通用准确率）：

| 指标 | 结果 |
|---|---:|
| Ground truth | 5 |
| Predicted | 5 |
| True positive | 5 |
| False positive | 0 |
| False negative | 0 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| 误报比例 | 0.0000 |
| 模型调用 | 0 |
| 模型成本 | 0 |

该基准用于防止源码引擎回归，不允许据此对外宣称对所有真实项目的准确率或召回率。
