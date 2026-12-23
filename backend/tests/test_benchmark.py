from app.benchmark import run_source_benchmark


def test_fixed_source_benchmark_has_repeatable_metrics() -> None:
    result = run_source_benchmark()

    assert result["benchmark"] == "source_app_v1"
    assert result["recall"] == 1.0
    assert result["precision"] >= 0.8
    assert result["cost"]["model_calls"] == 0
    assert result["cost"]["tool_duration_ms"] >= 0
