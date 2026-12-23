from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import knowledge_benchmark as benchmark_module
from app import store as store_module


def test_fixed_knowledge_evaluation_and_regression_history(
    tmp_path, monkeypatch
) -> None:
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()

    fixture, _ = benchmark_module._load_fixture()
    metrics = benchmark_module.evaluate_knowledge_fixture(fixture)
    assert metrics["passed"] is True
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["false_positive_rate"] == 0.0
    assert metrics["unknown_candidates"] == 1

    first = benchmark_module.run_knowledge_evaluation()
    second = benchmark_module.run_knowledge_evaluation()

    assert first["passed"] is True
    assert first["delta"] is None
    assert second["delta"] == {
        "precision": 0.0,
        "recall": 0.0,
        "false_positive_rate": 0.0,
    }
    assert len(benchmark_module.list_evaluation_runs()) == 2
