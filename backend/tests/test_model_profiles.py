from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent.provider import model_config_from_settings
from app.migrations import MIGRATIONS, migrate_database


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    db_module.initialize_database()
    return test_config


def test_model_profile_crud_keeps_one_active_and_masks_key(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    first = store_module.create_model_profile(
        name="DeepSeek",
        model_base_url="https://api.deepseek.com/v1",
        model_name="deepseek-chat",
        model_api_key="deepseek-secret-1234",
    )
    second = store_module.create_model_profile(
        name="Qwen",
        model_base_url="https://qwen.example/v1",
        model_name="qwen3-coder",
        model_api_key="qwen-secret-5678",
    )

    assert first["is_active"] is True
    assert second["is_active"] is False
    assert "deepseek-secret" not in str(store_module.list_model_profiles())
    assert store_module.get_settings()["model_name"] == "deepseek-chat"

    activated = store_module.activate_model_profile(second["id"])
    assert activated is not None
    assert activated["is_active"] is True
    profiles = store_module.list_model_profiles()
    assert sum(1 for profile in profiles if profile["is_active"]) == 1
    active_config = model_config_from_settings(
        store_module.get_settings(include_secret=True)
    )
    assert active_config is not None
    assert active_config.model == "qwen3-coder"
    assert active_config.api_key == "qwen-secret-5678"

    updated = store_module.update_model_profile(
        second["id"],
        name="Qwen Coder",
        model_base_url="https://qwen.example/v1",
        model_name="qwen3-coder-plus",
        model_api_key=None,
    )
    assert updated is not None
    assert updated["name"] == "Qwen Coder"
    assert "qwen-secret" not in str(updated)
    assert store_module.get_model_profile(
        second["id"], include_secret=True
    )["model_api_key"] == "qwen-secret-5678"

    store_module.mark_model_profile_test(
        second["id"],
        status="error",
        error="connection failed",
    )
    failed = store_module.get_model_profile(second["id"])
    assert failed is not None
    assert failed["last_test_status"] == "error"
    assert failed["last_test_error"] == "connection failed"
    assert failed["health_score"] == 0.0

    store_module.mark_model_profile_test(
        second["id"], status="ok", latency_ms=800
    )
    healthy = store_module.get_model_profile(second["id"])
    assert healthy is not None
    assert healthy["last_latency_ms"] == 800
    assert healthy["health_score"] > 50

    assert store_module.delete_model_profile(second["id"]) is True
    remaining = store_module.list_model_profiles()
    assert len(remaining) == 1
    assert remaining[0]["id"] == first["id"]
    assert remaining[0]["is_active"] is True
    assert store_module.get_settings()["model_name"] == "deepseek-chat"

    assert store_module.delete_model_profile(first["id"]) is True
    assert store_module.get_settings()["model_configured"] is False


def test_fallback_order_prefers_healthy_and_fast_models(tmp_path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch)

    slow = store_module.create_model_profile(
        name="slow",
        model_base_url="https://slow.example/v1",
        model_name="slow-model",
        model_api_key="k1",
    )
    fast = store_module.create_model_profile(
        name="fast",
        model_base_url="https://fast.example/v1",
        model_name="fast-model",
        model_api_key="k2",
    )
    store_module.mark_model_profile_test(
        slow["id"], status="ok", latency_ms=12000
    )
    store_module.mark_model_profile_test(
        fast["id"], status="ok", latency_ms=600
    )

    from app.agent.orchestrator import _fallback_model_configs
    from app.agent.provider import ModelConfig

    configs = _fallback_model_configs(
        ModelConfig(
            base_url="https://primary.example/v1",
            model="primary",
            api_key="k0",
        )
    )

    assert [config.model for config in configs][:2] == ["fast-model", "slow-model"]


def test_v5_migration_moves_legacy_single_model_into_active_profile(
    tmp_path,
) -> None:
    db_path = tmp_path / "legacy.db"
    migrate_database(db_path, extra_migrations=MIGRATIONS[:3])
    connection = db_module.sqlite3.connect(db_path)
    connection.execute(
        """
        INSERT INTO settings
          (id, model_base_url, model_name, model_api_key,
           max_http_requests, max_runtime_seconds, max_model_calls, updated_at)
        VALUES (1, 'https://legacy.example/v1', 'legacy-model', 'legacy-key', 30, 180, 4, ?)
        """,
        (db_module.now_iso(),),
    )
    connection.commit()
    connection.close()

    result = migrate_database(db_path)

    assert 5 in result["applied"]
    connection = db_module.sqlite3.connect(db_path)
    connection.row_factory = db_module.sqlite3.Row
    profile = connection.execute("SELECT * FROM model_profiles").fetchone()
    connection.close()
    assert profile is not None
    assert profile["name"] == "legacy-model"
    assert profile["model_base_url"] == "https://legacy.example/v1"
    assert profile["is_active"] == 1
