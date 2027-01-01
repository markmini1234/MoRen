from dataclasses import replace

from app import config as config_module
from app import db as db_module
from app import store as store_module
from app.agent import codex_home


def _configure(tmp_path, monkeypatch):
    test_config = replace(
        config_module.config,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        workspaces_dir=tmp_path / "workspaces",
    )
    monkeypatch.setattr(db_module, "config", test_config)
    monkeypatch.setattr(store_module, "config", test_config)
    monkeypatch.setattr(codex_home, "config", test_config)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    db_module.initialize_database()
    return test_config


def test_sync_codex_home_renders_ap_skills_only(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    home = codex_home.sync_codex_home()

    assert home == tmp_path / "codex-home"
    skill_dirs = sorted(p.name for p in (home / "skills").iterdir() if p.is_dir())
    assert len(skill_dirs) == 171
    assert "design-mastercard" not in skill_dirs

    sample = (home / "skills" / "ai-agent-security" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert sample.startswith("---\nname: ai-agent-security\ndescription: ")
    assert "## 步骤" in sample

    hack = (home / "skills" / "hack-401-403-bypass-techniques" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "name: hack-401-403-bypass-techniques" in hack
    assert "PATH MANIPULATION BYPASSES" in hack

    env = codex_home.codex_home_env()
    assert env == {"HOME": str(home), "CODEX_HOME": str(home)}


def test_sanitize_codex_config_strips_plugins_and_unrelated_mcp() -> None:
    raw = """
model = "test-model"
openai_base_url = "http://127.0.0.1:3425/backend-api/codex"

[mcp_servers.zhishiku]
enabled = true
url = "http://example/mcp"

[plugins."stripe@openai-api-curated"]
enabled = true

[projects."/tmp/demo"]
trust_level = "trusted"
"""
    cleaned = codex_home._sanitize_codex_config(raw)
    assert 'model = "test-model"' in cleaned
    assert 'openai_base_url = "http://127.0.0.1:3425/backend-api/codex"' in cleaned
    assert '[projects."/tmp/demo"]' in cleaned
    assert "mcp_servers.zhishiku" not in cleaned
    assert "stripe@openai-api-curated" not in cleaned


def test_codex_home_env_points_docker_at_host_colima_socket(
    tmp_path, monkeypatch
) -> None:
    _configure(tmp_path, monkeypatch)
    home = tmp_path / "host-home"
    socket_path = home / ".colima" / "default" / "docker.sock"
    socket_path.parent.mkdir(parents=True)
    socket_path.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    env = codex_home.codex_home_env()

    assert env["DOCKER_HOST"] == f"unix://{socket_path}"
    assert env["HOME"] == str(tmp_path / "codex-home")
