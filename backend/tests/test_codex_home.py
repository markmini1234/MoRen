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
    assert len(skill_dirs) == 218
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
