from pathlib import Path

import yaml

from app.agent import rule_policy


def test_semgrep_policy_selects_packs_by_source_language_and_scenario(
    tmp_path: Path,
) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    (source / "app.py").write_text("print('demo')\n", encoding="utf-8")
    (source / "requirements.txt").write_text("Flask==3.0\n", encoding="utf-8")

    selection = rule_policy.select_semgrep_policy(
        source,
        "检查 Flask 源码中的命令执行和硬编码凭证",
    )

    assert selection["profile"] == "scenario"
    assert selection["packs"] == ["python", "web-framework", "secrets"]
    assert "language:python" in selection["signals"]
    assert "framework:flask" in selection["signals"]
    assert all(Path(path).is_file() for path in selection["rule_files"])


def test_semgrep_policy_uses_legacy_baseline_for_unknown_source(
    tmp_path: Path,
) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    (source / "README.md").write_text("demo\n", encoding="utf-8")

    selection = rule_policy.select_semgrep_policy(source)

    assert selection["profile"] == "baseline"
    assert selection["packs"] == []
    assert selection["rule_files"] == [
        str(rule_policy.SEMGREP_RULES_ROOT / "semgrep.yml")
    ]


def test_builtin_semgrep_packs_are_valid_rule_lists() -> None:
    for pack in rule_policy.SEMGREP_PACKS.values():
        path = rule_policy.SEMGREP_RULES_ROOT / pack["file"]
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(document, dict)
        assert document.get("rules")
        assert all(rule.get("id") for rule in document["rules"])


def test_nuclei_scenario_policy_maps_technologies_to_fixed_tags() -> None:
    policy = rule_policy.select_nuclei_scenario_policy(
        scenario_text="检查 WordPress GraphQL 接口",
        technologies=["nginx", "WordPress 6.5"],
    )

    assert policy["profile"] == "scenario"
    assert policy["tags"] == ["wordpress", "graphql"]
    assert "wordpress" in policy["tag_reasons"]["wordpress"]
