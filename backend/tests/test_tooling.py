import json
import os
from pathlib import Path

from app.agent.tooling import (
    _parse_nuclei_output,
    _parse_semgrep_output,
    analyze_source_snapshot,
    execute_tool,
)


def test_native_source_rules_find_secrets_and_risky_code(tmp_path: Path) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    (source / ".env").write_text(
        "APP_NAME=demo\nAPI_KEY=real-secret-value-123\nDEBUG=true\n",
        encoding="utf-8",
    )
    (source / "app.py").write_text(
        "def run(request):\n"
        "    value = eval(request.args['q'])\n"
        "    return value\n",
        encoding="utf-8",
    )
    (source / "private.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(source, "demo-source")

    assert result.status == "COMPLETED"
    assert result.coverage["files_scanned"] == 3
    titles = {finding.title for finding in result.findings}
    assert "源码快照包含明文环境凭证" in titles
    assert "源码快照包含私钥材料" in titles
    assert "动态代码执行入口需要复核" in titles
    serialized = json.dumps([finding.evidence for finding in result.findings], ensure_ascii=False)
    assert "real-secret-value-123" not in serialized
    assert "not-a-real-key" not in serialized


def test_source_rules_skip_test_fixtures(tmp_path: Path) -> None:
    source = tmp_path / "repo"
    tests_dir = source / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_fixture.py").write_text(
        "def test_fixture(request):\n"
        "    eval(request.args['q'])\n",
        encoding="utf-8",
    )
    (tests_dir / "test_private.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\ntest-only\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(source, "fixture-source")

    assert result.coverage["files_scanned"] == 0
    assert result.findings == []


def test_semgrep_output_is_normalized_without_auto_confirmation(tmp_path: Path) -> None:
    output = tmp_path / "semgrep.json"
    output.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "demo-eval",
                        "path": "app.py",
                        "start": {"line": 7},
                        "extra": {
                            "message": "dynamic eval",
                            "severity": "ERROR",
                            "lines": "eval(request.args['q'])",
                            "metadata": {"cwe": ["CWE-95: Eval Injection"]},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    findings = _parse_semgrep_output(output, "demo-source")

    assert len(findings) == 1
    assert findings[0].status == "NEEDS_REVIEW"
    assert findings[0].cwe == "CWE-95"
    assert findings[0].evidence["file"] == "app.py"
    assert findings[0].evidence["line"] == 7


def test_semgrep_absolute_path_is_rebased_to_snapshot(tmp_path: Path) -> None:
    source_root = tmp_path / "repo"
    source_file = source_root / "src" / "app.py"
    source_file.parent.mkdir(parents=True)
    source_file.write_text("eval(x)\n", encoding="utf-8")
    output = tmp_path / "semgrep.json"
    output.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "demo-eval",
                        "path": str(source_file),
                        "start": {"line": 1},
                        "extra": {
                            "message": "eval",
                            "severity": "WARNING",
                            "lines": "eval(x)",
                            "metadata": {"cwe": []},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    findings = _parse_semgrep_output(output, "demo-source", source_root)

    assert findings[0].endpoint == "src/app.py"
    assert findings[0].evidence["file"] == "src/app.py"


def test_nuclei_output_stays_needs_review_and_redacts_query(tmp_path: Path) -> None:
    output = tmp_path / "nuclei.jsonl"
    output.write_text(
        json.dumps(
            {
                "template-id": "aipentest-debug-json",
                "matched-at": "http://127.0.0.1:8000/debug?token=secret",
                "matcher-name": "and",
                "info": {
                    "name": "Debug endpoint",
                    "severity": "medium",
                    "description": "debug JSON exposed",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    findings = _parse_nuclei_output(output, "http://127.0.0.1:8000")

    assert len(findings) == 1
    assert findings[0].status == "NEEDS_REVIEW"
    assert findings[0].category == "debug-exposure"
    assert "secret" not in json.dumps(findings[0].evidence)


async def test_fake_semgrep_executable_is_invoked_without_shell(
    tmp_path: Path, monkeypatch
) -> None:
    source = tmp_path / "repo"
    source.mkdir()
    (source / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "semgrep"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "out = sys.argv[sys.argv.index('--output') + 1]\n"
        "json.dump({'results': [{'check_id': 'fake-rule', 'path': 'app.py', "
        "'start': {'line': 1}, 'extra': {'message': 'demo', 'severity': 'WARNING', "
        "'lines': 'eval(user_input)', 'metadata': {'cwe': ['CWE-95']}}}]}, open(out, 'w'))\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "semgrep",
        asset="demo-source",
        source_path=source,
        target=None,
        work_dir=tmp_path / "work",
    )

    assert result.status == "COMPLETED"
    assert result.exit_code == 0
    assert len(result.findings) == 1
    assert result.findings[0].source == "Semgrep"


async def test_fake_nuclei_executable_uses_local_output_file(
    tmp_path: Path, monkeypatch
) -> None:
    templates = tmp_path / "nuclei-templates"
    (templates / "http" / "cves").mkdir(parents=True)
    monkeypatch.setenv("AIPENTEST_NUCLEI_TEMPLATES", str(templates))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "nuclei"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        "pathlib.Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
        "out = sys.argv[sys.argv.index('-o') + 1]\n"
        "record = {'template-id': 'aipentest-git-config', "
        "'matched-at': 'http://127.0.0.1:8000/lab/demo/.git/config', "
        "'matcher-name': 'and', 'info': {'name': 'Exposed Git config', "
        "'severity': 'medium', 'description': 'Git config exposed'}}\n"
        "open(out, 'w').write(json.dumps(record) + '\\n')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "nuclei",
        asset="http://127.0.0.1:8000/lab/demo",
        source_path=None,
        target="http://127.0.0.1:8000/lab/demo",
        work_dir=tmp_path / "work",
        nuclei_tags=["sqli"],
    )

    assert result.status == "COMPLETED"
    assert result.coverage["redirects_followed"] is False
    assert len(result.findings) == 1
    assert result.findings[0].status == "NEEDS_REVIEW"
    assert result.findings[0].category == "source-exposure"
    assert result.coverage["template_metadata"]["source"] == "env:AIPENTEST_NUCLEI_TEMPLATES"
    assert "dos" in result.coverage["template_metadata"]["excluded_tags"]
    assert str(templates / "http" / "cves") in result.coverage["template_directories"]
    assert result.coverage["selection_mode"] == "tags"
    assert result.coverage["selected_tags"] == ["sqli", "aipentest"]
    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert "-exclude-tags" in argv
    assert "-no-interactsh" in argv
    assert "-disable-update-check" in argv
    assert argv[argv.index("-tags") + 1] == "sqli,aipentest"


async def test_managed_nuclei_defaults_to_kev_and_builtin_tags(
    tmp_path: Path, monkeypatch
) -> None:
    toolchain = tmp_path / "toolchain"
    templates = toolchain / "nuclei-templates"
    (templates / "http" / "cves").mkdir(parents=True)
    bin_dir = toolchain / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "nuclei"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        "pathlib.Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
        "out = sys.argv[sys.argv.index('-o') + 1]\n"
        "open(out, 'w').write('')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("AIPENTEST_TOOLCHAIN_DIR", str(toolchain))

    result = await execute_tool(
        "nuclei",
        asset="http://127.0.0.1:8000/lab/demo",
        source_path=None,
        target="http://127.0.0.1:8000/lab/demo",
        work_dir=tmp_path / "work",
    )

    assert result.status == "COMPLETED"
    assert result.coverage["selection_mode"] == "tags"
    assert result.coverage["selected_tags"] == ["kev", "aipentest"]
    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert argv[argv.index("-tags") + 1] == "kev,aipentest"
