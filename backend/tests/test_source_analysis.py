from pathlib import Path

from app.source_analysis.engine import analyze_source_snapshot


def test_native_source_analysis_builds_source_sink_attack_path(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n\n"
        "@app.get('/search')\n"
        "def search():\n"
        "    query = request.args.get('q')\n"
        "    cursor.execute(f'SELECT * FROM items WHERE name={query}')\n"
        "    return 'ok'\n\n"
        "@app.post('/admin/users')\n"
        "def update_user():\n"
        "    user_id = request.form.get('id')\n"
        "    return user_id\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "demo-source")

    sql = next(f for f in result.findings if f.cwe == "CWE-89")
    assert sql.status == "NEEDS_REVIEW"
    assert sql.evidence["file"] == "app.py"
    assert sql.evidence["source_location"]["role"] == "source"
    assert sql.evidence["sink_location"]["role"] == "sink"
    assert "dataflow" in sql.evidence
    assert result.coverage["categories"]["injection"] == "completed"
    assert any(f.cwe in {"CWE-862", "CWE-639"} for f in result.findings)


def test_source_analysis_skips_test_directories(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    tests_dir = repository / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_app.py").write_text(
        "def test_demo(request):\n"
        "    eval(request.args['q'])\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "fixture-source")

    assert result.coverage["files_scanned"] == 0
    assert result.findings == []


def test_source_analysis_recognizes_framework_scope_dependencies(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "api.py").write_text(
        "from fastapi import Depends\n"
        "from auth import AuthContext, require_plugin_scope\n\n"
        "@app.post('/plugins/reload')\n"
        "async def reload_plugins(\n"
        "    _auth: AuthContext = Depends(require_plugin_scope),\n"
        "):\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "guarded-source")

    assert not any(f.cwe in {"CWE-862", "CWE-639"} for f in result.findings)


def test_source_analysis_recognizes_java_spring_and_ssrf(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "Controller.java").write_text(
        "@RestController\n"
        "class Controller {\n"
        "  @GetMapping(\"/fetch\")\n"
        "  public String fetch(@RequestParam String url) {\n"
        "    return new RestTemplate().getForObject(url, String.class);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "java-source")

    ssrf = next(f for f in result.findings if f.cwe == "CWE-918")
    assert ssrf.endpoint == "Controller.java"
    assert ssrf.evidence["method"] == "GET"
    assert "Spring" in result.coverage["frameworks_detected"]


def test_source_analysis_builds_cross_file_call_chain(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(
        "from flask import request\n"
        "from repository import search\n\n"
        "@app.get('/items')\n"
        "def items():\n"
        "    query = request.args.get('q')\n"
        "    return search(query)\n",
        encoding="utf-8",
    )
    (repository / "repository.py").write_text(
        "def search(value):\n"
        "    cursor.execute(f'SELECT * FROM items WHERE name={value}')\n"
        "    return cursor.fetchall()\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "cross-file")

    cross = next(f for f in result.findings if f.category == "cross-file-injection")
    assert cross.evidence["source_location"]["file"] == "app.py"
    assert cross.evidence["sink_location"]["file"] == "repository.py"
    assert len(cross.evidence["call_chain"]) == 3


def test_source_analysis_resolves_alias_inheritance_and_typed_dependency(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(
        "from flask import request\n"
        "from repository import search as find_items, UserRepository\n\n"
        "@app.get('/items')\n"
        "def items(repo: UserRepository):\n"
        "    query = request.args.get('q')\n"
        "    find_items(query)\n"
        "    return repo.find(query)\n",
        encoding="utf-8",
    )
    (repository / "repository.py").write_text(
        "class BaseRepository:\n"
        "    def find(self, value):\n"
        "        cursor.execute(f'SELECT * FROM items WHERE name={value}')\n\n"
        "class UserRepository(BaseRepository):\n"
        "    pass\n\n"
        "def search(value):\n"
        "    cursor.execute(f'SELECT * FROM other WHERE name={value}')\n",
        encoding="utf-8",
    )

    result = analyze_source_snapshot(repository, "advanced-cross-file")

    cross_file = [f for f in result.findings if f.category == "cross-file-injection"]
    assert len(cross_file) >= 2
    assert all(f.status == "NEEDS_REVIEW" for f in cross_file)
