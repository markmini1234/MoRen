import json
import os
from pathlib import Path

import httpx

from app.agent.tooling import execute_tool


def _executable(directory: Path, name: str, source: str) -> None:
    path = directory / name
    path.write_text("#!/usr/bin/env python3\n" + source, encoding="utf-8")
    path.chmod(0o755)


async def test_strix_runner_contract_normalizes_report(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _executable(
        bin_dir,
        "docker",
        "import sys\nsys.exit(0 if sys.argv[1:3] == ['info'] else 1)\n",
    )
    _executable(
        bin_dir,
        "strix",
        "import json, pathlib, sys\n"
        "pathlib.Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
        "run = pathlib.Path('strix_runs/contract-run')\n"
        "run.mkdir(parents=True)\n"
        "(run / 'vulnerabilities.json').write_text(json.dumps([{"
        "'id':'STX-1','title':'Contract SQL injection','severity':'high',"
        "'method':'GET','endpoint':'/search','target':'https://example.com',"
        "'category':'injection','cwe':'CWE-89','description':'demo',"
        "'technical_analysis':'trace','poc_description':'reproduce',"
        "'poc_script_code':'print(1)','remediation_steps':'parameterize the query',"
        "'code_locations':[{'file':'app.py','start_line':3,"
        "'snippet':'cursor.execute(query)'}],"
        "'confidence':'high','counterevidence':'none observed',"
        "'http_exchange_ids':['41']}]))\n"
        "sys.exit(2)\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "strix",
        asset="https://example.com",
        source_path=None,
        target="https://example.com",
        work_dir=tmp_path / "work",
        prompt="contract test",
        approval_granted=True,
    )

    assert result.status == "COMPLETED"
    assert result.exit_code == 2
    assert result.action_level == 3
    assert result.findings[0].status == "NEEDS_REVIEW"
    assert result.findings[0].source == "Strix"
    assert result.findings[0].endpoint == "GET /search"
    assert result.findings[0].evidence["file"] == "app.py"
    assert result.findings[0].evidence["poc_script_sha256"]
    assert result.findings[0].evidence["http_exchange_ids"] == ["41"]
    assert result.findings[0].remediation == "parameterize the query"
    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert argv[:3] == ["-n", "--scan-mode", "quick"]
    assert "--max-budget" in argv
    assert "--max-turns" in argv


async def test_shannon_runner_contract_uses_local_cli_report(
    tmp_path: Path, monkeypatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _executable(
        bin_dir,
        "docker",
        "import sys\nsys.exit(0 if sys.argv[1:3] == ['info'] else 1)\n",
    )
    _executable(
        bin_dir,
        "shannon",
        "import json, pathlib, sys\n"
        "pathlib.Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
        "output = pathlib.Path(sys.argv[sys.argv.index('-o') + 1])\n"
        "output.mkdir(parents=True, exist_ok=True)\n"
        "payload = {'mode':'findings','findings':[{"
        "'id':'AUTH-1','title':'Broken authorization','category':'Authorization',"
        "'severity':'High','confidence':'High',"
        "'summary':{'vulnerableLocation':'/api/users/2',"
        "'overview':'object check missing','impact':'cross-user data read'},"
        "'remediation':'enforce ownership','notes':[]}]}\n"
        "(output / 'report.json').write_text(json.dumps(payload))\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("SHANNON_CLI_PATH", str(bin_dir / "shannon"))
    source = tmp_path / "source"
    source.mkdir()

    result = await execute_tool(
        "shannon",
        asset="contract-source",
        source_path=source,
        target="https://example.com",
        work_dir=tmp_path / "work",
        approval_granted=True,
    )

    assert result.status == "COMPLETED"
    assert result.action_level == 3
    assert result.findings[0].source == "Shannon"
    assert result.findings[0].status == "NEEDS_REVIEW"
    assert result.findings[0].endpoint == "/api/users/2"
    assert result.findings[0].severity == "HIGH"
    assert result.coverage["report_json_found"] is True
    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert argv[:1] == ["start"]
    assert "-u" in argv and "-r" in argv and "-o" in argv and "--yes" in argv
    assert "@keygraph/shannon@latest" not in argv


async def test_pentagi_runner_contract_creates_and_polls_flow(
    tmp_path: Path, monkeypatch
) -> None:
    real_client = httpx.AsyncClient
    monkeypatch.setenv("PENTAGI_API_URL", "https://pentagi.example.com")
    monkeypatch.setenv("PENTAGI_API_TOKEN", "contract-token")
    monkeypatch.setenv("PENTAGI_PROVIDER", "openai")

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("authorization") == "Bearer contract-token"
            if request.method == "POST":
                payload = json.loads(request.content)
                assert payload["provider"] == "openai"
                assert "https://example.com" in payload["input"]
                return httpx.Response(
                    201,
                    json={
                        "status": "success",
                        "data": {"id": 42, "status": "created"},
                    },
                )
            if request.url.path.endswith("/graph"):
                return httpx.Response(
                    200,
                    json={
                        "status": "success",
                        "data": {
                            "id": 42,
                            "status": "finished",
                            "tasks": [
                                {
                                    "id": 1,
                                    "status": "finished",
                                    "subtasks": [{"id": 3, "status": "finished"}],
                                }
                            ],
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"id": 42, "status": "finished", "model": "test-model"},
                },
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.agent.external_tools.httpx.AsyncClient", client_factory)
    monkeypatch.setattr("app.agent.external_tools.asyncio.sleep", lambda _: _instant())

    result = await execute_tool(
        "pentagi",
        asset="https://example.com",
        source_path=None,
        target="https://example.com",
        work_dir=tmp_path / "work",
        prompt="contract flow",
        approval_granted=True,
    )

    assert result.status == "COMPLETED"
    assert result.coverage["flow_id"] == "42"
    assert result.coverage["status"] == "finished"
    assert result.coverage["task_count"] == 1
    assert result.coverage["subtask_count"] == 1


async def test_pentagi_waiting_flow_is_not_reported_as_success(
    tmp_path: Path, monkeypatch
) -> None:
    real_client = httpx.AsyncClient
    monkeypatch.setenv("PENTAGI_API_URL", "https://pentagi.example.com")
    monkeypatch.setenv("PENTAGI_API_TOKEN", "contract-token")

    def client_factory(*args, **kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                return httpx.Response(
                    201,
                    json={"status": "success", "data": {"id": 7, "status": "created"}},
                )
            return httpx.Response(
                200,
                json={"status": "success", "data": {"id": 7, "status": "waiting"}},
            )

        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("app.agent.external_tools.httpx.AsyncClient", client_factory)
    monkeypatch.setattr("app.agent.external_tools.asyncio.sleep", lambda _: _instant())

    result = await execute_tool(
        "pentagi",
        asset="https://example.com",
        source_path=None,
        target="https://example.com",
        work_dir=tmp_path / "work",
        prompt="waiting flow",
        approval_granted=True,
    )

    assert result.status == "FAILED"
    assert result.coverage["flow_id"] == "7"
    assert "等待人工输入" in result.error


async def _instant() -> None:
    return None
