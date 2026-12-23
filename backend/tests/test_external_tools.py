import json
import os
from pathlib import Path

from app.agent.tooling import execute_tool


def make_executable(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(0o755)


async def test_nmap_adapter_parses_open_ports(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    make_executable(
        bin_dir,
        "nmap",
        "import json, sys\n"
        "open('argv.json','w').write(json.dumps(sys.argv[1:]))\n"
        "out=sys.argv[sys.argv.index('-oX')+1]\n"
        "open(out,'w').write('<nmaprun><host><ports><port protocol=\"tcp\" portid=\"443\">"
        "<state state=\"open\"/><service name=\"https\" product=\"nginx\" version=\"1.27.0\"/>"
        "</port>"
        "</ports></host></nmaprun>')\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "nmap",
        asset="https://example.com",
        source_path=None,
        target="https://example.com",
        work_dir=tmp_path / "work",
    )

    assert result.status == "COMPLETED"
    assert result.findings[0].endpoint == "example.com:443/tcp"
    assert result.findings[0].status == "NEEDS_REVIEW"
    assert result.findings[0].evidence["service_version"] == "nginx 1.27.0"
    assert result.coverage["service_detection"] is True
    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert "-sT" in argv
    assert "-sV" in argv
    assert "--version-light" in argv


async def test_nmap_adapter_scans_only_authorized_port(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    make_executable(
        bin_dir,
        "nmap",
        "import json, sys\n"
        "open('argv.json','w').write(json.dumps(sys.argv[1:]))\n"
        "out=sys.argv[sys.argv.index('-oX')+1]\n"
        "open(out,'w').write('<nmaprun><host><ports>"
        "<port protocol=\"tcp\" portid=\"5051\"><state state=\"open\"/>"
        "<service name=\"http\" product=\"Werkzeug\"/></port>"
        "<port protocol=\"tcp\" portid=\"8000\"><state state=\"open\"/>"
        "<service name=\"http\" product=\"Uvicorn\"/></port>"
        "</ports></host></nmaprun>')\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "nmap",
        asset="http://127.0.0.1:5051",
        source_path=None,
        target="http://127.0.0.1:5051",
        work_dir=tmp_path / "work",
    )

    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert "-p" in argv
    assert argv[argv.index("-p") + 1] == "5051"
    assert "--top-ports" not in argv
    assert [f.endpoint for f in result.findings] == ["127.0.0.1:5051/tcp"]
    assert result.coverage["target_port"] == 5051
    assert result.coverage["scan_mode"] == "port:5051"


async def test_zap_adapter_ignores_results_outside_scope(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    make_executable(
        bin_dir,
        "zap-baseline.py",
        "import json,sys\n"
        "out=sys.argv[sys.argv.index('-J')+1]\n"
        "json.dump({'site':[{'alerts':[{'riskcode':'2','pluginid':'1001','alert':'Header',"
        "'desc':'demo','solution':'fix','cweid':'693','instances':["
        "{'uri':'https://example.com/app','method':'GET'},"
        "{'uri':'https://outside.invalid/x','method':'GET'}]}]}]},open(out,'w'))\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "zap",
        asset="https://example.com/app",
        source_path=None,
        target="https://example.com/app",
        work_dir=tmp_path / "work",
    )

    assert result.status == "COMPLETED"
    assert len(result.findings) == 1
    assert result.coverage["ignored_external_results"] == 1
