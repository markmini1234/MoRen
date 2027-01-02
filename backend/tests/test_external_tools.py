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


async def test_nmap_adapter_full_scans_ip_target(tmp_path: Path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    make_executable(
        bin_dir,
        "nmap",
        "import json, sys\n"
        "argv = sys.argv[1:]\n"
        "with open('argv.json', 'a') as fh:\n"
        "    fh.write(json.dumps(argv) + '\\n')\n"
        "out = argv[argv.index('-oX') + 1]\n"
        "if '-p-' in argv:\n"
        "    xml = ('<nmaprun><host><ports>'\n"
        "           '<port protocol=\"tcp\" portid=\"5051\"><state state=\"open\"/></port>'\n"
        "           '<port protocol=\"tcp\" portid=\"8000\"><state state=\"open\"/></port>'\n"
        "           '<port protocol=\"tcp\" portid=\"9000\"><state state=\"closed\"/></port>'\n"
        "           '</ports></host></nmaprun>')\n"
        "else:\n"
        "    xml = ('<nmaprun><host><ports>'\n"
        "           '<port protocol=\"tcp\" portid=\"5051\"><state state=\"open\"/>'\n"
        "           '<service name=\"http\" product=\"Werkzeug\"/></port>'\n"
        "           '<port protocol=\"tcp\" portid=\"8000\"><state state=\"open\"/>'\n"
        "           '<service name=\"http\" product=\"Uvicorn\"/></port>'\n"
        "           '</ports></host></nmaprun>')\n"
        "open(out, 'w').write(xml)\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "nmap",
        asset="http://127.0.0.1:5051",
        source_path=None,
        target="http://127.0.0.1:5051",
        work_dir=tmp_path / "work",
    )

    argv_lines = (tmp_path / "work" / "argv.json").read_text(
        encoding="utf-8"
    ).splitlines()
    discovery = json.loads(argv_lines[0])
    services = json.loads(argv_lines[1])

    assert "-p-" in discovery
    assert "--min-rate" in discovery
    assert "-p" not in discovery
    assert services[services.index("-p") + 1] == "5051,8000"
    assert "-sV" in services
    assert [f.endpoint for f in result.findings] == [
        "127.0.0.1:5051/tcp",
        "127.0.0.1:8000/tcp",
    ]
    assert result.coverage["scan_mode"] == "full-tcp"
    assert result.coverage["open_ports"] == 2
    assert result.coverage["web_ports"] == [5051, 8000]
    assert [finding.evidence["web"] for finding in result.findings] == [
        True,
        True,
    ]
    assert [phase["phase"] for phase in result.coverage["phases"]] == [
        "port_discovery",
        "service_detection",
    ]


async def test_nmap_adapter_keeps_domain_target_port_scoped(
    tmp_path: Path,
    monkeypatch,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    make_executable(
        bin_dir,
        "nmap",
        "import json, sys\n"
        "open('argv.json','w').write(json.dumps(sys.argv[1:]))\n"
        "out=sys.argv[sys.argv.index('-oX')+1]\n"
        "open(out,'w').write('<nmaprun><host><ports>"
        "<port protocol=\"tcp\" portid=\"8443\"><state state=\"open\"/>"
        "<service name=\"https\" product=\"nginx\"/></port>"
        "<port protocol=\"tcp\" portid=\"9000\"><state state=\"open\"/>"
        "<service name=\"http\" product=\"other\"/></port>"
        "</ports></host></nmaprun>')\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    result = await execute_tool(
        "nmap",
        asset="https://example.com:8443",
        source_path=None,
        target="https://example.com:8443",
        work_dir=tmp_path / "work",
    )

    argv = json.loads((tmp_path / "work" / "argv.json").read_text(encoding="utf-8"))
    assert argv[argv.index("-p") + 1] == "8443"
    assert [f.endpoint for f in result.findings] == ["example.com:8443/tcp"]
    assert result.coverage["scan_mode"] == "port:8443"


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
