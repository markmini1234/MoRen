from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import shutil
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..scope import target_is_authorized
from ..finding_dedupe import canonical_finding_fingerprint
from .tooling import (
    TOOL_DESCRIPTORS,
    ToolFinding,
    ToolRunResult,
    _run_process,
    resolve_shannon_cli,
    resolve_tool_binary,
)


def _fingerprint(*parts: object) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


def _failed(tool_id: str, error: str, duration_ms: int = 0) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS[tool_id]
    return ToolRunResult(
        tool_id=tool_id,
        tool_name=descriptor.name,
        action_level=descriptor.action_level,
        status="FAILED",
        exit_code=None,
        output_path="",
        duration_ms=duration_ms,
        error=error,
    )


FULL_SCAN_TIMEOUT_SECONDS = 300
SERVICE_SCAN_TIMEOUT_SECONDS = 180
MAX_OPEN_PORT_FINDINGS = 200
WEB_SERVICE_HINTS = ("http", "https")
WEB_PRODUCT_HINTS = (
    "nginx",
    "apache",
    "httpd",
    "uvicorn",
    "gunicorn",
    "caddy",
    "tomcat",
    "jetty",
    "undertow",
    "node.js",
    "express",
    "envoy",
    "istio",
    "traefik",
    "haproxy",
    "kestrel",
    "weblogic",
    "websphere",
    "jboss",
    "iis",
    "lighttpd",
    "openresty",
    "golang net/http",
    "python http",
    "werkzeug",
    "flask",
    "django",
    "rails",
    "puma",
    "thin",
    "unicorn",
    "cups",
)
COMMON_WEB_PORTS = frozenset(
    {
        80,
        443,
        3000,
        3001,
        5000,
        7001,
        8000,
        8001,
        8080,
        8081,
        8443,
        8888,
        9000,
        9090,
        9443,
        10000,
    }
)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _open_port_ids(path: Path) -> list[str]:
    ids: list[str] = []
    for port in ET.parse(path).getroot().findall(".//port"):
        state = port.find("state")
        port_id = port.attrib.get("portid", "")
        if (
            state is not None
            and state.attrib.get("state") == "open"
            and port_id
        ):
            ids.append(port_id)
    return ids


def _looks_like_web(service_name: str, product: str, port: int) -> bool:
    service = service_name.lower()
    product_text = product.lower()
    return (
        any(hint in service for hint in WEB_SERVICE_HINTS)
        or any(hint in product_text for hint in WEB_PRODUCT_HINTS)
        or port in COMMON_WEB_PORTS
    )


async def execute_nmap(
    target: str,
    work_dir: Path,
    *,
    full_scan: bool | None = None,
    port: int | None = None,
) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["nmap"]
    resolution = resolve_tool_binary("nmap")
    if not resolution.path:
        return _failed("nmap", resolution.error or "未检测到 Nmap 可执行文件")
    started = time.monotonic()
    parsed_target = urlsplit(target)
    host = parsed_target.hostname
    if not host:
        return _failed("nmap", "目标 URL 缺少主机名")
    target_port = parsed_target.port if port is None else port
    full_scan = _is_ip_literal(host) if full_scan is None else full_scan
    output = work_dir / "nmap.xml"
    phases: list[dict[str, Any]] = []

    if full_scan:
        discovery = work_dir / "nmap-ports.xml"
        exit_code, stdout, stderr, timed_out = await _run_process(
            [
                resolution.path,
                "-Pn",
                "-sT",
                "-p-",
                "--min-rate",
                "1000",
                "-T4",
                "--max-retries",
                "1",
                "-oX",
                str(discovery),
                host,
            ],
            cwd=work_dir,
            timeout_seconds=FULL_SCAN_TIMEOUT_SECONDS,
        )
        phases.append(
            {
                "phase": "port_discovery",
                "exit_code": exit_code,
                "timed_out": timed_out,
            }
        )
        if timed_out:
            return _failed(
                "nmap",
                f"全端口扫描超时（{FULL_SCAN_TIMEOUT_SECONDS}s），"
                f"已保留现场：{discovery}",
                int((time.monotonic() - started) * 1000),
            )
        if exit_code != 0 or not discovery.exists():
            return _failed(
                "nmap",
                f"全端口扫描失败：{stderr[-500:] or stdout[-500:] or exit_code}",
                int((time.monotonic() - started) * 1000),
            )
        output = discovery
        discovered_ports = _open_port_ids(discovery)
        if discovered_ports:
            services = work_dir / "nmap-services.xml"
            service_exit, service_stdout, service_stderr, service_timed_out = (
                await _run_process(
                    [
                        resolution.path,
                        "-Pn",
                        "-sT",
                        "-sV",
                        "--version-light",
                        "-p",
                        ",".join(discovered_ports),
                        "-oX",
                        str(services),
                        host,
                    ],
                    cwd=work_dir,
                    timeout_seconds=SERVICE_SCAN_TIMEOUT_SECONDS,
                )
            )
            phases.append(
                {
                    "phase": "service_detection",
                    "ports": len(discovered_ports),
                    "exit_code": service_exit,
                    "timed_out": service_timed_out,
                }
            )
            if (
                not service_timed_out
                and service_exit == 0
                and services.exists()
            ):
                output = services
    else:
        port_args = (
            ["-p", str(target_port)]
            if target_port is not None
            else ["--top-ports", "50"]
        )
        exit_code, stdout, stderr, timed_out = await _run_process(
            [
                resolution.path,
                "-Pn",
                "-sT",
                "-sV",
                "--version-light",
                "-T3",
                *port_args,
                "-oX",
                str(output),
                host,
            ],
            cwd=work_dir,
            timeout_seconds=90,
        )
        phases.append(
            {
                "phase": "single_pass",
                "exit_code": exit_code,
                "timed_out": timed_out,
            }
        )
        if timed_out or exit_code != 0 or not output.exists():
            return _failed(
                "nmap",
                f"Nmap 执行失败：{stderr[-500:] or stdout[-500:] or exit_code}",
                int((time.monotonic() - started) * 1000),
            )

    duration_ms = int((time.monotonic() - started) * 1000)
    root = ET.parse(output).getroot()
    findings: list[ToolFinding] = []
    open_ports = 0
    capped_ports = 0
    web_ports: list[int] = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.attrib.get("state") != "open":
            continue
        port_id = port.attrib.get("portid", "0")
        if (
            not full_scan
            and target_port is not None
            and port_id != str(target_port)
        ):
            continue
        open_ports += 1
        if len(findings) >= MAX_OPEN_PORT_FINDINGS:
            capped_ports += 1
            continue
        protocol = port.attrib.get("protocol", "tcp")
        service = port.find("service")
        service_name = service.attrib.get("name", "unknown") if service is not None else "unknown"
        product = service.attrib.get("product", "") if service is not None else ""
        version = service.attrib.get("version", "") if service is not None else ""
        tunnel = service.attrib.get("tunnel", "") if service is not None else ""
        service_version = " ".join(part for part in (product, version) if part)
        port_number = int(port_id)
        is_web = _looks_like_web(service_name, product, port_number)
        scheme = (
            "https"
            if "ssl" in tunnel.lower() or "https" in service_name.lower()
            else "http"
        )
        if is_web:
            web_ports.append(port_number)
        endpoint = f"{host}:{port_id}/{protocol}"
        evidence = {
            "evidence_kind": "tool",
            "tool": "nmap",
            "host": host,
            "port": port_number,
            "protocol": protocol,
            "service": service_name,
            "product": product,
            "version": version,
            "service_version": service_version,
            "web": is_web,
            "scheme": scheme,
            "verification": (
                "端口状态为 open；轻量服务指纹仍需结合授权边界和人工判断，"
                "不能仅凭版本字符串自动认定 CVE 受影响。"
            ),
        }
        title = f"开放端口 {port_id}/{protocol}（{service_name}）"
        findings.append(
            ToolFinding(
                rule_id="open-tcp-port",
                title=title,
                severity="LOW",
                status="NEEDS_REVIEW",
                category="network-exposure",
                cwe="CWE-200",
                asset=target,
                endpoint=endpoint,
                evidence=evidence,
                impact="开放服务会扩大攻击面，是否构成风险取决于资产边界和服务配置。",
                remediation="核对端口暴露必要性，在防火墙或安全组层限制来源，并保持服务补丁更新。",
                source="Nmap",
                fingerprint=canonical_finding_fingerprint(target, title, endpoint),
            )
        )
    return ToolRunResult(
        tool_id="nmap",
        tool_name=descriptor.name,
        action_level=1,
        status="COMPLETED",
        exit_code=exit_code,
        output_path=str(output),
        findings=findings,
        coverage={
            "host": host,
            "target_port": target_port,
            "scan_mode": (
                "full-tcp"
                if full_scan
                else f"port:{target_port}"
                if target_port is not None
                else "top-ports:50"
            ),
            "phases": phases,
            "open_ports": open_ports,
            "capped_ports": capped_ports,
            "web_ports": web_ports,
            "connect_scan": True,
            "service_detection": True,
            "version_intensity": "light",
            "binary_path": resolution.path,
            "binary_source": resolution.source,
        },
        duration_ms=duration_ms,
    )


def _detect_codeql_language(source: Path) -> str | None:
    suffixes = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "javascript",
        ".tsx": "javascript",
        ".java": "java",
        ".go": "go",
        ".cs": "csharp",
        ".c": "cpp",
        ".cc": "cpp",
        ".cpp": "cpp",
    }
    counts: dict[str, int] = {}
    for file in source.rglob("*"):
        if file.is_file() and not file.is_symlink():
            language = suffixes.get(file.suffix.lower())
            if language:
                counts[language] = counts.get(language, 0) + 1
    return max(counts, key=counts.get) if counts else None


def _sarif_source_findings(payload: dict[str, Any], asset: str) -> list[ToolFinding]:
    findings: list[ToolFinding] = []
    for run in payload.get("runs", []):
        rules = {
            str(rule.get("id")): rule
            for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
            if isinstance(rule, dict)
        }
        for result in run.get("results", []):
            rule_id = str(result.get("ruleId") or "codeql")
            rule = rules.get(rule_id, {})
            location = result.get("locations", [{}])[0].get("physicalLocation", {})
            uri = str(location.get("artifactLocation", {}).get("uri") or "unknown")
            line = int(location.get("region", {}).get("startLine") or 1)
            level = str(result.get("level") or "warning")
            severity = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "MEDIUM")
            message = str(result.get("message", {}).get("text") or rule_id)[:500]
            findings.append(
                ToolFinding(
                    rule_id=rule_id,
                    title=str(rule.get("name") or f"CodeQL：{rule_id}")[:180],
                    severity=severity,
                    status="NEEDS_REVIEW",
                    category=f"codeql:{rule_id}",
                    cwe="",
                    asset=asset,
                    endpoint=uri,
                    evidence={
                        "evidence_kind": "source",
                        "file": uri,
                        "line": line,
                        "snippet": message,
                        "rule_id": rule_id,
                        "verification": "CodeQL SARIF 结果，需结合数据流与可达性人工复核。",
                    },
                    impact=message,
                    remediation="按 CodeQL 查询说明修复数据流或资源访问问题，并补充回归测试。",
                    source="CodeQL",
                    fingerprint=_fingerprint("codeql", rule_id, asset, uri, line),
                    line=line,
                )
            )
    return findings


async def execute_codeql(source: Path, asset: str, work_dir: Path) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["codeql"]
    resolution = resolve_tool_binary("codeql")
    if not resolution.path:
        return _failed("codeql", resolution.error or "未检测到 CodeQL 可执行文件")
    language = _detect_codeql_language(source)
    if not language:
        return ToolRunResult(
            tool_id="codeql",
            tool_name=descriptor.name,
            action_level=1,
            status="COMPLETED",
            exit_code=0,
            output_path="",
            coverage={"skipped_reason": "未识别到 CodeQL 支持的源码语言"},
        )
    started = time.monotonic()
    database = work_dir / "codeql-db"
    sarif = work_dir / "codeql.sarif"
    code, stdout, stderr, timed_out = await _run_process(
        [
            resolution.path,
            "database",
            "create",
            "--language",
            language,
            "--source-root",
            str(source),
            "--overwrite",
            str(database),
        ],
        cwd=work_dir,
        timeout_seconds=240,
    )
    if timed_out or code != 0:
        return _failed("codeql", f"CodeQL 建库失败：{stderr[-500:] or stdout[-500:]}", int((time.monotonic() - started) * 1000))
    suite = f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls"
    code, stdout, stderr, timed_out = await _run_process(
        [
            resolution.path,
            "database",
            "analyze",
            str(database),
            suite,
            "--format=sarif-latest",
            "--output",
            str(sarif),
        ],
        cwd=work_dir,
        timeout_seconds=240,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or code != 0 or not sarif.exists():
        return _failed("codeql", f"CodeQL 分析失败：{stderr[-500:] or stdout[-500:]}", duration_ms)
    findings = _sarif_source_findings(json.loads(sarif.read_text(encoding="utf-8")), asset)
    return ToolRunResult(
        tool_id="codeql",
        tool_name=descriptor.name,
        action_level=1,
        status="COMPLETED",
        exit_code=0,
        output_path=str(sarif),
        findings=findings,
        coverage={
            "language": language,
            "query_suite": suite,
            "network_access": False,
            "binary_path": resolution.path,
            "binary_source": resolution.source,
            "license_notice": "CodeQL CLI 由用户自备，不随 AIPentest 分发",
        },
        duration_ms=duration_ms,
    )


async def execute_zap(target: str, scopes: list[str], work_dir: Path) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["zap"]
    resolution = resolve_tool_binary("zap")
    if not resolution.path:
        return _failed("zap", resolution.error or "未检测到 OWASP ZAP Baseline")
    started = time.monotonic()
    output = work_dir / "zap.json"
    code, stdout, stderr, timed_out = await _run_process(
        [
            resolution.path,
            "-t",
            target,
            "-J",
            str(output),
            "-m",
            "2",
            "-z",
            "-silent",
        ],
        cwd=work_dir,
        timeout_seconds=180,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or code not in {0, 1, 2} or not output.exists():
        return _failed("zap", f"ZAP 执行失败：{stderr[-500:] or stdout[-500:]}", duration_ms)
    payload = json.loads(output.read_text(encoding="utf-8"))
    findings: list[ToolFinding] = []
    ignored_external = 0
    for site in payload.get("site", []):
        for alert in site.get("alerts", []):
            risk = str(alert.get("riskcode") or "0")
            severity = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}.get(risk, "INFO")
            for instance in alert.get("instances", []):
                uri = str(instance.get("uri") or "")
                if not uri or not target_is_authorized(uri, scopes):
                    ignored_external += 1
                    continue
                path = urlsplit(uri).path or "/"
                cwe = f"CWE-{alert.get('cweid')}" if alert.get("cweid") else ""
                title = str(alert.get("alert") or "ZAP Alert")[:180]
                findings.append(
                    ToolFinding(
                        rule_id=f"zap-{alert.get('pluginid')}",
                        title=title,
                        severity=severity,
                        status="NEEDS_REVIEW",
                        category="zap-baseline",
                        cwe=cwe,
                        asset=target,
                        endpoint=path,
                        evidence={
                            "evidence_kind": "tool",
                            "tool": "zap",
                            "method": instance.get("method", ""),
                            "url": uri.split("?", 1)[0],
                            "plugin_id": alert.get("pluginid"),
                            "verification": "ZAP Baseline 告警；需复核实际请求与业务影响。",
                        },
                        impact=str(alert.get("desc") or "")[:500],
                        remediation=str(alert.get("solution") or "按 ZAP 建议修复并复测。")[:500],
                        source="OWASP ZAP",
                        fingerprint=canonical_finding_fingerprint(target, title, path),
                    )
                )
    return ToolRunResult(
        tool_id="zap",
        tool_name=descriptor.name,
        action_level=2,
        status="COMPLETED",
        exit_code=code,
        output_path=str(output),
        findings=findings,
        coverage={
            "spider_minutes": 2,
            "ignored_external_results": ignored_external,
            "binary_path": resolution.path,
            "binary_source": resolution.source,
        },
        duration_ms=duration_ms,
    )


async def execute_strix(
    *,
    target: str | None,
    source_path: Path | None,
    prompt: str,
    work_dir: Path,
) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["strix"]
    resolution = resolve_tool_binary("strix")
    if not resolution.path:
        return _failed("strix", resolution.error or "未检测到 Strix 可执行文件")
    if not shutil.which("docker"):
        return _failed("strix", "未检测到 Docker；Strix 需要本地 Docker 沙箱运行时")
    started = time.monotonic()
    instruction = work_dir / "strix-instructions.md"
    instruction.write_text(
        "# Authorized test instructions\n\n"
        f"{prompt}\n\n"
        "Stay within the explicitly authorized target. Do not change scope. "
        "Do not use destructive or persistence actions.\n",
        encoding="utf-8",
    )
    command = [
        resolution.path,
        "-n",
        "--scan-mode",
        "quick",
        "--instruction-file",
        str(instruction),
        "--max-budget",
        "3",
        "--max-turns",
        "40",
    ]
    if target:
        command.extend(["--target", target])
    if source_path:
        command.extend(["--target", str(source_path)])
    code, stdout, stderr, timed_out = await _run_process(
        command,
        cwd=work_dir,
        timeout_seconds=300,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or code not in {0, 2}:
        return _failed("strix", f"Strix 执行失败：{stderr[-500:] or stdout[-500:]}", duration_ms)
    reports = sorted(
        work_dir.rglob("vulnerabilities.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not reports:
        return ToolRunResult(
            tool_id="strix",
            tool_name=descriptor.name,
            action_level=3,
            status="COMPLETED",
            exit_code=code,
            output_path="",
            coverage={"reports_found": 0, "scan_mode": "quick"},
            duration_ms=duration_ms,
        )
    report_path = reports[0]
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise TypeError("Strix vulnerabilities.json 顶层不是数组")
    findings: list[ToolFinding] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "info").upper()
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            severity = "INFO"
        code_locations = [
            location
            for location in item.get("code_locations") or []
            if isinstance(location, dict) and location.get("file")
        ]
        first_location = code_locations[0] if code_locations else {}
        endpoint = str(
            item.get("endpoint")
            or first_location.get("file")
            or item.get("target")
            or "/"
        )
        asset = str(item.get("target") or target or "source")
        report_id = str(item.get("id") or "unknown")
        method = str(item.get("method") or "").upper()
        if method and endpoint.startswith("/"):
            endpoint = f"{method} {endpoint}"
        poc_code = str(item.get("poc_script_code") or "")
        evidence: dict[str, Any] = {
            "evidence_kind": "source" if first_location else "tool",
            "tool": "strix",
            "upstream_report_id": report_id,
            "description": str(item.get("description") or "")[:800],
            "technical_analysis": str(item.get("technical_analysis") or "")[:1200],
            "poc_description": str(item.get("poc_description") or "")[:800],
            "poc_script_sha256": (
                hashlib.sha256(poc_code.encode()).hexdigest() if poc_code else ""
            ),
            "counterevidence": str(item.get("counterevidence") or "")[:600],
            "assumptions": str(item.get("assumptions") or "")[:600],
            "confidence": str(item.get("confidence") or "")[:20],
            "http_exchange_ids": [
                str(value)
                for value in item.get("http_exchange_ids") or []
                if str(value).strip()
            ][:20],
            "verification": (
                "Strix 自主验证报告已归一化为待复核候选；"
                "其报告和代理编号尚未绑定墨刃本任务的流量，不自动确认。"
            ),
        }
        if first_location:
            evidence["file"] = str(first_location["file"])
            evidence["line"] = max(
                1,
                int(
                    first_location.get("start_line")
                    or first_location.get("line")
                    or 1
                ),
            )
            evidence["snippet"] = str(
                first_location.get("snippet")
                or item.get("evidence")
                or item.get("description")
                or ""
            )[:600]
        title = str(item.get("title") or report_id)[:180]
        findings.append(
            ToolFinding(
                rule_id=report_id,
                title=title,
                severity=severity,
                status="NEEDS_REVIEW",
                category=str(item.get("category") or "strix-report")[:100],
                cwe=str(item.get("cwe") or ""),
                asset=asset,
                endpoint=endpoint,
                evidence=evidence,
                impact=str(item.get("impact") or item.get("description") or "Strix 报告了候选漏洞。")[:600],
                remediation=str(
                    item.get("remediation_steps")
                    or item.get("remediation")
                    or "按 Strix 报告复核并修复，修复后执行复测。"
                )[:800],
                source="Strix",
                fingerprint=(
                    _fingerprint("strix", report_id, asset, endpoint)
                    if evidence["evidence_kind"] == "source"
                    else canonical_finding_fingerprint(asset, title, endpoint)
                ),
            )
        )
    return ToolRunResult(
        tool_id="strix",
        tool_name=descriptor.name,
        action_level=3,
        status="COMPLETED",
        exit_code=code,
        output_path=str(report_path),
        findings=findings,
        coverage={"reports_found": len(reports), "scan_mode": "quick", "max_budget_usd": 3, "max_turns": 40},
        duration_ms=duration_ms,
    )


def _shannon_step_text(steps: object) -> str:
    if not isinstance(steps, list):
        return ""
    pieces: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        title = str(step.get("title") or "").strip()
        items = step.get("items")
        text_parts: list[str] = []
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                if item.get("kind") == "prose" and item.get("text"):
                    text_parts.append(str(item["text"]).strip())
                elif item.get("kind") == "code" and isinstance(item.get("block"), dict):
                    code = str(item["block"].get("content") or "").strip()
                    if code:
                        text_parts.append(f"```\n{code[:500]}\n```")
        if title or text_parts:
            pieces.append("：".join(part for part in (title, " ".join(text_parts)) if part))
        if len(pieces) >= 6:
            break
    return "\n".join(pieces)[:2000]


def _shannon_report_findings(payload: dict[str, Any], asset: str) -> list[ToolFinding]:
    findings: list[ToolFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        summary = item.get("summary") if isinstance(item.get("summary"), dict) else {}
        report_id = str(item.get("id") or "unknown")
        location = str(summary.get("vulnerableLocation") or asset)
        category = str(item.get("category") or "shannon-report")[:100]
        severity = str(item.get("severity") or "low").upper()
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity = "LOW"
        proof = " ".join(
            part
            for part in (
                _shannon_step_text(item.get("exploitationSteps")),
                _shannon_step_text(item.get("proofOfImpact")),
            )
            if part
        )
        findings.append(
            ToolFinding(
                rule_id=report_id,
                title=str(item.get("title") or report_id)[:180],
                severity=severity,
                status="NEEDS_REVIEW",
                category=category,
                cwe="",
                asset=asset,
                endpoint=location,
                evidence={
                    "evidence_kind": "tool",
                    "tool": "shannon",
                    "upstream_report_id": report_id,
                    "confidence": str(item.get("confidence") or ""),
                    "overview": str(summary.get("overview") or "")[:800],
                    "impact": str(summary.get("impact") or "")[:600],
                    "proof_excerpt": proof[:1600],
                    "verification": (
                        "来自固定版本 Shannon report.json 的候选结论；"
                        "尚未绑定当前任务流量，需按上游报告与目标复现实验复核。"
                    ),
                },
                impact=str(summary.get("impact") or "Shannon 报告了源码候选漏洞。")[:600],
                remediation=str(item.get("remediation") or "按 Shannon 报告复核并修复。")[:800],
                source="Shannon",
                fingerprint=_fingerprint("shannon", report_id, asset, location),
            )
        )
    return findings


async def execute_shannon(
    *,
    target: str,
    source_path: Path,
    work_dir: Path,
) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["shannon"]
    cli = resolve_shannon_cli()
    if not cli:
        return _failed(
            "shannon",
            "未检测到 Shannon 固定版本 CLI；请构建 third_party/shannon 并设置 SHANNON_CLI_PATH",
        )
    if not shutil.which("docker"):
        return _failed("shannon", "未检测到 Docker；Shannon 需要 Docker Compose 与 Temporal")
    docker_code, docker_stdout, docker_stderr, docker_timeout = await _run_process(
        ["docker", "info"],
        cwd=work_dir,
        timeout_seconds=15,
    )
    if docker_timeout or docker_code != 0:
        return _failed(
            "shannon",
            f"Docker 不可用：{docker_stderr[-400:] or docker_stdout[-400:] or docker_code}",
        )
    output_dir = work_dir / "reports"
    output_dir.mkdir(parents=True, exist_ok=True)
    cli_path = Path(cli).resolve()
    source_root = (
        cli_path.parent
        if (cli_path.parent / "docker-compose.yml").is_file()
        else work_dir
    )
    started = time.monotonic()
    code, stdout, stderr, timed_out = await _run_process(
        [
            cli,
            "start",
            "-u",
            target,
            "-r",
            str(source_path),
            "-o",
            str(output_dir),
            "--yes",
        ],
        cwd=source_root,
        timeout_seconds=600,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or code != 0:
        return _failed("shannon", f"Shannon 执行失败：{stderr[-500:] or stdout[-500:]}", duration_ms)
    report_files = sorted(
        output_dir.rglob("report.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    sarif_files = sorted(
        output_dir.rglob("report.sarif"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    findings: list[ToolFinding] = []
    if report_files:
        payload = json.loads(report_files[0].read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise TypeError("Shannon report.json 顶层不是对象")
        findings = _shannon_report_findings(payload, "源码")
    elif sarif_files:
        report = json.loads(sarif_files[0].read_text(encoding="utf-8"))
        findings = _sarif_source_findings(report, "源码")
        for finding in findings:
            finding.source = "Shannon"
            finding.fingerprint = _fingerprint(
                "shannon",
                finding.rule_id,
                finding.endpoint,
                finding.line,
            )
    output_path = (
        str(report_files[0])
        if report_files
        else str(sarif_files[0])
        if sarif_files
        else str(output_dir)
    )
    return ToolRunResult(
        tool_id="shannon",
        tool_name=descriptor.name,
        action_level=3,
        status="COMPLETED",
        exit_code=code,
        output_path=output_path,
        findings=findings,
        coverage={
            "artifacts_found": len(report_files) + len(sarif_files),
            "source_only": True,
            "report_json_found": bool(report_files),
            "sarif_found": bool(sarif_files),
            "docker_preflight": "ok",
        },
        duration_ms=duration_ms,
    )


async def execute_pentagi(
    *,
    target: str,
    prompt: str,
    work_dir: Path,
) -> ToolRunResult:
    descriptor = TOOL_DESCRIPTORS["pentagi"]
    base_url = str(os.environ.get("PENTAGI_API_URL") or "").rstrip("/")
    token = str(os.environ.get("PENTAGI_API_TOKEN") or "")
    provider = str(os.environ.get("PENTAGI_PROVIDER") or "openai")
    if not base_url or not token:
        return _failed("pentagi", "未配置 PENTAGI_API_URL 或 PENTAGI_API_TOKEN")
    started = time.monotonic()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    timeout = httpx.Timeout(20.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        created = await client.post(
            f"{base_url}/api/v1/flows/",
            headers=headers,
            json={
                "input": f"Authorized target: {target}\n{prompt}",
                "provider": provider,
            },
        )
        if created.status_code >= 400:
            return _failed(
                "pentagi",
                f"PentAGI 创建 Flow 失败：HTTP {created.status_code}",
                int((time.monotonic() - started) * 1000),
            )
        created_payload = created.json()
        if (
            not isinstance(created_payload, dict)
            or created_payload.get("status") != "success"
            or not isinstance(created_payload.get("data"), dict)
        ):
            return _failed(
                "pentagi",
                "PentAGI 创建 Flow 响应不符合 {status:'success',data:{...}} 契约",
                int((time.monotonic() - started) * 1000),
            )
        payload = created_payload["data"]
        flow_id = payload.get("id")
        if not flow_id:
            return _failed("pentagi", "PentAGI 成功响应缺少 data.id")
        status = "created"
        final_payload: dict[str, Any] = payload
        poll_interval = max(
            0.05,
            min(float(os.environ.get("PENTAGI_POLL_INTERVAL_SECONDS") or "5"), 30.0),
        )
        poll_timeout = max(
            30,
            min(int(os.environ.get("PENTAGI_POLL_TIMEOUT_SECONDS") or "600"), 3600),
        )
        poll_attempts = max(1, int(poll_timeout / poll_interval))
        for _ in range(poll_attempts):
            await asyncio.sleep(poll_interval)
            response = await client.get(f"{base_url}/api/v1/flows/{flow_id}", headers=headers)
            if response.status_code >= 400:
                return _failed("pentagi", f"PentAGI Flow 查询失败：HTTP {response.status_code}")
            response_payload = response.json()
            if (
                not isinstance(response_payload, dict)
                or response_payload.get("status") != "success"
                or not isinstance(response_payload.get("data"), dict)
            ):
                return _failed("pentagi", "PentAGI Flow 查询响应不符合 SuccessResponse 契约")
            final_payload = response_payload["data"]
            status = str(
                final_payload.get("status") or ""
            ).lower()
            if status == "finished":
                break
            if status in {"failed", "waiting"}:
                duration_ms = int((time.monotonic() - started) * 1000)
                reason = (
                    "等待人工输入，自动 Runner 不能代填"
                    if status == "waiting"
                    else "Flow 执行失败"
                )
                return ToolRunResult(
                    tool_id="pentagi",
                    tool_name=descriptor.name,
                    action_level=3,
                    status="FAILED",
                    exit_code=None,
                    output_path="",
                    findings=[],
                    coverage={"flow_id": str(flow_id), "status": status},
                    duration_ms=duration_ms,
                    error=f"PentAGI Flow 状态 {status}：{reason}",
                )
        else:
            return _failed("pentagi", "PentAGI Flow 超时未完成")
        graph_response = await client.get(
            f"{base_url}/api/v1/flows/{flow_id}/graph",
            headers=headers,
        )
        graph_coverage: dict[str, Any] = {}
        if graph_response.status_code < 400:
            graph_payload = graph_response.json()
            graph_data = (
                graph_payload.get("data")
                if isinstance(graph_payload, dict)
                and graph_payload.get("status") == "success"
                else None
            )
            if isinstance(graph_data, dict):
                tasks = graph_data.get("tasks")
                tasks = tasks if isinstance(tasks, list) else []
                subtask_count = sum(
                    len(task.get("subtasks") or [])
                    for task in tasks
                    if isinstance(task, dict)
                )
                completed_tasks = sum(
                    1
                    for task in tasks
                    if isinstance(task, dict) and task.get("status") == "finished"
                )
                graph_coverage = {
                    "task_count": len(tasks),
                    "finished_tasks": completed_tasks,
                    "subtask_count": subtask_count,
                    "graph_contract": "success",
                }
            else:
                graph_coverage = {"graph_contract": "invalid"}
        else:
            graph_coverage = {
                "graph_contract": "http_error",
                "graph_status": graph_response.status_code,
            }
    duration_ms = int((time.monotonic() - started) * 1000)
    return ToolRunResult(
        tool_id="pentagi",
        tool_name=descriptor.name,
        action_level=3,
        status="COMPLETED",
        exit_code=0,
        output_path="",
        findings=[],
        coverage={
            "flow_id": str(flow_id),
            "status": status,
            "title": str(final_payload.get("title") or ""),
            "model": str(final_payload.get("model") or ""),
            "provider": provider,
            **graph_coverage,
        },
        duration_ms=duration_ms,
    )
