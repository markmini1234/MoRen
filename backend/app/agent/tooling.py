from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import config as config_module
from ..scope import target_is_authorized, validate_safe_path
from ..finding_dedupe import canonical_finding_fingerprint
from ..tool_guard import enforce_tool_guard
from .rule_policy import (
    SEMGREP_PACKS,
    select_semgrep_policy,
)


RULES_DIR = Path(__file__).resolve().parent / "rules"
PROCESS_TIMEOUT_SECONDS = 90
MAX_TOOL_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
SKIPPED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "tests",
    "test",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "testdata",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
}

CODE_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rb",
    ".php",
    ".cs",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".conf",
    ".pem",
    ".key",
}

SECRET_NAME_PATTERN = re.compile(
    r"(?i)(api[_-]?key|secret|password|passwd|token|private[_-]?key|client[_-]?secret)"
)
ENV_ASSIGNMENT_PATTERN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
CODE_SECRET_PATTERN = re.compile(
    r"""(?i)\b(api[_-]?key|secret|password|passwd|token|client[_-]?secret)\b\s*[:=]\s*["']([^"']{8,})["']"""
)
PLACEHOLDER_PATTERN = re.compile(
    r"(?i)(example|placeholder|changeme|change_me|dummy|sample|your[_-]|test[_-]?only|xxxx|\$\{|\{\{)"
)
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
)
EVAL_PATTERN = re.compile(r"\b(eval|exec)\s*\(")
SHELL_PATTERN = re.compile(r"(?i)(shell\s*=\s*True|\bexecSync\s*\(|child_process\.exec\s*\()")
SQL_PATTERN = re.compile(
    r"""(?ix)\b(?:execute|query)\s*\(\s*(?:f["']|["'][^"']*["']\s*\+|.*\$\{)"""
)
TLS_PATTERN = re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false)")
DEBUG_PATTERN = re.compile(r"(?i)\bDEBUG\s*=\s*True\b|\bdebug\s*:\s*true\b")

TOOL_BINARY_ENV = {
    "semgrep": "AIPENTEST_SEMGREP_BIN",
    "nuclei": "AIPENTEST_NUCLEI_BIN",
    "nmap": "AIPENTEST_NMAP_BIN",
    "codeql": "AIPENTEST_CODEQL_BIN",
    "zap": "AIPENTEST_ZAP_BIN",
    "strix": "AIPENTEST_STRIX_BIN",
    "shannon": "SHANNON_CLI_PATH",
    "trufflehog": "AIPENTEST_TRUFFLEHOG_BIN",
    "baddns": "AIPENTEST_BADDNS_BIN",
    "wcvs": "AIPENTEST_WCVS_BIN",
    "supply-chain": "AIPENTEST_SUPPLY_CHAIN_BIN",
    "ai-attack-surface": "AIPENTEST_AI_ATTACK_BIN",
}

NUCLEI_EXCLUDED_TAGS = (
    "dos",
    "fuzz",
    "fuzzing",
    "bruteforce",
    "brute-force",
    "intrusive",
    "oast",
    "default-login",
    "credential-stuffing",
    "token-spray",
    "headless",
    "network",
    "dns",
    "file",
    "ssl",
    "cloud",
)

NUCLEI_SAFE_TEMPLATE_SUBDIRS = (
    "http/cves",
    "http/exposures",
    "http/exposed-panels",
    "http/misconfiguration",
    "http/technologies",
    "http/vulnerabilities",
    "http/cnvd",
    "http/miscellaneous",
    "http/takeovers",
)

NUCLEI_BUILTIN_TAG = "aipentest"


@dataclass(frozen=True)
class ToolBinaryResolution:
    path: str | None = None
    source: str = ""
    error: str = ""


@dataclass(frozen=True)
class ToolRuntimeStatus:
    status: str
    detail: str
    binary_path: str = ""
    binary_source: str = ""


def _toolchain_root() -> Path:
    configured = os.environ.get("AIPENTEST_TOOLCHAIN_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return (config_module.config.data_dir / "toolchain").resolve()


def _executable_in(path: Path, label: str) -> ToolBinaryResolution:
    if not path.exists():
        return ToolBinaryResolution(error=f"{label} 指向的路径不存在：{path}")
    if not path.is_file():
        return ToolBinaryResolution(error=f"{label} 未指向可执行文件：{path}")
    if not os.access(path, os.X_OK):
        return ToolBinaryResolution(error=f"{label} 指向的文件不可执行：{path}")
    return ToolBinaryResolution(path=str(path.resolve()), source=f"env:{label}")


def resolve_tool_binary(tool_id: str) -> ToolBinaryResolution:
    descriptor = TOOL_DESCRIPTORS.get(tool_id)
    if descriptor is None or not descriptor.executable:
        return ToolBinaryResolution()

    env_name = TOOL_BINARY_ENV.get(tool_id)
    if env_name:
        configured = os.environ.get(env_name, "").strip()
        if configured:
            return _executable_in(Path(configured).expanduser(), env_name)

    explicit_toolchain = os.environ.get("AIPENTEST_TOOLCHAIN_DIR", "").strip()
    if explicit_toolchain:
        candidate = (
            Path(explicit_toolchain).expanduser().resolve()
            / "bin"
            / descriptor.executable
        )
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return ToolBinaryResolution(
                path=str(candidate),
                source="managed:AIPENTEST_TOOLCHAIN_DIR",
            )

    path = shutil.which(descriptor.executable)
    if path:
        return ToolBinaryResolution(path=path, source="path")

    managed = _toolchain_root() / "bin" / descriptor.executable
    if managed.is_file() and os.access(managed, os.X_OK):
        return ToolBinaryResolution(path=str(managed), source="managed:default")
    return ToolBinaryResolution()


def _binary_source_label(source: str) -> str:
    if source.startswith("env:"):
        return f"环境变量 {source.split(':', 1)[1]}"
    if source == "managed:AIPENTEST_TOOLCHAIN_DIR":
        return "托管工具链"
    if source == "managed:default":
        return "默认内置工具链"
    if source == "path":
        return "系统 PATH"
    return source


def _found_detail(resolution: ToolBinaryResolution, suffix: str) -> str:
    source = _binary_source_label(resolution.source)
    return f"{resolution.path} · {source}" + (f" · {suffix}" if suffix else "")


@dataclass(frozen=True)
class ToolDescriptor:
    id: str
    name: str
    mode: str
    action_level: int
    description: str
    executable: str | None = None

    def runtime_status(self) -> ToolRuntimeStatus:
        if self.id == "pentagi":
            if os.environ.get("PENTAGI_API_URL") and os.environ.get("PENTAGI_API_TOKEN"):
                return ToolRuntimeStatus(
                    status="detected",
                    detail="PentAGI REST API 已配置",
                )
            return ToolRuntimeStatus(
                status="unconfigured",
                detail="未配置 PENTAGI_API_URL / PENTAGI_API_TOKEN",
            )
        if self.id == "strix":
            resolution = resolve_tool_binary("strix")
            if not resolution.path:
                return ToolRuntimeStatus(
                    status="unconfigured" if resolution.error else "not_installed",
                    detail=resolution.error or "未检测到 Strix 可执行文件",
                )
            if not shutil.which("docker"):
                return ToolRuntimeStatus(
                    status="unconfigured",
                    detail="已检测到 Strix，但 Docker 不可用",
                    binary_path=resolution.path,
                    binary_source=resolution.source,
                )
            return ToolRuntimeStatus(
                status="detected",
                detail=_found_detail(resolution, "Docker 可用"),
                binary_path=resolution.path,
                binary_source=resolution.source,
            )
        if self.id == "shannon":
            resolution = resolve_tool_binary("shannon")
            if not resolution.path:
                return ToolRuntimeStatus(
                    status="unconfigured" if resolution.error else "not_installed",
                    detail=resolution.error or "未检测到 Shannon 固定版本 CLI",
                )
            if not shutil.which("docker"):
                return ToolRuntimeStatus(
                    status="unconfigured",
                    detail="已检测到 Shannon，但 Docker 不可用",
                    binary_path=resolution.path,
                    binary_source=resolution.source,
                )
            return ToolRuntimeStatus(
                status="detected",
                detail=_found_detail(resolution, "Docker 可用"),
                binary_path=resolution.path,
                binary_source=resolution.source,
            )
        if self.id == "playwright-browser":
            from .browser_probe import browser_probe_status

            info = browser_probe_status()
            return ToolRuntimeStatus(status=info["status"], detail=info["detail"])
        if self.executable is None:
            return ToolRuntimeStatus(status="available", detail="随平台启动，无需额外依赖")

        resolution = resolve_tool_binary(self.id)
        if resolution.path:
            if self.id == "codeql":
                suffix = "用户自备 CLI；须遵守 GitHub CodeQL 许可，不随项目分发"
            elif self.id == "semgrep":
                suffix = "仅加载平台内置本地规则"
            elif self.id == "nuclei":
                suffix = "仅加载受限 HTTP 模板"
            elif self.id == "nmap":
                suffix = "IP 目标全端口扫描；域名目标仅扫描授权端口或 Top 50"
            elif self.id == "zap":
                suffix = "需要 L2 授权"
            else:
                suffix = ""
            return ToolRuntimeStatus(
                status="detected",
                detail=_found_detail(resolution, suffix),
                binary_path=resolution.path,
                binary_source=resolution.source,
            )
        if resolution.error:
            return ToolRuntimeStatus(status="unconfigured", detail=resolution.error)
        if self.id == "nmap":
            detail = (
                "未检测到 nmap；IP 目标无法执行全端口扫描。"
                "macOS 执行 brew install nmap；"
                "Debian/Ubuntu 执行 sudo apt install -y nmap；"
                "或运行 scripts/install-toolchain.sh --nmap"
            )
        elif self.id == "codeql":
            detail = (
                "未检测到 CodeQL CLI；需用户自行安装并设置 AIPENTEST_CODEQL_BIN。"
                "CodeQL CLI 受 GitHub 许可限制，不随项目分发"
            )
        else:
            detail = f"未检测到 {self.executable}；可通过 scripts/install-toolchain.sh 安装"
        return ToolRuntimeStatus(status="not_installed", detail=detail)

    def status(self) -> str:
        return self.runtime_status().status


def resolve_shannon_cli() -> str | None:
    return resolve_tool_binary("shannon").path


TOOL_DESCRIPTORS = {
    "native-source-analysis": ToolDescriptor(
        id="native-source-analysis",
        name="Native Source Analysis",
        mode="source",
        action_level=0,
        description="Shannon 风格路由、source/sink、guard 与攻击路径分析",
    ),
    "native-source": ToolDescriptor(
        id="native-source",
        name="Native Source Rules",
        mode="source",
        action_level=0,
        description="内置高信号源码规则，覆盖硬编码凭证、危险执行、动态 SQL 与调试配置",
    ),
    "semgrep": ToolDescriptor(
        id="semgrep",
        name="Semgrep",
        mode="source",
        action_level=1,
        description="只读源码规则扫描，仅加载平台内置的本地规则文件",
        executable="semgrep",
    ),
    "nuclei": ToolDescriptor(
        id="nuclei",
        name="Nuclei",
        mode="web",
        action_level=1,
        description="受限本地模板扫描，禁止重定向、交互回连和模板更新",
        executable="nuclei",
    ),
    "nmap": ToolDescriptor(
        id="nmap",
        name="Nmap",
        mode="web",
        action_level=1,
        description=(
            "IP 目标执行两阶段全端口 TCP 扫描，域名目标仅扫描授权端口或 Top 50；"
            "轻量服务版本识别"
        ),
        executable="nmap",
    ),
    "codeql": ToolDescriptor(
        id="codeql",
        name="CodeQL",
        mode="source",
        action_level=1,
        description="本地 CodeQL 数据库构建与安全查询，不上传源码",
        executable="codeql",
    ),
    "zap": ToolDescriptor(
        id="zap",
        name="OWASP ZAP Baseline",
        mode="web",
        action_level=2,
        description="ZAP Baseline 被动与受控爬虫检查；需要明确 L2 授权",
        executable="zap-baseline.py",
    ),
    "strix": ToolDescriptor(
        id="strix",
        name="Strix Runner",
        mode="hybrid",
        action_level=3,
        description="可选外部自主渗透执行器；必须经过人工审批后运行",
        executable="strix",
    ),
    "shannon": ToolDescriptor(
        id="shannon",
        name="Shannon Runner",
        mode="source",
        action_level=3,
        description="可选源码驱动自主渗透引擎；必须提供源码快照并经过人工审批",
        executable="shannon",
    ),
    "pentagi": ToolDescriptor(
        id="pentagi",
        name="PentAGI Runner",
        mode="web",
        action_level=3,
        description="通过外部 PentAGI REST API 创建并跟踪多 Agent 渗透 Flow",
        executable=None,
    ),
    "trufflehog": ToolDescriptor(
        id="trufflehog",
        name="TruffleHog",
        mode="web",
        action_level=1,
        description="密钥泄露扫描：源码/仓库/端点中检索高熵与已知密钥格式",
        executable="trufflehog",
    ),
    "baddns": ToolDescriptor(
        id="baddns",
        name="badDNS",
        mode="web",
        action_level=1,
        description="子域接管/BadDNS：检测悬空 CNAME、NS 委托等可接管项",
        executable="baddns",
    ),
    "wcvs": ToolDescriptor(
        id="wcvs",
        name="WCVS (Web Cache Vulnerability Scanner)",
        mode="web",
        action_level=2,
        description="Web 缓存投毒/缓存欺骗检测；需要明确 L2 授权",
        executable="wcvs",
    ),
    "supply-chain": ToolDescriptor(
        id="supply-chain",
        name="Supply Chain (OSV)",
        mode="source",
        action_level=1,
        description="依赖清单/SBOM 扫描（OSV 漏洞库）；先采集依赖再比对",
        executable="osv-scanner",
    ),
    "ai-attack-surface": ToolDescriptor(
        id="ai-attack-surface",
        name="AI Attack Surface (garak/pyrit/promptfoo/giskard)",
        mode="web",
        action_level=2,
        description="面向 LLM/AI 应用的对抗测试与 OWASP LLM 映射；需要 L2 授权",
        executable="garak",
    ),
    "playwright-browser": ToolDescriptor(
        id="playwright-browser",
        name="Playwright Browser Recon",
        mode="web",
        action_level=1,
        description="受控无头浏览器只读侦察：渲染现代 SPA、采集运行时 XHR/Fetch 端点与 DOM 反射线索",
        executable=None,
    ),
}


def resolve_nuclei_template_directories() -> tuple[list[Path], dict[str, Any]]:
    configured = os.environ.get("AIPENTEST_NUCLEI_TEMPLATES", "").strip()
    official_root: Path | None = None
    source = "builtin"
    if configured:
        candidate = Path(configured).expanduser()
        if not candidate.is_dir():
            raise ValueError(f"AIPENTEST_NUCLEI_TEMPLATES 指向的目录不存在：{candidate}")
        official_root = candidate
        source = "env:AIPENTEST_NUCLEI_TEMPLATES"
    else:
        managed = _toolchain_root() / "nuclei-templates"
        if managed.is_dir():
            official_root = managed
            source = "managed"

    directories: list[Path] = []
    if official_root is not None:
        if (official_root / "http").is_dir():
            for relative in NUCLEI_SAFE_TEMPLATE_SUBDIRS:
                candidate = official_root / relative
                if candidate.is_dir():
                    directories.append(candidate)
        else:
            directories.append(official_root)

    builtin = RULES_DIR / "nuclei"
    if builtin.is_dir() and builtin not in directories:
        directories.append(builtin)
    return directories, {
        "source": source,
        "root": str(official_root) if official_root else "",
        "directories": [str(path) for path in directories],
        "safe_subdirectories": list(NUCLEI_SAFE_TEMPLATE_SUBDIRS),
        "excluded_tags": list(NUCLEI_EXCLUDED_TAGS),
    }


@dataclass
class ToolFinding:
    rule_id: str
    title: str
    severity: str
    status: str
    category: str
    cwe: str
    asset: str
    endpoint: str
    evidence: dict[str, Any]
    impact: str
    remediation: str
    source: str
    fingerprint: str
    line: int | None = None


@dataclass
class ToolRunResult:
    tool_id: str
    tool_name: str
    action_level: int
    status: str
    exit_code: int | None
    output_path: str
    findings: list[ToolFinding] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    error: str = ""


def tool_available(tool_id: str) -> bool:
    descriptor = TOOL_DESCRIPTORS[tool_id]
    return descriptor.status() in {"available", "detected"}


def _hash_fingerprint(*parts: object) -> str:
    payload = "|".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode()).hexdigest()[:24]


def _source_finding(
    *,
    asset: str,
    file_path: str,
    line: int,
    rule_id: str,
    title: str,
    severity: str,
    status: str,
    category: str,
    cwe: str,
    snippet: str,
    content_sha256: str,
    verification: str,
    impact: str,
    remediation: str,
) -> ToolFinding:
    evidence = {
        "evidence_kind": "source",
        "file": file_path,
        "line": line,
        "snippet": snippet,
        "content_sha256": content_sha256,
        "rule_id": rule_id,
        "verification": verification,
    }
    return ToolFinding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        status=status,
        category=category,
        cwe=cwe,
        asset=asset,
        endpoint=file_path,
        evidence=evidence,
        impact=impact,
        remediation=remediation,
        source="Native Source Rules",
        fingerprint=_hash_fingerprint(category, asset, file_path, line, cwe),
        line=line,
    )


def _redact_source_line(line: str) -> str:
    redacted = CODE_SECRET_PATTERN.sub(r"\1 = '<redacted>'", line.strip())
    if redacted == line.strip():
        match = ENV_ASSIGNMENT_PATTERN.match(redacted)
        if match and SECRET_NAME_PATTERN.search(match.group(1)):
            redacted = f"{match.group(1)}=<redacted>"
    return redacted[:320]


def _is_placeholder(value: str) -> bool:
    stripped = value.strip().strip("\"'")
    return len(stripped) < 8 or bool(PLACEHOLDER_PATTERN.search(stripped))


def analyze_source_snapshot(source_root: Path, asset: str) -> ToolRunResult:
    started = time.monotonic()
    findings: list[ToolFinding] = []
    files_scanned = 0
    files_skipped = 0
    total_bytes = 0
    seen: set[tuple[str, str, int]] = set()

    for root, directories, filenames in os.walk(source_root, followlinks=False):
        root_path = Path(root)
        directories[:] = [
            directory
            for directory in sorted(directories)
            if directory not in SKIPPED_DIRECTORIES and not (root_path / directory).is_symlink()
        ]
        for filename in sorted(filenames):
            file_path = root_path / filename
            if file_path.is_symlink() or not file_path.is_file():
                files_skipped += 1
                continue
            suffix = file_path.suffix.lower()
            if filename != ".env" and not filename.startswith(".env.") and suffix not in CODE_SUFFIXES:
                continue
            size = file_path.stat().st_size
            if size > MAX_SOURCE_FILE_BYTES:
                files_skipped += 1
                continue
            raw = file_path.read_bytes()
            if b"\x00" in raw[:4096]:
                files_skipped += 1
                continue
            text = raw.decode("utf-8", errors="replace")
            relative = file_path.relative_to(source_root).as_posix()
            content_hash = hashlib.sha256(raw).hexdigest()
            files_scanned += 1
            total_bytes += len(raw)
            lines = text.splitlines()

            private_match = PRIVATE_KEY_PATTERN.search(text)
            if private_match:
                line_number = text[: private_match.start()].count("\n") + 1
                key = (relative, "private-key", line_number)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        _source_finding(
                            asset=asset,
                            file_path=relative,
                            line=line_number,
                            rule_id="private-key-material",
                            title="源码快照包含私钥材料",
                            severity="HIGH",
                            status="CONFIRMED",
                            category="hardcoded-secret",
                            cwe="CWE-321",
                            snippet="PRIVATE KEY BLOCK <redacted>",
                            content_sha256=content_hash,
                            verification="源文件中直接存在私钥 PEM 头，内容已脱敏。",
                            impact="持有私钥的攻击者可能伪装服务身份、解密流量或获得对应账户权限。",
                            remediation="立即撤销并轮换该密钥，从源码和历史提交中移除，改用受控密钥管理服务。",
                        )
                    )

            for line_number, line in enumerate(lines, start=1):
                if filename == ".env" or filename.startswith(".env."):
                    match = ENV_ASSIGNMENT_PATTERN.match(line)
                    if match and SECRET_NAME_PATTERN.search(match.group(1)) and not _is_placeholder(
                        match.group(2)
                    ):
                        key = (relative, "dotenv-secret", line_number)
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                _source_finding(
                                    asset=asset,
                                    file_path=relative,
                                    line=line_number,
                                    rule_id="dotenv-secret-value",
                                    title="源码快照包含明文环境凭证",
                                    severity="HIGH",
                                    status="CONFIRMED",
                                    category="hardcoded-secret",
                                    cwe="CWE-798",
                                    snippet=f"{match.group(1)}=<redacted>",
                                    content_sha256=content_hash,
                                    verification="环境文件中存在非占位符的敏感键值，值已脱敏。",
                                    impact="凭证随源码分发后可被任何有仓库访问权的人直接使用。",
                                    remediation="轮换该凭证并移出仓库，提供无真实值的 .env.example。",
                                )
                            )

                secret_match = CODE_SECRET_PATTERN.search(line)
                if secret_match and not _is_placeholder(secret_match.group(2)):
                    key = (relative, "code-secret", line_number)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            _source_finding(
                                asset=asset,
                                file_path=relative,
                                line=line_number,
                                rule_id="source-hardcoded-secret",
                                title="源码中疑似硬编码敏感凭证",
                                severity="MEDIUM",
                                status="NEEDS_REVIEW",
                                category="hardcoded-secret",
                                cwe="CWE-798",
                                snippet=_redact_source_line(line),
                                content_sha256=content_hash,
                                verification="赋值语句命中敏感键名和高熵形态字符串，需确认是否为真实凭证。",
                                impact="真实凭证进入版本库后可能造成未授权访问。",
                                remediation="确认后立即轮换，并改为环境变量或密钥管理服务注入。",
                            )
                        )

                rule_matches: list[tuple[str, str, str, str, str, str, str]] = []
                if EVAL_PATTERN.search(line):
                    code_execution_severity = (
                        "HIGH"
                        if re.search(r"(?i)(request|input|params|query|body|argv)", line)
                        else "MEDIUM"
                    )
                    rule_matches.append(
                        (
                            "dynamic-code-execution",
                            "动态代码执行入口需要复核",
                            code_execution_severity,
                            "code-execution",
                            "CWE-95",
                            "动态将输入交给 eval/exec 可能导致任意代码执行。",
                            "移除动态求值，改用明确的白名单解析或受限表达式引擎。",
                        )
                    )
                if SHELL_PATTERN.search(line):
                    rule_matches.append(
                        (
                            "shell-command-execution",
                            "Shell 命令执行点需要复核",
                            "HIGH",
                            "command-injection",
                            "CWE-78",
                            "Shell 拼接命令会把外部输入转化为系统命令。",
                            "使用参数数组调用子进程，不启用 Shell，并校验输入白名单。",
                        )
                    )
                if SQL_PATTERN.search(line):
                    rule_matches.append(
                        (
                            "dynamic-sql-query",
                            "动态 SQL 查询需要复核",
                            "MEDIUM",
                            "sql-injection",
                            "CWE-89",
                            "字符串拼装或插值 SQL 可能将输入当作查询结构执行。",
                            "使用参数化查询或 ORM 绑定参数，禁止拼接 SQL。",
                        )
                    )
                if TLS_PATTERN.search(line):
                    rule_matches.append(
                        (
                            "tls-verification-disabled",
                            "TLS 证书校验被显式关闭",
                            "MEDIUM",
                            "transport-security",
                            "CWE-295",
                            "关闭证书校验会使客户端接受伪造或中间人证书。",
                            "恢复证书校验，必要时配置受信任 CA，而不是关闭验证。",
                        )
                    )
                if DEBUG_PATTERN.search(line):
                    rule_matches.append(
                        (
                            "debug-mode-enabled",
                            "调试模式可能进入部署配置",
                            "LOW",
                            "security-misconfiguration",
                            "CWE-489",
                            "调试模式可能暴露堆栈、内部路由或交互式控制台。",
                            "确保生产环境默认关闭调试，并通过部署配置显式管理。",
                        )
                    )
                for rule_id, title, severity, category, cwe, impact, remediation in rule_matches:
                    key = (relative, rule_id, line_number)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        _source_finding(
                            asset=asset,
                            file_path=relative,
                            line=line_number,
                            rule_id=rule_id,
                            title=title,
                            severity=severity,
                            status="NEEDS_REVIEW",
                            category=category,
                            cwe=cwe,
                            snippet=_redact_source_line(line),
                            content_sha256=content_hash,
                            verification="静态模式命中，需结合调用链、输入来源和部署配置复核。",
                            impact=impact,
                            remediation=remediation,
                        )
                    )

    return ToolRunResult(
        tool_id="native-source",
        tool_name=TOOL_DESCRIPTORS["native-source"].name,
        action_level=0,
        status="COMPLETED",
        exit_code=0,
        output_path="",
        findings=findings,
        coverage={
            "files_scanned": files_scanned,
            "files_skipped": files_skipped,
            "bytes_scanned": total_bytes,
            "rules_executed": 8,
            "network_access": False,
        },
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def _nuclei_finding(asset: str, record: dict[str, Any]) -> ToolFinding:
    template_id = str(record.get("template-id") or "unknown-template")
    info = record.get("info") if isinstance(record.get("info"), dict) else {}
    matched_at = str(record.get("matched-at") or record.get("host") or asset)
    matched_parts = urlsplit(matched_at)
    validate_safe_path(matched_parts.path or "/")
    if not target_is_authorized(matched_at, [asset]):
        raise ValueError(f"Nuclei 结果跳出了授权目标：{matched_at}")
    parsed = urlsplit(matched_at)
    endpoint = parsed.path or "/"
    if parsed.query:
        endpoint = f"{endpoint}?<redacted-query>"
    severity = str(info.get("severity") or "info").upper()
    if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        severity = "INFO"
    mapping = {
        "aipentest-git-config": (
            "source-exposure",
            "CWE-538",
            "Git 仓库配置暴露",
            "禁止 Web 服务访问 .git 目录，并从发布产物中移除仓库元数据。",
        ),
        "aipentest-debug-json": (
            "debug-exposure",
            "CWE-200",
            "调试接口暴露运行时信息",
            "生产环境关闭调试模式与诊断路由，或在网关层限制访问。",
        ),
    }
    category, cwe, fallback_title, remediation = mapping.get(
        template_id,
        (
            "nuclei-template",
            "",
            template_id,
            "根据模板证据复核目标配置并应用最小权限修复。",
        ),
    )
    extracted = record.get("extracted-results")
    extracted_count = len(extracted) if isinstance(extracted, list) else 0
    evidence = {
        "evidence_kind": "tool",
        "tool": "nuclei",
        "template_id": template_id,
        "matcher_name": record.get("matcher-name") or "",
        "url": matched_at.split("?", 1)[0],
        "endpoint": endpoint,
        "extracted_result_count": extracted_count,
        "verification": "Nuclei 本地受限模板命中；扫描器输出不单独视为已确认漏洞。",
    }
    return ToolFinding(
        rule_id=template_id,
        title=fallback_title,
        severity=severity,
        status="NEEDS_REVIEW",
        category=category,
        cwe=cwe,
        asset=asset,
        endpoint=endpoint,
        evidence=evidence,
        impact=str(info.get("description") or "目标响应命中了平台内置的暴露检测模板。")[:500],
        remediation=remediation,
        source="Nuclei",
        fingerprint=canonical_finding_fingerprint(
            asset, fallback_title, endpoint
        ),
    )


def _parse_nuclei_output(output_file: Path, asset: str) -> list[ToolFinding]:
    if not output_file.exists():
        return []
    if output_file.stat().st_size > MAX_TOOL_OUTPUT_BYTES:
        raise ValueError("Nuclei 输出超过 8 MiB 上限")
    findings: list[ToolFinding] = []
    for line_number, line in enumerate(output_file.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Nuclei 输出第 {line_number} 行不是合法 JSON：{exc.msg}") from exc
        if not isinstance(record, dict):
            raise TypeError(f"Nuclei 输出第 {line_number} 行顶层不是对象")
        findings.append(_nuclei_finding(asset, record))
    return findings


def _extract_cwe(value: Any) -> str:
    if isinstance(value, list):
        text = " ".join(str(item) for item in value)
    else:
        text = str(value or "")
    match = re.search(r"CWE-\d+", text)
    return match.group(0) if match else ""


def _normalize_reported_source_path(raw_path: str, source_root: Path | None) -> str:
    if source_root is None:
        return raw_path
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = source_root / candidate
    try:
        relative = candidate.resolve().relative_to(source_root.resolve())
    except ValueError as exc:
        raise ValueError(f"Semgrep 报告了源码快照之外的路径：{raw_path}") from exc
    return relative.as_posix()


def _semgrep_finding(
    asset: str, record: dict[str, Any], source_root: Path | None = None
) -> ToolFinding:
    extra = record.get("extra") if isinstance(record.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    check_id = str(record.get("check_id") or "semgrep-rule")
    path = _normalize_reported_source_path(str(record.get("path") or "unknown"), source_root)
    start = record.get("start") if isinstance(record.get("start"), dict) else {}
    line = int(start.get("line") or 1)
    severity_raw = str(extra.get("severity") or "WARNING").upper()
    severity = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(severity_raw, "MEDIUM")
    cwe = _extract_cwe(metadata.get("cwe"))
    snippet = _redact_source_line(str(extra.get("lines") or ""))
    evidence = {
        "evidence_kind": "source",
        "file": path,
        "line": line,
        "snippet": snippet,
        "rule_id": check_id,
        "verification": "Semgrep 本地规则命中；需结合数据流、输入来源和可达性复核。",
    }
    return ToolFinding(
        rule_id=check_id,
        title=str(extra.get("message") or f"Semgrep 命中：{check_id}")[:180],
        severity=severity,
        status="NEEDS_REVIEW",
        category=f"semgrep:{check_id}",
        cwe=cwe,
        asset=asset,
        endpoint=path,
        evidence=evidence,
        impact=str(extra.get("message") or "静态规则识别到潜在不安全代码模式。")[:500],
        remediation="根据规则说明修复不安全模式，并为修复后的路径补充回归测试。",
        source="Semgrep",
        fingerprint=_hash_fingerprint(f"semgrep:{check_id}", asset, path, line, cwe),
        line=line,
    )


def _parse_semgrep_output(
    output_file: Path, asset: str, source_root: Path | None = None
) -> list[ToolFinding]:
    if not output_file.exists():
        raise ValueError("Semgrep 未生成结果文件")
    if output_file.stat().st_size > MAX_TOOL_OUTPUT_BYTES:
        raise ValueError("Semgrep 输出超过 8 MiB 上限")
    payload = json.loads(output_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise TypeError("Semgrep 输出缺少 results 数组")
    return [
        _semgrep_finding(asset, record, source_root)
        for record in payload["results"]
        if isinstance(record, dict)
    ]


async def _run_process(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
) -> tuple[int | None, str, str, bool]:
    process_name = Path(command[0]).name.replace("/", "_")
    stdout_path = cwd / f"{process_name}.stdout.log"
    stderr_path = cwd / f"{process_name}.stderr.log"
    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=str(cwd),
            stdout=stdout_file,
            stderr=stderr_file,
            env={**os.environ, "NO_COLOR": "1"},
            start_new_session=True,
        )
        timed_out = False
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout_seconds)
        except TimeoutError:
            timed_out = True
            await _terminate_process_group(process)
        except asyncio.CancelledError:
            await _terminate_process_group(process)
            raise
        exit_code = process.returncode
    stderr_bytes = stderr_path.read_bytes()
    stderr_text = stderr_bytes[-65536:].decode("utf-8", errors="replace")
    stdout_bytes = stdout_path.read_bytes()
    stdout_text = stdout_bytes[-65536:].decode("utf-8", errors="replace")
    return exit_code, stdout_text, stderr_text, timed_out


async def _terminate_process_group(process: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        await process.wait()
        return
    try:
        await asyncio.wait_for(process.wait(), timeout=5)
    except TimeoutError:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    await process.wait()


async def _execute_semgrep(
    source_path: Path,
    asset: str,
    work_dir: Path,
    *,
    rule_packs: list[str] | None = None,
    scenario_text: str = "",
) -> ToolRunResult:
    started = time.monotonic()
    resolution = resolve_tool_binary("semgrep")
    if not resolution.path:
        return ToolRunResult(
            tool_id="semgrep",
            tool_name="Semgrep",
            action_level=1,
            status="FAILED",
            exit_code=None,
            output_path="",
            error=resolution.error or "未检测到 Semgrep 可执行文件",
        )
    if rule_packs:
        unknown_packs = [
            pack
            for pack in rule_packs
            if pack not in SEMGREP_PACKS
        ]
        if unknown_packs:
            return ToolRunResult(
                tool_id="semgrep",
                tool_name="Semgrep",
                action_level=1,
                status="FAILED",
                exit_code=None,
                output_path="",
                error=f"Semgrep 规则包无效：{', '.join(unknown_packs[:8])}",
            )
        selection = {
            "profile": "explicit",
            "packs": list(dict.fromkeys(rule_packs)),
            "rule_files": [
                str(RULES_DIR / SEMGREP_PACKS[pack]["file"])
                for pack in dict.fromkeys(rule_packs)
            ],
            "signals": [],
        }
    else:
        selection = select_semgrep_policy(source_path, scenario_text)
    output_file = work_dir / "semgrep-results.json"
    command = [
        resolution.path,
        "scan",
    ]
    for rule_file in selection["rule_files"]:
        command.extend(["--config", rule_file])
    command.extend(
        [
        "--json",
        "--output",
        str(output_file),
        "--metrics=off",
        "--timeout",
        "20",
        "--max-target-bytes",
        "1048576",
        "--quiet",
        "--disable-version-check",
        str(source_path),
        ]
    )
    exit_code, _, stderr_text, timed_out = await _run_process(
        command,
        cwd=work_dir,
        timeout_seconds=PROCESS_TIMEOUT_SECONDS,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or exit_code != 0:
        error = (
            f"Semgrep 执行超时（{PROCESS_TIMEOUT_SECONDS} 秒）"
            if timed_out
            else f"Semgrep 退出码 {exit_code}：{stderr_text[-500:]}"
        )
        return ToolRunResult(
            tool_id="semgrep",
            tool_name="Semgrep",
            action_level=1,
            status="FAILED",
            exit_code=exit_code,
            output_path=str(output_file),
            duration_ms=duration_ms,
            error=error,
        )
    try:
        findings = _parse_semgrep_output(output_file, asset, source_path)
    except (OSError, TypeError, ValueError) as exc:
        return ToolRunResult(
            tool_id="semgrep",
            tool_name="Semgrep",
            action_level=1,
            status="FAILED",
            exit_code=exit_code,
            output_path=str(output_file),
            duration_ms=duration_ms,
            error=f"Semgrep 输出校验失败：{exc}",
        )
    return ToolRunResult(
        tool_id="semgrep",
        tool_name="Semgrep",
        action_level=1,
        status="COMPLETED",
        exit_code=exit_code,
        output_path=str(output_file),
        findings=findings,
        coverage={
            "rule_selection": selection,
            "network_access": False,
            "metrics": False,
            "binary_path": resolution.path,
            "binary_source": resolution.source,
        },
        duration_ms=duration_ms,
    )


async def _execute_nuclei(
    target: str,
    work_dir: Path,
    *,
    selection_tags_override: list[str] | None = None,
) -> ToolRunResult:
    started = time.monotonic()
    resolution = resolve_tool_binary("nuclei")
    if not resolution.path:
        return ToolRunResult(
            tool_id="nuclei",
            tool_name="Nuclei",
            action_level=1,
            status="FAILED",
            exit_code=None,
            output_path="",
            error=resolution.error or "未检测到 Nuclei 可执行文件",
        )
    try:
        template_directories, template_metadata = resolve_nuclei_template_directories()
    except ValueError as exc:
        return ToolRunResult(
            tool_id="nuclei",
            tool_name="Nuclei",
            action_level=1,
            status="FAILED",
            exit_code=None,
            output_path="",
            error=str(exc),
        )
    if not template_directories:
        return ToolRunResult(
            tool_id="nuclei",
            tool_name="Nuclei",
            action_level=1,
            status="FAILED",
            exit_code=None,
            output_path="",
            error="Nuclei 模板目录为空",
        )
    output_file = work_dir / "nuclei-results.jsonl"
    selection_tags: list[str] = []
    configured_tags = os.environ.get("AIPENTEST_NUCLEI_TAGS", "").strip()
    template_source = template_metadata["source"]
    if selection_tags_override:
        invalid_tags = [
            tag
            for tag in selection_tags_override
            if not re.fullmatch(r"[a-z0-9_-]{1,80}", tag)
        ]
        if invalid_tags:
            return ToolRunResult(
                tool_id="nuclei",
                tool_name="Nuclei",
                action_level=1,
                status="FAILED",
                exit_code=None,
                output_path="",
                error=f"Nuclei 标签无效：{', '.join(invalid_tags[:8])}",
            )
        selection_tags = list(dict.fromkeys(selection_tags_override))[:8]
        if NUCLEI_BUILTIN_TAG not in selection_tags:
            selection_tags.append(NUCLEI_BUILTIN_TAG)
        selection_mode = "tags"
    elif configured_tags == "*":
        selection_mode = "all"
    elif configured_tags:
        selection_tags = [
            tag.strip() for tag in configured_tags.split(",") if tag.strip()
        ]
        if NUCLEI_BUILTIN_TAG not in selection_tags:
            selection_tags.append(NUCLEI_BUILTIN_TAG)
        selection_mode = "tags"
    elif template_source == "managed":
        selection_tags = ["kev", NUCLEI_BUILTIN_TAG]
        selection_mode = "tags"
    else:
        selection_mode = "all"
    command = [resolution.path, "-u", target]
    for template_directory in template_directories:
        command.extend(["-t", str(template_directory)])
    command.extend(
        [
            "-jsonl",
            "-o",
            str(output_file),
            "-silent",
            "-dr",
            "-rl",
            "10",
            "-c",
            "5",
            "-timeout",
            "8",
            "-retries",
            "0",
            "-exclude-tags",
            ",".join(NUCLEI_EXCLUDED_TAGS),
            "-no-interactsh",
            "-disable-update-check",
        ]
    )
    if selection_tags:
        command.extend(["-tags", ",".join(selection_tags)])
    exit_code, _, stderr_text, timed_out = await _run_process(
        command,
        cwd=work_dir,
        timeout_seconds=PROCESS_TIMEOUT_SECONDS,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    if timed_out or exit_code != 0:
        error = (
            f"Nuclei 执行超时（{PROCESS_TIMEOUT_SECONDS} 秒）"
            if timed_out
            else f"Nuclei 退出码 {exit_code}：{stderr_text[-500:]}"
        )
        return ToolRunResult(
            tool_id="nuclei",
            tool_name="Nuclei",
            action_level=1,
            status="FAILED",
            exit_code=exit_code,
            output_path=str(output_file),
            duration_ms=duration_ms,
            error=error,
        )
    try:
        findings = _parse_nuclei_output(output_file, target)
    except (OSError, TypeError, ValueError) as exc:
        return ToolRunResult(
            tool_id="nuclei",
            tool_name="Nuclei",
            action_level=1,
            status="FAILED",
            exit_code=exit_code,
            output_path=str(output_file),
            duration_ms=duration_ms,
            error=f"Nuclei 输出校验失败：{exc}",
        )
    return ToolRunResult(
        tool_id="nuclei",
        tool_name="Nuclei",
        action_level=1,
        status="COMPLETED",
        exit_code=exit_code,
        output_path=str(output_file),
        findings=findings,
        coverage={
            "templates_directory": ", ".join(
                str(path) for path in template_directories
            ),
            "template_directories": [
                str(path) for path in template_directories
            ],
            "template_metadata": template_metadata,
            "redirects_followed": False,
            "rate_limit_per_second": 10,
            "concurrency": 5,
            "interactsh": False,
            "selection_mode": selection_mode,
            "selected_tags": selection_tags,
        },
        duration_ms=duration_ms,
    )


async def execute_tool(
    tool_id: str,
    *,
    asset: str,
    source_path: Path | None,
    target: str | None,
    work_dir: Path,
    prompt: str = "",
    approval_granted: bool = False,
    nuclei_tags: list[str] | None = None,
    semgrep_packs: list[str] | None = None,
    scenario_text: str = "",
    nmap_full_scan: bool | None = None,
    nmap_port: int | None = None,
) -> ToolRunResult:
    work_dir.mkdir(parents=True, exist_ok=True)
    work_dir.chmod(0o700)
    descriptor = TOOL_DESCRIPTORS[tool_id]
    enforce_tool_guard(
        tool_id=tool_id,
        action_level=descriptor.action_level,
        target=target or str(source_path or ""),
        arguments_text=prompt,
        approval_granted=approval_granted,
    )
    if tool_id == "native-source":
        if source_path is None:
            raise ValueError("源码工具缺少快照路径")
        return await asyncio.to_thread(analyze_source_snapshot, source_path, asset)
    if tool_id == "native-source-analysis":
        if source_path is None:
            raise ValueError("源码分析工具缺少快照路径")
        from ..source_analysis.engine import analyze_source_snapshot as analyze_attack_paths

        return await asyncio.to_thread(analyze_attack_paths, source_path, asset)
    if tool_id == "semgrep":
        if source_path is None:
            raise ValueError("Semgrep 缺少源码快照路径")
        return await _execute_semgrep(
            source_path,
            asset,
            work_dir,
            rule_packs=semgrep_packs,
            scenario_text=scenario_text,
        )
    if tool_id == "nuclei":
        if not target:
            raise ValueError("Nuclei 缺少授权目标")
        return await _execute_nuclei(
            target,
            work_dir,
            selection_tags_override=nuclei_tags,
        )
    if tool_id in {"nmap", "codeql", "zap"}:
        from .external_tools import execute_codeql, execute_nmap, execute_zap

        if tool_id == "nmap":
            if not target:
                raise ValueError("Nmap 缺少授权目标")
            return await execute_nmap(
                target, work_dir, full_scan=nmap_full_scan, port=nmap_port
            )
        if tool_id == "codeql":
            if source_path is None:
                raise ValueError("CodeQL 缺少源码快照路径")
            return await execute_codeql(source_path, asset, work_dir)
        if not target:
            raise ValueError("ZAP 缺少授权目标")
        scopes = [target]
        return await execute_zap(target, scopes, work_dir)
    if tool_id == "strix":
        from .external_tools import execute_strix

        return await execute_strix(
            target=target,
            source_path=source_path,
            prompt=prompt or f"Inspect authorized asset {target or source_path} for security vulnerabilities.",
            work_dir=work_dir,
        )
    if tool_id in {"shannon", "pentagi"}:
        from .external_tools import execute_pentagi, execute_shannon

        if tool_id == "shannon":
            if not target or source_path is None:
                raise ValueError("Shannon 需要授权 URL 与源码快照")
            return await execute_shannon(
                target=target,
                source_path=source_path,
                work_dir=work_dir,
            )
        if not target:
            raise ValueError("PentAGI 需要授权目标")
        return await execute_pentagi(
            target=target,
            prompt=prompt or f"Authorized security assessment of {target}",
            work_dir=work_dir,
        )
    if tool_id in {
        "trufflehog",
        "baddns",
        "wcvs",
        "supply-chain",
        "ai-attack-surface",
    }:
        return await _execute_capability_tool(
            tool_id, target=target, source_path=source_path, work_dir=work_dir
        )
    raise ValueError(f"未知工具：{tool_id}")


def _capability_tool_args(
    tool_id: str, target: str | None, source_path: Path | None
) -> list[str]:
    if tool_id == "trufflehog":
        if source_path is not None:
            return ["filesystem", str(source_path), "--json", "--no-update"]
        return ["filesystem", str(Path.cwd()), "--json", "--no-update"]
    if tool_id == "baddns":
        return ["-u", target or ""]
    if tool_id == "wcvs":
        return ["-u", target or ""]
    if tool_id == "supply-chain":
        return ["--json", str(source_path or Path.cwd())]
    return []


async def _execute_capability_tool(
    tool_id: str,
    *,
    target: str | None,
    source_path: Path | None,
    work_dir: Path,
) -> ToolRunResult:
    import subprocess

    descriptor = TOOL_DESCRIPTORS[tool_id]
    runtime = descriptor.runtime_status()
    if runtime.status not in {"detected", "available"}:
        return ToolRunResult(
            tool_id=tool_id,
            tool_name=descriptor.name,
            action_level=descriptor.action_level,
            status="not_installed",
            exit_code=None,
            output_path="",
            coverage={
                "limitation": f"{descriptor.name} 未安装/未配置：{runtime.detail}"
            },
            error=runtime.detail,
        )
    binary = runtime.binary_path or shutil.which(descriptor.executable or tool_id) or ""
    args = _capability_tool_args(tool_id, target, source_path)
    if not binary or not args:
        return ToolRunResult(
            tool_id=tool_id,
            tool_name=descriptor.name,
            action_level=descriptor.action_level,
            status="detected",
            exit_code=None,
            output_path="",
            coverage={
                "limitation": f"{descriptor.name} 已检测到，但当前尚未接入该工具的参数适配器"
            },
        )
    started = time.monotonic()
    completed = await asyncio.to_thread(
        subprocess.run,
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=180,
    )
    output_path = work_dir / f"{tool_id}.jsonl"
    output_path.write_text(completed.stdout or "", encoding="utf-8")
    return ToolRunResult(
        tool_id=tool_id,
        tool_name=descriptor.name,
        action_level=descriptor.action_level,
        status="completed" if completed.returncode == 0 else "failed",
        exit_code=completed.returncode,
        output_path=str(output_path),
        coverage={"command": [binary, *args]},
        duration_ms=int((time.monotonic() - started) * 1000),
        error=(completed.stderr or "")[:500] if completed.returncode else "",
    )
