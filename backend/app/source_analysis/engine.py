from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..agent.tooling import ToolFinding, ToolRunResult
from .verifier import verify_source_candidates


SUPPORTED_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".php",
    ".cs",
}
SKIPPED_DIRECTORIES = {
    ".git",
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
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
}

PY_ROUTE = re.compile(r"^\s*@\w+\.(get|post|put|delete|patch|route)\([r]?[\"']([^\"']+)")
JS_ROUTE = re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch)\([r]?[\"']([^\"']+)")
JAVA_ROUTE = re.compile(
    r"^\s*@(Get|Post|Put|Delete|Patch)Mapping\([^\"']*[\"']([^\"']+)[\"']"
)
CSHARP_ROUTE = re.compile(
    r"^\s*\[Http(Get|Post|Put|Delete|Patch)(?:\([\"']([^\"']*)[\"'])?\]",
    re.IGNORECASE,
)
PHP_ROUTE = re.compile(
    r"\bRoute::(get|post|put|delete|patch)\([\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
SOURCE_PATTERN = re.compile(
    r"(?i)(request\.(?:args|form|json|get_json|getParameter)|"
    r"req\.(?:query|body|params)|ctx\.request|@RequestParam|@PathVariable|"
    r"c\.(?:Query|Param)|r\.URL\.Query|_GET|_POST|_REQUEST|Request\.(?:Query|Form))"
)
GUARD_PATTERN = re.compile(
    r"(?i)(login_required|jwt_required|current_user|is_authenticated|authorize|"
    r"permission|role_required|is_admin|PreAuthorize|Secured|Auth::check|middleware|"
    r"UseMiddleware|RequireAuthorization|require_[a-z0-9_]*scope|"
    r"require_dashboard_user|require_plugin_view_token|optional_system_auth|"
    r"AuthContext|Depends\s*\(\s*(?:require_|[a-z0-9_]*scope|optional_system_auth))"
)
SINK_RULES = [
    (
        "sql-injection",
        "SQL 查询接收外部输入",
        "HIGH",
        "CWE-89",
        re.compile(r"(?i)\b(?:execute|query)\s*\(.*(?:f[\"']|\$\{|[\"']\s*\+)"),
        "参数化 SQL 查询",
    ),
    (
        "command-injection",
        "Shell 命令接收外部输入",
        "HIGH",
        "CWE-78",
        re.compile(
            r"(?i)(os\.system|shell\s*=\s*True|child_process\.exec|execSync|"
            r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|exec\.Command|"
            r"shell_exec|passthru|Process\.Start)"
        ),
        "使用参数数组调用子进程并移除 Shell",
    ),
    (
        "code-execution",
        "动态代码执行接收外部输入",
        "HIGH",
        "CWE-95",
        re.compile(r"\b(?:eval|exec)\s*\("),
        "移除动态求值并使用白名单解析",
    ),
    (
        "ssrf",
        "用户输入进入服务端外联请求",
        "HIGH",
        "CWE-918",
        re.compile(
            r"(?i)(requests\.(?:get|post|put)|axios\.(?:get|post)|fetch\s*\(|"
            r"http\.(?:Get|Post)\s*\(|RestTemplate|HttpClient\.(?:Get|Post)|"
            r"newHttpClient|file_get_contents\s*\()"
        ),
        "限制目标主机白名单并阻断内网地址",
    ),
    (
        "xss",
        "用户输入进入 HTML 输出",
        "MEDIUM",
        "CWE-79",
        re.compile(r"(?i)(render_template_string|innerHTML\s*=|dangerouslySetInnerHTML|res\.send\s*\()"),
        "对输出进行上下文编码并启用模板自动转义",
    ),
]


@dataclass(frozen=True)
class SourceLocation:
    file: str
    line: int
    symbol: str
    role: str


@dataclass
class AttackPath:
    route: str
    method: str
    source: SourceLocation
    sink: SourceLocation
    guard: SourceLocation | None
    dataflow: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class FunctionInfo:
    file: str
    name: str
    start_line: int
    end_line: int
    lines: tuple[str, ...]


@dataclass
class CallResolutionIndex:
    aliases_by_file: dict[str, dict[str, str]] = field(default_factory=dict)
    class_methods: dict[str, dict[str, FunctionInfo]] = field(default_factory=dict)
    class_bases: dict[str, list[str]] = field(default_factory=dict)


def _index_call_resolution(records: list[tuple[str, list[str]]]) -> CallResolutionIndex:
    index = CallResolutionIndex()
    py_class = re.compile(r"^(\s*)class\s+([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?\s*:")
    py_method = re.compile(r"^\s+def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:")
    py_import = re.compile(r"^\s*from\s+\S+\s+import\s+([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)")
    js_import = re.compile(
        r"import\s*\{[^}]*\b([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)[^}]*\}"
    )
    for relative, lines in records:
        aliases = index.aliases_by_file.setdefault(relative, {})
        for line in lines:
            match = py_import.match(line) or js_import.search(line)
            if match:
                aliases[match.group(2)] = match.group(1)
        for start, line in enumerate(lines):
            class_match = py_class.match(line)
            if not class_match:
                continue
            class_indent = len(class_match.group(1))
            class_name = class_match.group(2)
            bases = [
                base.strip().split(".")[-1]
                for base in (class_match.group(3) or "").split(",")
                if base.strip()
            ]
            index.class_bases[class_name] = bases
            index.class_methods.setdefault(class_name, {})
            for cursor in range(start + 1, len(lines)):
                current = lines[cursor]
                if current.strip() and len(current) - len(current.lstrip()) <= class_indent:
                    break
                method_match = py_method.match(current)
                if not method_match:
                    continue
                end = len(lines)
                for method_end in range(cursor + 1, min(len(lines), cursor + 120)):
                    candidate = lines[method_end]
                    if candidate.strip() and len(candidate) - len(candidate.lstrip()) <= len(
                        current
                    ) - len(current.lstrip()):
                        end = method_end
                        break
                method = FunctionInfo(
                    relative,
                    method_match.group(1),
                    cursor + 1,
                    end,
                    tuple(lines[cursor:end]),
                )
                index.class_methods[class_name].setdefault(method.name, method)
    return index


def _resolve_class_method(
    class_name: str,
    method_name: str,
    index: CallResolutionIndex,
    seen: set[str] | None = None,
) -> FunctionInfo | None:
    visited = seen or set()
    if class_name in visited:
        return None
    visited.add(class_name)
    method = index.class_methods.get(class_name, {}).get(method_name)
    if method:
        return method
    for base in index.class_bases.get(class_name, []):
        inherited = _resolve_class_method(base, method_name, index, visited)
        if inherited:
            return inherited
    return None


def _receiver_types(section: list[str], classes: set[str]) -> dict[str, str]:
    types: dict[str, str] = {}
    parameter_pattern = re.compile(r"([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)")
    assign_pattern = re.compile(r"([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\(")
    for line in section:
        for match in parameter_pattern.finditer(line):
            if match.group(2) in classes:
                types[match.group(1)] = match.group(2)
        for match in assign_pattern.finditer(line):
            if match.group(2) in classes:
                types[match.group(1)] = match.group(2)
    return types


def _fingerprint(*parts: object) -> str:
    return hashlib.sha256("|".join(str(part) for part in parts).encode()).hexdigest()[:24]


def _route_sections(lines: list[str]) -> list[tuple[str, str, int, int]]:
    routes: list[tuple[str, str, int]] = []
    for index, line in enumerate(lines):
        match = (
            PY_ROUTE.search(line)
            or JS_ROUTE.search(line)
            or JAVA_ROUTE.search(line)
            or CSHARP_ROUTE.search(line)
            or PHP_ROUTE.search(line)
        )
        if match:
            path = match.group(2) if match.lastindex and match.lastindex >= 2 and match.group(2) else "/"
            routes.append((match.group(1).upper(), path, index))
    sections: list[tuple[str, str, int, int]] = []
    for position, (method, path, start) in enumerate(routes):
        end = routes[position + 1][2] if position + 1 < len(routes) else len(lines)
        sections.append((method, path, start, min(end, start + 160)))
    return sections


def _index_functions(records: list[tuple[str, list[str]]]) -> dict[str, list[FunctionInfo]]:
    functions: dict[str, list[FunctionInfo]] = {}
    python_def = re.compile(r"^(\s*)def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:")
    js_function = re.compile(
        r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)"
        r"|^\s*(?:export\s+)?const\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
    )
    for relative, lines in records:
        for index, line in enumerate(lines):
            py_match = python_def.match(line)
            if py_match:
                indent = len(py_match.group(1))
                end = len(lines)
                for cursor in range(index + 1, min(len(lines), index + 160)):
                    candidate = lines[cursor]
                    if candidate.strip() and len(candidate) - len(candidate.lstrip()) <= indent:
                        end = cursor
                        break
                info = FunctionInfo(
                    relative,
                    py_match.group(2),
                    index + 1,
                    end,
                    tuple(lines[index:end]),
                )
                functions.setdefault(info.name, []).append(info)
                continue
            js_match = js_function.match(line)
            if js_match:
                name = js_match.group(1) or js_match.group(3)
                depth = 0
                started = False
                end = min(len(lines), index + 160)
                for cursor in range(index, end):
                    depth += lines[cursor].count("{") - lines[cursor].count("}")
                    if "{" in lines[cursor]:
                        started = True
                    if started and depth <= 0:
                        end = cursor + 1
                        break
                info = FunctionInfo(
                    relative,
                    name,
                    index + 1,
                    end,
                    tuple(lines[index:end]),
                )
                functions.setdefault(info.name, []).append(info)
    return functions


def _cross_file_candidates(
    records: list[tuple[str, list[str]]],
    *,
    asset: str,
    function_index: dict[str, list[FunctionInfo]],
    resolution_index: CallResolutionIndex,
) -> list[ToolFinding]:
    findings: list[ToolFinding] = []
    call_pattern = re.compile(r"(?:(?P<receiver>[A-Za-z_]\w*)\.)?(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^)]*)\)")
    assignment_pattern = re.compile(r"(?i)([A-Za-z_]\w*)\s*=.*(?:request\.|req\.|@RequestParam|c\.Query|_GET)")
    ignored_calls = {"if", "for", "while", "print", "return", "len", "str", "int", "get"}
    for caller_file, lines in records:
        aliases = resolution_index.aliases_by_file.get(caller_file, {})
        known_classes = set(resolution_index.class_methods)
        for method, route, start, end in _route_sections(lines):
            section = lines[start:end]
            receiver_types = _receiver_types(section, known_classes)
            source_vars = {
                match.group(1)
                for line in section
                for match in [assignment_pattern.search(line)]
                if match
            }
            if not source_vars and not any(SOURCE_PATTERN.search(line) for line in section):
                continue
            for call_offset, call_line in enumerate(section):
                for call in call_pattern.finditer(call_line):
                    name = call.group("name")
                    if name in ignored_calls:
                        continue
                    receiver = call.group("receiver")
                    resolved_name = aliases.get(name, name)
                    callees: list[FunctionInfo] = []
                    if receiver and receiver in receiver_types:
                        resolved_method = _resolve_class_method(
                            receiver_types[receiver],
                            resolved_name,
                            resolution_index,
                        )
                        if resolved_method:
                            callees = [resolved_method]
                    if not callees:
                        callees = [
                            function
                            for function in function_index.get(resolved_name, [])
                            if function.file != caller_file
                        ]
                    callees = [function for function in callees if function.file != caller_file]
                    if not callees:
                        continue
                    args = call.group("args")
                    direct_source = bool(SOURCE_PATTERN.search(call_line))
                    if source_vars and not direct_source and not any(
                        re.search(rf"\b{re.escape(value)}\b", args) for value in source_vars
                    ):
                        continue
                    for callee in callees[:3]:
                        sink_matches = _find_sinks(list(callee.lines))
                        if not sink_matches:
                            continue
                        sink_offset, rule = sink_matches[0]
                        rule_category, title, severity, cwe, _, remediation = rule
                        finding_category = (
                            "injection" if cwe in {"CWE-89", "CWE-78", "CWE-95"} else rule_category
                        )
                        caller_line = start + call_offset + 1
                        sink_line = callee.start_line + sink_offset
                        source_loc = SourceLocation(caller_file, caller_line, route, "source")
                        sink_loc = SourceLocation(callee.file, sink_line, callee.name, "sink")
                        dataflow = [
                            f"{caller_file}:{caller_line} {method} {route} receives external input",
                            f"calls {callee.name} with {args.strip() or 'source-derived argument'}",
                            f"{callee.file}:{sink_line} reaches dangerous sink",
                        ]
                        findings.append(
                            ToolFinding(
                                rule_id=f"native-cross-file-{finding_category}",
                                title=f"跨文件攻击路径：{title}",
                                severity=severity,
                                status="NEEDS_REVIEW",
                                category=f"cross-file-{finding_category}",
                                cwe=cwe,
                                asset=asset,
                                endpoint=callee.file,
                                evidence={
                                    "evidence_kind": "source",
                                    "file": callee.file,
                                    "line": sink_line,
                                    "snippet": _snippet(callee.lines[sink_offset]),
                                    "route": route,
                                    "method": method,
                                    "source_location": source_loc.__dict__,
                                    "sink_location": sink_loc.__dict__,
                                    "guard_location": None,
                                    "dataflow": dataflow,
                                    "call_chain": dataflow,
                                    "verification": (
                                        "路由作用域中的外部输入被传入跨文件函数，并在被调用函数内到达危险 sink；"
                                        "仍需确认参数传播、净化逻辑和实际可达性。"
                                    ),
                                },
                                impact=(
                                    f"外部输入从 {caller_file}:{caller_line} 经 {callee.name} "
                                    f"传递到 {callee.file}:{sink_line} 的危险操作。"
                                ),
                                remediation=remediation,
                                source="Native Source Analysis",
                                fingerprint=_fingerprint(
                                    "cross-file", cwe, asset, caller_file, caller_line, callee.file, sink_line
                                ),
                                line=sink_line,
                            )
                        )
    return findings


def _snippet(line: str) -> str:
    redacted = re.sub(
        r"(?i)(password|secret|token|api[_-]?key)(\s*[:=]\s*)[\"'][^\"']+[\"']",
        r"\1\2'<redacted>'",
        line.strip(),
    )
    return redacted[:320]


def analyze_source_snapshot(source_root: Path, asset: str) -> ToolRunResult:
    started = time.monotonic()
    candidates: list[ToolFinding] = []
    files_scanned = 0
    routes_total = 0
    category_hits = {
        "injection": 0,
        "access_control": 0,
        "ssrf": 0,
        "xss": 0,
    }
    skipped_languages: list[str] = []
    frameworks: set[str] = set()
    file_records: list[tuple[str, list[str]]] = []
    for root, directories, filenames in os.walk(source_root, followlinks=False):
        root_path = Path(root)
        directories[:] = [
            name
            for name in sorted(directories)
            if name not in SKIPPED_DIRECTORIES and not (root_path / name).is_symlink()
        ]
        for filename in sorted(filenames):
            path = root_path / filename
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix.lower() not in SUPPORTED_SUFFIXES:
                if path.suffix:
                    skipped_languages.append(path.suffix.lower())
                continue
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            markers = {
                "Flask": ("from flask", "Flask("),
                "FastAPI": ("FastAPI(", "@app.get"),
                "Django": ("from django", "urlpatterns"),
                "Express": ("express()", "router."),
                "Spring": ("@RestController", "@GetMapping", "@PostMapping"),
                "Gin": ("gin.Default", "c.Query"),
                "Laravel": ("Route::", "->middleware"),
                "ASP.NET": ("[HttpGet", "[HttpPost", "ControllerBase"),
            }
            for framework, framework_markers in markers.items():
                if any(marker in text for marker in framework_markers):
                    frameworks.add(framework)
            relative = path.relative_to(source_root).as_posix()
            lines = text.splitlines()
            files_scanned += 1
            file_records.append((relative, lines))
            for method, route, start, end in _route_sections(lines):
                routes_total += 1
                section = lines[start:end]
                source_line_index = next(
                    (index for index, line in enumerate(section) if SOURCE_PATTERN.search(line)),
                    None,
                )
                guard_index = next(
                    (index for index, line in enumerate(section) if GUARD_PATTERN.search(line)),
                    None,
                )
                if source_line_index is None:
                    if method != "GET" and guard_index is None:
                        candidates.append(
                            _access_control_candidate(
                                asset,
                                relative,
                                start + 1,
                                method,
                                route,
                                "变更型路由未识别到认证或授权检查",
                                "CWE-862",
                            )
                        )
                        category_hits["access_control"] += 1
                    continue
                source_abs_line = start + source_line_index + 1
                guard_location = (
                    SourceLocation(relative, start + guard_index + 1, route, "guard")
                    if guard_index is not None
                    else None
                )
                for sink_offset, rule in _find_sinks(section):
                    sink_line = start + sink_offset + 1
                    rule_category, title, severity, cwe, _, remediation = rule
                    finding_category = (
                        "injection" if cwe in {"CWE-89", "CWE-78", "CWE-95"} else rule_category
                    )
                    hit_bucket = "ssrf" if cwe == "CWE-918" else ("xss" if cwe == "CWE-79" else "injection")
                    category_hits[hit_bucket] += 1
                    source_loc = SourceLocation(relative, source_abs_line, route, "source")
                    sink_loc = SourceLocation(relative, sink_line, route, "sink")
                    attack_path = AttackPath(
                        route=route,
                        method=method,
                        source=source_loc,
                        sink=sink_loc,
                        guard=guard_location,
                        dataflow=[
                            f"{relative}:{source_abs_line} source",
                            f"{relative}:{sink_line} sink",
                        ],
                    )
                    candidates.append(
                        ToolFinding(
                            rule_id=f"native-attack-path-{finding_category}",
                            title=f"{title}（{method} {route}）",
                            severity=severity,
                            status="NEEDS_REVIEW",
                            category=f"attack-path-{finding_category}",
                            cwe=cwe,
                            asset=asset,
                            endpoint=relative,
                            evidence={
                                "evidence_kind": "source",
                                "file": relative,
                                "line": sink_line,
                                "snippet": _snippet(lines[sink_line - 1]),
                                "route": route,
                                "method": method,
                                "source_location": source_loc.__dict__,
                                "sink_location": sink_loc.__dict__,
                                "guard_location": guard_location.__dict__ if guard_location else None,
                                "dataflow": attack_path.dataflow,
                                "verification": (
                                    "原生源码引擎在同一路由作用域识别到外部输入和危险 sink；"
                                    "需要沿调用链确认可达性、净化逻辑和动态行为。"
                                ),
                            },
                            impact=f"外部输入可能沿 {method} {route} 流向 {title} 对应危险操作。",
                            remediation=remediation,
                            source="Native Source Analysis",
                            fingerprint=_fingerprint(
                                finding_category, asset, relative, sink_line, source_abs_line, cwe
                            ),
                            line=sink_line,
                        )
                    )
                if guard_location is None and (
                    ":" in route
                    or re.search(r"\d", route)
                    or re.search(r"(?i)(admin|user|account|order)", route)
                ):
                        cwe = "CWE-639" if (":" in route or re.search(r"\d", route)) else "CWE-862"
                        candidates.append(
                            _access_control_candidate(
                                asset,
                                relative,
                                source_abs_line,
                                method,
                                route,
                                "对象/敏感路径接收外部标识但未识别到授权检查",
                                cwe,
                                guard_location,
                            )
                        )
                        category_hits["access_control"] += 1

    function_index = _index_functions(file_records)
    resolution_index = _index_call_resolution(file_records)
    candidates.extend(
        _cross_file_candidates(
            file_records,
            asset=asset,
            function_index=function_index,
            resolution_index=resolution_index,
        )
    )
    deduped: dict[str, ToolFinding] = {}
    for finding in candidates:
        deduped.setdefault(finding.fingerprint, finding)
    findings, verification = verify_source_candidates(list(deduped.values()))
    return ToolRunResult(
        tool_id="native-source-analysis",
        tool_name="Native Source Analysis",
        action_level=0,
        status="COMPLETED",
        exit_code=0,
        output_path="",
        findings=findings,
        coverage={
            "files_scanned": files_scanned,
            "routes_analyzed": routes_total,
            "categories": {
                "injection": "completed",
                "access_control": "completed",
                "ssrf": "completed",
                "xss": "completed",
                "secrets": "delegated_to_native_source_rules",
            },
            "category_hits": category_hits,
            "unsupported_suffixes": sorted(set(skipped_languages))[:20],
            "frameworks_detected": sorted(frameworks),
            "verification": verification,
            "network_access": False,
        },
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def _find_sinks(
    section: list[str],
) -> list[tuple[int, tuple[str, str, str, str, re.Pattern[str], str]]]:
    found: list[tuple[int, tuple[str, str, str, str, re.Pattern[str], str]]] = []
    for index, line in enumerate(section):
        for rule in SINK_RULES:
            if rule[4].search(line):
                if rule[0] in {"ssrf", "xss"} and not re.search(r"[a-zA-Z_]\w*", line.split("(")[-1]):
                    continue
                found.append((index, rule))
    return found


def _access_control_candidate(
    asset: str,
    file: str,
    line: int,
    method: str,
    route: str,
    reason: str,
    cwe: str,
    guard: SourceLocation | None = None,
) -> ToolFinding:
    return ToolFinding(
        rule_id=f"native-access-control-{cwe.lower()}",
        title=f"路由可能缺少授权检查（{method} {route}）",
        severity="MEDIUM",
        status="NEEDS_REVIEW",
        category="attack-path-access-control",
        cwe=cwe,
        asset=asset,
        endpoint=file,
        evidence={
            "evidence_kind": "source",
            "file": file,
            "line": line,
            "snippet": "",
            "route": route,
            "method": method,
            "guard_location": guard.__dict__ if guard else None,
            "verification": f"{reason}；装饰器或框架外中间件可能补充授权，需人工确认。",
        },
        impact="缺少服务端对象级或功能级授权可能导致越权访问。",
        remediation="在服务端路由或数据查询层统一校验当前身份对目标对象/操作的权限。",
        source="Native Source Analysis",
        fingerprint=_fingerprint("access-control", asset, file, line, route, cwe),
        line=line,
    )
