from __future__ import annotations

from pathlib import Path
from typing import Any


SEMGREP_RULES_ROOT = Path(__file__).resolve().parent / "rules"
SKIPPED_RULE_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".pytest_cache",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
}

SEMGREP_PACKS = {
    "python": {
        "file": "semgrep/python.yml",
        "description": "Python 危险执行、反序列化、命令执行、TLS 和框架配置",
    },
    "javascript": {
        "file": "semgrep/javascript.yml",
        "description": "JavaScript/TypeScript 动态执行、命令执行和 TLS 配置",
    },
    "web-framework": {
        "file": "semgrep/web-framework.yml",
        "description": "Web 框架调试模式、主机白名单和跨域配置",
    },
    "secrets": {
        "file": "semgrep/secrets.yml",
        "description": "Python 与 JavaScript 常见硬编码凭证模式",
    },
}

WEB_FRAMEWORK_MARKERS = (
    "django",
    "flask",
    "fastapi",
    "express",
    "next.js",
    "nextjs",
    "react",
    "vue",
    "spring",
    "laravel",
    "wordpress",
)

NUCLEI_FRAMEWORK_TAGS = {
    "wordpress": ("wordpress", "wp-"),
    "drupal": ("drupal",),
    "joomla": ("joomla",),
    "spring": ("spring", "springboot"),
    "graphql": ("graphql",),
    "swagger": ("swagger", "openapi"),
    "nextjs": ("next.js", "nextjs", "_next/"),
    "react": ("react",),
    "laravel": ("laravel",),
    "django": ("django",),
    "flask": ("flask",),
    "fastapi": ("fastapi",),
}

NUCLEI_FRAMEWORK_TAG_ALLOWLIST = frozenset(NUCLEI_FRAMEWORK_TAGS)


def _source_signals(
    source_root: Path,
    scenario_text: str,
) -> tuple[set[str], list[str]]:
    languages: set[str] = set()
    framework_markers: set[str] = set()
    if not source_root.is_dir():
        raise ValueError(f"源码快照目录不存在：{source_root}")
    for path in source_root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIPPED_RULE_DIRECTORIES for part in path.parts):
            continue
        suffix = path.suffix.lower()
        if suffix == ".py":
            languages.add("python")
        elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
            languages.add("javascript")
        if path.name.lower() in {
            "package.json",
            "requirements.txt",
            "pyproject.toml",
            "pom.xml",
            "composer.json",
        }:
            try:
                content = path.read_text(encoding="utf-8", errors="replace")[:50_000].lower()
            except OSError:
                continue
            framework_markers.update(
                marker
                for marker in WEB_FRAMEWORK_MARKERS
                if marker in content
            )
    lowered_scenario = scenario_text.lower()
    framework_markers.update(
        marker
        for marker in WEB_FRAMEWORK_MARKERS
        if marker in lowered_scenario
    )
    signals = sorted(
        [
            *(f"language:{language}" for language in languages),
            *(f"framework:{marker}" for marker in framework_markers),
        ]
    )
    return languages, signals


def select_semgrep_policy(
    source_root: Path,
    scenario_text: str = "",
) -> dict[str, Any]:
    languages, signals = _source_signals(source_root, scenario_text)
    selected = sorted(languages)
    if any(signal.startswith("framework:") for signal in signals):
        selected.append("web-framework")
    if languages:
        selected.append("secrets")
    if not selected:
        return {
            "profile": "baseline",
            "packs": [],
            "rule_files": [str(SEMGREP_RULES_ROOT / "semgrep.yml")],
            "signals": signals,
        }
    selected = list(dict.fromkeys(selected))
    files = [
        str(SEMGREP_RULES_ROOT / SEMGREP_PACKS[pack]["file"])
        for pack in selected
    ]
    return {
        "profile": "scenario",
        "packs": selected,
        "rule_files": files,
        "signals": signals,
    }


def select_nuclei_scenario_policy(
    *,
    scenario_text: str,
    technologies: list[str],
) -> dict[str, Any]:
    haystack = " ".join(
        [
            scenario_text,
            *technologies,
        ]
    ).lower()
    tags: list[str] = []
    reasons: dict[str, list[str]] = {}
    for tag, markers in NUCLEI_FRAMEWORK_TAGS.items():
        matched = [
            marker
            for marker in markers
            if marker in haystack
        ]
        if not matched:
            continue
        tags.append(tag)
        reasons[tag] = matched
    return {
        "profile": "scenario" if tags else "baseline",
        "tags": tags,
        "tag_reasons": reasons,
    }
