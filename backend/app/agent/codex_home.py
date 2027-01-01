from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from ..config import config
from ..db import fetch_all


SKILL_ID_PREFIX = "skill-"
SKILLS_MANIFEST = ".aipentest-skills.json"


def codex_home_dir() -> Path:
    """Dedicated HOME/CODEX_HOME for the Codex main agent.

    Keeps the user's ~/.codex and ~/.agents skills out of AIPentest runs and
    gives Codex a clean skill set rendered from AIPentest's own capabilities.
    """
    return config.data_dir / "codex-home"


def _skill_slug(row: dict[str, Any]) -> str:
    raw = str(row.get("id") or "")
    return raw[len(SKILL_ID_PREFIX):] if raw.startswith(SKILL_ID_PREFIX) else raw


def _strip_frontmatter(text: str) -> str:
    lines = text.splitlines(keepends=True)
    if lines and lines[0].strip() == "---":
        for index in range(1, len(lines)):
            if lines[index].strip() == "---":
                return "".join(lines[index + 1:]).lstrip("\n")
    return text


def _render_skill(row: dict[str, Any]) -> str:
    content = json.loads(row.get("content_json") or "{}")
    slug = _skill_slug(row)
    description = " ".join(str(row.get("description") or "").split())
    lines = [
        "---",
        f"name: {slug}",
        f"description: {json.dumps(description, ensure_ascii=False)}",
        "---",
        "",
    ]
    body = ""
    markdown_path = content.get("markdown_path")
    if markdown_path:
        path = Path(str(markdown_path))
        if not path.is_absolute():
            path = config.root_dir / markdown_path
        if path.is_file():
            body = _strip_frontmatter(path.read_text(encoding="utf-8", errors="replace")).strip()
    if not body:
        parts: list[str] = [f"# {row.get('name') or slug}", "", description, ""]
        steps = content.get("steps") or []
        if steps:
            parts.append("## 步骤")
            parts.extend(f"- {step}" for step in steps)
            parts.append("")
        evidence = content.get("required_evidence") or []
        if evidence:
            parts.append("## 必需证据")
            parts.extend(f"- {item}" for item in evidence)
            parts.append("")
        stop = content.get("stop_conditions") or []
        if stop:
            parts.append("## 停止条件")
            parts.extend(f"- {item}" for item in stop)
            parts.append("")
        keywords = content.get("keywords") or []
        if keywords:
            parts.append("关键词：" + ", ".join(str(item) for item in keywords))
            parts.append("")
        body = "\n".join(parts).strip()
    return "\n".join(lines) + "\n" + body + "\n"


def _write_if_changed(path: Path, content: str) -> None:
    if path.is_file() and path.read_text(encoding="utf-8") == content:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _sync_skills(home: Path) -> None:
    skills_dir = home / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    rows = fetch_all(
        "SELECT id, name, description, content_json FROM agent_capabilities "
        "WHERE kind = 'skill' AND enabled = 1 ORDER BY id"
    )
    slugs: set[str] = set()
    for row in rows:
        slug = _skill_slug(row)
        if not slug:
            continue
        slugs.add(slug)
        _write_if_changed(skills_dir / slug / "SKILL.md", _render_skill(row))
    manifest_path = skills_dir / SKILLS_MANIFEST
    previous: list[str] = []
    if manifest_path.is_file():
        try:
            previous = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            previous = []
    for stale in set(previous) - slugs:
        stale_dir = skills_dir / str(stale)
        if stale_dir.is_dir():
            shutil.rmtree(stale_dir)
    _write_if_changed(
        manifest_path, json.dumps(sorted(slugs), ensure_ascii=False, indent=1)
    )


_STRIPPED_TOML_PREFIXES = (
    "[plugins.",
    "[mcp_servers.",
    "[marketplaces.",
    "[desktop",
    "[tui",
    "[agents",
    "[hooks.",
    "[memories",
)


def _sanitize_codex_config(text: str) -> str:
    """隔离 AIPentest 专用 CODEX_HOME：剥离宿主用户的插件与无关 MCP 服务，
    避免几十个无关工具挤爆工具列表、导致 aipentest MCP 工具被折叠进 tool_search。"""
    kept: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("disable_response_storage"):
            continue
        if stripped.startswith("[") and not stripped.startswith("[["):
            skipping = any(stripped.startswith(prefix) for prefix in _STRIPPED_TOML_PREFIXES)
        if not skipping:
            kept.append(line)
    return "".join(kept)


def _sync_user_files(home: Path) -> None:
    source_dir = Path.home() / ".codex"
    try:
        auth = source_dir / "auth.json"
        if auth.is_file():
            target = home / "auth.json"
            if not target.is_file() or target.read_bytes() != auth.read_bytes():
                shutil.copy2(auth, target)
            target.chmod(0o600)
        catalog = source_dir / "magpie-desktop-models.json"
        if catalog.is_file():
            target_catalog = home / "magpie-desktop-models.json"
            if not target_catalog.is_file() or target_catalog.read_bytes() != catalog.read_bytes():
                shutil.copy2(catalog, target_catalog)
        config_source = source_dir / "config.toml"
        if config_source.is_file():
            text = config_source.read_text(encoding="utf-8", errors="replace")
            if catalog.is_file():
                text = text.replace(str(catalog), str(home / "magpie-desktop-models.json"))
            text = _sanitize_codex_config(text)
            _write_if_changed(home / "config.toml", text)
    except OSError:
        # 受限沙箱或无宿主 ~/.codex 时跳过同步，保持现有隔离目录可用
        pass
    stale_plugins = home / "plugins"
    if stale_plugins.is_dir():
        shutil.rmtree(stale_plugins, ignore_errors=True)


def sync_codex_home() -> Path:
    home = codex_home_dir()
    home.mkdir(parents=True, exist_ok=True)
    _sync_user_files(home)
    _sync_skills(home)
    return home


def codex_home_env() -> dict[str, str]:
    home = str(sync_codex_home())
    # 隔离 HOME 会挡住 Playwright 浏览器缓存与 Docker(colima) context 的查找路径，
    # 导致“浏览器启动失败 / 沙箱镜像误报缺失”。这里保留隔离 HOME（防止宿主
    # ~/.agents、~/.codex 泄漏进运行），但显式把 Playwright 与 Docker 资源指回宿主。
    env = {"HOME": home, "CODEX_HOME": home}
    host_home = os.environ.get("HOME", "")
    if host_home:
        host = Path(host_home)
        playwright_cache = host / "Library" / "Caches" / "ms-playwright"
        if playwright_cache.is_dir():
            env["PLAYWRIGHT_BROWSERS_PATH"] = str(playwright_cache)
        docker_config = host / ".docker"
        if docker_config.is_dir():
            env["DOCKER_CONFIG"] = str(docker_config)
        if not os.environ.get("DOCKER_HOST"):
            for socket_path in (
                host / ".colima" / "default" / "docker.sock",
                host / ".docker" / "run" / "docker.sock",
            ):
                if socket_path.exists():
                    env["DOCKER_HOST"] = f"unix://{socket_path}"
                    break
    return env
