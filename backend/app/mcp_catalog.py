from __future__ import annotations

from typing import Any


MCP_CATALOG: list[dict[str, Any]] = [
    {
        "id": "context7",
        "name": "Context7",
        "description": "查询开源库的版本化文档和代码示例。",
        "category": "documentation",
        "transport": "streamable_http",
        "endpoint": "https://mcp.context7.com/mcp",
        "install_mode": "quick_connect",
        "official_url": "https://github.com/upstash/context7",
    },
    {
        "id": "deepwiki",
        "name": "DeepWiki",
        "description": "读取公开 GitHub 仓库的架构说明与代码问答。",
        "category": "research",
        "transport": "streamable_http",
        "endpoint": "https://mcp.deepwiki.com/mcp",
        "install_mode": "quick_connect",
        "official_url": "https://github.com/regenrek/deepwiki-mcp",
    },
    {
        "id": "github",
        "name": "GitHub MCP",
        "description": "GitHub 官方仓库、Issue 与 Pull Request 工具集。",
        "category": "developer",
        "transport": "stdio_or_http",
        "endpoint": "",
        "install_mode": "external_setup",
        "official_url": "https://github.com/github/github-mcp-server",
    },
    {
        "id": "playwright",
        "name": "Playwright MCP",
        "description": "浏览器页面结构与交互工具；需要独立沙箱后才能接入。",
        "category": "browser",
        "transport": "stdio",
        "endpoint": "",
        "install_mode": "sandbox_required",
        "official_url": "https://github.com/microsoft/playwright-mcp",
    },
    {
        "id": "filesystem",
        "name": "Filesystem MCP",
        "description": "受限目录文件访问；当前不开放宿主目录直连。",
        "category": "filesystem",
        "transport": "stdio",
        "endpoint": "",
        "install_mode": "sandbox_required",
        "official_url": "https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem",
    },
]
