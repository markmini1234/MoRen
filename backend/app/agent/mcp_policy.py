from __future__ import annotations

from typing import Any


KNOWLEDGE_MCP_READONLY_TOOLS = {
    "aisec_kb_status",
    "aisec_kb_search",
    "aisec_kb_get",
    "fingerprint_stats",
    "fingerprint_search",
    "fingerprint_favicon",
    "fingerprint_lookup",
    "fingerprint_ua_match",
    "vulnpipe_status",
    "vulnpipe_search",
    "vulnpipe_lookup",
    "capa_stats",
    "capa_search",
    "capa_get",
    "darkweb_stats",
    "darkweb_search",
    "darkweb_get",
    "prompt_list",
    "prompt_stats",
    "prompt_get",
}
TRUSTED_READONLY_MCP_TOOLS_BY_CATEGORY = {
    "documentation": {
        "resolve-library-id",
        "query-docs",
    },
    "research": {
        "ask_wiki_question",
        "read_wiki_contents",
        "read_wiki_structure",
    },
}


def is_readonly_mcp_tool_allowed(server: dict[str, Any], tool_name: str) -> bool:
    if not server.get("enabled") or server.get("status") != "connected":
        return False
    for tool in server.get("discovered_tools") or []:
        if not isinstance(tool, dict) or tool.get("name") != tool_name:
            continue
        annotations = tool.get("annotations")
        if isinstance(annotations, dict) and annotations.get("readOnlyHint") is True:
            return True
        return (
            server.get("category") == "knowledge"
            and tool_name in KNOWLEDGE_MCP_READONLY_TOOLS
        ) or (
            tool_name
            in TRUSTED_READONLY_MCP_TOOLS_BY_CATEGORY.get(
                str(server.get("category") or ""),
                set(),
            )
        )
    return False


def list_readonly_mcp_tools(servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    available: list[dict[str, Any]] = []
    for server in servers:
        for tool in server.get("discovered_tools") or []:
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name") or "")
            if not tool_name or not is_readonly_mcp_tool_allowed(server, tool_name):
                continue
            available.append(
                {
                    "server_id": server["id"],
                    "server_name": server["name"],
                    "server_category": str(server.get("category") or "custom"),
                    "tool_name": tool_name,
                    "description": str(tool.get("description") or "")[:600],
                }
            )
    return available
