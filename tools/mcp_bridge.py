"""Bridge external MCP server tools into the Cybrient tool registry.

Connects to each configured MCP server (config/mcp_servers.json), discovers its
tools, and wraps each as a registry-compatible tool so the agent/LLM planner can
call it like any built-in tool. Tool schemas carry the MCP server's own
inputSchema, so the LLM calls them with the right arguments.

    clients = await register_mcp_tools(registry)
    ...run scan...
    await close_mcp_clients(clients)
"""
from __future__ import annotations

import re


def _sanitize(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", str(name)).strip("_").lower()


class MCPTool:
    """Registry-compatible wrapper around a single MCP server tool."""

    def __init__(self, registered_name: str, mcp_tool_name: str, description: str,
                 input_schema: dict, client):
        self.name = registered_name
        self.mcp_tool_name = mcp_tool_name
        self.description = description or f"MCP tool {mcp_tool_name}"
        self.input_schema = input_schema or {"type": "object", "properties": {}}
        self._client = client
        # Marks this as a non-finding external tool for the agent/result flow.
        self.is_mcp = True

    async def execute(self, **kwargs) -> dict:
        # Drop framework-injected args the MCP tool didn't ask for.
        props = (self.input_schema or {}).get("properties", {})
        args = {k: v for k, v in kwargs.items() if not props or k in props} if props else dict(kwargs)
        try:
            res = await self._client.call_tool(self.mcp_tool_name, args)
        except Exception as e:
            return {"success": False, "category": "mcp", "candidate": False,
                    "reason": f"MCP call failed: {e}", "_tool_name": self.name}
        return {
            "success": not res.get("isError", False),
            "category": "mcp",
            "candidate": False,
            "validated": False,
            "mcp_tool": self.mcp_tool_name,
            "content": res.get("content", ""),
            "reason": (res.get("content", "") or "MCP tool returned no content")[:300],
            "_tool_name": self.name,
        }


async def register_mcp_tools(registry, config_path: str | None = None,
                             scope=None) -> list:
    """Connect to configured MCP servers and register their tools.

    Returns the list of connected clients (close them after the scan with
    close_mcp_clients). Failures connecting to one server are logged and skipped
    — they never abort the scan.
    """
    try:
        from config.mcp_config import MCPConfigManager
        from core.mcp_client import MCPStdioClient
    except Exception as e:
        print(f"[!] MCP support unavailable: {e}")
        return []

    configs = MCPConfigManager(config_path).load()
    enabled = [c for c in configs if getattr(c, "enabled", True) and c.command]
    if not enabled:
        return []

    existing = set(registry.list_tools())
    clients = []

    for cfg in enabled:
        client = MCPStdioClient(cfg.command, cfg.args, cfg.env, name=cfg.name)
        try:
            await client.connect()
            tools = await client.list_tools()
        except Exception as e:
            print(f"[!] MCP server '{cfg.name}' failed to start/list tools: {e}")
            await client.close()
            continue

        allow = set(cfg.allowed_tools or [])
        registered = 0
        for t in tools:
            tname = t.get("name")
            if not tname or (allow and tname not in allow):
                continue
            reg_name = f"mcp_{_sanitize(cfg.name)}_{_sanitize(tname)}"
            if reg_name in existing:
                continue
            registry.register(MCPTool(
                registered_name=reg_name,
                mcp_tool_name=tname,
                description=t.get("description", ""),
                input_schema=t.get("inputSchema") or t.get("input_schema"),
                client=client,
            ))
            existing.add(reg_name)
            registered += 1

        if registered:
            clients.append(client)
            print(f"[*] MCP '{cfg.name}': registered {registered} tool(s)")
        else:
            await client.close()

    return clients


async def close_mcp_clients(clients: list):
    for c in clients or []:
        try:
            await c.close()
        except Exception:
            pass
