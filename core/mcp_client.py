"""Minimal MCP (Model Context Protocol) stdio client — dependency-free.

Speaks JSON-RPC 2.0 over a child process's stdin/stdout (newline-delimited
messages, per the MCP stdio transport). Implements the handshake and the three
methods we need to expose a server's tools to the agent:
    initialize -> notifications/initialized -> tools/list -> tools/call

Covers the common stdio MCP server case with no external SDK. (HTTP/SSE
transport can be added as another backend later.)
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

PROTOCOL_VERSION = "2024-11-05"


class MCPError(Exception):
    pass


class MCPStdioClient:
    def __init__(self, command: str, args: list, env: Optional[dict] = None,
                 name: str = "", request_timeout: float = 30.0):
        self.command = command
        self.args = args or []
        self.env = env or {}
        self.name = name or command
        self.request_timeout = request_timeout
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._id = 0
        self._connected = False

    # ------------------------------------------------------------------
    async def connect(self) -> dict:
        """Start the server process and perform the MCP handshake."""
        import os
        merged_env = {**os.environ, **{k: str(v) for k, v in self.env.items()}}
        self._proc = await asyncio.create_subprocess_exec(
            self.command, *self.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=merged_env,
        )
        init = await self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "cybrient", "version": "1.0"},
        })
        # Required follow-up notification.
        await self._notify("notifications/initialized", {})
        self._connected = True
        return init

    # ------------------------------------------------------------------
    async def list_tools(self) -> list:
        """Return the server's tools: [{name, description, inputSchema}, ...]."""
        result = await self._request("tools/list", {})
        tools = result.get("tools", []) if isinstance(result, dict) else []
        return [t for t in tools if isinstance(t, dict) and t.get("name")]

    async def call_tool(self, name: str, arguments: dict) -> dict:
        """Invoke a tool; return {content, isError, raw}."""
        result = await self._request("tools/call", {
            "name": name,
            "arguments": arguments or {},
        })
        # Normalise MCP content blocks to plain text.
        text_parts = []
        for block in (result.get("content", []) if isinstance(result, dict) else []):
            if isinstance(block, dict):
                if block.get("type") == "text":
                    text_parts.append(block.get("text", ""))
                else:
                    text_parts.append(json.dumps(block))
        return {
            "content": "\n".join(text_parts),
            "isError": bool(result.get("isError")) if isinstance(result, dict) else False,
            "raw": result,
        }

    # ------------------------------------------------------------------
    async def close(self):
        if self._proc and self._proc.returncode is None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                    await self._proc.communicate()
                except Exception:
                    pass
        self._connected = False

    # ------------------------------------------------------------------
    # JSON-RPC plumbing
    # ------------------------------------------------------------------
    async def _send(self, message: dict):
        if not self._proc or not self._proc.stdin:
            raise MCPError("MCP process not started")
        data = (json.dumps(message) + "\n").encode()
        self._proc.stdin.write(data)
        await self._proc.stdin.drain()

    async def _notify(self, method: str, params: dict):
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def _request(self, method: str, params: dict) -> Any:
        self._id += 1
        req_id = self._id
        await self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})

        # Read messages until the matching response id arrives (skip
        # notifications / server-initiated messages).
        while True:
            line = await asyncio.wait_for(
                self._proc.stdout.readline(), timeout=self.request_timeout
            )
            if not line:
                raise MCPError(f"MCP server '{self.name}' closed the connection")
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue  # skip non-JSON (stray server logging on stdout)
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == req_id:
                if "error" in msg:
                    err = msg["error"]
                    raise MCPError(f"{method} failed: {err}")
                return msg.get("result", {})
            # else: a notification or another id — ignore and keep reading.
