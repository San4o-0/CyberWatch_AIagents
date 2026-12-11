from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from app.agent.registry import TOOL_TIMEOUTS_S, TOOLS
from app.config import settings
from app.mcp_client.result import ToolResult as ToolResult
from app.mcp_client.snapshot import SnapshotStore, store_for
from app.observability import metrics

SERVER_MODULES: dict[str, str] = {
    "virustotal": "mcp_servers.virustotal.server",
    "urlscan": "mcp_servers.urlscan.server",
    "hibp": "mcp_servers.hibp.server",
    "domain": "mcp_servers.domain.server",
    "username": "mcp_servers.username.server",
    "triage": "mcp_servers.triage.server",
}

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def _error_message(result: Any) -> str:
    parts: list[str] = []
    content = getattr(result, "content", None)
    if isinstance(content, list):
        for block in content:
            text = getattr(block, "text", None)
            if isinstance(text, str):
                parts.append(text)
    return "\n".join(parts)[:500] or "MCP tool failed"


def _parse_error(data: dict[str, Any]) -> ToolResult | None:
    error = data.get("error")
    if not isinstance(error, dict):
        return None
    code = str(error.get("code") or "unavailable")
    message = str(error.get("message") or "MCP tool failed")
    return ToolResult(ok=False, data=data, error_code=code, error_message=message)


class McpHub:
    def __init__(self) -> None:
        self._stack: AsyncExitStack | None = None
        self._clients: dict[str, Client] = {}
        self._status: dict[str, str] = {name: "stopped" for name in SERVER_MODULES}
        self._errors: dict[str, str] = {}

    @property
    def status(self) -> dict[str, str]:
        return dict(self._status)

    def _snapshot_store(self) -> SnapshotStore | None:
        path = settings.data_snapshot_path
        if not path:
            return None
        return store_for(path)

    @property
    def configured_servers(self) -> tuple[str, ...]:
        selected = set(settings.enabled_mcp_servers)
        return tuple(name for name in SERVER_MODULES if name in selected)

    async def start(self) -> None:
        if self._stack is not None:
            return
        enabled = list(self.configured_servers)
        self._status = {
            name: ("stopped" if name in enabled else "disabled") for name in SERVER_MODULES
        }
        if settings.data_snapshot_path:
            self._status = {name: "snapshot" for name in SERVER_MODULES}
            return
        if not settings.mcp_autostart or not enabled:
            self._status = {name: "disabled" for name in SERVER_MODULES}
            return

        self._stack = AsyncExitStack()
        env_file = Path(settings.mcp_env_file).expanduser()  # noqa: ASYNC240
        if not env_file.is_absolute():
            env_file = (BACKEND_ROOT / env_file).resolve()  # noqa: ASYNC240
        env = os.environ.copy()
        env["MCP_ENV_FILE"] = str(env_file)

        for name in enabled:
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", SERVER_MODULES[name]],
                env=env,
                cwd=str(BACKEND_ROOT),
            )
            try:
                client = await self._stack.enter_async_context(
                    Client(params, read_timeout_seconds=settings.tool_timeout_s + 5)
                )
                await client.list_tools()
            except Exception as exc:  # noqa: BLE001
                self._status[name] = "unavailable"
                self._errors[name] = type(exc).__name__
                continue
            self._clients[name] = client
            self._status[name] = "ok"

    async def stop(self) -> None:
        if self._stack is not None:
            await self._stack.aclose()
        self._stack = None
        self._clients.clear()
        self._status = {name: "stopped" for name in SERVER_MODULES}

    async def call(self, tool: str, args: dict[str, Any]) -> ToolResult:
        snapshot = self._snapshot_store()
        if snapshot is not None:
            return await asyncio.to_thread(snapshot.lookup, tool, args)
        spec = TOOLS.get(tool)
        if spec is None:
            return ToolResult(
                ok=False,
                error_code="invalid_input",
                error_message=f"Unknown tool: {tool}",
            )
        client = self._clients.get(spec.server)
        if client is None:
            metrics.record_tool_call(tool, False, "unavailable")
            return ToolResult(
                ok=False,
                error_code="unavailable",
                error_message=f"MCP server {spec.server} is not available",
            )

        limit = TOOL_TIMEOUTS_S.get(tool, settings.tool_timeout_s)
        try:
            async with asyncio.timeout(limit):
                result = await client.call_tool(tool, args, read_timeout_seconds=limit + 5)
        except TimeoutError:
            metrics.record_tool_call(tool, False, "timeout")
            return ToolResult(
                ok=False,
                error_code="timeout",
                error_message=f"Tool {tool} timed out",
            )
        except Exception as exc:  # noqa: BLE001
            metrics.record_tool_call(tool, False, "unavailable")
            return ToolResult(
                ok=False,
                error_code="unavailable",
                error_message=f"Tool {tool} failed: {type(exc).__name__}",
            )

        if result.is_error:
            metrics.record_tool_call(tool, False, "unavailable")
            return ToolResult(
                ok=False,
                error_code="unavailable",
                error_message=_error_message(result),
            )

        data = result.structured_content
        if not isinstance(data, dict):
            text = _error_message(result)
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError, TypeError:
                parsed = None
            data = parsed if isinstance(parsed, dict) else {"raw": text}

        parsed_error = _parse_error(data)
        if parsed_error is not None:
            metrics.record_tool_call(tool, False, parsed_error.error_code)
            return parsed_error
        metrics.record_tool_call(tool, True)
        return ToolResult(ok=True, data=data)


mcp_hub = McpHub()
