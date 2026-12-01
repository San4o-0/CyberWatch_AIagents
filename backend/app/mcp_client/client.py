from dataclasses import dataclass
from typing import Any

SERVER_MODULES: dict[str, str] = {
    "virustotal": "mcp_servers.virustotal.server",
    "urlscan": "mcp_servers.urlscan.server",
    "hibp": "mcp_servers.hibp.server",
    "domain": "mcp_servers.domain.server",
}


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    data: dict[str, Any] | None = None
    error_code: str | None = None


class McpHub:
    async def start(self) -> None:
        raise NotImplementedError

    async def stop(self) -> None:
        raise NotImplementedError

    async def call(self, tool: str, args: dict[str, Any]) -> ToolResult:
        raise NotImplementedError
