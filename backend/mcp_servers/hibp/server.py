from typing import Any

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("hibp-mcp")


@mcp.tool()
async def hibp_breaches(email: str) -> dict[str, Any]:
    """Витоки для адреси: назва сервісу, дата, типи даних. Адреса не логується."""
    raise NotImplementedError


if __name__ == "__main__":
    mcp.run()
