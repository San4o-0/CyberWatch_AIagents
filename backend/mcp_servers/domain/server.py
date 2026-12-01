from typing import Any

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("domain-mcp")


@mcp.tool()
async def domain_rdap(domain: str) -> dict[str, Any]:
    """Дата реєстрації й реєстратор домену через RDAP."""
    raise NotImplementedError


@mcp.tool()
async def domain_dns(domain: str) -> dict[str, Any]:
    """DNS-записи A, MX, NS."""
    raise NotImplementedError


if __name__ == "__main__":
    mcp.run()
