from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("urlscan-mcp")


@mcp.tool()
async def urlscan_search(query: str) -> dict[str, Any]:
    """Наявні сканування за доменом або URL: дата, вердикт, скриншот."""
    raise NotImplementedError


@mcp.tool()
async def urlscan_submit(
    url: str, visibility: Literal["unlisted", "public", "private"] = "unlisted"
) -> dict[str, Any]:
    """Нове сканування. Побічний ефект, лише після згоди користувача."""
    raise NotImplementedError


@mcp.tool()
async def urlscan_result(uuid: str) -> dict[str, Any]:
    """Результат сканування: вердикт, перенаправлення, домени й IP запитів, скриншот."""
    raise NotImplementedError


if __name__ == "__main__":
    mcp.run()
