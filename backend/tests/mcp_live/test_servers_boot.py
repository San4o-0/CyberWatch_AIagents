from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from app.agent.registry import TOOLS
from app.mcp_client.client import SERVER_MODULES

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def _expected_tools(server: str) -> set[str]:
    return {name for name, spec in TOOLS.items() if spec.server == server}


SERVERS = {name: (module, _expected_tools(name)) for name, module in SERVER_MODULES.items()}


@pytest.mark.mcp_live
@pytest.mark.parametrize(("name", "module_and_tools"), SERVERS.items())
async def test_server_boots_and_lists_tools(
    name: str, module_and_tools: tuple[str, set[str]]
) -> None:
    module, expected = module_and_tools
    env = os.environ.copy()
    env["MCP_ENV_FILE"] = str(BACKEND_ROOT / "does-not-exist.env")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", module],
        env=env,
        cwd=str(BACKEND_ROOT),
    )
    async with Client(params, read_timeout_seconds=20) as client:
        result = await client.list_tools()
    names = {tool.name for tool in result.tools}
    assert names == expected, name
