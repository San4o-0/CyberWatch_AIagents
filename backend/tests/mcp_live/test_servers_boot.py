from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

BACKEND_ROOT = Path(__file__).resolve().parents[2]

SERVERS = {
    "virustotal": (
        "mcp_servers.virustotal.server",
        {"vt_url_report", "vt_domain_report", "vt_submit_url"},
    ),
    "urlscan": (
        "mcp_servers.urlscan.server",
        {"urlscan_search", "urlscan_submit", "urlscan_result"},
    ),
    "hibp": ("mcp_servers.hibp.server", {"hibp_breaches"}),
    "domain": ("mcp_servers.domain.server", {"domain_rdap", "domain_dns", "domain_txt"}),
    "username": ("mcp_servers.username.server", {"username_search"}),
}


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
