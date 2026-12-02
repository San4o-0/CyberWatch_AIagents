from __future__ import annotations

from typing import Any

import pytest

from app.config import settings
from app.mcp_client.client import McpHub, ToolResult


class FakeResult:
    def __init__(self, data: dict[str, Any] | None = None, *, is_error: bool = False) -> None:
        self.structured_content = data
        self.is_error = is_error
        self.content: list[Any] = []


class FakeClient:
    def __init__(self, result: FakeResult) -> None:
        self.result = result
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(self, tool: str, args: dict[str, Any]) -> FakeResult:
        self.calls.append((tool, args))
        return self.result


async def test_call_returns_structured_data() -> None:
    hub = McpHub()
    fake = FakeClient(FakeResult({"found": True, "malicious": 3}))
    hub._clients["virustotal"] = fake  # noqa: SLF001
    result = await hub.call("vt_url_report", {"url": "https://example.com"})
    assert result == ToolResult(ok=True, data={"found": True, "malicious": 3})
    assert fake.calls == [("vt_url_report", {"url": "https://example.com"})]


async def test_call_maps_tool_error_payload() -> None:
    hub = McpHub()
    hub._clients["virustotal"] = FakeClient(  # noqa: SLF001
        FakeResult({"error": {"code": "rate_limited", "message": "slow down"}})
    )
    result = await hub.call("vt_url_report", {"url": "https://example.com"})
    assert result.ok is False
    assert result.error_code == "rate_limited"


async def test_call_unknown_tool() -> None:
    hub = McpHub()
    result = await hub.call("no_such_tool", {})
    assert result.ok is False
    assert result.error_code == "invalid_input"


async def test_call_unavailable_server() -> None:
    hub = McpHub()
    result = await hub.call("vt_url_report", {"url": "https://example.com"})
    assert result.ok is False
    assert result.error_code == "unavailable"


async def test_start_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "mcp_autostart", False)
    hub = McpHub()
    await hub.start()
    assert set(hub.status.values()) == {"disabled"}
    await hub.stop()
    assert set(hub.status.values()) == {"stopped"}


async def test_tool_error_flag() -> None:
    hub = McpHub()
    hub._clients["virustotal"] = FakeClient(  # noqa: SLF001
        FakeResult(None, is_error=True)
    )
    result = await hub.call("vt_url_report", {"url": "https://example.com"})
    assert result.ok is False
    assert result.error_code == "unavailable"
