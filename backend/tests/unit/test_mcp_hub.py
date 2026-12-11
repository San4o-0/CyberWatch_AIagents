from __future__ import annotations

from typing import Any

import pytest

from app.agent.registry import TOOL_TIMEOUTS_S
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
        self.read_timeouts: list[float | None] = []

    async def call_tool(
        self, tool: str, args: dict[str, Any], read_timeout_seconds: float | None = None
    ) -> FakeResult:
        self.calls.append((tool, args))
        self.read_timeouts.append(read_timeout_seconds)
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


def test_mcp_servers_setting_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "mcp_servers", " virustotal, domain ,,virustotal ")
    assert settings.enabled_mcp_servers == ("virustotal", "domain")


def test_hub_keeps_only_known_and_selected_servers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "mcp_servers", "virustotal,domain,no-such-server")
    hub = McpHub()
    assert hub.configured_servers == ("virustotal", "domain")


async def test_tool_error_flag() -> None:
    hub = McpHub()
    hub._clients["virustotal"] = FakeClient(  # noqa: SLF001
        FakeResult(None, is_error=True)
    )
    result = await hub.call("vt_url_report", {"url": "https://example.com"})
    assert result.ok is False
    assert result.error_code == "unavailable"


async def test_slow_tools_get_longer_read_timeout() -> None:
    hub = McpHub()
    fake = FakeClient(FakeResult({"analysis_id": "abc"}))
    hub._clients["virustotal"] = fake  # noqa: SLF001
    await hub.call("vt_url_report", {"url": "https://example.com"})
    await hub.call("vt_upload_file", {"path": "/quarantine/a.bin", "file_name": "a.exe"})
    assert fake.read_timeouts == [
        settings.tool_timeout_s + 5,
        TOOL_TIMEOUTS_S["vt_upload_file"] + 5,
    ]


def test_hub_waits_longer_than_maigret_stops_itself() -> None:
    from mcp_servers.username.server import _hard_timeout_s

    assert TOOL_TIMEOUTS_S["username_search"] > _hard_timeout_s()


async def test_missing_key_reads_as_setup_gap_not_outage() -> None:
    from app.agent.collection import record_source

    hub = McpHub()
    hub._clients["urlscan"] = FakeClient(  # noqa: SLF001
        FakeResult({"error": {"code": "not_configured", "message": "no key"}})
    )
    result = await hub.call("urlscan_search", {"query": "example.com"})
    warnings: list[str] = []
    record_source(result, label="URLScan", answered=[], failed=[], warnings=warnings)

    assert result.error_code == "not_configured"
    assert warnings == ["URLScan: сервіс не підключено (немає ключа API)"]
