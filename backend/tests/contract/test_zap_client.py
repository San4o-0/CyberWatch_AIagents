from __future__ import annotations

import httpx
import pytest
import respx

from app.lab.zap import ZapClient, ZapError


async def test_zap_client_flow() -> None:
    with respx.mock:
        respx.get("http://zap:8080/JSON/core/view/version/").mock(
            return_value=httpx.Response(200, json={"version": "2.15.0"})
        )
        respx.get("http://zap:8080/JSON/spider/action/scan/").mock(
            return_value=httpx.Response(200, json={"scan": "1"})
        )
        respx.get("http://zap:8080/JSON/spider/view/status/").mock(
            return_value=httpx.Response(200, json={"status": "100"})
        )
        respx.get("http://zap:8080/JSON/ascan/action/scan/").mock(
            return_value=httpx.Response(200, json={"scan": "2"})
        )
        respx.get("http://zap:8080/JSON/ascan/view/status/").mock(
            return_value=httpx.Response(200, json={"status": "100"})
        )
        respx.get("http://zap:8080/JSON/alert/view/alerts/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "alerts": [
                        {
                            "pluginId": "40018",
                            "name": "SQL Injection",
                            "risk": "High",
                            "confidence": "Medium",
                            "url": "http://juice-shop:3000/rest/user/login",
                        }
                    ]
                },
            )
        )
        client = ZapClient("http://zap:8080", "secret")
        assert await client.version() == "2.15.0"
        spider_id = await client.start_spider("http://juice-shop:3000")
        assert spider_id == "1"
        assert await client.spider_status(spider_id) == 100
        active_id = await client.start_active("http://juice-shop:3000")
        assert active_id == "2"
        assert await client.active_status(active_id) == 100
        alerts = await client.alerts("http://juice-shop:3000")
    assert alerts[0]["name"] == "SQL Injection"


async def test_zap_error() -> None:
    with respx.mock:
        respx.get("http://zap:8080/JSON/core/view/version/").mock(return_value=httpx.Response(500))
        with pytest.raises(ZapError):
            await ZapClient("http://zap:8080", "secret").version()
