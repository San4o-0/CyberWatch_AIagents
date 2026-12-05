from __future__ import annotations

import json
from typing import Any

import httpx


class ZapError(Exception):
    pass


class ZapClient:
    def __init__(self, base_url: str, api_key: str, timeout_s: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = timeout_s

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                response = await client.get(f"{self.base_url}{path}", params=query)
        except httpx.RequestError as exc:
            raise ZapError("ZAP недоступний") from exc
        if response.status_code >= 400:
            raise ZapError(f"ZAP HTTP {response.status_code}")
        try:
            payload = json.loads(response.content)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ZapError("ZAP повернув некоректну відповідь") from exc
        if not isinstance(payload, dict):
            raise ZapError("ZAP повернув неочікувану відповідь")
        return payload

    async def version(self) -> str:
        payload = await self._get("/JSON/core/view/version/")
        return str(payload.get("version") or "")

    async def start_spider(self, target: str) -> str:
        payload = await self._get("/JSON/spider/action/scan/", {"url": target})
        scan_id = payload.get("scan")
        if scan_id is None:
            raise ZapError("ZAP не повернув ідентифікатор spider")
        return str(scan_id)

    async def spider_status(self, scan_id: str) -> int:
        payload = await self._get("/JSON/spider/view/status/", {"scanId": scan_id})
        try:
            return int(payload.get("status", 0))
        except (TypeError, ValueError):
            return 0

    async def start_active(self, target: str) -> str:
        payload = await self._get(
            "/JSON/ascan/action/scan/",
            {"url": target, "recurse": "true", "inScopeOnly": "false"},
        )
        scan_id = payload.get("scan")
        if scan_id is None:
            raise ZapError("ZAP не повернув ідентифікатор active scan")
        return str(scan_id)

    async def active_status(self, scan_id: str) -> int:
        payload = await self._get("/JSON/ascan/view/status/", {"scanId": scan_id})
        try:
            return int(payload.get("status", 0))
        except (TypeError, ValueError):
            return 0

    async def alerts(self, target: str) -> list[dict[str, Any]]:
        payload = await self._get(
            "/JSON/alert/view/alerts/",
            {"baseurl": target, "start": 0, "count": 1000},
        )
        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            return []
        return [item for item in alerts if isinstance(item, dict)]
