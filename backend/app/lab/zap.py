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

    async def new_session(self) -> None:
        """Start from an empty site tree. Without this, every scan of the same address reports
        the alerts of all earlier scans again, and the history ZAP keeps in memory grows until
        its API stalls under the container's memory limit."""
        await self._get("/JSON/core/action/newSession/", {"name": "", "overwrite": "true"})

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
        except TypeError, ValueError:
            return 0

    async def ensure_policy(self, name: str, scanner_ids: list[str]) -> None:
        """Create (or refresh) a scan policy with only the given active-scan rules."""
        names = (await self._get("/JSON/ascan/view/scanPolicyNames/")).get("scanPolicyNames")
        if not isinstance(names, list) or name not in names:
            await self._get(
                "/JSON/ascan/action/addScanPolicy/",
                {"scanPolicyName": name, "alertThreshold": "MEDIUM", "attackStrength": "MEDIUM"},
            )
        await self._get("/JSON/ascan/action/disableAllScanners/", {"scanPolicyName": name})
        await self._get(
            "/JSON/ascan/action/enableScanners/",
            {"ids": ",".join(scanner_ids), "scanPolicyName": name},
        )

    async def exclude_from_active_scan(self, regex: str) -> None:
        excluded = (await self._get("/JSON/ascan/view/excludedFromScan/")).get("excludedFromScan")
        if not isinstance(excluded, list) or regex not in excluded:
            await self._get("/JSON/ascan/action/excludeFromScan/", {"regex": regex})

    async def start_ajax_spider(self, target: str, max_minutes: int) -> None:
        """Crawl with a headless browser: finds the API calls of single-page applications."""
        await self._get("/JSON/ajaxSpider/action/setOptionMaxDuration/", {"Integer": max_minutes})
        await self._get("/JSON/ajaxSpider/action/setOptionNumberOfBrowsers/", {"Integer": 1})
        await self._get("/JSON/ajaxSpider/action/scan/", {"url": target, "subtreeOnly": "true"})

    async def ajax_spider_running(self) -> bool:
        payload = await self._get("/JSON/ajaxSpider/view/status/")
        return str(payload.get("status")) == "running"

    async def stop_ajax_spider(self) -> None:
        await self._get("/JSON/ajaxSpider/action/stop/")

    async def set_active_limits(self, max_minutes: int, threads: int) -> None:
        await self._get(
            "/JSON/ascan/action/setOptionMaxScanDurationInMins/", {"Integer": max_minutes}
        )
        await self._get("/JSON/ascan/action/setOptionThreadPerHost/", {"Integer": threads})

    async def start_active(self, target: str, policy: str | None = None) -> str:
        params: dict[str, Any] = {"url": target, "recurse": "true", "inScopeOnly": "false"}
        if policy:
            params["scanPolicyName"] = policy
        payload = await self._get("/JSON/ascan/action/scan/", params)
        scan_id = payload.get("scan")
        if scan_id is None:
            raise ZapError("ZAP не повернув ідентифікатор active scan")
        return str(scan_id)

    async def active_status(self, scan_id: str) -> int:
        payload = await self._get("/JSON/ascan/view/status/", {"scanId": scan_id})
        try:
            return int(payload.get("status", 0))
        except TypeError, ValueError:
            return 0

    async def alerts(self, target: str) -> list[dict[str, Any]]:
        payload = await self._get(
            "/JSON/alert/view/alerts/",
            {"baseurl": target, "start": 0, "count": 3000},
        )
        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            return []
        return [item for item in alerts if isinstance(item, dict)]
