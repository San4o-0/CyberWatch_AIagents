from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from mcp_servers.common.errors import ToolError, ToolErrorCode

MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_TIMEOUT_S = 15.0

# httpx logs full request URLs at INFO. Email checks put the address in the path or query,
# so keep those loggers quiet to avoid leaking addresses into application logs.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


def _retry_after(response: httpx.Response) -> int | None:
    raw = response.headers.get("Retry-After")
    if raw and raw.isdigit():
        return int(raw)
    return None


async def fetch_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
    files: dict[str, Any] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Any:
    timeout_config = httpx.Timeout(timeout_s)
    try:
        async with httpx.AsyncClient(
            timeout=timeout_config,
            follow_redirects=True,
            headers={"User-Agent": "CyberWatch/1.0"},
        ) as client:
            response = await client.request(
                method,
                url,
                headers=headers,
                params=params,
                json=json_body,
                data=data,
                files=files,
            )
    except httpx.TimeoutException as exc:
        raise ToolError(ToolErrorCode.TIMEOUT, "Сервіс не відповів вчасно") from exc
    except httpx.RequestError as exc:
        raise ToolError(ToolErrorCode.UNAVAILABLE, "Сервіс тимчасово недоступний") from exc

    if response.status_code >= 400:
        if response.status_code == 404:
            raise ToolError(
                ToolErrorCode.NOT_FOUND,
                "Даних не знайдено",
                status_code=404,
            )
        if response.status_code == 429:
            raise ToolError(
                ToolErrorCode.RATE_LIMITED,
                "Перевищено ліміт запитів до сервісу",
                retry_after=_retry_after(response),
                status_code=429,
            )
        if response.status_code in {401, 403}:
            raise ToolError(
                ToolErrorCode.UNAVAILABLE,
                "Сервіс відхилив ключ доступу",
                status_code=response.status_code,
            )
        if response.status_code >= 500:
            raise ToolError(
                ToolErrorCode.UNAVAILABLE,
                "Сервіс тимчасово недоступний",
                status_code=response.status_code,
            )
        raise ToolError(
            ToolErrorCode.INVALID_INPUT,
            "Сервіс відхилив запит",
            status_code=response.status_code,
        )

    if len(response.content) > max_bytes:
        raise ToolError(
            ToolErrorCode.UNAVAILABLE,
            "Відповідь сервісу завелика",
            status_code=response.status_code,
        )

    try:
        return json.loads(response.content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ToolError(
            ToolErrorCode.UNAVAILABLE,
            "Сервіс повернув некоректну відповідь",
            status_code=response.status_code,
        ) from exc
