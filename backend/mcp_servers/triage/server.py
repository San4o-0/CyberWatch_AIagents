from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any

from mcp.server import MCPServer

from mcp_servers.common.env import load_api_key, load_setting
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.quarantine import neutral_name, read_quarantined
from mcp_servers.common.rate_limit import AsyncRateLimiter

mcp = MCPServer("triage-mcp")
RATE_LIMITER = AsyncRateLimiter(float(os.environ.get("TRIAGE_MIN_INTERVAL_S", "2")))
_SAMPLE_ID = re.compile(r"^[0-9a-zA-Z\-]{6,64}$")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _base_url() -> str:
    return load_setting("TRIAGE_BASE_URL", "https://tria.ge/api/v0").rstrip("/")


def _headers() -> dict[str, str]:
    key = load_api_key("TRIAGE_API_KEY")
    if not key:
        raise ToolError(ToolErrorCode.NOT_CONFIGURED, "Triage недоступний: не налаштовано ключ API")
    return {"Authorization": f"Bearer {key}"}


def _error(exc: ToolError) -> dict[str, object]:
    return error_payload(exc.code, str(exc), retry_after=exc.retry_after)


async def _get(path: str) -> Any:
    headers = _headers()
    await RATE_LIMITER.wait()
    return await fetch_json("GET", f"{_base_url()}{path}", headers=headers)


@mcp.tool()
async def triage_configured() -> dict[str, Any]:
    """Чи налаштовано ключ пісочниці Triage."""
    return {"configured": bool(load_api_key("TRIAGE_API_KEY"))}


@mcp.tool()
async def triage_submit(path: str, file_name: str) -> dict[str, Any]:
    """Надсилає файл з карантину в пісочницю Triage, де його запускають в ізольованій VM."""
    try:
        content = await asyncio.to_thread(read_quarantined, path)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "POST",
            f"{_base_url()}/samples",
            headers=headers,
            files={"file": (neutral_name(file_name), content)},
            data={"_json": json.dumps({"kind": "file", "interactive": False})},
            timeout_s=900,
        )
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "Triage тимчасово недоступний")

    sample_id = payload.get("id") if isinstance(payload, dict) else None
    if not isinstance(sample_id, str) or not _SAMPLE_ID.match(sample_id):
        return error_payload(ToolErrorCode.UNAVAILABLE, "Triage не прийняв файл")
    return {"submitted": True, "sample_id": sample_id, "status": payload.get("status")}


@mcp.tool()
async def triage_status(sample_id: str) -> dict[str, Any]:
    """Стан аналізу в пісочниці Triage."""
    if not _SAMPLE_ID.match(sample_id):
        return error_payload(ToolErrorCode.INVALID_INPUT, "Некоректний ідентифікатор Triage")
    try:
        payload = await _get(f"/samples/{sample_id}")
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "Triage тимчасово недоступний")
    status = str(payload.get("status") or "pending") if isinstance(payload, dict) else "pending"
    return {
        "sample_id": sample_id,
        "status": status,
        "reported": status == "reported",
        "failed": status == "failed",
    }


@mcp.tool()
async def triage_report(sample_id: str) -> dict[str, Any]:
    """Підсумок поведінки файлу в пісочниці Triage: оцінка 0–10, сімейство, сигнатури."""
    if not _SAMPLE_ID.match(sample_id):
        return error_payload(ToolErrorCode.INVALID_INPUT, "Некоректний ідентифікатор Triage")
    try:
        payload = await _get(f"/samples/{sample_id}/overview.json")
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "Triage тимчасово недоступний")
    if not isinstance(payload, dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "Triage повернув неочікувану відповідь")

    analysis = _as_dict(payload.get("analysis"))
    pairs = [
        (int(item.get("score") or 0), str(item.get("name")))
        for item in _as_list(payload.get("signatures"))
        if isinstance(item, dict) and item.get("name")
    ]
    signatures = [
        {"name": name, "score": score} for score, name in sorted(pairs, reverse=True)[:15]
    ]
    score = analysis.get("score")
    return {
        "sample_id": sample_id,
        "score": int(score) if isinstance(score, int | float) else None,
        "family": [str(name) for name in _as_list(analysis.get("family"))][:5],
        "tags": [str(tag) for tag in _as_list(analysis.get("tags"))][:15],
        "signatures": signatures,
        "permalink": f"https://tria.ge/{sample_id}",
    }


if __name__ == "__main__":
    mcp.run()
