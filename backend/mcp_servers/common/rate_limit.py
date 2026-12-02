from __future__ import annotations

import asyncio


class AsyncRateLimiter:
    """Space out outbound calls inside one MCP server process."""

    def __init__(self, min_interval_s: float) -> None:
        self.min_interval_s = max(0.0, min_interval_s)
        self._lock = asyncio.Lock()
        self._last_call = 0.0

    async def wait(self) -> None:
        if self.min_interval_s <= 0:
            return
        async with self._lock:
            loop = asyncio.get_running_loop()
            elapsed = loop.time() - self._last_call
            delay = self.min_interval_s - elapsed
            if delay > 0:
                await asyncio.sleep(delay)
            self._last_call = loop.time()
