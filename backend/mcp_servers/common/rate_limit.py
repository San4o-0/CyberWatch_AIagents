from __future__ import annotations

import asyncio
from collections import deque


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


class WindowRateLimiter:
    """At most ``max_calls`` outbound calls in any ``window_s`` seconds.

    Unlike a fixed gap between calls, this allows a short burst while the quota lasts: with
    VirusTotal's free 4 requests/minute a URL check (two calls) does not wait 15 s for the
    second call, yet the provider's limit is never exceeded.
    """

    def __init__(self, max_calls: int, window_s: float) -> None:
        self.max_calls = max(1, max_calls)
        self.window_s = max(0.0, window_s)
        self._lock = asyncio.Lock()
        self._calls: deque[float] = deque()

    def _forget_old(self, now: float) -> None:
        while self._calls and now - self._calls[0] >= self.window_s:
            self._calls.popleft()

    async def wait(self) -> None:
        if self.window_s <= 0:
            return
        async with self._lock:
            loop = asyncio.get_running_loop()
            self._forget_old(loop.time())
            if len(self._calls) >= self.max_calls:
                delay = self.window_s - (loop.time() - self._calls[0])
                if delay > 0:
                    await asyncio.sleep(delay)
                self._forget_old(loop.time())
            self._calls.append(loop.time())
