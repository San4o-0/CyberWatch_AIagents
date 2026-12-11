from __future__ import annotations

import asyncio
import time

from mcp_servers.common.rate_limit import WindowRateLimiter


async def test_burst_within_quota_does_not_wait() -> None:
    limiter = WindowRateLimiter(3, 5.0)
    started = time.monotonic()
    for _ in range(3):
        await limiter.wait()
    assert time.monotonic() - started < 0.1


async def test_call_over_quota_waits_for_the_window() -> None:
    limiter = WindowRateLimiter(2, 0.3)
    started = time.monotonic()
    for _ in range(3):
        await limiter.wait()
    elapsed = time.monotonic() - started
    assert 0.25 <= elapsed < 1.0


async def test_concurrent_callers_never_exceed_the_quota() -> None:
    limiter = WindowRateLimiter(2, 0.4)
    stamps: list[float] = []

    async def call() -> None:
        await limiter.wait()
        stamps.append(time.monotonic())

    await asyncio.gather(*(call() for _ in range(5)))
    stamps.sort()
    for index in range(2, len(stamps)):
        assert stamps[index] - stamps[index - 2] >= 0.35


async def test_zero_window_disables_the_limit() -> None:
    limiter = WindowRateLimiter(1, 0)
    started = time.monotonic()
    for _ in range(5):
        await limiter.wait()
    assert time.monotonic() - started < 0.1
