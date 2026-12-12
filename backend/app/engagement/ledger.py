from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class LedgerError(Exception):
    """The audit ledger is corrupted, edited or truncated."""


class BudgetExceeded(Exception):
    """The RoE request budget is exhausted."""


class RequestBudget:
    def __init__(
        self,
        max_requests: int,
        requests_per_second: float = 1.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        self.max_requests = max_requests
        self.requests_per_second = requests_per_second
        self.used = 0
        self._clock = clock
        self._sleep = sleep
        self._last_started: float | None = None

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)

    async def acquire(self) -> None:
        if self.used >= self.max_requests:
            raise BudgetExceeded("request budget exhausted")
        if self._last_started is not None:
            interval = 1.0 / self.requests_per_second
            wait = self._last_started + interval - self._clock()
            if wait > 0:
                await self._sleep(wait)
        self._last_started = self._clock()
        self.used += 1


def _digest(record: dict[str, Any]) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only, hash-chained JSONL ledger of every scoped action."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        result: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LedgerError("ledger contains invalid JSON") from exc
            if not isinstance(record, dict):
                raise LedgerError("ledger record is not an object")
            result.append(record)
        return result

    def head(self) -> str:
        records = self.entries()
        if not records:
            return GENESIS
        value = records[-1].get("hash")
        if not isinstance(value, str):
            raise LedgerError("ledger record has no hash")
        return value

    def append(self, event: str, **data: Any) -> str:
        with self._lock:
            records = self.entries()
            prev = GENESIS if not records else str(records[-1].get("hash") or "")
            if not prev:
                raise LedgerError("ledger record has no hash")
            record: dict[str, Any] = {
                "index": len(records),
                "prev": prev,
                "event": event,
                "data": data,
                "ts": datetime.now(UTC).isoformat(),
            }
            digest = _digest(record)
            stored = {**record, "hash": digest}
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(stored, ensure_ascii=False, sort_keys=True) + "\n")
            return digest

    def verify(self) -> int:
        records = self.entries()
        previous = GENESIS
        for index, record in enumerate(records):
            if record.get("index") != index:
                raise LedgerError(f"ledger index mismatch at record {index}")
            if record.get("prev") != previous:
                raise LedgerError(f"ledger chain is broken at record {index}")
            digest = record.get("hash")
            body = {key: value for key, value in record.items() if key != "hash"}
            if digest != _digest(body):
                raise LedgerError(f"hash mismatch at record {index}")
            previous = str(digest)
        return len(records)
