from __future__ import annotations

import math
import threading
from collections import Counter, deque
from typing import Any

_lock = threading.Lock()
_requests_total = 0
_status_counts: Counter[str] = Counter()
_tool_calls_total = 0
_tool_errors: Counter[str] = Counter()
_service_429_total = 0
_partial_total = 0
_failed_total = 0
_cost_total = 0.0
_cost_samples: deque[float] = deque(maxlen=1000)
_latency_samples: deque[float] = deque(maxlen=1000)


def record_request(status_code: int, latency_ms: float) -> None:
    global _requests_total
    with _lock:
        _requests_total += 1
        _status_counts[str(status_code)] += 1
        _latency_samples.append(max(0.0, latency_ms))


def record_tool_call(tool: str, ok: bool, error_code: str | None = None) -> None:
    global _tool_calls_total, _service_429_total
    with _lock:
        _tool_calls_total += 1
        if not ok:
            _tool_errors[f"{tool}:{error_code or 'unknown'}"] += 1
        if error_code == "rate_limited":
            _service_429_total += 1


def record_run_status(status: str) -> None:
    global _partial_total, _failed_total
    with _lock:
        if status == "partial":
            _partial_total += 1
        elif status == "failed":
            _failed_total += 1


def record_cost(cost_usd: float) -> None:
    global _cost_total
    with _lock:
        _cost_total += max(0.0, cost_usd)
        _cost_samples.append(max(0.0, cost_usd))


def _average(values: deque[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _p95(values: deque[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(len(ordered) * 0.95) - 1)
    return ordered[index]


def snapshot() -> dict[str, Any]:
    with _lock:
        total = _requests_total
        partial_share = _partial_total / total if total else 0.0
        failed_share = _failed_total / total if total else 0.0
        return {
            "requests_total": total,
            "status_counts": dict(_status_counts),
            "tool_calls_total": _tool_calls_total,
            "tool_errors": dict(_tool_errors),
            "service_429_total": _service_429_total,
            "runs_partial_total": _partial_total,
            "runs_failed_total": _failed_total,
            "partial_share": round(partial_share, 4),
            "failed_share": round(failed_share, 4),
            "average_cost_usd": round(_average(_cost_samples), 6),
            "cost_total_usd": round(_cost_total, 6),
            "latency_avg_ms": round(_average(_latency_samples), 2),
            "latency_p95_ms": round(_p95(_latency_samples), 2),
        }


def reset() -> None:
    global _requests_total, _tool_calls_total, _service_429_total
    global _partial_total, _failed_total, _cost_total
    with _lock:
        _requests_total = 0
        _status_counts.clear()
        _tool_calls_total = 0
        _tool_errors.clear()
        _service_429_total = 0
        _partial_total = 0
        _failed_total = 0
        _cost_total = 0.0
        _cost_samples.clear()
        _latency_samples.clear()
