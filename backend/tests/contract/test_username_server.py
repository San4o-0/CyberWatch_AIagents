from __future__ import annotations

from typing import Any

from mcp_servers.username.server import _summarize_results


class FakeStatus:
    def __init__(self, status: str, *, found: bool = False) -> None:
        self.status = status
        self._found = found

    def is_found(self) -> bool:
        return self._found


def result(
    status: FakeStatus,
    *,
    url: str | None = None,
    rank: int | None = None,
) -> dict[str, Any]:
    return {"status": status, "url_user": url, "rank": rank}


def test_summarize_found_accounts_sorted_by_rank() -> None:
    results = {
        "Slow": result(FakeStatus("Claimed", found=True), url="https://slow.example/u", rank=50),
        "Fast": result(FakeStatus("Claimed", found=True), url="https://fast.example/u", rank=1),
        "Missing": result(FakeStatus("Available")),
        "Blocked": result(FakeStatus("Unknown")),
    }
    meta = {
        "Slow": {"tags": ["social"], "rank": 50},
        "Fast": {"tags": ["coding"], "rank": 1},
        "Missing": {"tags": [], "rank": 2},
        "Blocked": {"tags": [], "rank": 3},
    }
    summary = _summarize_results(results, meta, username="u", limit=4, excluded_tags=["nsfw"])
    assert summary["found"] is True
    assert summary["count"] == 2
    assert summary["answered"] == 3
    assert summary["unknown"] == 1
    assert summary["inconclusive"] is False
    assert [item["site"] for item in summary["accounts"]] == ["Fast", "Slow"]
    assert summary["accounts"][0]["tags"] == ["coding"]


def test_summarize_inconclusive_when_nothing_answered() -> None:
    results = {
        "Blocked": result(FakeStatus("Unknown")),
        "AlsoBlocked": result(FakeStatus("Unknown")),
    }
    meta = {"Blocked": {"tags": [], "rank": 1}, "AlsoBlocked": {"tags": [], "rank": 2}}
    summary = _summarize_results(results, meta, username="u", limit=2, excluded_tags=[])
    assert summary["found"] is False
    assert summary["count"] == 0
    assert summary["inconclusive"] is True


def test_summarize_definitive_negative_is_not_inconclusive() -> None:
    results = {"Missing": result(FakeStatus("Available"))}
    meta = {"Missing": {"tags": [], "rank": 1}}
    summary = _summarize_results(results, meta, username="u", limit=1, excluded_tags=[])
    assert summary["found"] is False
    assert summary["inconclusive"] is False
    assert summary["answered"] == 1
