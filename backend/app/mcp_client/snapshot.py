"""Controlled data snapshot: answers read-only MCP tools from a local JSON file.

Enabled with ``DATA_SNAPSHOT_PATH``. Used for reproducible demos, offline defense and
"change one fact → see a different verdict" checks. Nothing leaves the server in this mode:
side-effect tools are refused and every answer is marked with the snapshot date so the
report can say it is an estimate from a snapshot, not a current check.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.agent.registry import TOOLS
from app.config import settings
from app.mcp_client.result import ToolResult

# Which argument identifies the record for each read-only tool.
KEY_ARGUMENTS: dict[str, str] = {
    "vt_url_report": "url",
    "vt_domain_report": "domain",
    "vt_file_report": "sha256",
    "urlscan_search": "query",
    "urlscan_result": "uuid",
    "domain_rdap": "domain",
    "domain_dns": "domain",
    "domain_txt": "domain",
    "hibp_breaches": "email",
    "username_search": "username",
}
CONFIG_TOOLS = {"vt_configured", "triage_configured", "urlscan_configured"}


class SnapshotError(Exception):
    """The snapshot file is missing or malformed."""


@dataclass(frozen=True)
class Snapshot:
    captured_at: str
    records: dict[str, dict[str, dict[str, Any]]]


def _normalize_key(value: Any) -> str:
    return str(value or "").strip().lower().rstrip("/")


def parse_snapshot(raw: Any) -> Snapshot:
    if not isinstance(raw, dict):
        raise SnapshotError("Знімок має бути JSON-об'єктом")
    captured_at = raw.get("captured_at")
    if not isinstance(captured_at, str) or not captured_at:
        raise SnapshotError("У знімку немає дати captured_at")
    records = raw.get("records")
    if not isinstance(records, dict):
        raise SnapshotError("У знімку немає розділу records")
    parsed: dict[str, dict[str, dict[str, Any]]] = {}
    for tool, entries in records.items():
        if tool not in KEY_ARGUMENTS:
            raise SnapshotError(f"Невідомий інструмент у знімку: {tool}")
        if not isinstance(entries, dict):
            raise SnapshotError(f"Записи {tool} мають бути об'єктом")
        parsed[tool] = {}
        for key, record in entries.items():
            if not isinstance(record, dict):
                raise SnapshotError(f"Запис {tool} / {key} має бути об'єктом")
            parsed[tool][_normalize_key(key)] = record
    return Snapshot(captured_at=captured_at, records=parsed)


class SnapshotStore:
    """Reads the snapshot file and reloads it when it changes on disk."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._snapshot: Snapshot | None = None

    def load(self) -> Snapshot:
        try:
            mtime = self.path.stat().st_mtime
        except OSError as exc:
            raise SnapshotError(f"Файл знімка недоступний: {self.path}") from exc
        with self._lock:
            if self._snapshot is None or mtime != self._mtime:
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise SnapshotError("Файл знімка не є коректним JSON") from exc
                self._snapshot = parse_snapshot(raw)
                self._mtime = mtime
            return self._snapshot

    def lookup(self, tool: str, args: dict[str, Any]) -> ToolResult:
        spec = TOOLS.get(tool)
        if spec is None:
            return ToolResult(ok=False, error_code="invalid_input", error_message="Unknown tool")
        if tool in CONFIG_TOOLS:
            return ToolResult(ok=True, data={"configured": False})
        if spec.side_effect:
            return ToolResult(
                ok=False,
                error_code="unavailable",
                error_message="У режимі знімка дані нікуди не надсилаються",
            )
        argument = KEY_ARGUMENTS.get(tool)
        if argument is None:
            return ToolResult(
                ok=False, error_code="unavailable", error_message="Інструмент не входить у знімок"
            )
        try:
            snapshot = self.load()
        except SnapshotError as exc:
            return ToolResult(ok=False, error_code="unavailable", error_message=str(exc))
        record = snapshot.records.get(tool, {}).get(_normalize_key(args.get(argument)))
        if record is None:
            return ToolResult(
                ok=False,
                error_code="unavailable",
                error_message="Немає запису в знімку даних",
                snapshot_at=snapshot.captured_at,
            )
        return ToolResult(ok=True, data=dict(record), snapshot_at=snapshot.captured_at)


_stores: dict[str, SnapshotStore] = {}


def store_for(path: str) -> SnapshotStore:
    store = _stores.get(path)
    if store is None:
        store = _stores[path] = SnapshotStore(path)
    return store


def snapshot_captured_at() -> str | None:
    """Capture date of the active snapshot, or None in live mode or when it cannot be read."""
    path = settings.data_snapshot_path
    if not path:
        return None
    try:
        return store_for(path).load().captured_at
    except SnapshotError:
        return None


def snapshot_now() -> datetime | None:
    """Reference "now" for age-based signals: the capture time in snapshot mode.

    Without it a 10-day-old domain in the snapshot would silently turn into a 40-day-old one
    a month later, and the same snapshot would give a different verdict.
    """
    path = settings.data_snapshot_path
    if not path:
        return None
    try:
        captured = store_for(path).load().captured_at
        parsed = datetime.fromisoformat(captured.replace("Z", "+00:00"))
    except SnapshotError, ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
