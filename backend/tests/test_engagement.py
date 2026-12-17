from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.config import settings
from app.engagement.ledger import GENESIS, AuditLedger, BudgetExceeded, LedgerError, RequestBudget
from app.engagement.roe import (
    DEFAULT_SECRET_ENV,
    RoeError,
    load_roe,
    sign_roe,
)
from app.engagement.scope import Scope, ScopeError

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
SECRET = "test-secret-not-for-production"


def roe_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "engagement_id": "CW-TEST-001",
        "operator": "Tester <tester@example.com>",
        "authorized_by": "CTO, Example LLC",
        "issued_at": (NOW - timedelta(days=1)).isoformat(),
        "expires_at": (NOW + timedelta(days=1)).isoformat(),
        "mode": "lab",
        "targets": ["example.com", "*.example.org"],
        "exclude": ["payments.example.org"],
        "phases": ["recon", "posture"],
        "read_only": True,
        "limits": {"max_requests": 20, "requests_per_second": 2.0},
    }
    payload.update(overrides)
    return payload


def write_roe(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_lab_roe_loads_without_signature(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    write_roe(tmp_path / "roe.json", roe_payload())
    roe = load_roe(tmp_path / "roe.json", now=NOW)
    assert roe.engagement_id == "CW-TEST-001"
    assert roe.mode == "lab"
    assert roe.limits.max_requests == 20
    assert roe.allows_phase("recon")
    assert not roe.allows_phase("active")


def test_live_roe_requires_a_signing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    write_roe(tmp_path / "roe.json", roe_payload(mode="live"))
    with pytest.raises(RoeError, match="must be signed"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_signed_live_roe_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DEFAULT_SECRET_ENV, SECRET)
    signed = sign_roe(roe_payload(mode="live"), SECRET)
    write_roe(tmp_path / "roe.json", signed)
    loaded = load_roe(tmp_path / "roe.json", now=NOW)
    assert loaded.mode == "live"
    assert loaded.signature is not None


def test_tampered_roe_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DEFAULT_SECRET_ENV, SECRET)
    signed = sign_roe(roe_payload(mode="live"), SECRET)
    signed["targets"].append("attacker.example")
    write_roe(tmp_path / "roe.json", signed)
    with pytest.raises(RoeError, match="signature does not match"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_expired_roe_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    payload = roe_payload()
    payload["issued_at"] = (NOW - timedelta(days=5)).isoformat()
    payload["expires_at"] = (NOW - timedelta(minutes=1)).isoformat()
    write_roe(tmp_path / "roe.json", payload)
    with pytest.raises(RoeError, match="expired"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_future_roe_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    payload = roe_payload()
    payload["issued_at"] = (NOW + timedelta(days=1)).isoformat()
    payload["expires_at"] = (NOW + timedelta(days=2)).isoformat()
    write_roe(tmp_path / "roe.json", payload)
    with pytest.raises(RoeError, match="future"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_invalid_json_is_reported(tmp_path: Path) -> None:
    (tmp_path / "roe.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(RoeError, match="not valid JSON"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_blank_target_is_rejected(tmp_path: Path) -> None:
    write_roe(tmp_path / "roe.json", roe_payload(targets=["example.com", "  "]))
    with pytest.raises(RoeError, match="invalid rules of engagement"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_private_target_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    monkeypatch.setattr(settings, "allow_local_targets", False)
    write_roe(tmp_path / "roe.json", roe_payload(targets=["localhost"]))
    with pytest.raises(RoeError, match="non-public host"):
        load_roe(tmp_path / "roe.json", now=NOW)


def test_local_targets_are_allowed_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    monkeypatch.setattr(settings, "allow_local_targets", True)
    write_roe(tmp_path / "roe.json", roe_payload(targets=["localhost:5173"]))
    roe = load_roe(tmp_path / "roe.json", now=NOW)
    roe.scope().check("http://localhost:5173/")
    roe.scope().check("http://localhost:5173/api")


@pytest.mark.parametrize(
    "entry",
    ["169.254.169.254", "metadata.google.internal", "metadata.goog", "instance-data"],
)
def test_metadata_targets_stay_blocked_even_with_allow_local(entry: str) -> None:
    with pytest.raises(ScopeError, match="non-public host"):
        Scope([entry], allow_local=True)


@pytest.mark.parametrize(
    ("entry", "url"),
    [
        ("localhost:5173", "http://localhost:5173/"),
        ("127.0.0.1:8000", "http://127.0.0.1:8000/health"),
        ("192.168.1.20", "http://192.168.1.20/"),
        ("10.0.0.5", "http://10.0.0.5/"),
        ("dev.local:3000", "http://dev.local:3000/"),
        ("host.docker.internal:5173", "http://host.docker.internal:5173/"),
    ],
)
def test_scope_allows_local_when_enabled(entry: str, url: str) -> None:
    Scope([entry], allow_local=True).check(url)


def test_local_scope_still_enforces_allowlist() -> None:
    scope = Scope(["localhost:5173"], allow_local=True)
    with pytest.raises(ScopeError, match="outside the engagement scope"):
        scope.check("http://localhost:5174/")
    with pytest.raises(ScopeError, match="outside the engagement scope"):
        scope.check("http://192.168.1.20/")


def test_extra_keys_are_rejected(tmp_path: Path) -> None:
    payload = roe_payload()
    payload["unexpected"] = True
    write_roe(tmp_path / "roe.json", payload)
    with pytest.raises(RoeError, match="unexpected"):
        load_roe(tmp_path / "roe.json", now=NOW)


@pytest.mark.parametrize(
    "url",
    ["https://example.com/", "https://example.com/api/v1/users?page=2", "http://example.com/"],
)
def test_exact_host_matches_default_ports(url: str) -> None:
    Scope(["example.com"]).check(url)


def test_non_default_port_requires_explicit_entry() -> None:
    with pytest.raises(ScopeError, match="outside the engagement scope"):
        Scope(["example.com"]).check("https://example.com:8443/")
    scope = Scope(["https://example.com:8443"])
    scope.check("https://example.com:8443/")
    scope.check("https://example.com:8443/admin")


def test_scheme_is_restricted_when_listed() -> None:
    scope = Scope(["https://example.com"])
    scope.check("https://example.com/")
    with pytest.raises(ScopeError):
        scope.check("http://example.com/")


def test_wildcard_covers_subdomains_only() -> None:
    scope = Scope(["*.example.org"])
    scope.check("https://example.org/")
    scope.check("https://a.b.example.org/")
    with pytest.raises(ScopeError):
        scope.check("https://example.org.attacker.net/")
    with pytest.raises(ScopeError):
        scope.check("https://notexample.org/")


def test_sibling_host_is_out_of_scope() -> None:
    with pytest.raises(ScopeError):
        Scope(["example.com"]).check("https://www.example.com/")


def test_exclude_always_wins() -> None:
    scope = Scope(["example.com", "*.example.com"], ["payments.example.com"])
    with pytest.raises(ScopeError, match="excluded"):
        scope.check("https://payments.example.com/checkout")
    scope.check("https://shop.example.com/")


def test_path_prefix_is_enforced() -> None:
    scope = Scope(["https://example.com/api"])
    scope.check("https://example.com/api/users")
    with pytest.raises(ScopeError):
        scope.check("https://example.com/apix")
    with pytest.raises(ScopeError):
        scope.check("https://example.com/admin")


@pytest.mark.parametrize(
    "entry",
    [
        "localhost",
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "metadata.google.internal",
        "*.local",
    ],
)
def test_unsafe_entries_cannot_be_scoped(entry: str) -> None:
    with pytest.raises(ScopeError):
        Scope([entry])


def test_non_http_scheme_is_rejected() -> None:
    with pytest.raises(ScopeError, match="http and https"):
        Scope(["example.com"]).check("ftp://example.com/")


def test_allows_is_a_boolean_convenience() -> None:
    scope = Scope(["example.com"])
    assert scope.allows("https://example.com/") is True
    assert scope.allows("https://elsewhere.example/") is False
    assert scope.allows("file:///etc/passwd") is False


def test_ledger_chain_verifies(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append("scope.check", url="https://example.com/", allowed=True)
    ledger.append("http.request", method="GET", status=200)
    ledger.append("finding", id="F-001", severity="low")
    assert ledger.verify() == 3
    assert ledger.head() != GENESIS
    assert ledger.entries()[0]["event"] == "scope.check"


def test_ledger_detects_edited_record(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append("http.request", status=200)
    ledger.append("finding", id="F-001")
    path = tmp_path / "ledger.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    records[0]["data"]["id"] = "F-999"
    path.write_text(
        "\n".join(json.dumps(item, sort_keys=True) for item in records), encoding="utf-8"
    )
    with pytest.raises(LedgerError, match="hash mismatch"):
        ledger.verify()


def test_ledger_detects_removed_record(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    for index in range(3):
        ledger.append("step", index=index)
    path = tmp_path / "ledger.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[1:]), encoding="utf-8")
    with pytest.raises(LedgerError):
        ledger.verify()


def test_empty_ledger_verifies(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    assert ledger.verify() == 0
    assert ledger.head() == GENESIS


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


async def test_budget_stops_at_the_cap() -> None:
    clock = _Clock()

    async def sleep(delay: float) -> None:
        clock.now += delay

    budget = RequestBudget(3, 1000, clock=clock, sleep=sleep)
    for _ in range(3):
        await budget.acquire()
    assert budget.remaining == 0
    with pytest.raises(BudgetExceeded):
        await budget.acquire()


async def test_budget_paces_requests() -> None:
    clock = _Clock()

    async def sleep(delay: float) -> None:
        clock.now += delay

    budget = RequestBudget(10, 2, clock=clock, sleep=sleep)
    for _ in range(3):
        await budget.acquire()
    assert clock.now >= 1.0
    assert budget.used == 3
