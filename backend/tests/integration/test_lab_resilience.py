"""A live ZAP under load: the scan keeps going while its API misses a request, and every
scan starts from a clean session so earlier scans of the same address are not reported."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.enums import RunStatus
from app.lab.runner import LabRunner
from app.lab.zap import ZapError
from tests.integration.test_lab import FakeZap, _lab_settings, make_user  # noqa: F401


class BusyZap(FakeZap):
    """Misses the first two active-scan status requests, as ZAP does during a GC pause."""

    def __init__(self) -> None:
        super().__init__()
        self.status_calls = 0

    async def active_status(self, scan_id: str) -> int:
        self.status_calls += 1
        if self.status_calls <= 2:
            raise ZapError("ZAP недоступний")
        return 100


class DownZap(FakeZap):
    async def active_status(self, scan_id: str) -> int:
        raise ZapError("ZAP недоступний")


async def test_scan_survives_missed_status_requests(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.lab.runner.POLL_RETRY_S", 0)
    user = await make_user(db_session)
    zap = BusyZap()

    response = await LabRunner(zap_factory=lambda: zap).run(
        db_session, user.id, "http://juice-shop:3000"
    )

    assert response.status is RunStatus.COMPLETED
    assert zap.status_calls == 3
    assert response.report is not None
    assert [alert.name for alert in response.report.alerts][0] == "SQL Injection"


async def test_scan_gives_up_when_zap_stays_down(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.lab.runner.POLL_RETRY_S", 0)
    monkeypatch.setattr("app.lab.runner.POLL_MAX_FAILURES", 3)
    user = await make_user(db_session)

    with pytest.raises(Exception, match="ZAP помилка"):
        await LabRunner(zap_factory=lambda: DownZap()).run(
            db_session, user.id, "http://juice-shop:3000"
        )


async def test_scan_starts_from_a_clean_zap_session(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    zap = FakeZap()

    response = await LabRunner(zap_factory=lambda: zap).run(
        db_session, user.id, "http://juice-shop:3000"
    )

    assert response.status is RunStatus.COMPLETED
    assert zap.calls[0] == ("new_session", None)
    assert zap.calls.index(("new_session", None)) < zap.calls.index(("exclude", _static()))


def _static() -> str:
    from app.lab.runner import STATIC_FILES

    return STATIC_FILES
