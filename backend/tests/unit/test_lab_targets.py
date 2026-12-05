from __future__ import annotations

import pytest

from app.config import settings
from app.lab.targets import LabDisabledError, LabTargetError, allowed_targets, validate_target


def test_allowed_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_targets", "http://juice-shop:3000,http://localhost:3000")
    assert allowed_targets() == ["http://juice-shop:3000", "http://localhost:3000"]
    assert validate_target("http://juice-shop:3000") == "http://juice-shop:3000/"
    assert validate_target("http://juice-shop:3000/login?x=1") == (
        "http://juice-shop:3000/login?x=1"
    )


def test_public_target_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_targets", "http://juice-shop:3000")
    with pytest.raises(LabTargetError):
        validate_target("https://example.com")
    with pytest.raises(LabTargetError):
        validate_target("http://juice-shop:4000")


def test_lab_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", False)
    with pytest.raises(LabDisabledError):
        validate_target("http://juice-shop:3000")


def test_only_http_and_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_targets", "http://juice-shop:3000")
    with pytest.raises(LabTargetError):
        validate_target("ftp://juice-shop:3000")
