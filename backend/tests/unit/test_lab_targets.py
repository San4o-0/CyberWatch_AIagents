from __future__ import annotations

import pytest

from app.config import settings
from app.lab.targets import LabDisabledError, LabTargetError, default_targets, validate_target


def test_any_http_target_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    assert validate_target("http://juice-shop:3000") == "http://juice-shop:3000/"
    assert validate_target("http://juice-shop:3000/login?x=1") == (
        "http://juice-shop:3000/login?x=1"
    )
    assert validate_target("https://example.com/path") == "https://example.com/path"
    assert validate_target("http://192.168.1.10:8080/admin") == ("http://192.168.1.10:8080/admin")


def test_bare_external_domain_gets_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    assert validate_target("example.com") == "https://example.com/"
    assert validate_target("www.example.com/login?x=1") == "https://www.example.com/login?x=1"
    assert validate_target("//example.org") == "https://example.org/"


def test_default_targets_are_only_suggestions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_targets", "http://juice-shop:3000,http://localhost:3000")
    assert default_targets() == ["http://juice-shop:3000", "http://localhost:3000"]
    assert validate_target("https://example.org") == "https://example.org/"


def test_lab_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", False)
    with pytest.raises(LabDisabledError):
        validate_target("http://juice-shop:3000")


def test_only_http_and_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    with pytest.raises(LabTargetError):
        validate_target("ftp://juice-shop:3000")
    with pytest.raises(LabTargetError):
        validate_target("http://")
    with pytest.raises(LabTargetError):
        validate_target("")
