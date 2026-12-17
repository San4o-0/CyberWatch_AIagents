from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.config import settings
from app.engagement.scope import Scope, ScopeError

DEFAULT_SECRET_ENV = "CYBERWATCH_ROE_SECRET"
_MAX_LIFETIME_DAYS = 90


class RoeError(Exception):
    """Rules of engagement are invalid, expired, unsigned or tampered with."""


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _default_phases() -> list[Literal["recon", "posture", "read_only"]]:
    return ["recon", "posture"]


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_requests: int = Field(default=20, ge=1, le=1000)
    requests_per_second: float = Field(default=1.0, gt=0)
    # Report hygiene: never more than three evidence rows per vector.
    evidence_rows: int = Field(default=3, ge=1, le=3)


class RulesOfEngagement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1, max_length=128)
    operator: str = Field(min_length=1, max_length=256)
    authorized_by: str = Field(min_length=1, max_length=256)
    issued_at: datetime
    expires_at: datetime
    mode: Literal["lab", "live"]
    targets: list[str] = Field(min_length=1, max_length=100)
    exclude: list[str] = Field(default_factory=list, max_length=100)
    phases: list[Literal["recon", "posture", "read_only"]] = Field(default_factory=_default_phases)
    read_only: bool = True
    limits: Limits = Field(default_factory=Limits)
    signature: str | None = None

    @field_validator("targets", "exclude")
    @classmethod
    def _clean_entries(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values]
        if any(not value for value in cleaned):
            raise ValueError("blank target in scope")
        return cleaned

    @model_validator(mode="after")
    def _validate_window_and_scope(self) -> RulesOfEngagement:
        if not self.read_only:
            raise ValueError("read_only must be true")
        issued = _as_utc(self.issued_at)
        expires = _as_utc(self.expires_at)
        if expires <= issued:
            raise ValueError("expires_at must be after issued_at")
        if (expires - issued).days > _MAX_LIFETIME_DAYS:
            raise ValueError(f"RoE lifetime cannot exceed {_MAX_LIFETIME_DAYS} days")
        try:
            Scope(self.targets, self.exclude, allow_local=settings.allow_local_targets)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        return self

    def check_window(self, now: datetime | None = None) -> None:
        current = _as_utc(now or datetime.now(UTC))
        issued = _as_utc(self.issued_at)
        expires = _as_utc(self.expires_at)
        if current < issued:
            raise RoeError("RoE window is in the future; it is not valid yet")
        if current > expires:
            raise RoeError("RoE has expired")

    def allows_phase(self, phase: str) -> bool:
        return self.read_only and phase in self.phases

    def scope(self) -> Scope:
        return Scope(self.targets, self.exclude, allow_local=settings.allow_local_targets)

    def _payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"signature"})

    def _signature_for(self, secret: str) -> str:
        canonical = json.dumps(
            self._payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return hmac.new(
            secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def sign(self, secret: str) -> None:
        if not secret:
            raise RoeError("signing secret is empty")
        self.signature = self._signature_for(secret)

    def verify(self, secret: str) -> None:
        if not secret:
            raise RoeError("signing secret is empty")
        if not self.signature:
            raise RoeError("signature is missing")
        expected = self._signature_for(secret)
        if not hmac.compare_digest(self.signature, expected):
            raise RoeError("signature does not match")


def _location(error: Mapping[str, Any]) -> str:
    loc = [str(part) for part in error.get("loc", ())]
    return ".".join(loc) or "<root>"


def _message(error: Mapping[str, Any]) -> str:
    if error.get("type") == "extra_forbidden":
        return "unexpected field"
    return str(error.get("msg") or "invalid value")


def load_roe(path: Path, now: datetime | None = None) -> RulesOfEngagement:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RoeError(f"RoE file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise RoeError("RoE is not valid JSON") from exc

    try:
        roe = RulesOfEngagement.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise RoeError(
            f"invalid rules of engagement at {_location(first)}: {_message(first)}"
        ) from exc

    roe.check_window(now)
    if roe.mode == "live":
        secret = os.environ.get(DEFAULT_SECRET_ENV)
        if not secret:
            raise RoeError(f"live RoE must be signed; set {DEFAULT_SECRET_ENV}")
        roe.verify(secret)
    return roe


def write_roe(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def sign_roe(payload: dict[str, Any], secret: str) -> dict[str, Any]:
    roe = RulesOfEngagement.model_validate(payload)
    roe.sign(secret)
    return roe.model_dump(mode="json")
