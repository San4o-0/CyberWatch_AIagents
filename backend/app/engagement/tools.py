from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.engagement.ledger import AuditLedger, BudgetExceeded, RequestBudget
from app.engagement.scope import Scope, ScopeError

__all__ = ["BudgetExceeded", "GuardedHttp", "GuardedResult", "HttpError", "RequestBudget"]

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
DEFAULT_MAX_BODY_BYTES = 64_000
DEFAULT_MAX_REDIRECTS = 5


class HttpError(Exception):
    """A guarded HTTP request failed or exceeded redirect limits."""


@dataclass
class GuardedResult:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    set_cookies: list[str] = field(default_factory=list)
    truncated: bool = False
    hops: list[str] = field(default_factory=list)


class GuardedHttp:
    """Every request is scope-checked, budgeted and written to the ledger."""

    def __init__(
        self,
        scope: Scope,
        budget: RequestBudget,
        ledger: AuditLedger,
        *,
        client: httpx.AsyncClient | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
    ) -> None:
        self.scope = scope
        self.budget = budget
        self.ledger = ledger
        self.max_body_bytes = max_body_bytes
        self.max_redirects = max_redirects
        self._client = client
        self._owns_client = client is None

    async def __aenter__(self) -> GuardedHttp:
        self._ensure_client()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(15.0),
                headers={"User-Agent": "CyberWatch-Engagement/1.0 (+read-only)"},
            )
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get(self, url: str) -> GuardedResult:
        current = url
        hops: list[str] = []
        redirects = 0
        while True:
            try:
                self.scope.check(current)
            except ScopeError as exc:
                self.ledger.append("scope.denied", url=current, reason=str(exc))
                raise

            try:
                await self.budget.acquire()
            except BudgetExceeded as exc:
                self.ledger.append("budget.exhausted", url=current, reason=str(exc))
                raise
            try:
                response = await self._ensure_client().get(current, follow_redirects=False)
            except httpx.HTTPError as exc:
                self.ledger.append("http.error", url=current, error=type(exc).__name__)
                raise HttpError(f"request failed: {exc}") from exc

            hops.append(current)
            content = response.content or b""
            truncated = len(content) > self.max_body_bytes
            body = content[: self.max_body_bytes]
            self.ledger.append(
                "http.request",
                method="GET",
                url=current,
                status=response.status_code,
                bytes=len(body),
                truncated=truncated,
            )

            location = response.headers.get("location")
            if response.status_code in REDIRECT_STATUSES and location:
                target = urljoin(current, location)
                try:
                    self.scope.check(target)
                except ScopeError as exc:
                    self.ledger.append("redirect.blocked", url=current, to=target, reason=str(exc))
                    raise
                if redirects >= self.max_redirects:
                    self.ledger.append(
                        "redirect.blocked",
                        url=current,
                        to=target,
                        reason="too many redirects",
                    )
                    raise HttpError("too many redirects")
                redirects += 1
                current = target
                continue

            return GuardedResult(
                url=current,
                status=response.status_code,
                headers={
                    key.lower(): ", ".join(response.headers.get_list(key))
                    for key in response.headers
                },
                body=body,
                set_cookies=list(response.headers.get_list("set-cookie")),
                truncated=truncated,
                hops=hops,
            )
