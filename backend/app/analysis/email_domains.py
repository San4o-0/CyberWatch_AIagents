from __future__ import annotations

from app.analysis.lookalike import edit_distance

DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "guerrillamail.net",
        "guerrillamailblock.com",
        "sharklasers.com",
        "grr.la",
        "10minutemail.com",
        "10minutemail.net",
        "temp-mail.org",
        "tempmail.com",
        "tempmail.dev",
        "tempmailo.com",
        "tempail.com",
        "yopmail.com",
        "yopmail.net",
        "trashmail.com",
        "trashmail.de",
        "getnada.com",
        "nada.email",
        "maildrop.cc",
        "dispostable.com",
        "throwawaymail.com",
        "emailondeck.com",
        "mohmal.com",
        "fakeinbox.com",
        "mintemail.com",
        "mailnesia.com",
        "spamgourmet.com",
        "burnermail.io",
        "moakt.com",
        "1secmail.com",
        "1secmail.org",
        "1secmail.net",
        "mail.tm",
        "mailpoof.com",
        "inboxkitten.com",
        "spam4.me",
        "mytemp.email",
        "tempr.email",
        "discard.email",
    }
)

MAIL_PROVIDERS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "ukr.net",
        "i.ua",
        "meta.ua",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "mail.com",
        "gmx.com",
        "gmx.net",
        "aol.com",
        "zoho.com",
    }
)


LOOKALIKE_TARGETS = (
    "gmail.com",
    "googlemail.com",
    "ukr.net",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "protonmail.com",
)


def is_disposable(domain: str) -> bool:
    return domain.lower() in DISPOSABLE_DOMAINS


def is_mail_provider(domain: str) -> bool:
    """A well-known mail provider's own domain: never an imitation of anything."""
    return domain.lower() in MAIL_PROVIDERS


def provider_lookalike(domain: str) -> str | None:
    candidate = domain.lower()
    if candidate in MAIL_PROVIDERS or len(candidate) < 7:
        return None
    for provider in LOOKALIKE_TARGETS:
        if edit_distance(candidate, provider, 1) <= 1:
            return provider
    return None
