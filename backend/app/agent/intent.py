from __future__ import annotations

import re

from app.analysis.extract_links import extract_links
from app.analysis.message_cues import detect_cues
from app.enums import Intent

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_HISTORY_RE = re.compile(
    r"(історі\w*|попередн\w*|мої\s+перевірк\w*|покажи\s+перевірк\w*|що\s+я\s+перевіряв)",
    re.IGNORECASE,
)
_ADVICE_RE = re.compile(
    r"(що\s+робити|порад\w*|ввів\s+пароль|ввела\s+пароль|ввів\s+дані|зламал\w*|"
    r"вкрал\w*|втратив\s+доступ|втратила\s+доступ|двофактор\w*|2fa|зловмисник\w*)",
    re.IGNORECASE,
)
_EMAIL_INTENT_RE = re.compile(r"(пошт\w*|витік\w*|pwned|have\s+i\s+been)", re.IGNORECASE)
_MESSAGE_RE = re.compile(
    r"(sms|смс|повідомлен\w*|лист|текст|вставив\w*|надіслав\w*|отримав\w*|"
    r"написав\w*|телеграм\w*|viber|whatsapp)",
    re.IGNORECASE,
)
_DOMAIN_HINT_RE = re.compile(r"(домен\w*|сайт\w*|довіряти|перевір\w*\s+сайт)", re.IGNORECASE)
_CYBER_RE = re.compile(
    r"(безпе\w*|посилан\w*|сайт\w*|домен\w*|пошт\w*|витік\w*|парол\w*|шахра\w*|"
    r"фішинг\w*|вірус\w*|злам\w*|акаунт\w*|банк\w*|картк\w*|грош\w*|переказ\w*|"
    r"двофактор\w*|https?|url|кібер\w*|cyber\w*|smishing|phishing)",
    re.IGNORECASE,
)


def extract_email(message: str) -> str | None:
    match = _EMAIL_RE.search(message)
    return match.group(0) if match else None


def extract_first_link(message: str) -> str | None:
    links = extract_links(message)
    return links[0] if links else None


def detect_intent(message: str) -> Intent | None:
    text = message.strip()
    if not text:
        return None
    if _HISTORY_RE.search(text):
        return Intent.HISTORY

    email = extract_email(text)
    if email and _EMAIL_INTENT_RE.search(text):
        return Intent.EMAIL

    if _ADVICE_RE.search(text) and not re.search(
        r"(перевір\w*\s+(посилання|url|сайт)|чи\s+безпечн\w*)", text, re.IGNORECASE
    ):
        return Intent.ADVICE

    links = extract_links(text)
    cues = detect_cues(text)
    if links:
        if len(links) >= 2 or len(text) > 160 or _MESSAGE_RE.search(text) or len(cues) >= 2:
            return Intent.MESSAGE
        first = links[0]
        if (
            "://" not in first
            and not first.lower().startswith("www.")
            and _DOMAIN_HINT_RE.search(text)
        ):
            return Intent.DOMAIN
        return Intent.URL

    if email:
        return Intent.EMAIL

    if _EMAIL_INTENT_RE.search(text):
        return Intent.EMAIL

    if len(cues) >= 2 and len(text) > 40:
        return Intent.MESSAGE

    if _DOMAIN_HINT_RE.search(text) and _CYBER_RE.search(text):
        return Intent.DOMAIN

    if _ADVICE_RE.search(text) or _CYBER_RE.search(text):
        return Intent.ADVICE
    return None


def is_cyber_topic(message: str) -> bool:
    return bool(_CYBER_RE.search(message) or extract_links(message) or extract_email(message))
