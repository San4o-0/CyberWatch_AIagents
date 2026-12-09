from __future__ import annotations

import re

from app.analysis.extract_links import extract_links
from app.analysis.message_cues import detect_cues
from app.enums import Intent

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_USERNAME_TOKEN = r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}"
_UA_NICK = r"нік(?:нейм\w*|ом|а|у)?\b"
_USERNAME_HINT_RE = re.compile(
    r"(" + _UA_NICK + r"|username|user\s*name|юзернейм\w*|логін\w*|login|handle|"
    r"акаунт\w*|профіл\w*)",
    re.IGNORECASE,
)
_USERNAME_PATTERNS = (
    re.compile(
        r"(?:" + _UA_NICK + r"|username|user\s*name|юзернейм\w*|логін\w*|login|handle)"
        r"\s*[:=]?\s*@?(" + _USERNAME_TOKEN + r")",
        re.IGNORECASE,
    ),
    re.compile(r"(?<![A-Za-z0-9._%+\-])@(" + _USERNAME_TOKEN + r")"),
)
_HISTORY_RE = re.compile(
    r"(історі\w*|попередн\w*|мої\s+перевірк\w*|покажи\s+перевірк\w*|що\s+я\s+перевіряв)",
    re.IGNORECASE,
)
_ADVICE_RE = re.compile(
    r"(що\s+робити|порад\w*|ввів\s+пароль|ввела\s+пароль|ввів\s+дані|зламал\w*|"
    r"вкрал\w*|втратив\s+доступ|втратила\s+доступ|двофактор\w*|2fa|зловмисник\w*)",
    re.IGNORECASE,
)
_ADVICE_QUESTION_RE = re.compile(
    r"(як\s+(мені\s+)?(оберегтися|захиститися|вберегтися|убезпечитися|"
    r"захистити|вберегти|убезпечити|уникнути|розпізнати)|"
    r"як\s+не\s+(потрапити|стати\s+жертвою)|"
    r"що\s+робити,?\s+щоб|"
    r"як\s+захистити\s+себе)",
    re.IGNORECASE,
)
_SMALL_TALK_RE = re.compile(
    r"(привіт|вітаю|добрий\s+(день|вечір)|доброго\s+дня|хай\b|"
    r"\bhello\b|\bhi\b|\bhey\b|"
    r"що\s+ти\s+(вмієш|можеш)|що\s+вмієш|твої\s+можливості|"
    r"хто\s+ти|як\s+ти\s+працюєш|допоможи|"
    r"дякую|спасибі|\bthanks\b|\bthank\s+you\b|"
    r"\bок\b|\bok\b|добре|зрозуміло|ага|ясно|\bтак\b|\bні\b|"
    r"до\s+побачення|бувай|\bbye\b)",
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
    r"двофактор\w*|https?|url|нікнейм\w*|username|юзернейм\w*|логін\w*|"
    r"смс|sms|повідомлен\w*|лист\w*|дзвін\w*|телефон\w*|"
    r"кібер\w*|cyber\w*|smishing|phishing)",
    re.IGNORECASE,
)


def extract_email(message: str) -> str | None:
    match = _EMAIL_RE.search(message)
    return match.group(0) if match else None


def extract_username(message: str) -> str | None:
    for pattern in _USERNAME_PATTERNS:
        match = pattern.search(message)
        if not match:
            continue
        value = match.group(1).strip().strip("._-")
        if 2 <= len(value) <= 64:
            return value
    return None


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

    username = extract_username(text)
    if username and _USERNAME_HINT_RE.search(text):
        return Intent.USERNAME

    if (
        _SMALL_TALK_RE.search(text)
        and not extract_links(text)
        and not email
        and not _CYBER_RE.search(text)
    ):
        return Intent.SMALL_TALK

    if _ADVICE_QUESTION_RE.search(text) and not extract_links(text) and not email:
        return Intent.ADVICE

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
