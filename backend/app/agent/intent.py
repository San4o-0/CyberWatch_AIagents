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
    r"(безпе\w*|посилан\w*|файл\w*|сайт\w*|домен\w*|пошт\w*|витік\w*|парол\w*|шахра\w*|"
    r"фішинг\w*|вірус\w*|злам\w*|акаунт\w*|банк\w*|картк\w*|грош\w*|переказ\w*|"
    r"двофактор\w*|https?|url|нікнейм\w*|username|юзернейм\w*|логін\w*|"
    r"смс|sms|повідомлен\w*|лист\w*|дзвін\w*|телефон\w*|"
    r"кібер\w*|cyber\w*|smishing|phishing|"
    r"вразлив\w*|ін'?єкц\w*|injection|\bsql\w*|\bxss\b|csrf|ddos|malware|"
    r"шкідлив\w*|ransomware|вимагач\w*|троян\w*|шифрувальник\w*|антивірус\w*|\bvpn\b|"
    r"firewall|брандмауер\w*|файрвол\w*|шифрув\w*|сертифікат\w*|\bssl\b|\btls\b|"
    r"cookie\w*|\bкуки\b|хакер\w*|кібератак\w*|exploit\w*|експлойт\w*|owasp|сканер\w*|"
    r"passkey|deepfake|діпфейк\w*|wi-?fi|вайфай\w*|роутер\w*|бекап\w*|\bzap\b|"
    r"пентест\w*|pentest)",
    re.IGNORECASE,
)


# Questions about an earlier result in the same chat. Anchored at the start so that a new
# request that merely contains «чому» is not mistaken for a follow-up.
_FOLLOW_UP_RE = re.compile(
    r"^\s*(а\s+|і\s+|то\s+|ну\s+)?("
    r"чому|навіщо|поясни\w*|простіше|детальніше|докладніше|тобто|"
    r"що\s+це\s+(все\s+)?(означає|значить)|"
    r"що\s+це\s+за\s+(файл|посилання|сайт|лист|повідомлення|загроза)\w*|"
    r"що\s+(?:з\s+|із\s+)?(?:цим|цією|цими|ним|нею)\b|"
    r"що\s+не\s+так\s+(?:з|із|у|в)\b|"
    r"що\s+(мені\s+)?(тепер\s+|далі\s+)?(робити|тепер|далі)\s*\??\s*$|"
    r"розкажи\s+(більше|детальніше|докладніше)|розкажи\s+(?:про\s+)?(?:цей\s+|це\s+)?"
    r"(?:файл|посилання|сайт|результат|звіт)\w*|"
    r"не\s+зрозумі\w*|а\s+якщо|"
    r"(?:чи\s+)?(?:безпечн\w*|небезпечн\w*|шкідлив\w*|підозріл\w*)\s+"
    r"(?:цей|ця|це|такий|така)\s+(?:файл|сайт|лист|посилання|документ)\w*|"
    r"чи\s+(?:це\s+|він\s+|воно\s+)?(?:безпечн\w*|небезпечн\w*|шкідлив\w*)\b|"
    r"(це|він|вона|воно|сайт|лист|файл)\s+(небезпечн\w*|безпечн\w*|погано|добре|шкідлив\w*)|"
    r"можна\s+(відкривати|запускати|переходити|заходити|довіряти|вводити|натискати)|"
    r"чи\s+можна\s+(?:це\s+)?(?:відкривати|запускати|переходити|заходити)\b|"
    r"(звідки|як)\s+ти\s+(це\s+)?(знаєш|вирішив\w*|зрозумі\w*)"
    r")",
    re.IGNORECASE,
)
_GENERAL_QUESTION_RE = re.compile(r"(що\s+таке|як\s+працю\w*|що\s+означає\s+\w+)", re.IGNORECASE)
_LAB_SCAN_RE = re.compile(
    r"(скан\w*\s+(вразлив\w*|сайт\w*)|вразливост\w*|\bzap\b|lab-скан\w*|пентест\w*)",
    re.IGNORECASE,
)
_LAB_RESULT_RE = re.compile(
    r"(результат\w*|звіт\w*|останн\w*|\bмо(го|їх|ї|й)\b|що\s+(знайш\w*|показ\w*))",
    re.IGNORECASE,
)
# The owner's posture check («огляд сайту» on the site-owner page) is also «the latest
# site report» the chat can explain.
_SITE_REPORT_RE = re.compile(r"(огляд\w*|оцінк\w*\s+сайт\w*|posture)", re.IGNORECASE)
# A site owner asking for the passive audit of one address: headers, HTTPS, DNS, privacy.
_AUDIT_RE = re.compile(
    r"(аудит\w*|заголовк\w*|security\s+headers|posture|\bhsts\b|\bcsp\b|"
    r"сертифікат\w*|\bssl\b|\btls\b|налаштуван\w*\s+безпек\w*)",
    re.IGNORECASE,
)
# An active ZAP scan of one address. The chat only offers it: the scan starts after an
# explicit confirmation, through the same endpoint and checks as the «Оцінка сайту» page.
_ACTIVE_SCAN_RE = re.compile(
    r"(повн\w*\s+скан\w*|активн\w*\s+скан\w*|скан\w*\s+(на\s+)?вразлив\w*|"
    r"вразливост\w*|проскану\w*|\bzap\b|пентест\w*|pentest)",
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

    has_target = bool(extract_links(text) or extract_email(text))
    if (
        not has_target
        and (_LAB_SCAN_RE.search(text) or _SITE_REPORT_RE.search(text))
        and _LAB_RESULT_RE.search(text)
    ):
        return Intent.LAB_REPORT
    if not has_target and _FOLLOW_UP_RE.search(text) and not _GENERAL_QUESTION_RE.search(text):
        return Intent.FOLLOW_UP

    # One address and a short request: a scan or an audit of that site. A long text with
    # several manipulation cues is a forwarded message even if it mentions «вразливість».
    links = extract_links(text)
    if len(links) == 1 and len(text) <= 200 and len(detect_cues(text)) < 2:
        if _ACTIVE_SCAN_RE.search(text):
            return Intent.LAB_SCAN
        if _AUDIT_RE.search(text):
            return Intent.AUDIT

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
        # A forwarded letter that quotes an address («лист від support@…») is a message to
        # analyse, not a breach check of that address; a bare or short address is the check.
        if len(cues) >= 2 and len(text) > 40 and text.strip() != email:
            return Intent.MESSAGE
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
