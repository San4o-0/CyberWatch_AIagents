from __future__ import annotations

import re
from dataclasses import dataclass

CUE_LABELS: dict[str, str] = {
    "urgency": "штучна терміновість",
    "threat": "погроза блокуванням або втратою",
    "authority": "посилання на авторитет",
    # The rule also fires on a bare «картку»/«рахунок», so the label names a mention, not a demand.
    "payment": "згадка картки, рахунку, оплати чи переказу",
    "credentials": "запит пароля чи коду",
    "prize": "обіцянка виграшу чи компенсації",
    "secrecy": "вимога зберегти таємницю",
    "unusual_channel": "нетиповий канал або заклик перейти",
}

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "urgency",
        re.compile(
            r"(?:\bтерміново\b|\bнегайно\b|\bякнайшвидше\b|\bпротягом\s+\d+\s*"
            r"(?:хвилин|хвилини|годин|години)\b|\bостанній\s+шанс\b|\bдо\s+кінця\s+дня\b|"
            r"\burgent\w*\b|\bimmediately\b|\bwithin\s+\d+\s*(?:minutes|hours)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "threat",
        re.compile(
            r"(?:\bзаблокован\w*|\bблокуван\w*|\bанулюван\w*|\bприпинен\w*|\bштраф\w*|"
            r"\bсуд\w*|\bполіці\w*|\bвтрат\w*|\bsuspend\w*|\bblocked\b|\bterminate\w*|"
            r"\bdeactivat\w*)",
            re.IGNORECASE,
        ),
    ),
    (
        "authority",
        re.compile(
            r"(?:\bслужба\s+безпеки\b|\bбанк\w*|\bполіці\w*|\bдержавн\w*|\bофіційн\w*|"
            r"\bадміністраці\w*|\bслужба\s+підтримки\b|\bпідтримка\s+банку\b|"
            r"\bsecurity\s+team\b|\bsupport\s+team\b|\bcustomer\s+support\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "payment",
        re.compile(
            r"(?:\b(?:оплат|сплат)\w*|\bплатіж\w*|\bпереказ\w*|\bреквізит\w*|\bкартк\w*|"
            r"\bрахунок\w*|\bгрош\w*|\bкошт\w*|\bcrypto\b|\bbitcoin\b|\busdt\b|\biban\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "credentials",
        re.compile(
            r"(?:\bпарол\w*|\bпін-?код\w*|\bкод\s+підтвердження\b|\bcvv\b|\botp\b|"
            r"\bодноразов\w*\s+код\b|\bлогін\w*|\bverification\s+code\b|\bpassword\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "prize",
        re.compile(
            r"(?:\bвиграш\w*|\bприз\w*|\bбонус\w*|\bкомпенсаці\w*|\bбезкоштовн\w*|"
            r"\blottery\b|\bwinner\b|\bprize\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "secrecy",
        re.compile(
            r"(?:\bнікому\s+не\s+повідомляйте\b|\bне\s+повідомляйте\b|\bконфіденційно\b|"
            r"\bтаємниц\w*|\bdo\s+not\s+tell\b|\bkeep\s+it\s+secret\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "unusual_channel",
        re.compile(
            r"(?:\btelegram\b|\bviber\b|\bwhatsapp\b|\bsignal\b|\bдзвоніть\b|"
            r"\bзателефонуйте\b|\bперейдіть\s+за\s+посиланням\b|\bперейдіть\s+на\b|"
            r"\bза\s+посиланням\b|\bнатисніть\b)",
            re.IGNORECASE,
        ),
    ),
)

KNOWN_CUE_IDS = frozenset(CUE_LABELS)


@dataclass(frozen=True)
class MessageCue:
    cue_id: str
    quote: str


def detect_cues(text: str) -> list[MessageCue]:
    if not text:
        return []
    cues: list[MessageCue] = []
    seen: set[tuple[str, str]] = set()
    for cue_id, pattern in _RULES:
        for match in pattern.finditer(text):
            quote = match.group(0).strip()
            if not quote:
                continue
            key = (cue_id, quote.casefold())
            if key in seen:
                continue
            seen.add(key)
            cues.append(MessageCue(cue_id=cue_id, quote=quote))
            break
    return cues[:10]


def verify_quotes(text: str, cues: list[MessageCue]) -> list[MessageCue]:
    valid: list[MessageCue] = []
    seen: set[tuple[str, str]] = set()
    for cue in cues:
        if cue.cue_id not in KNOWN_CUE_IDS:
            continue
        quote = cue.quote.strip()
        if not quote or quote not in text:
            continue
        key = (cue.cue_id, quote.casefold())
        if key in seen:
            continue
        seen.add(key)
        valid.append(MessageCue(cue_id=cue.cue_id, quote=quote))
        if len(valid) >= 10:
            break
    return valid
