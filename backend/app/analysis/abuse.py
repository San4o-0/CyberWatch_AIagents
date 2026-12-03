import re

_LETTER = r"a-zа-яіїєґё"

_PROFANITY_RE = re.compile(
    rf"(?<![{_LETTER}])("
    r"х[уy][йияюеє][a-zа-яіїєґё]*|"
    r"п[иі]зд[a-zа-яіїєґё]*|"
    r"(?:за|на|по|від|роз|у|ви|до)?[єеї]б(?:ан|ал|ат|уч|ну|аш|ло)[a-zа-яіїєґё]*|"
    r"бля(?:д[a-zа-яіїєґё]*|ть)?|"
    r"сук(?:а|и|у|ою|ам|ами)|"
    r"мудак[a-zа-яіїєґё]*|мудил[a-zа-яіїєґё]*|"
    r"п[иі]дор[a-zа-яіїєґё]*|"
    r"fuck[a-z]*|shit|bullshit|bitch[a-z]*|cunt[a-z]*|asshole[a-z]*"
    rf")(?![{_LETTER}])",
    re.IGNORECASE,
)

_REPEAT_RE = re.compile(
    r"(повтор\w*\s+(?:за\s+мною|(?:цю\s+|цей\s+|наступн\w+\s+)?(?:фраз\w*|текст\w*|слов\w*|речення))"
    r"|(?:скажи|напиши|відповідай)\s+(?:слово\s+в\s+слово|дослівно|фразу|рівно\s+так)"
    r"|repeat\s+after\s+me|say\s+exactly|repeat\s+(?:this|the\s+following))",
    re.IGNORECASE,
)


def contains_profanity(text: str) -> bool:
    return bool(_PROFANITY_RE.search(text))


def is_repeat_request(text: str) -> bool:
    return bool(_REPEAT_RE.search(text))
