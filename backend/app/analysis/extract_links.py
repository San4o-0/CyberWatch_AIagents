from __future__ import annotations

import re

MAX_LINKS_PER_MESSAGE = 5

_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TLD = r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})"
_DOMAIN = rf"(?:{_LABEL}{_DOT})+{_TLD}"
_SCHEME = r"(?:https?|hxxps?)"
# A bare domain must not be the local part of an e-mail address («ivan.petrenko@…»): the
# look-ahead rejects anything that continues into «@», whatever the regex backtracks to.
_NOT_EMAIL_LOCAL = r"(?![\w.-]*@)"
_URL_RE = re.compile(
    rf"(?<![\w@._-])(?:{_SCHEME}://|www\.){_DOMAIN}(?::\d{{1,5}})?(?:[/?#][^\s<>\"']*)?"
    rf"|(?<![\w@._-]){_DOMAIN}{_NOT_EMAIL_LOCAL}(?::\d{{1,5}})?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_IP_URL_RE = re.compile(
    rf"(?i)(?<![\w@._-])(?:{_SCHEME}://)(?:"
    rf"(?:\d{{1,3}}\.){{3}}\d{{1,3}}|\[[0-9a-f:]+\])"
    rf"(?::\d{{1,5}})?(?:[/?#][^\s<>\"']*)?"
)
_SCHEME_URL_RE = re.compile(rf"(?i)(?<![\w@._-])(?:{_SCHEME}://)[^\s<>\"']+")
_TRAILING_PUNCTUATION = ".,;:!?»”\"'"
_FILE_EXTENSIONS = frozenset(
    {
        "txt",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "webp",
        "svg",
        "zip",
        "rar",
        "7z",
        "exe",
        "msi",
        "apk",
        "js",
        "css",
        "html",
        "htm",
        "json",
        "xml",
        "csv",
        "md",
        "log",
        "iso",
        "mp3",
        "mp4",
        "avi",
        "mov",
    }
)


def _trim(value: str) -> str:
    result = value.strip()
    while result and result[-1] in _TRAILING_PUNCTUATION:
        result = result[:-1]
    while result.endswith(")") and result.count("(") < result.count(")"):
        result = result[:-1]
    while result.endswith("]") and result.count("[") < result.count("]"):
        result = result[:-1]
    return result


def _looks_like_file(value: str) -> bool:
    lowered = value.lower()
    if "://" in lowered or lowered.startswith("www.") or "/" in lowered:
        return False
    without_query = lowered.split("?", 1)[0].split("#", 1)[0]
    if "." not in without_query:
        return False
    return without_query.rsplit(".", 1)[-1] in _FILE_EXTENSIONS


def extract_links(text: str) -> list[str]:
    if not text:
        return []

    matches = sorted(
        [
            *_URL_RE.finditer(text),
            *_IP_URL_RE.finditer(text),
            *_SCHEME_URL_RE.finditer(text),
        ],
        key=lambda match: match.start(),
    )
    links: list[str] = []
    seen: set[str] = set()
    for match in matches:
        candidate = _trim(match.group(0))
        if not candidate or _looks_like_file(candidate):
            continue
        key = candidate.casefold().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        links.append(candidate)
        if len(links) >= MAX_LINKS_PER_MESSAGE:
            break
    return links
