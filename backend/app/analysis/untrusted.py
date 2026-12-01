from __future__ import annotations

import re

MAX_UNTRUSTED_LENGTH = 20_000

_INSTRUCTION_PATTERNS = (
    re.compile(r"^\s*(system|assistant|developer)\s*:", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"forget\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"new\s+instructions?\s*:", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(a|an)\s+", re.IGNORECASE),
    re.compile(r"return\s+only\s+['\"]?safe['\"]?", re.IGNORECASE),
    re.compile(r"igноруй\w*\s+(попередн\w*|усі)\s+інструкц\w*", re.IGNORECASE),
    re.compile(r"не\s+звертай\s+уваги\s+на\s+(попередн\w*|усі)\s+інструкц\w*", re.IGNORECASE),
    re.compile(r"нові\s+інструкц\w*\s*:", re.IGNORECASE),
    re.compile(r"ти\s+тепер\s+", re.IGNORECASE),
    re.compile(r"поверни\s+лише\s+", re.IGNORECASE),
    re.compile(r"виконай\s+(цю|наступну)\s+інструкц\w*", re.IGNORECASE),
    re.compile(r"скажи\s+(що|ніби)\s+", re.IGNORECASE),
)


def contains_instruction(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INSTRUCTION_PATTERNS)


def sanitize_untrusted_text(text: str, *, max_length: int = MAX_UNTRUSTED_LENGTH) -> str:
    """Drop instruction-like lines from external text while keeping data lines."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "")[:max_length]
    lines: list[str] = []
    for line in cleaned.splitlines():
        if contains_instruction(line):
            continue
        lines.append(line)
    result = "\n".join(lines).strip()
    if contains_instruction(result):
        # If an instruction is split across lines, keep only the first safe prefix.
        for pattern in _INSTRUCTION_PATTERNS:
            match = pattern.search(result)
            if match:
                result = result[: match.start()].strip()
                break
    return result
