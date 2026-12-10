from __future__ import annotations

import os
import re
from pathlib import Path

from mcp_servers.common.errors import ToolError, ToolErrorCode

MAX_UPLOAD_BYTES = 150 * 1024 * 1024
_SAFE_EXTENSION = re.compile(r"^[a-z0-9]{1,8}$")


def quarantine_dir() -> Path:
    return Path(os.environ.get("QUARANTINE_DIR", "/quarantine")).resolve()


def read_quarantined(path: str) -> bytes:
    candidate = Path(path).resolve()
    if candidate.parent != quarantine_dir() or not candidate.is_file():
        raise ToolError(ToolErrorCode.INVALID_INPUT, "Файл не з карантину CyberWatch")
    if candidate.stat().st_size > MAX_UPLOAD_BYTES:
        raise ToolError(ToolErrorCode.INVALID_INPUT, "Файл більший за 150 МБ")
    return candidate.read_bytes()


def neutral_name(file_name: str) -> str:
    extension = file_name.rsplit(".", 1)[-1].lower() if "." in file_name else ""
    return f"sample.{extension}" if _SAFE_EXTENSION.match(extension) else "sample.bin"
