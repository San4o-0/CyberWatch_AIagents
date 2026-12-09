from __future__ import annotations

import unicodedata
from typing import Any

from app.analysis.risk_score import Impact, RiskSignal

EXECUTABLE_EXTENSIONS = frozenset(
    {"exe", "msi", "msix", "appx", "dll", "cpl", "msc", "apk", "jar", "run", "bin", "elf"}
)
RARE_EXECUTABLE_EXTENSIONS = frozenset({"scr", "com", "pif", "cpl"})
SCRIPT_EXTENSIONS = frozenset(
    {
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "lnk",
        "reg",
        "sh",
    }
)
MACRO_EXTENSIONS = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam"})
DISK_IMAGE_EXTENSIONS = frozenset({"iso", "img", "vhd", "vhdx"})
DECOY_EXTENSIONS = frozenset(
    {
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "rtf",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "mp3",
        "mp4",
        "avi",
        "zip",
        "rar",
        "csv",
    }
)
_BIDI_CONTROLS = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏")

_MAGIC = (
    ("4d5a", "pe"),
    ("7f454c46", "elf"),
    ("cafebabe", "macho"),
    ("cffaedfe", "macho"),
    ("feedface", "macho"),
    ("feedfacf", "macho"),
    ("504b0304", "zip"),
    ("25504446", "pdf"),
    ("d0cf11e0a1b11ae1", "ole"),
    ("526172211a07", "rar"),
    ("377abcaf271c", "7z"),
    ("2321", "script"),
    ("ffd8ff", "jpeg"),
    ("89504e47", "png"),
    ("47494638", "gif"),
)
_NATIVE_EXTENSIONS = {
    "pe": EXECUTABLE_EXTENSIONS | RARE_EXECUTABLE_EXTENSIONS | {"sys", "ocx", "efi"},
    "elf": {"elf", "bin", "run", "so", "out"},
    "macho": {"app", "dylib", "bin"},
}


def detect_type(magic_hex: str) -> str | None:
    prefix = magic_hex.strip().lower()
    for signature, kind in _MAGIC:
        if prefix.startswith(signature):
            return kind
    return None


def _extensions(file_name: str) -> list[str]:
    cleaned = "".join(char for char in file_name if char not in _BIDI_CONTROLS).strip()
    parts = [part.strip().lower() for part in cleaned.split(".")]
    return [part for part in parts[1:] if part]


def _signal(signal_id: str, impact: Impact, value: dict[str, Any]) -> RiskSignal:
    return RiskSignal(signal_id=signal_id, source="file_analysis", impact=impact, value=value)


def file_name_signals(file_name: str, magic_hex: str) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    name = unicodedata.normalize("NFC", file_name)
    extensions = _extensions(name)
    last = extensions[-1] if extensions else ""
    real_type = detect_type(magic_hex)

    if any(char in _BIDI_CONTROLS for char in name):
        signals.append(_signal("file_bidi_trick", Impact.HIGH, {"extension": last}))

    if (
        len(extensions) >= 2
        and extensions[-2] in DECOY_EXTENSIONS
        and (
            last in EXECUTABLE_EXTENSIONS
            or last in SCRIPT_EXTENSIONS
            or last in RARE_EXECUTABLE_EXTENSIONS
        )
    ):
        signals.append(
            _signal(
                "file_double_extension",
                Impact.HIGH,
                {"shown_as": extensions[-2], "real_extension": last},
            )
        )

    if real_type in _NATIVE_EXTENSIONS and last not in _NATIVE_EXTENSIONS[real_type]:
        signals.append(
            _signal(
                "file_disguised_executable",
                Impact.HIGH,
                {"extension": last or "без розширення", "real_type": real_type},
            )
        )

    if last in RARE_EXECUTABLE_EXTENSIONS:
        signals.append(_signal("file_rare_executable", Impact.MEDIUM, {"extension": last}))
    elif last in SCRIPT_EXTENSIONS:
        signals.append(_signal("file_script", Impact.MEDIUM, {"extension": last}))
    elif last in EXECUTABLE_EXTENSIONS or real_type in _NATIVE_EXTENSIONS:
        signals.append(_signal("file_executable", Impact.LOW, {"extension": last or real_type}))
    elif last in MACRO_EXTENSIONS:
        signals.append(_signal("file_macro", Impact.MEDIUM, {"extension": last}))
    elif last in DISK_IMAGE_EXTENSIONS:
        signals.append(_signal("file_disk_image", Impact.LOW, {"extension": last}))
    return signals


def vt_file_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("found"):
        return []
    malicious = int(data.get("malicious") or 0)
    suspicious = int(data.get("suspicious") or 0)
    if malicious >= 3:
        impact = Impact.HIGH
    elif malicious >= 1 or suspicious >= 2:
        impact = Impact.MEDIUM
    else:
        return []
    return [
        RiskSignal(
            signal_id="vt_file_reputation",
            source="VirusTotal",
            impact=impact,
            value={
                "malicious": malicious,
                "suspicious": suspicious,
                "threat_label": data.get("threat_label"),
            },
        )
    ]
