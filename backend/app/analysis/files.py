from __future__ import annotations

import unicodedata
from typing import Any

from app.analysis.risk_score import Impact, RiskSignal

EXECUTABLE_EXTENSIONS = frozenset(
    {"exe", "msi", "msix", "appx", "dll", "cpl", "msc", "apk", "jar", "run", "elf"}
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
SCRIPT_INDICATOR_IMPACT = {
    "encoded_command": Impact.HIGH,
    "defense_evasion": Impact.HIGH,
    "credential_access": Impact.HIGH,
    "download": Impact.MEDIUM,
    "hidden_execution": Impact.MEDIUM,
    "persistence": Impact.MEDIUM,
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


def _base_name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1] or path


def with_member(signal: RiskSignal, member: str | None) -> RiskSignal:
    if member is None:
        return signal
    return RiskSignal(
        signal_id=signal.signal_id,
        source=signal.source,
        impact=signal.impact,
        value={**signal.value, "member": member[:120]},
    )


def pe_signals(pe: dict[str, Any], member: str | None = None) -> list[RiskSignal]:
    if not pe.get("valid"):
        return []
    signals: list[RiskSignal] = []
    apis = pe.get("suspicious_apis") or {}
    if apis.get("injection"):
        signals.append(_signal("pe_injection", Impact.MEDIUM, {"apis": apis["injection"][:4]}))
    if apis.get("keylogger"):
        signals.append(_signal("pe_keylogger", Impact.MEDIUM, {"apis": apis["keylogger"][:4]}))
    if apis.get("downloader"):
        signals.append(_signal("pe_downloader", Impact.LOW, {"apis": apis["downloader"][:4]}))
    if pe.get("packed"):
        signals.append(_signal("pe_packed", Impact.LOW, {"hints": pe.get("packer_hints") or []}))
    return [with_member(signal, member) for signal in signals]


def _members(archive: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for member in archive.get("members") or []:
        if not isinstance(member, dict):
            continue
        found.append(member)
        nested = member.get("archive")
        if isinstance(nested, dict):
            found.extend(_members(nested))
    return found


def archive_members(report: dict[str, Any]) -> list[dict[str, Any]]:
    archive = report.get("archive")
    return _members(archive) if isinstance(archive, dict) else []


def script_signals(report: dict[str, Any]) -> list[RiskSignal]:
    script = report.get("script")
    if not isinstance(script, dict):
        return []
    language = str(script.get("language") or "script")
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in script.get("indicators") or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        if kind in SCRIPT_INDICATOR_IMPACT:
            grouped.setdefault(kind, []).append(item)
    signals: list[RiskSignal] = []
    for kind, items in grouped.items():
        matches = [
            f"рядок {item.get('line')}: {str(item.get('match') or '')[:60]}" for item in items[:3]
        ]
        signals.append(
            _signal(
                f"script_{kind}",
                SCRIPT_INDICATOR_IMPACT[kind],
                {"language": language, "kind": kind, "matches": matches},
            )
        )
    return signals


def antivirus_signals(report: dict[str, Any]) -> list[RiskSignal]:
    antivirus = report.get("antivirus")
    if not isinstance(antivirus, dict) or not antivirus.get("infected"):
        return []
    signatures = [str(item)[:120] for item in (antivirus.get("signatures") or [])][:5]
    return [
        _signal(
            "antivirus_detection",
            Impact.HIGH,
            {"engine": str(antivirus.get("engine") or "ClamAV"), "signatures": signatures},
        )
    ]


def static_signals(report: dict[str, Any]) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    pe = report.get("pe")
    if isinstance(pe, dict):
        signals.extend(pe_signals(pe))
    signals.extend(script_signals(report))
    signals.extend(antivirus_signals(report))
    archive = report.get("archive")
    if not isinstance(archive, dict):
        return signals
    if archive.get("bomb_suspected"):
        signals.append(_signal("archive_bomb", Impact.MEDIUM, {}))
    if archive.get("encrypted"):
        signals.append(
            _signal("archive_encrypted", Impact.LOW, {"password": archive.get("password_used")})
        )
    for member in _members(archive):
        name = str(member.get("name") or "")
        member_signals = file_name_signals(_base_name(name), str(member.get("magic") or ""))
        signals.extend(with_member(signal, name) for signal in member_signals)
        if isinstance(member.get("pe"), dict):
            signals.extend(pe_signals(member["pe"], name))
    return signals
