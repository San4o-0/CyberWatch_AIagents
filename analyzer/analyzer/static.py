from __future__ import annotations

import hashlib
import io
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile

MAX_INPUT_BYTES = 150 * 1024 * 1024
MAX_MEMBERS = 200
MAX_REPORTED_MEMBERS = 50
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_RATIO = 100
MAX_DEPTH = 2
ZIP_PASSWORDS = (b"infected", b"malware", b"virus")

PACKER_SECTIONS = frozenset(
    {
        "UPX0",
        "UPX1",
        "UPX2",
        ".aspack",
        ".adata",
        "MPRESS1",
        "MPRESS2",
        ".petite",
        ".themida",
        ".vmp0",
        ".vmp1",
        ".enigma1",
    }
)
INJECTION_APIS = frozenset(
    {
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection",
        "QueueUserAPC",
        "SetThreadContext",
        "NtWriteVirtualMemory",
    }
)
HOOK_APIS = frozenset({"SetWindowsHookExA", "SetWindowsHookExW"})
KEYSTATE_APIS = frozenset({"GetAsyncKeyState", "GetKeyboardState"})
DOWNLOADER_APIS = frozenset({"URLDownloadToFileA", "URLDownloadToFileW"})
MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}
SUBSYSTEMS = {2: "gui", 3: "console"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _magic(data: bytes) -> str:
    return data[:32].hex()


def _is_pe(data: bytes) -> bool:
    return data[:2] == b"MZ"


def _is_zip(data: bytes) -> bool:
    return data[:4] == b"PK\x03\x04"


def _is_tar(data: bytes) -> bool:
    if data[:2] == b"\x1f\x8b":
        return True
    return len(data) > 262 and data[257:262] == b"ustar"


def categorize_imports(imports: set[str]) -> dict[str, list[str]]:
    injection = sorted(imports & INJECTION_APIS)
    has_keylogger = bool(imports & HOOK_APIS) and bool(imports & KEYSTATE_APIS)
    return {
        "injection": injection if len(injection) >= 2 else [],
        "keylogger": sorted(imports & (HOOK_APIS | KEYSTATE_APIS)) if has_keylogger else [],
        "downloader": sorted(imports & DOWNLOADER_APIS),
    }


def analyze_pe(data: bytes | None = None, *, path: Path | None = None) -> dict[str, Any]:
    try:
        pe = (
            pefile.PE(data=data, fast_load=True)
            if data is not None
            else pefile.PE(name=str(path), fast_load=True)
        )
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except (pefile.PEFormatError, ValueError, IndexError, AttributeError):
        return {"valid": False}

    imports: set[str] = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for item in entry.imports:
            if item.name:
                imports.add(item.name.decode("ascii", errors="ignore"))

    sections: list[dict[str, Any]] = []
    packer_hints: set[str] = set()
    high_entropy = False
    for section in pe.sections[:20]:
        name = section.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        entropy = round(float(section.get_entropy()), 2)
        executable = bool(section.Characteristics & 0x20000000)
        writable = bool(section.Characteristics & 0x80000000)
        sections.append(
            {
                "name": name,
                "entropy": entropy,
                "raw_size": int(section.SizeOfRawData),
                "executable": executable,
                "writable": writable,
            }
        )
        if name in PACKER_SECTIONS:
            packer_hints.add(name)
        if executable and entropy >= 7.2:
            high_entropy = True

    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    try:
        compiled_at = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        compiled_at = None

    return {
        "valid": True,
        "machine": MACHINES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "dll": bool(pe.is_dll()),
        "subsystem": SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, "other"),
        "compiled_at": compiled_at,
        "signed": security.Size > 0 and security.VirtualAddress > 0,
        "sections": sections,
        "packed": bool(packer_hints) or high_entropy,
        "packer_hints": sorted(packer_hints),
        "imports_count": len(imports),
        "suspicious_apis": categorize_imports(imports),
    }


class _Budget:
    def __init__(self) -> None:
        self.members = 0
        self.total = 0
        self.truncated = False
        self.bomb_suspected = False


def _read_limited(handle: io.BufferedIOBase, limit: int) -> bytes | None:
    data = handle.read(limit + 1)
    return None if len(data) > limit else data


def _member_entry(name: str, data: bytes, depth: int, budget: _Budget) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name[:255],
        "size": len(data),
        "sha256": _sha256(data),
        "magic": _magic(data),
        "depth": depth,
        "pe": analyze_pe(data) if _is_pe(data) else None,
    }
    if depth < MAX_DEPTH and (_is_zip(data) or _is_tar(data)):
        nested = _extract(data, depth + 1, budget)
        entry["archive"] = nested
    return entry


def _extract_zip(source: bytes | Path, depth: int, budget: _Budget) -> dict[str, Any]:
    result: dict[str, Any] = {
        "format": "zip",
        "encrypted": False,
        "password_used": None,
        "members": [],
        "errors": [],
    }
    try:
        archive = zipfile.ZipFile(io.BytesIO(source) if isinstance(source, bytes) else source)
    except (zipfile.BadZipFile, ValueError) as exc:
        result["errors"].append(f"bad_zip: {type(exc).__name__}")
        return result
    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        result["members_total"] = len(infos)
        encrypted = any(info.flag_bits & 0x1 for info in infos)
        result["encrypted"] = encrypted
        password: bytes | None = None
        if encrypted:
            for candidate in ZIP_PASSWORDS:
                try:
                    with archive.open(infos[0], pwd=candidate) as handle:
                        handle.read(1)
                    password = candidate
                    break
                except (RuntimeError, zipfile.BadZipFile, NotImplementedError):
                    continue
            if password is None:
                result["errors"].append("encrypted_unknown_password")
                result["members"] = [
                    {"name": info.filename[:255], "size": info.file_size, "depth": depth}
                    for info in infos[:MAX_REPORTED_MEMBERS]
                ]
                return result
            result["password_used"] = password.decode()
        for info in infos:
            if budget.members >= MAX_MEMBERS:
                budget.truncated = True
                break
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                budget.bomb_suspected = True
                continue
            if info.file_size > MAX_MEMBER_BYTES or budget.total + info.file_size > MAX_TOTAL_BYTES:
                budget.truncated = True
                continue
            try:
                with archive.open(info, pwd=password) as handle:
                    member = _read_limited(handle, MAX_MEMBER_BYTES)
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError) as exc:
                result["errors"].append(f"{info.filename[:80]}: {type(exc).__name__}")
                continue
            if member is None:
                budget.bomb_suspected = True
                continue
            budget.members += 1
            budget.total += len(member)
            if len(result["members"]) < MAX_REPORTED_MEMBERS:
                result["members"].append(_member_entry(info.filename, member, depth, budget))
    return result


def _tar_members(archive: tarfile.TarFile, depth: int, budget: _Budget) -> dict[str, Any]:
    result: dict[str, Any] = {"format": "tar", "encrypted": False, "members": [], "errors": []}
    members = [member for member in archive.getmembers() if member.isfile()]
    result["members_total"] = len(members)
    for member in members:
        if budget.members >= MAX_MEMBERS:
            budget.truncated = True
            break
        if member.size > MAX_MEMBER_BYTES or budget.total + member.size > MAX_TOTAL_BYTES:
            budget.truncated = True
            continue
        handle = archive.extractfile(member)
        if handle is None:
            continue
        content = _read_limited(handle, MAX_MEMBER_BYTES)  # type: ignore[arg-type]
        if content is None:
            budget.bomb_suspected = True
            continue
        budget.members += 1
        budget.total += len(content)
        if len(result["members"]) < MAX_REPORTED_MEMBERS:
            result["members"].append(_member_entry(member.name, content, depth, budget))
    return result


def _extract_tar(source: bytes | Path, depth: int, budget: _Budget) -> dict[str, Any]:
    try:
        target: dict[str, Any] = (
            {"fileobj": io.BytesIO(source)} if isinstance(source, bytes) else {"name": source}
        )
        with tarfile.open(mode="r:*", **target) as archive:
            return _tar_members(archive, depth, budget)
    except (tarfile.TarError, EOFError, OSError) as exc:
        return {
            "format": "tar",
            "encrypted": False,
            "members": [],
            "errors": [f"bad_tar: {type(exc).__name__}"],
        }


def _extract(data: bytes, depth: int, budget: _Budget) -> dict[str, Any]:
    if _is_zip(data):
        return _extract_zip(data, depth, budget)
    return _extract_tar(data, depth, budget)


def analyze_bytes(data: bytes) -> dict[str, Any]:
    report: dict[str, Any] = {
        "sha256": _sha256(data),
        "size": len(data),
        "magic": _magic(data),
        "kind": "other",
        "pe": None,
        "archive": None,
    }
    if _is_pe(data):
        report["kind"] = "pe"
        report["pe"] = analyze_pe(data)
    elif _is_zip(data) or _is_tar(data):
        budget = _Budget()
        archive = _extract(data, 1, budget)
        archive["truncated"] = budget.truncated
        archive["bomb_suspected"] = budget.bomb_suspected
        report["kind"] = archive["format"]
        report["archive"] = archive
    return report


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_file(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        head = handle.read(512)
    report: dict[str, Any] = {
        "sha256": _sha256_file(path),
        "size": path.stat().st_size,
        "magic": _magic(head),
        "kind": "other",
        "pe": None,
        "archive": None,
    }
    if _is_pe(head):
        report["kind"] = "pe"
        report["pe"] = analyze_pe(path=path)
    elif _is_zip(head) or _is_tar(head):
        budget = _Budget()
        archive = _extract_zip(path, 1, budget) if _is_zip(head) else _extract_tar(path, 1, budget)
        archive["truncated"] = budget.truncated
        archive["bomb_suspected"] = budget.bomb_suspected
        report["kind"] = archive["format"]
        report["archive"] = archive
    return report
