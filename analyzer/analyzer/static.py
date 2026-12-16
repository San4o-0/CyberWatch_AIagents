from __future__ import annotations

import hashlib
import io
import re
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
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_SCRIPT_INDICATORS = 20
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


SCRIPT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "encoded_command",
        re.compile(
            r"(?i)(?:-enc(?:odedcommand)?\b|frombase64string\b|base64\s+(?:-d|--decode)\b"
            r"|certutil(?:\.exe)?\s+.*-decode\b)"
        ),
    ),
    (
        "download",
        re.compile(
            r"(?i)(?:\bcurl(?:\.exe)?\b|\bwget(?:\.exe)?\b|invoke-webrequest\b|\biwr\b"
            r"|downloadfile\b|downloadstring\b|\bbitsadmin\b|start-bitstransfer\b"
            r"|urlcache\b|winhttprequest\b)"
        ),
    ),
    (
        "hidden_execution",
        re.compile(
            r"(?i)(?:-w(?:indowstyle)?\s+hidden\b|-windowstyle\s+hidden\b"
            r"|executionpolicy\s+(?:bypass|unrestricted)\b|-ep\s+bypass\b|-exec\s+bypass\b"
            r"|invoke-expression\b|\biex\b)"
        ),
    ),
    (
        "persistence",
        re.compile(
            r"(?i)(?:\breg(?:\.exe)?\s+add\b|\bschtasks(?:\.exe)?\b"
            r"|\\currentversion\\run\b|new-scheduledtask\b|\bcrontab\b)"
        ),
    ),
    (
        "defense_evasion",
        re.compile(
            r"(?i)(?:\bvssadmin(?:\.exe)?\s+delete\b|\bwevtutil(?:\.exe)?\s+cl\b"
            r"|set-mppreference\b|add-mppreference\s+.*exclusion\b"
            r"|netsh\s+advfirewall\s+set\b|\bnet(?:\.exe)?\s+stop\s+(?:windefend|sharedaccess|mpssvc)\b"
            r"|\bsc(?:\.exe)?\s+stop\s+(?:windefend|mpssvc)\b|recoveryenabled\s+no\b)"
        ),
    ),
    (
        "credential_access",
        re.compile(
            r"(?i)(?:\bmimikatz\b|\bprocdump(?:\.exe)?\b|\blsass(?:\.exe|\.dll)?\b"
            r"|\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|\bntds\.dit\b"
            r"|comsvcs\.dll.*minidump\b)"
        ),
    ),
)


def _clean_text(value: str, limit: int = 60) -> str:
    cleaned = " ".join(value.split())
    return "".join(char for char in cleaned if char.isprintable())[:limit]


def _decode_script(data: bytes) -> str | None:
    if not data:
        return None
    sample = data[:MAX_SCRIPT_BYTES]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        if len(sample) % 2:
            sample = sample[:-1]
        try:
            text = sample.decode("utf-16")
        except UnicodeDecodeError:
            return None
    else:
        if b"\x00" in sample[:4096]:
            return None
        try:
            text = sample.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = sample.decode("latin-1")
    probe = text[:8192]
    if not probe:
        return None
    allowed_controls = sum(1 for char in probe if char in "\r\n\t")
    printable = sum(1 for char in probe if char.isprintable() or char in "\r\n\t")
    if printable < len(probe) * 0.85 or allowed_controls > len(probe) * 0.2:
        return None
    return text


def _script_language(text: str) -> str | None:
    first = text.lstrip()[:120].lower()
    if first.startswith("#!"):
        if any(name in first for name in ("sh", "bash", "zsh", "dash", "ksh")):
            return "shell"
        if "python" in first:
            return "python"
        if "powershell" in first or "pwsh" in first:
            return "powershell"
        return None
    if re.search(r"(?im)^\s*@?echo\s+(?:off|on)\b", text):
        return "batch"
    if re.search(r"(?im)^\s*setlocal\b", text) and re.search(r"(?m)%~?[a-z0-9_]*%?|\bgoto\b", text):
        return "batch"
    if re.search(r"(?i)(?:chcp\s+\d+|\bset\s+\"?[a-z_]\w*=)", text) and re.search(
        r"(?im)^\s*(?:@?echo\b|rem\b|::)", text
    ):
        return "batch"
    if re.search(
        r"(?i)(?:\$psversiontable|write-host\b|get-childitem\b|invoke-webrequest\b"
        r"|new-object\s+net\.webclient\b|\bparam\s*\(|\$env:[a-z_])",
        text,
    ):
        return "powershell"
    if re.search(r"(?i)\b(?:createobject|wscript\.|cscript\b|wscript\b)", text):
        return "vbscript"
    return None


def script_report(data: bytes, *, total_size: int | None = None, truncated: bool = False) -> dict[str, Any] | None:
    sample = data[:MAX_SCRIPT_BYTES]
    text = _decode_script(sample)
    if text is None:
        return None
    language = _script_language(text)
    if language is None:
        return None
    indicators: list[dict[str, Any]] = []
    capped = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        lowered = line.lower()
        if not line or lowered.startswith(("rem ", "::", "#")):
            continue
        for kind, pattern in SCRIPT_RULES:
            found = pattern.search(line)
            if not found:
                continue
            if len(indicators) >= MAX_SCRIPT_INDICATORS:
                capped = True
                break
            indicators.append(
                {"kind": kind, "line": line_no, "match": _clean_text(found.group(0))}
            )
        if capped:
            break
    size = total_size if total_size is not None else len(data)
    return {
        "language": language,
        "lines": max(1, len(text.splitlines())),
        "size": size,
        "truncated": truncated or len(data) > len(sample) or capped,
        "indicators": indicators,
    }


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
    except Exception:
        # pefile parses hostile input: a malformed sample must produce {"valid": False},
        # never crash the analysis request or the isolated analyzer process.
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
        try:
            handle = archive.extractfile(member)
            if handle is None:
                continue
            content = _read_limited(handle, MAX_MEMBER_BYTES)  # type: ignore[arg-type]
        except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
            result["errors"].append(f"{member.name[:80]}: {type(exc).__name__}")
            continue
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
        "script": None,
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
    else:
        report["script"] = script_report(data)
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
    size = path.stat().st_size
    report: dict[str, Any] = {
        "sha256": _sha256_file(path),
        "size": size,
        "magic": _magic(head),
        "kind": "other",
        "pe": None,
        "archive": None,
        "script": None,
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
    else:
        with path.open("rb") as handle:
            sample = handle.read(MAX_SCRIPT_BYTES)
        report["script"] = script_report(sample, total_size=size, truncated=size > len(sample))
    return report
