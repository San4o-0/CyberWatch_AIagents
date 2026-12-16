import pytest

from app.analysis.files import detect_type, file_name_signals, vt_file_signals
from app.analysis.risk_score import Impact

PE = "4d5a90000300000004000000ffff0000"
PDF = "255044462d312e37"


def ids(name: str, magic: str = "") -> list[str]:
    return [signal.signal_id for signal in file_name_signals(name, magic)]


@pytest.mark.parametrize(
    ("magic", "kind"),
    [(PE, "pe"), ("7f454c46", "elf"), ("504b0304", "zip"), (PDF, "pdf"), ("", None)],
)
def test_detect_type(magic: str, kind: str | None) -> None:
    assert detect_type(magic) == kind


def test_double_extension_is_high() -> None:
    signals = file_name_signals("Рахунок.pdf.exe", PE)
    assert signals[0].signal_id == "file_double_extension"
    assert signals[0].impact is Impact.HIGH


def test_disguised_executable_is_high() -> None:
    assert "file_disguised_executable" in ids("photo.jpg", PE)
    assert "file_disguised_executable" in ids("contract.pdf", PE)


def test_bidi_trick_is_high() -> None:
    assert "file_bidi_trick" in ids("invoice‮xcod.exe", PE)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("setup.exe", ["file_executable"]),
        ("payload.js", ["file_script"]),
        ("update.HTA", ["file_script"]),
        ("salary.xlsm", ["file_macro"]),
        ("disk.iso", ["file_disk_image"]),
        ("report.pdf", []),
        ("photo.jpg", []),
    ],
)
def test_file_types(name: str, expected: list[str]) -> None:
    magic = PE if name.endswith(".exe") else ""
    assert ids(name, magic) == expected


def test_virustotal_thresholds() -> None:
    assert vt_file_signals({"found": False}) == []
    assert vt_file_signals({"found": True, "malicious": 0, "suspicious": 1}) == []
    medium = vt_file_signals({"found": True, "malicious": 1, "suspicious": 0})
    assert medium[0].impact is Impact.MEDIUM
    high = vt_file_signals({"found": True, "malicious": 12, "threat_label": "trojan.agent"})
    assert high[0].impact is Impact.HIGH
    assert high[0].value["threat_label"] == "trojan.agent"


def test_rare_executables_are_not_called_scripts() -> None:
    assert ids("eicar.com") == ["file_rare_executable"]
    assert ids("cv.pdf.scr", PE) == ["file_double_extension", "file_rare_executable"]


def test_antivirus_detection_is_high_and_clean_is_not_a_signal() -> None:
    from app.analysis.files import antivirus_signals

    infected = antivirus_signals(
        {
            "antivirus": {
                "engine": "ClamAV",
                "status": "infected",
                "infected": True,
                "signatures": ["Eicar-Signature"],
            }
        }
    )
    assert [signal.signal_id for signal in infected] == ["antivirus_detection"]
    assert infected[0].impact is Impact.HIGH
    assert infected[0].value == {"engine": "ClamAV", "signatures": ["Eicar-Signature"]}
    assert antivirus_signals({"antivirus": {"status": "clean", "infected": False}}) == []
    assert antivirus_signals({"antivirus": {"status": "unavailable", "infected": False}}) == []
    assert antivirus_signals({}) == []


def test_script_signals_group_indicators_and_ignore_unknown_kinds() -> None:
    from app.analysis.files import script_signals

    report = {
        "script": {
            "language": "batch",
            "indicators": [
                {"kind": "download", "line": 3, "match": "curl"},
                {"kind": "encoded_command", "line": 4, "match": "-EncodedCommand"},
                {"kind": "download", "line": 5, "match": "wget"},
                {"kind": "not_a_real_kind", "line": 6, "match": "x"},
            ],
        }
    }
    signals = {signal.signal_id: signal for signal in script_signals(report)}
    assert set(signals) == {"script_download", "script_encoded_command"}
    assert signals["script_encoded_command"].impact is Impact.HIGH
    assert signals["script_download"].impact is Impact.MEDIUM
    assert signals["script_download"].value["matches"] == ["рядок 3: curl", "рядок 5: wget"]
    assert script_signals({"script": None}) == []
