from app.analysis.risk_score import Impact, RiskSignal, risk_score
from app.enums import RiskLevel


def signal(signal_id: str, impact: Impact, source: str = "test") -> RiskSignal:
    return RiskSignal(signal_id=signal_id, source=source, impact=impact, value={})


def test_any_high_signal_is_high() -> None:
    result = risk_score([signal("a", Impact.HIGH)], ["vt"], [])
    assert result.level is RiskLevel.HIGH


def test_two_medium_signals_are_high() -> None:
    result = risk_score(
        [signal("a", Impact.MEDIUM), signal("b", Impact.MEDIUM)],
        ["vt", "urlscan"],
        [],
    )
    assert result.level is RiskLevel.HIGH


def test_one_medium_signal_is_medium() -> None:
    result = risk_score([signal("a", Impact.MEDIUM)], ["vt"], [])
    assert result.level is RiskLevel.MEDIUM


def test_low_signal_is_low() -> None:
    result = risk_score([signal("a", Impact.LOW)], ["vt"], [])
    assert result.level is RiskLevel.LOW


def test_data_without_signals_is_low() -> None:
    result = risk_score([], ["vt"], [])
    assert result.level is RiskLevel.LOW


def test_no_sources_is_unknown() -> None:
    result = risk_score([], [], ["vt", "urlscan"])
    assert result.level is RiskLevel.UNKNOWN


def test_no_sources_but_high_signal_is_still_high() -> None:
    result = risk_score([signal("a", Impact.HIGH)], [], ["vt"])
    assert result.level is RiskLevel.HIGH


def test_duplicate_signals_keep_highest_impact() -> None:
    result = risk_score(
        [signal("a", Impact.LOW), signal("a", Impact.HIGH), signal("b", Impact.MEDIUM)],
        ["vt"],
        [],
    )
    assert result.level is RiskLevel.HIGH
    assert len(result.signals) == 2
    assert next(item for item in result.signals if item.signal_id == "a").impact is Impact.HIGH


def test_sources_are_unique() -> None:
    result = risk_score([], ["vt", "vt", ""], ["urlscan", "urlscan"])
    assert result.sources_answered == ["vt"]
    assert result.sources_failed == ["urlscan"]
