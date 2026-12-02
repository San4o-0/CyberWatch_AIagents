from app.agent.explanation import template_report, validate_explanation
from app.analysis.risk_score import Impact, RiskResult, RiskSignal
from app.enums import CheckKind, RiskLevel


def high_signal() -> RiskSignal:
    return RiskSignal(
        signal_id="vt_url_reputation",
        source="VirusTotal",
        impact=Impact.HIGH,
        value={"malicious": 5, "suspicious": 1},
    )


def message_signal() -> RiskSignal:
    return RiskSignal(
        signal_id="message_manipulation",
        source="message_cues",
        impact=Impact.MEDIUM,
        value={
            "count": 2,
            "quotes": ["Терміново", "заблоковано"],
            "cues": [
                {"cue_id": "urgency", "quote": "Терміново"},
                {"cue_id": "threat", "quote": "заблоковано"},
            ],
        },
    )


def test_valid_explanation() -> None:
    raw = {
        "summary": "Виявлено 5 шкідливих рушіїв. Це високий ризик.",
        "findings": [
            {"signal_id": "vt_url_reputation", "text": "5 рушіїв позначили URL шкідливим."}
        ],
        "recommendations": ["Не переходьте за посиланням."],
        "limitations": "Перевірка не гарантує повного виявлення.",
    }
    report = validate_explanation(
        raw,
        [high_signal()],
        level=RiskLevel.HIGH,
        sources=["VirusTotal"],
    )
    assert report is not None
    assert report.risk_level is RiskLevel.HIGH
    assert report.findings[0].source == "VirusTotal"


def test_unknown_signal_is_rejected() -> None:
    raw = {
        "summary": "Виявлено ризик.",
        "findings": [{"signal_id": "invented", "text": "Вигаданий сигнал."}],
        "recommendations": ["Не переходьте."],
        "limitations": "Обмеження.",
    }
    assert (
        validate_explanation(raw, [high_signal()], level=RiskLevel.HIGH, sources=["VirusTotal"])
        is None
    )


def test_invented_number_is_rejected() -> None:
    raw = {
        "summary": "Виявлено 99 шкідливих рушіїв.",
        "findings": [{"signal_id": "vt_url_reputation", "text": "Це дуже небезпечно."}],
        "recommendations": ["Не переходьте."],
        "limitations": "Обмеження.",
    }
    assert (
        validate_explanation(raw, [high_signal()], level=RiskLevel.HIGH, sources=["VirusTotal"])
        is None
    )


def test_safe_claim_for_high_risk_is_rejected() -> None:
    raw = {
        "summary": "Сайт безпечний, можна переходити.",
        "findings": [{"signal_id": "vt_url_reputation", "text": "5 рушіїв."}],
        "recommendations": ["Переходьте."],
        "limitations": "Обмеження.",
    }
    assert (
        validate_explanation(raw, [high_signal()], level=RiskLevel.HIGH, sources=["VirusTotal"])
        is None
    )


def test_message_quote_must_be_verbatim() -> None:
    text = "Терміново! Ваш рахунок заблоковано."
    valid = {
        "summary": "У повідомленні є ознаки маніпуляції.",
        "findings": [
            {"signal_id": "message_manipulation", "text": "Терміновість.", "quote": "Терміново"}
        ],
        "recommendations": ["Не переходьте."],
        "limitations": "Обмеження.",
    }
    assert (
        validate_explanation(
            valid,
            [message_signal()],
            level=RiskLevel.MEDIUM,
            sources=["message_cues"],
            message_text=text,
        )
        is not None
    )
    invalid = {
        **valid,
        "findings": [
            {"signal_id": "message_manipulation", "text": "Терміновість.", "quote": "Негайно"}
        ],
    }
    assert (
        validate_explanation(
            invalid,
            [message_signal()],
            level=RiskLevel.MEDIUM,
            sources=["message_cues"],
            message_text=text,
        )
        is None
    )


def test_quote_required_for_message_signal() -> None:
    raw = {
        "summary": "Є ознаки маніпуляції.",
        "findings": [{"signal_id": "message_manipulation", "text": "Терміновість."}],
        "recommendations": ["Не переходьте."],
        "limitations": "Обмеження.",
    }
    assert (
        validate_explanation(
            raw,
            [message_signal()],
            level=RiskLevel.MEDIUM,
            sources=["message_cues"],
            message_text="Терміново!",
        )
        is None
    )


def test_template_report_uses_quotes() -> None:
    result = RiskResult(
        level=RiskLevel.MEDIUM,
        signals=[message_signal()],
        sources_answered=["message_cues"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.MESSAGE)
    quotes = [finding.quote for finding in report.findings]
    assert quotes == ["Терміново", "заблоковано"]
    assert report.risk_level is RiskLevel.MEDIUM
