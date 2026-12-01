from app.analysis.message_cues import (
    CUE_LABELS,
    MessageCue,
    detect_cues,
    verify_quotes,
)


def test_detects_multiple_cues() -> None:
    text = "Терміново! Ваш рахунок буде заблоковано. Перейдіть за посиланням і введіть пароль."
    cues = detect_cues(text)
    ids = {cue.cue_id for cue in cues}
    assert "urgency" in ids
    assert "threat" in ids
    assert "payment" in ids
    assert "credentials" in ids
    assert "unusual_channel" in ids
    assert all(cue.quote in text for cue in cues)
    assert all(cue.cue_id in CUE_LABELS for cue in cues)


def test_one_cue() -> None:
    cues = detect_cues("Ваш профіль буде заблоковано")
    assert [cue.cue_id for cue in cues] == ["threat"]


def test_no_cues() -> None:
    assert detect_cues("Привіт, як справи?") == []


def test_verify_quotes_accepts_exact_quote() -> None:
    text = "Терміново! Ваш рахунок буде заблоковано."
    cues = [MessageCue(cue_id="urgency", quote="Терміново")]
    assert verify_quotes(text, cues) == cues


def test_verify_quotes_rejects_invented_quote() -> None:
    text = "Терміново! Ваш рахунок буде заблоковано."
    cues = [MessageCue(cue_id="urgency", quote="Негайно")]
    assert verify_quotes(text, cues) == []


def test_verify_quotes_rejects_unknown_cue_id() -> None:
    text = "Терміново!"
    cues = [MessageCue(cue_id="made_up", quote="Терміново")]
    assert verify_quotes(text, cues) == []


def test_verify_quotes_deduplicates() -> None:
    text = "Терміново!"
    cue = MessageCue(cue_id="urgency", quote="Терміново")
    assert verify_quotes(text, [cue, cue]) == [cue]


def test_english_cues() -> None:
    text = "Urgent! Your account will be blocked. Verify your password immediately."
    ids = {cue.cue_id for cue in detect_cues(text)}
    assert {"urgency", "threat", "credentials"} <= ids
