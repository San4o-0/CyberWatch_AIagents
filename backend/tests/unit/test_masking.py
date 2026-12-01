from app.analysis.masking import hash_target, mask_email


def test_mask_email() -> None:
    assert mask_email("serhii@gmail.com") == "s***@gmail.com"
    assert mask_email("SERHII@GMAIL.COM") == "S***@gmail.com"
    assert mask_email("a@example.com") == "a***@example.com"


def test_mask_invalid_email() -> None:
    assert mask_email("not-an-email") == "***"
    assert mask_email("") == "***"


def test_hash_target_is_deterministic_and_salted() -> None:
    first = hash_target("User@Example.com", salt="test")
    second = hash_target(" user@example.com ", salt="test")
    assert first == second
    assert len(first) == 64
    assert first != hash_target("user@example.com", salt="other")
    assert "example" not in first


def test_hash_target_default_salt() -> None:
    value = hash_target("https://example.com")
    assert len(value) == 64
