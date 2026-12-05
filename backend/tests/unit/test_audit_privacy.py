from app.audit.privacy import (
    build_tracker_check,
    classify_third_party,
    privacy_notes,
)


def test_classify_third_party() -> None:
    summary = classify_third_party(
        "example.com",
        [
            "example.com",
            "cdn.example.com",
            "www.google-analytics.com",
            "connect.facebook.net",
            "api.stripe.com",
            "unknown.example.net",
        ],
    )
    assert "example.com" not in summary.third_party
    assert "cdn.example.com" not in summary.third_party
    assert "analytics" in summary.trackers
    assert "social" in summary.trackers
    assert "payments" in summary.trackers
    assert summary.other == ["unknown.example.net"]


def test_tracker_check() -> None:
    unknown = build_tracker_check("example.com", {})
    assert unknown.status == "unknown"

    check = build_tracker_check(
        "example.com",
        {"domains": ["www.google-analytics.com", "unknown.example.net"]},
    )
    assert check.status == "warn"
    assert "аналітика" in check.details
    assert "unknown.example.net" in check.details


def test_privacy_notes() -> None:
    notes = privacy_notes(
        "example.com",
        {
            "page_info": {
                "asn": "AS123",
                "asnname": "Example Hosting",
                "country": "UA",
                "ip": "93.184.216.34",
            },
            "domains": ["www.google-analytics.com"],
        },
        {"records": {"NS": ["ns1.example.com"]}},
        {"mx": ["10 mail.example.com"]},
    )
    serialized = " ".join(notes)
    assert "AS123" in serialized
    assert "ns1.example.com" in serialized
    assert "mail.example.com" in serialized
    assert "аналітика" in serialized
    assert "SNI" in serialized
