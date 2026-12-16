import pytest

from app.analysis.lookalike import load_brands, lookalike_check


def test_brand_list_is_loaded() -> None:
    brands = load_brands()
    assert len(brands) >= 20
    assert any(brand.domain == "privatbank.ua" for brand in brands)


def test_legitimate_brand_domain_is_not_flagged() -> None:
    assert lookalike_check("privatbank.ua") is None
    assert lookalike_check("login.privatbank.ua") is None
    assert lookalike_check("google.com") is None
    # A brand's own mail domains are not imitations of that brand.
    assert lookalike_check("gmail.com") is None
    assert lookalike_check("googlemail.com") is None
    assert lookalike_check("outlook.com") is None
    assert lookalike_check("hotmail.com") is None


def test_hyphen_and_digits_are_flagged() -> None:
    match = lookalike_check("privat-bank24.com")
    assert match is not None
    assert match.brand == "ПриватБанк"
    assert match.distance <= 2
    assert match.reason == "distance"


def test_homoglyph_is_flagged() -> None:
    match = lookalike_check("pr1vatbank.ua")
    assert match is not None
    assert match.homoglyphs is True
    assert match.reason == "homoglyph"


def test_brand_in_subdomain_is_flagged() -> None:
    match = lookalike_check("privatbank.ua.evil.com")
    assert match is not None
    assert match.reason == "subdomain"


def test_same_label_other_tld_is_flagged() -> None:
    match = lookalike_check("privatbank.com.ua")
    assert match is not None
    assert match.brand == "ПриватБанк"


def test_typosquatting_is_flagged() -> None:
    match = lookalike_check("paypa1.com")
    assert match is not None
    assert match.brand == "PayPal"
    assert match.homoglyphs is True


def test_unrelated_domain_is_not_flagged() -> None:
    assert lookalike_check("example.com") is None
    assert lookalike_check("wikipedia.org") is None


def test_ip_and_empty_are_not_flagged() -> None:
    assert lookalike_check("127.0.0.1") is None
    assert lookalike_check("") is None


@pytest.mark.parametrize(
    ("domain", "brand"),
    [
        ("g00gle-login.com", "Google"),
        ("google-login.com", "Google"),
        ("paypa1-secure.com", "PayPal"),
        ("monobank-support.net", "monobank"),
        ("secure-privatbank.com", "ПриватБанк"),
        ("faceb00k-security.com", "Meta"),
        ("diia-gov.com", "Дія"),
        ("apple-id-verify.com", "Apple"),
        ("microsoft-365-login.net", "Microsoft"),
        ("nova-poshta-delivery.com", "Нова пошта"),
        ("gmail-login.com", "Google"),
    ],
)
def test_brand_with_extra_words_is_flagged(domain: str, brand: str) -> None:
    match = lookalike_check(domain)
    assert match is not None
    assert match.brand == brand


@pytest.mark.parametrize(
    "domain",
    [
        "apple-orchard.com",
        "office-chairs.com",
        "steam-games.com",
        "meta-analysis.org",
        "promotions.com",
        "gift-shop.com",
        "support.microsoft.com",
        "web.telegram.org",
    ],
)
def test_generic_words_are_not_flagged(domain: str) -> None:
    assert lookalike_check(domain) is None
