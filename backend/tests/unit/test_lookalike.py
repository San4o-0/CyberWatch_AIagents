from app.analysis.lookalike import load_brands, lookalike_check


def test_brand_list_is_loaded() -> None:
    brands = load_brands()
    assert len(brands) >= 20
    assert any(brand.domain == "privatbank.ua" for brand in brands)


def test_legitimate_brand_domain_is_not_flagged() -> None:
    assert lookalike_check("privatbank.ua") is None
    assert lookalike_check("login.privatbank.ua") is None
    assert lookalike_check("google.com") is None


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
