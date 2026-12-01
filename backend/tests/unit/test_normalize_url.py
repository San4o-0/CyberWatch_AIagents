import pytest

from app.analysis.normalize_url import InvalidUrlError, normalize_url


def test_bare_domain_gets_https() -> None:
    result = normalize_url("Example.COM")
    assert result.url == "https://example.com"
    assert result.scheme == "https"
    assert result.host == "example.com"
    assert result.scheme_was_added is True
    assert result.was_defanged is False


def test_defanged_url_is_refanged() -> None:
    result = normalize_url("hxxp://privat-bank24[.]com/login")
    assert result.url == "http://privat-bank24.com/login"
    assert result.host == "privat-bank24.com"
    assert result.was_defanged is True


def test_defanged_bare_domain() -> None:
    result = normalize_url("privat-bank24(.)com")
    assert result.url == "https://privat-bank24.com"
    assert result.was_defanged is True


def test_idn_is_encoded_and_displayed() -> None:
    result = normalize_url("https://münchen.de/straße")
    assert result.host == "xn--mnchen-3ya.de"
    assert result.host_unicode == "münchen.de"
    assert result.registrable_domain == "xn--mnchen-3ya.de"


def test_punycode_is_decoded_for_display() -> None:
    result = normalize_url("https://xn--e1afmkfd.xn--p1ai/")
    assert result.host_unicode == "пример.рф"


def test_unicode_dot() -> None:
    result = normalize_url("example。com")
    assert result.url == "https://example.com"


def test_query_and_fragment_are_preserved() -> None:
    result = normalize_url("https://EXAMPLE.com/Path?Q=1#Frag")
    assert result.url == "https://example.com/Path?Q=1#Frag"
    assert result.host == "example.com"


def test_trailing_dot_is_removed() -> None:
    result = normalize_url("https://example.com./path")
    assert result.host == "example.com"
    assert result.url == "https://example.com/path"


def test_ipv4_literal() -> None:
    result = normalize_url("http://127.0.0.1:8080/")
    assert result.host == "127.0.0.1"
    assert result.port == 8080
    assert result.url == "http://127.0.0.1:8080/"


def test_ipv6_literal() -> None:
    result = normalize_url("http://[::1]/")
    assert result.host == "::1"
    assert result.url == "http://[::1]/"


def test_www_without_scheme() -> None:
    result = normalize_url("www.example.com/path")
    assert result.url == "https://www.example.com/path"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,hello",
        "https://user:pass@example.com/",
        "https://example.com:bad/",
        "https://exa mple.com/",
        "https://example.com\\evil",
    ],
)
def test_invalid_urls(value: str) -> None:
    with pytest.raises(InvalidUrlError):
        normalize_url(value)


def test_too_long_url() -> None:
    with pytest.raises(InvalidUrlError):
        normalize_url("https://example.com/" + "a" * 5000)
