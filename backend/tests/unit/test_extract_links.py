from app.analysis.extract_links import MAX_LINKS_PER_MESSAGE, extract_links


def test_plain_url() -> None:
    assert extract_links("Перейдіть на https://example.com/login зараз") == [
        "https://example.com/login"
    ]


def test_defanged_url() -> None:
    assert extract_links("hxxp://privat-bank24[.]com/verify") == [
        "hxxp://privat-bank24[.]com/verify"
    ]


def test_bare_domain() -> None:
    assert extract_links("Це сайт privat-bank24.com, перевірте") == ["privat-bank24.com"]


def test_www_domain() -> None:
    assert extract_links("www.example.com/path") == ["www.example.com/path"]


def test_duplicates_are_removed() -> None:
    text = "https://example.com https://example.com/ https://EXAMPLE.com"
    assert extract_links(text) == ["https://example.com"]


def test_max_five_links() -> None:
    text = " ".join(f"https://example{i}.com" for i in range(10))
    links = extract_links(text)
    assert len(links) == MAX_LINKS_PER_MESSAGE
    assert links[0] == "https://example0.com"


def test_email_is_not_a_link() -> None:
    assert extract_links("Напишіть на user@example.com") == []


def test_dotted_email_local_part_is_not_a_link() -> None:
    """Regression: «oleksandr.tkach@oa.edu.ua» was checked as the domain oleksandr.tkach."""
    assert extract_links("oleksandr.tkach@oa.edu.ua") == []
    assert extract_links("пишіть на ivan.petrenko@example.com або https://example.com/help") == [
        "https://example.com/help"
    ]


def test_ip_url_is_extracted() -> None:
    assert extract_links("Перевір http://192.168.1.10/admin") == ["http://192.168.1.10/admin"]
    assert extract_links("http://[::1]/") == ["http://[::1]/"]


def test_file_name_is_not_a_link() -> None:
    assert extract_links("Документ document.pdf у вкладенні") == []


def test_url_with_pdf_path_is_a_link() -> None:
    assert extract_links("https://example.com/document.pdf") == ["https://example.com/document.pdf"]


def test_trailing_punctuation_is_trimmed() -> None:
    assert extract_links("Дивіться https://example.com/path).") == ["https://example.com/path"]


def test_balanced_parentheses_are_kept() -> None:
    assert extract_links("https://example.com/a(b)") == ["https://example.com/a(b)"]


def test_empty_text() -> None:
    assert extract_links("") == []
