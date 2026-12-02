import pytest

from app.agent.intent import detect_intent, extract_email, extract_first_link
from app.enums import Intent


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Чи безпечно переходити за https://example.com/login?", Intent.URL),
        ("Перевір https://example.com", Intent.URL),
        ("Чи можна довіряти privat-bank24.com?", Intent.DOMAIN),
        ("Перевір домен example.com", Intent.DOMAIN),
        ("Перевір мою пошту test@hibp-integration-tests.com на витоки", Intent.EMAIL),
        ("Перевір мою пошту на витоки", Intent.EMAIL),
        (
            "Терміново! Ваш рахунок буде заблоковано. Перейдіть за посиланням https://bad.example",
            Intent.MESSAGE,
        ),
        ("Я ввів пароль на підозрілому сайті, що робити?", Intent.ADVICE),
        ("Покажи мої попередні перевірки", Intent.HISTORY),
        ("Напиши вірш про кота", None),
    ],
)
def test_detect_intent(message: str, expected: Intent | None) -> None:
    assert detect_intent(message) is expected


def test_extract_email() -> None:
    assert extract_email("Пишіть на User@Example.com") == "User@Example.com"
    assert extract_email("без адреси") is None


def test_extract_first_link() -> None:
    assert (
        extract_first_link("Перевір https://example.com і https://example.org")
        == "https://example.com"
    )
