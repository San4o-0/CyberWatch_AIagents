import pytest

from app.agent.intent import detect_intent, extract_email, extract_first_link, extract_username
from app.enums import Intent


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Чи безпечно переходити за https://example.com/login?", Intent.URL),
        ("Перевір https://example.com", Intent.URL),
        ("Зроби аудит мого сайту example.com", Intent.AUDIT),
        ("Перевір заголовки безпеки на https://example.com", Intent.AUDIT),
        ("Проскануй http://juice-shop:3000 на вразливості", Intent.LAB_SCAN),
        ("Запусти повне сканування https://example.com", Intent.LAB_SCAN),
        ("Поясни результати останнього огляду сайту", Intent.LAB_REPORT),
        (
            "Терміново! На вашому сайті знайдено вразливість, оновіть пароль за "
            "https://bad.example/fix протягом 10 хвилин, інакше акаунт заблоковано",
            Intent.MESSAGE,
        ),
        ("Чи можна довіряти privat-bank24.com?", Intent.DOMAIN),
        ("Перевір домен example.com", Intent.DOMAIN),
        ("Перевір мою пошту test@hibp-integration-tests.com на витоки", Intent.EMAIL),
        ("Перевір мою пошту на витоки", Intent.EMAIL),
        ("oleksandr.tkach@oa.edu.ua", Intent.EMAIL),
        ("ivan.petrenko@example.com", Intent.EMAIL),
        (
            "Терміново! Лист від ivan.petrenko@example.com: підтвердіть картку протягом 10 хвилин",
            Intent.MESSAGE,
        ),
        ("Перевір нікнейм soxoj", Intent.USERNAME),
        ("Мій username: test_user, чи є публічні акаунти?", Intent.USERNAME),
        ("Знайди акаунти за ніком @soxoj", Intent.USERNAME),
        (
            "Терміново! Ваш рахунок буде заблоковано. Перейдіть за посиланням https://bad.example",
            Intent.MESSAGE,
        ),
        ("Я ввів пароль на підозрілому сайті, що робити?", Intent.ADVICE),
        ("Покажи мої попередні перевірки", Intent.HISTORY),
        ("Привіт", Intent.SMALL_TALK),
        ("Що ти вмієш?", Intent.SMALL_TALK),
        ("Дякую", Intent.SMALL_TALK),
        ("Ок", Intent.SMALL_TALK),
        ("Привіт, що таке фішинг?", Intent.ADVICE),
        ("Мені прийшло дивне смс", Intent.ADVICE),
        (
            "У мене вчора хотіли вкрасти гроші на підозрілому сайті, "
            "виглядав як офіційний. Як мені оберегтися від такого",
            Intent.ADVICE,
        ),
        ("Як мені захиститися від фішингу?", Intent.ADVICE),
        ("Як не стати жертвою шахраїв?", Intent.ADVICE),
        ("Привіт, перевір https://example.com", Intent.URL),
        ("Як мені захиститися від https://bad.example?", Intent.URL),
        ("що з цим файлом не так", Intent.FOLLOW_UP),
        ("Що не так із цим файлом?", Intent.FOLLOW_UP),
        ("Що це за файл?", Intent.FOLLOW_UP),
        ("Чи безпечний цей файл?", Intent.FOLLOW_UP),
        ("Чи можна відкривати цей файл?", Intent.FOLLOW_UP),
        ("Розкажи про цей файл", Intent.FOLLOW_UP),
        ("Що з ним робити?", Intent.FOLLOW_UP),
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


def test_extract_username() -> None:
    assert extract_username("Перевір нікнейм soxoj") == "soxoj"
    assert extract_username("username: @test_user") == "test_user"
    assert extract_username("без нікнейма") is None
