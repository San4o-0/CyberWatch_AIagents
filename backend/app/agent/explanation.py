from __future__ import annotations

import re
from typing import Any

from app.agent.signals import numbers_in
from app.analysis.abuse import contains_profanity
from app.analysis.message_cues import CUE_LABELS
from app.analysis.risk_score import Impact, RiskResult, RiskSignal
from app.enums import CheckKind, RiskLevel
from app.schemas.chat import (
    BreachItem,
    Finding,
    Report,
    UsernameAccount,
    UsernameUnresolved,
)

DEFAULT_LIMITATIONS = (
    "Перевірка спирається на зовнішні бази та не гарантує виявлення всіх загроз. "
    "Сервіси не відкривають сторінку, тому не бачать усіх її змін. Відсутність "
    "спрацювань не означає, що сайт безпечний."
)

_ALLOWED_CONSTANT_NUMBERS = frozenset({1, 2, 3, 4, 5, 7, 8, 10, 20, 24, 30, 60, 90})


def _clean(value: Any, *, max_length: int = 2000) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_length]


def signal_fact(signal: RiskSignal) -> str:
    text = _signal_fact(signal)
    member = signal.value.get("member")
    if not member:
        return text
    return f"Файл в архіві «{member}». {text}"


def _signal_fact(signal: RiskSignal) -> str:
    value = signal.value
    if signal.signal_id == "vt_url_reputation":
        malicious = int(value.get("malicious") or 0)
        suspicious = int(value.get("suspicious") or 0)
        return f"VirusTotal: {malicious} рушіїв позначили URL шкідливим, {suspicious} — підозрілим."
    if signal.signal_id == "urlscan_verdict":
        return "URLScan: сканування позначене як шкідливе."
    if signal.signal_id == "domain_new":
        age = value.get("age_days")
        return f"Домен створено зовсім недавно: {age} днів тому."
    if signal.signal_id == "lookalike_brand":
        brand = value.get("brand") or "відомий бренд"
        domain = value.get("brand_domain") or ""
        reason = value.get("reason")
        suffix = {
            "distance": " (схожість або гомогліфи)",
            "homoglyph": " (схожість або гомогліфи)",
            "brand_keyword": " (назва бренду з додатковими словами в адресі)",
        }.get(str(reason), "")
        return f"Домен схожий на {brand} ({domain}), але йому не належить{suffix}."
    if signal.signal_id == "urlscan_redirect":
        return "Сканування URLScan показало перенаправлення на інший домен."
    if signal.signal_id == "https_certificate":
        if value.get("reason") == "no_certificate":
            return "Не знайдено чинного HTTPS-сертифіката для домену."
        if value.get("reason") == "new_certificate":
            return f"HTTPS-сертифікат видано недавно: {value.get('age_days')} днів тому."
        return "Сайт використовує незахищене з'єднання HTTP."
    if signal.signal_id == "message_manipulation":
        return "У повідомленні є ознаки соціальної інженерії."
    if signal.signal_id == "email_breaches":
        count = value.get("count") or 0
        names = value.get("breaches") or []
        label = ", ".join(str(name) for name in names[:5])
        return f"Пошта з'являється у {count} відомих витоках: {label}."
    if signal.signal_id == "username_accounts":
        count = value.get("count") or 0
        sites = value.get("sites") or []
        label = ", ".join(str(site) for site in sites[:5])
        return f"Maigret: нікнейм знайдено на {count} сайтах: {label}."
    if signal.signal_id == "domain_not_found":
        return (
            "Такого домену не існує: DNS не знаходить адреси. Сторінка не відкриється — "
            "можливо, це помилка в адресі або домен уже видалили."
        )
    if signal.signal_id == "pe_injection":
        apis = ", ".join(value.get("apis") or [])
        return f"Програма вміє впроваджувати код в інші процеси ({apis})."
    if signal.signal_id == "pe_keylogger":
        apis = ", ".join(value.get("apis") or [])
        return f"Програма може перехоплювати натискання клавіш ({apis})."
    if signal.signal_id == "pe_downloader":
        apis = ", ".join(value.get("apis") or [])
        return f"Програма вміє завантажувати інші файли з інтернету ({apis})."
    if signal.signal_id == "pe_packed":
        hints = ", ".join(value.get("hints") or []) or "висока ентропія коду"
        return (
            f"Програма запакована або зашифрована ({hints}). Так часто ховають шкідливий код, "
            "хоча буває й у звичайних програмах."
        )
    if signal.signal_id == "archive_bomb":
        return (
            "Архів підозріло сильно стиснутий (схоже на zip-бомбу), тому частину файлів "
            "не розпаковано."
        )
    if signal.signal_id == "archive_encrypted":
        password = value.get("password")
        suffix = f" (стандартний пароль «{password}»)" if password else ""
        return f"Архів захищений паролем{suffix}. Так шахраї обходять антивірусну перевірку пошти."
    if signal.signal_id == "antivirus_detection":
        engine = value.get("engine") or "ClamAV"
        signatures = ", ".join(value.get("signatures") or []) or "шкідливий файл"
        return f"Антивірус {engine} знайшов сигнатуру шкідливого ПЗ: {signatures}."
    if signal.signal_id == "vt_file_reputation":
        malicious = int(value.get("malicious") or 0)
        suspicious = int(value.get("suspicious") or 0)
        threat_label = value.get("threat_label")
        threat = f" Загроза: {threat_label}." if threat_label else ""
        return (
            f"VirusTotal: {malicious} антивірусів позначили файл шкідливим, "
            f"{suspicious} — підозрілим.{threat}"
        )
    if signal.signal_id == "file_double_extension":
        return (
            f"Подвійне розширення: файл видає себе за .{value.get('shown_as')}, "
            f"а насправді це .{value.get('real_extension')} — програма або скрипт."
        )
    if signal.signal_id == "file_bidi_trick":
        return (
            "У назві файлу є невидимий символ, що перевертає текст: справжнє розширення "
            "приховано. Це типовий прийом для маскування програм."
        )
    if signal.signal_id == "file_disguised_executable":
        return (
            f"Насправді це виконувана програма, хоча розширення — {value.get('extension')}. "
            "Файл замаскований."
        )
    if signal.signal_id == "file_script":
        return (
            f"Це скрипт або ярлик (.{value.get('extension')}): він може виконати команди "
            "на комп'ютері одразу після відкриття."
        )
    if signal.signal_id == "file_rare_executable":
        return (
            f"Це програма рідкісного типу (.{value.get('extension')}): звичайний софт так "
            "не поширюють, у таких файлах часто ховають шкідливий код."
        )
    if signal.signal_id == "file_executable":
        return (
            f"Це програма (.{value.get('extension')}): запускайте її, лише якщо завантажили "
            "з офіційного сайту розробника."
        )
    if signal.signal_id == "file_macro":
        return (
            f"Документ із макросами (.{value.get('extension')}): макроси можуть запустити "
            "шкідливий код."
        )
    if signal.signal_id == "file_disk_image":
        return (
            f"Образ диска (.{value.get('extension')}): у таких файлах часто ховають програми, "
            "щоб обійти захист пошти й браузера."
        )
    if signal.signal_id.startswith("script_"):
        language = {
            "batch": "командний файл (.bat/.cmd)",
            "powershell": "скрипт PowerShell",
            "shell": "shell-скрипт",
            "vbscript": "скрипт VBScript",
            "python": "скрипт Python",
        }.get(str(value.get("language")), "скрипт")
        texts = {
            "script_encoded_command": (
                f"У {language} є закодована або обфускована команда — так часто ховають "
                "шкідливий код."
            ),
            "script_download": f"{language.capitalize()} завантажує щось з інтернету.",
            "script_hidden_execution": (
                f"{language.capitalize()} запускає команди приховано або в обхід політики запуску."
            ),
            "script_persistence": (
                f"{language.capitalize()} додає себе або інший код в автозапуск."
            ),
            "script_defense_evasion": (
                f"{language.capitalize()} намагається вимкнути захист або стерти журнали."
            ),
            "script_credential_access": (
                f"{language.capitalize()} звертається до паролів або системних секретів."
            ),
        }
        matches = "; ".join(str(item) for item in value.get("matches") or [])
        suffix = f" Приклади: {matches}." if matches else ""
        return texts.get(signal.signal_id, f"У {language} є підозрілі команди.") + suffix
    if signal.signal_id == "email_domain_missing":
        return (
            f"Домену пошти {value.get('domain')} не існує — на таку адресу не можна надіслати "
            "лист. Якщо лист прийшов «з неї», відправника підроблено."
        )
    if signal.signal_id == "email_no_mx":
        return f"Домен {value.get('domain')} не приймає пошту: у нього немає MX-записів."
    if signal.signal_id == "email_disposable":
        return (
            f"{value.get('domain')} — сервіс одноразової пошти. Такі адреси не використовують "
            "для справжніх акаунтів, банків чи держсервісів."
        )
    if signal.signal_id == "email_domain_lookalike":
        return (
            f"Домен {value.get('domain')} схожий на {value.get('imitates')}, але це інший домен — "
            "типовий прийом шахраїв."
        )
    if signal.signal_id == "risky_tld":
        return f"Домен у зоні .{value.get('tld')}, яку часто використовують для фішингу."
    if signal.signal_id == "phishing_keywords":
        words = ", ".join(str(word) for word in value.get("words") or [])
        return f"В адресі є слова, типові для фішингових сайтів: {words}."
    return "Знайдено підозрілу ознаку."


def _email_source(result: RiskResult) -> str:
    for candidate in ("XposedOrNot", "HIBP"):
        if candidate in result.sources_answered:
            return candidate
    return "Сервіс перевірки витоків"


def _optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _breach_fields(
    email_signal: RiskSignal | None,
) -> tuple[list[BreachItem], int | None, str | None]:
    if email_signal is None:
        return [], None, None
    details = email_signal.value.get("breach_details")
    items: list[BreachItem] = []
    if isinstance(details, list):
        for item in details:
            if not isinstance(item, dict):
                continue
            classes = item.get("data_classes")
            items.append(
                BreachItem(
                    name=str(item["name"]) if item.get("name") is not None else None,
                    title=str(item["title"]) if item.get("title") is not None else None,
                    domain=str(item["domain"]) if item.get("domain") is not None else None,
                    breach_date=(
                        str(item["breach_date"]) if item.get("breach_date") is not None else None
                    ),
                    added_date=(
                        str(item["added_date"]) if item.get("added_date") is not None else None
                    ),
                    pwn_count=_optional_int(item.get("pwn_count")),
                    data_classes=(
                        [str(value) for value in classes] if isinstance(classes, list) else []
                    ),
                    is_verified=(
                        item.get("is_verified")
                        if isinstance(item.get("is_verified"), bool)
                        else None
                    ),
                    is_sensitive=(
                        item.get("is_sensitive")
                        if isinstance(item.get("is_sensitive"), bool)
                        else None
                    ),
                    is_spam_list=(
                        item.get("is_spam_list")
                        if isinstance(item.get("is_spam_list"), bool)
                        else None
                    ),
                    description=(
                        str(item["description"]) if item.get("description") is not None else None
                    ),
                    disclosure_url=(
                        str(item["disclosure_url"])
                        if item.get("disclosure_url") is not None
                        else None
                    ),
                    attribution=(
                        str(item["attribution"]) if item.get("attribution") is not None else None
                    ),
                    is_malware=(
                        item.get("is_malware") if isinstance(item.get("is_malware"), bool) else None
                    ),
                    is_fabricated=(
                        item.get("is_fabricated")
                        if isinstance(item.get("is_fabricated"), bool)
                        else None
                    ),
                    is_retired=(
                        item.get("is_retired") if isinstance(item.get("is_retired"), bool) else None
                    ),
                    is_subscription_free=(
                        item.get("is_subscription_free")
                        if isinstance(item.get("is_subscription_free"), bool)
                        else None
                    ),
                    industry=(str(item["industry"]) if item.get("industry") is not None else None),
                )
            )
    count = email_signal.value.get("count")
    return items, _optional_int(count), email_signal.source


def _username_fields(
    username_signal: RiskSignal | None,
) -> tuple[list[UsernameAccount], int | None, str | None, list[UsernameUnresolved]]:
    if username_signal is None:
        return [], None, None, []
    accounts_raw = username_signal.value.get("accounts")
    items: list[UsernameAccount] = []
    if isinstance(accounts_raw, list):
        for item in accounts_raw:
            if not isinstance(item, dict):
                continue
            site = str(item.get("site") or "").strip()
            if not site:
                continue
            tags = item.get("tags")
            rank = item.get("rank")
            items.append(
                UsernameAccount(
                    site=site,
                    url=str(item["url"]) if item.get("url") is not None else None,
                    tags=[str(tag) for tag in tags] if isinstance(tags, list) else [],
                    rank=rank if isinstance(rank, int) else None,
                )
            )
    unresolved_items: list[UsernameUnresolved] = []
    unresolved_raw = username_signal.value.get("unresolved")
    if isinstance(unresolved_raw, list):
        for item in unresolved_raw:
            if not isinstance(item, dict):
                continue
            site = str(item.get("site") or "").strip()
            if not site:
                continue
            rank = item.get("rank")
            unresolved_items.append(
                UsernameUnresolved(
                    site=site,
                    status=str(item["status"]) if item.get("status") is not None else None,
                    rank=rank if isinstance(rank, int) else None,
                )
            )
    count = _optional_int(username_signal.value.get("count"))
    return items, count, username_signal.source, unresolved_items


def template_report(
    result: RiskResult,
    *,
    kind: CheckKind,
    warnings: list[str] | None = None,
) -> Report:
    findings: list[Finding] = []
    for signal in result.signals:
        if signal.signal_id == "message_manipulation":
            cues = signal.value.get("cues")
            if isinstance(cues, list):
                for cue in cues:
                    if not isinstance(cue, dict):
                        continue
                    cue_id = str(cue.get("cue_id") or "")
                    quote = str(cue.get("quote") or "")
                    findings.append(
                        Finding(
                            signal_id=signal.signal_id,
                            text=f"Ознака маніпуляції: {CUE_LABELS.get(cue_id, cue_id)}.",
                            quote=quote,
                            source=signal.source,
                        )
                    )
            continue
        if signal.signal_id == "email_breaches":
            details = signal.value.get("breach_details")
            if isinstance(details, list) and details:
                for item in details:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "невідомий сервіс")
                    date = str(item.get("breach_date") or "дата невідома")
                    classes = item.get("data_classes")
                    class_text = (
                        ", ".join(str(value) for value in classes)
                        if isinstance(classes, list)
                        else "типи даних невідомі"
                    )
                    findings.append(
                        Finding(
                            signal_id=signal.signal_id,
                            text=f"{name} ({date}): {class_text}.",
                            source=signal.source,
                        )
                    )
                continue
        findings.append(
            Finding(
                signal_id=signal.signal_id,
                text=signal_fact(signal),
                source=signal.source,
            )
        )

    email_signal = next(
        (signal for signal in result.signals if signal.signal_id == "email_breaches"),
        None,
    )
    username_signal = next(
        (signal for signal in result.signals if signal.signal_id == "username_accounts"),
        None,
    )
    breaches, breach_count, breach_source = _breach_fields(email_signal)
    accounts, account_count, account_source, username_unresolved = _username_fields(username_signal)
    account_checked = (
        _optional_int(username_signal.value.get("checked")) if username_signal else None
    )
    account_answered = (
        _optional_int(username_signal.value.get("answered")) if username_signal else None
    )
    if kind is CheckKind.EMAIL and result.sources_answered:
        if breach_source is None:
            breach_source = _email_source(result)
        if breach_count is None:
            breach_count = 0
    if kind is CheckKind.USERNAME:
        if account_source is None:
            account_source = "Maigret"
        if account_count is None:
            account_count = 0
    if kind is CheckKind.USERNAME and account_count:
        summary = (
            f"Нікнейм знайдено на {account_count} перевірених сайтах. Це не означає, що "
            "акаунти належать вам або що вони становлять загрозу, але збільшує цифровий "
            "слід. Перегляньте список і закрийте зайві акаунти."
        )
    elif kind is CheckKind.USERNAME and result.level is RiskLevel.UNKNOWN:
        summary = (
            "Недостатньо даних, щоб оцінити цифровий слід нікнейма: перевірені сайти "
            "не дали однозначної відповіді."
        )
    elif kind is CheckKind.USERNAME:
        summary = (
            "Нікнейм не знайдено на перевірених сайтах. Це не гарантує, що акаунтів "
            "немає: частина сайтів могла бути недоступною або не входити до перевірки."
        )
    elif kind is CheckKind.EMAIL and email_signal is not None:
        email_value = email_signal.value
        if result.level is RiskLevel.HIGH:
            summary = (
                "Пошта є у витоках, де були паролі або фінансові дані. "
                "Змініть пароль у цих сервісах і ввімкніть двофакторну автентифікацію."
            )
        elif result.level is RiskLevel.MEDIUM:
            summary = (
                "Пошта є у відомих витоках. Перевірте, які саме дані там були, "
                "і змініть паролі у важливих сервісах."
            )
        else:
            summary = (
                "Пошта є у витоках, але серед типів даних не було паролів. "
                "Все одно перевірте налаштування безпеки акаунтів."
            )
        if email_value.get("most_recent"):
            summary += f" Найновіший витік: {email_value['most_recent']}."
    elif kind is CheckKind.EMAIL and result.level is RiskLevel.LOW:
        provider = _email_source(result)
        summary = (
            f"{provider} не знайшов цю пошту у відомих витоках. Це не гарантує, "
            "що акаунт ніколи не був скомпрометований."
        )
    elif kind is CheckKind.FILE and result.level is RiskLevel.HIGH:
        summary = (
            "Файл має серйозні ознаки загрози. Не відкривайте його і не запускайте; "
            "якщо вже відкривали — перевірте комп'ютер антивірусом."
        )
    elif kind is CheckKind.FILE and result.level is RiskLevel.MEDIUM:
        summary = (
            "Файл має підозрілі ознаки. Не відкривайте його, якщо не чекали або не "
            "впевнені у джерелі."
        )
    elif result.level is RiskLevel.HIGH:
        summary = (
            "Виявлено серйозні ознаки загрози. Не переходьте за посиланням, не вводьте "
            "пароль, код з SMS або дані картки."
        )
    elif result.level is RiskLevel.MEDIUM:
        summary = (
            "Є підозрілі ознаки. Не вводьте особисті дані, поки не перевірите сайт або "
            "повідомлення через офіційний канал."
        )
    elif result.level is RiskLevel.UNKNOWN:
        summary = (
            "Недостатньо даних, щоб оцінити ризик. Це не означає, що об'єкт безпечний: "
            "перевірте його через офіційний сайт або застосунок."
        )
    else:
        summary = (
            "Сервіси не знайшли відомих ознак шкоди. Це не гарантує безпеки: "
            "перевіряйте адресу та не вводьте зайвих даних."
        )

    recommendations: list[str] = []
    if kind in {CheckKind.URL, CheckKind.MESSAGE, CheckKind.DOMAIN}:
        recommendations.extend(
            [
                "Перевірте адресу сайту вручну або через офіційний застосунок установи.",
                "Не вводьте пароль, код підтвердження чи дані картки на незнайомих сторінках.",
            ]
        )
    signal_ids = {signal.signal_id for signal in result.signals}
    if kind is CheckKind.FILE:
        recommendations.extend(
            [
                "Не відкривайте файл, якщо не чекали його або не впевнені у відправнику.",
                "Завантажуйте програми лише з офіційних сайтів розробників.",
            ]
        )
        if "file_macro" in signal_ids:
            recommendations.append(
                "Відкрийте документ у режимі захищеного перегляду й не вмикайте макроси."
            )
        if signal_ids & {"file_double_extension", "file_bidi_trick", "file_disguised_executable"}:
            recommendations.append(
                "Файл замаскований: видаліть його і не пересилайте іншим; якщо вже запустили — "
                "перевірте комп'ютер антивірусом і змініть паролі з іншого пристрою."
            )
        if any(signal_id.startswith("script_") for signal_id in signal_ids):
            recommendations.append(
                "У скрипті знайдено підозрілі команди: не запускайте його, поки не переглянете "
                "вміст у текстовому редакторі й не переконаєтеся, що він безпечний."
            )
        if "antivirus_detection" in signal_ids:
            recommendations.append(
                "Антивірус виявив загрозу: не відкривайте файл, видаліть його та перевірте "
                "комп'ютер повним скануванням."
            )
    if signal_ids & {"email_domain_missing", "email_domain_lookalike"}:
        recommendations.append(
            "Не відповідайте на листи з цієї адреси й не переходьте за посиланнями з них: "
            "справжні сервіси пишуть зі своїх офіційних доменів."
        )
    if "email_disposable" in signal_ids:
        recommendations.append(
            "Для банку, держсервісів і важливих акаунтів використовуйте постійну пошту, "
            "а не одноразову."
        )
    if kind is CheckKind.EMAIL and (
        email_signal is not None or not signal_ids & {"email_domain_missing"}
    ):
        recommendations.extend(
            [
                "Змініть пароль у сервісах, які з'явилися у витоках, і ввімкніть "
                "двофакторну автентифікацію.",
                "Перевірте, чи не використовуєте той самий пароль на інших сайтах.",
                "Не переходьте за посиланнями з листів про «термінове оновлення пароля».",
            ]
        )
    if kind is CheckKind.USERNAME:
        recommendations.extend(
            [
                "Перегляньте знайдені акаунти й переконайтеся, що кожен із них ваш.",
                "Закрийте або видаліть старі акаунти, якими ви не користуєтесь.",
                "Увімкніть двофакторну автентифікацію на важливих акаунтах.",
                "Не використовуйте один нікнейм разом із відкритими особистими даними.",
            ]
        )
    if email_signal is not None:
        email_value = email_signal.value
        if email_value.get("has_credentials"):
            recommendations.append(
                "У витоках були паролі: змініть пароль на пошті та на всіх сайтах, "
                "де використовувався той самий пароль."
            )
        if email_value.get("has_financial"):
            recommendations.append(
                "У витоках були фінансові дані: перевірте операції та зверніться до банку."
            )
        if email_value.get("has_identity"):
            recommendations.append(
                "У витоках були персональні дані: оновіть пароль, 2FA і перевірте "
                "підозрілі входи в акаунти."
            )
    if any(signal.signal_id == "lookalike_brand" for signal in result.signals):
        recommendations.append(
            "Схоже на підробку бренду: перейдіть на офіційний сайт, набравши адресу вручну."
        )
    if any(signal.signal_id == "domain_not_found" for signal in result.signals):
        recommendations.append(
            "Перевірте, чи правильно написана адреса; якщо посилання прийшло в повідомленні, "
            "не довіряйте відправнику."
        )
    if any(signal.signal_id == "message_manipulation" for signal in result.signals):
        recommendations.append(
            "Не відповідайте на повідомлення і не переходьте за посиланнями; "
            "зв'яжіться з установою за офіційним номером."
        )
    if any(signal.signal_id == "email_breaches" for signal in result.signals):
        recommendations.append(
            "Якщо ви використовували цю пошту в банку — зверніться до банку та перевірте операції."
        )

    limitations = DEFAULT_LIMITATIONS
    if kind is CheckKind.EMAIL and email_signal is not None:
        provider = _email_source(result)
        limitations += (
            f" {provider} показує лише факти відомих витоків; він не знає, чи це ваш поточний "
            "пароль і чи змінювали ви його після витоку."
        )
    if kind is CheckKind.USERNAME:
        limitations += (
            " Maigret перевіряє лише частину популярних сайтів і може пропускати акаунти; "
            "сайти можуть блокувати перевірку або показувати CAPTCHA. Наявність профілю "
            "не доводить, що він належить конкретній людині."
        )
    if warnings:
        limitations = f"{limitations} Недоступні або неповні джерела: {'; '.join(warnings)}."

    return Report(
        risk_level=result.level,
        summary=summary,
        findings=findings,
        recommendations=list(dict.fromkeys(recommendations))[:6],
        limitations=limitations,
        sources=result.sources_answered,
        sources_failed=result.sources_failed,
        breaches=breaches,
        breach_count=breach_count,
        breach_source=breach_source,
        accounts=accounts,
        account_count=account_count,
        account_source=account_source,
        account_checked=account_checked,
        account_answered=account_answered,
        username_unresolved=username_unresolved,
    )


def _valid_quote(signal: RiskSignal, quote: str, message_text: str | None) -> bool:
    if not message_text or quote not in message_text:
        return False
    quotes = signal.value.get("quotes")
    return not (isinstance(quotes, list) and quote not in quotes)


def _numbers_match(text: str, signals: list[RiskSignal]) -> bool:
    allowed = set(_ALLOWED_CONSTANT_NUMBERS)
    for signal in signals:
        allowed |= numbers_in(signal.value)
    return all(int(match.group(0)) in allowed for match in re.finditer(r"\d+", text))


def validate_explanation(
    raw: dict[str, Any],
    signals: list[RiskSignal],
    *,
    level: RiskLevel,
    sources: list[str],
    sources_failed: list[str] | None = None,
    message_text: str | None = None,
) -> Report | None:
    if not isinstance(raw, dict):
        return None
    summary = _clean(raw.get("summary"))
    limitations = _clean(raw.get("limitations"), max_length=4000)
    recommendations_raw = raw.get("recommendations")
    findings_raw = raw.get("findings")
    if not summary or not limitations or not isinstance(recommendations_raw, list):
        return None
    if not isinstance(findings_raw, list):
        return None

    recommendations = [
        _clean(item, max_length=500) for item in recommendations_raw if _clean(item, max_length=500)
    ][:6]
    if not recommendations:
        return None

    signal_map = {signal.signal_id: signal for signal in signals}
    findings: list[Finding] = []
    for item in findings_raw[:12]:
        if not isinstance(item, dict):
            return None
        signal_id = _clean(item.get("signal_id"), max_length=64)
        text = _clean(item.get("text"), max_length=500)
        quote = _clean(item.get("quote"), max_length=500) or None
        signal = signal_map.get(signal_id)
        if signal is None or not text:
            return None
        if signal.signal_id == "message_manipulation":
            if quote is None or not _valid_quote(signal, quote, message_text):
                return None
        else:
            quote = None
        findings.append(
            Finding(
                signal_id=signal_id,
                text=text,
                quote=quote,
                source=signal.source,
            )
        )

    if signals and not findings:
        return None
    if any(signal.impact in {Impact.HIGH, Impact.MEDIUM} for signal in signals) and not findings:
        return None

    all_text = " ".join(
        [summary, limitations, *recommendations, *(finding.text for finding in findings)]
    )
    if not _numbers_match(all_text, signals):
        return None
    if contains_profanity(all_text):
        return None

    lowered = summary.lower()
    if (
        level in {RiskLevel.HIGH, RiskLevel.MEDIUM}
        and "безпечн" in lowered
        and not re.search(r"(не\s+є\s+безпечн|небезпечн|не\s+можна\s+вважати\s+безпечн)", lowered)
    ):
        return None

    email_signal = next(
        (signal for signal in signals if signal.signal_id == "email_breaches"),
        None,
    )
    username_signal = next(
        (signal for signal in signals if signal.signal_id == "username_accounts"),
        None,
    )
    breaches, breach_count, breach_source = _breach_fields(email_signal)
    accounts, account_count, account_source, username_unresolved = _username_fields(username_signal)
    account_checked = (
        _optional_int(username_signal.value.get("checked")) if username_signal else None
    )
    account_answered = (
        _optional_int(username_signal.value.get("answered")) if username_signal else None
    )
    if email_signal is None and sources:
        breach_source = next(
            (candidate for candidate in ("XposedOrNot", "HIBP") if candidate in sources),
            None,
        )
        if breach_source is not None:
            breach_count = 0
    if username_signal is None and "Maigret" in sources:
        account_source = "Maigret"
        account_count = 0
    return Report(
        risk_level=level,
        summary=summary,
        findings=findings,
        recommendations=recommendations,
        limitations=limitations,
        sources=sources,
        sources_failed=sources_failed or [],
        breaches=breaches,
        breach_count=breach_count,
        breach_source=breach_source,
        accounts=accounts,
        account_count=account_count,
        account_source=account_source,
        account_checked=account_checked,
        account_answered=account_answered,
        username_unresolved=username_unresolved,
    )
