from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.enums import Intent


@dataclass(frozen=True)
class ToolSpec:
    name: str
    server: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    side_effect: bool = False


_URL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"url": {"type": "string", "minLength": 1, "maxLength": 4096}},
    "required": ["url"],
    "additionalProperties": False,
}
_DOMAIN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"domain": {"type": "string", "minLength": 1, "maxLength": 253}},
    "required": ["domain"],
    "additionalProperties": False,
}
_QUERY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 4096}},
    "required": ["query"],
    "additionalProperties": False,
}
_UUID_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"uuid": {"type": "string", "minLength": 1, "maxLength": 64}},
    "required": ["uuid"],
    "additionalProperties": False,
}
_EMAIL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"email": {"type": "string", "minLength": 3, "maxLength": 320}},
    "required": ["email"],
    "additionalProperties": False,
}
_USERNAME_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"username": {"type": "string", "minLength": 2, "maxLength": 64}},
    "required": ["username"],
    "additionalProperties": False,
}
_SUBMIT_URLSCAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "minLength": 1, "maxLength": 4096},
        "visibility": {
            "type": "string",
            "enum": ["unlisted", "public", "private"],
            "default": "unlisted",
        },
    },
    "required": ["url"],
    "additionalProperties": False,
}


_EMPTY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
}
_QUARANTINE_FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string", "minLength": 1, "maxLength": 512},
        "file_name": {"type": "string", "minLength": 1, "maxLength": 255},
    },
    "required": ["path", "file_name"],
    "additionalProperties": False,
}


def _ID_SCHEMA(field_name: str) -> dict[str, Any]:  # noqa: N802
    return {
        "type": "object",
        "properties": {field_name: {"type": "string", "minLength": 1, "maxLength": 200}},
        "required": [field_name],
        "additionalProperties": False,
    }


TOOL_TIMEOUTS_S: dict[str, float] = {
    "vt_file_report": 45,
    "vt_analysis": 45,
    "vt_upload_file": 960,
    "triage_submit": 960,
    "triage_status": 30,
    "triage_report": 30,
    # Maigret stops itself after MAIGRET_HARD_TIMEOUT_S (20 s by default); leave it room.
    "username_search": 30,
}


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            "vt_url_report",
            "virustotal",
            "Читає наявний звіт VirusTotal для URL: кількість шкідливих і підозрілих рушіїв, "
            "категорії, дату аналізу. Не створює нове сканування.",
            _URL_SCHEMA,
        ),
        ToolSpec(
            "vt_domain_report",
            "virustotal",
            "Читає репутацію домену у VirusTotal, дату створення, статистику та останній "
            "HTTPS-сертифікат.",
            _DOMAIN_SCHEMA,
        ),
        ToolSpec(
            "vt_file_report",
            "virustotal",
            "Читає наявний звіт VirusTotal для файлу за SHA-256: кількість шкідливих рушіїв, "
            "тип файлу, цифровий підпис і назву загрози. Сам файл не надсилається.",
            {
                "type": "object",
                "properties": {
                    "sha256": {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"},
                },
                "required": ["sha256"],
                "additionalProperties": False,
            },
        ),
        ToolSpec("vt_configured", "virustotal", "Чи налаштовано ключ VirusTotal.", _EMPTY_SCHEMA),
        ToolSpec(
            "vt_upload_file",
            "virustotal",
            "Надсилає файл з карантину у VirusTotal. Побічний ефект: файл стає доступним "
            "VirusTotal. Лише після згоди користувача.",
            _QUARANTINE_FILE_SCHEMA,
            side_effect=True,
        ),
        ToolSpec(
            "vt_analysis",
            "virustotal",
            "Стан аналізу надісланого файлу у VirusTotal.",
            _ID_SCHEMA("analysis_id"),
        ),
        ToolSpec("triage_configured", "triage", "Чи налаштовано ключ Triage.", _EMPTY_SCHEMA),
        ToolSpec(
            "triage_submit",
            "triage",
            "Надсилає файл з карантину в пісочницю Triage. Побічний ефект: файл запускають "
            "у VM Triage. Лише після згоди користувача.",
            _QUARANTINE_FILE_SCHEMA,
            side_effect=True,
        ),
        ToolSpec(
            "triage_status", "triage", "Стан аналізу в пісочниці Triage.", _ID_SCHEMA("sample_id")
        ),
        ToolSpec(
            "triage_report",
            "triage",
            "Підсумок поведінки файлу в пісочниці Triage.",
            _ID_SCHEMA("sample_id"),
        ),
        ToolSpec(
            "vt_submit_url",
            "virustotal",
            "Запускає нове сканування URL у VirusTotal. Побічний ефект: URL стає відомим "
            "VirusTotal. Виконується лише після згоди користувача.",
            _URL_SCHEMA,
            side_effect=True,
        ),
        ToolSpec(
            "urlscan_configured",
            "urlscan",
            "Чи налаштовано ключ URLScan для нових сканувань.",
            _EMPTY_SCHEMA,
        ),
        ToolSpec(
            "urlscan_search",
            "urlscan",
            "Шукає наявні публічні сканування URLScan за доменом або URL: дата, вердикт, скриншот.",
            _QUERY_SCHEMA,
        ),
        ToolSpec(
            "urlscan_submit",
            "urlscan",
            "Запускає нове сканування URLScan. Побічний ефект: URL стає відомим URLScan. "
            "Типово visibility=unlisted. Лише після згоди користувача.",
            _SUBMIT_URLSCAN_SCHEMA,
            side_effect=True,
        ),
        ToolSpec(
            "urlscan_result",
            "urlscan",
            "Читає результат сканування URLScan за uuid: вердикт, перенаправлення, домени, "
            "IP-адреси, скриншот.",
            _UUID_SCHEMA,
        ),
        ToolSpec(
            "hibp_breaches",
            "hibp",
            "Перевіряє пошту у Have I Been Pwned: назви витоків, дати, типи даних. "
            "Повна адреса не повертається моделі.",
            _EMAIL_SCHEMA,
        ),
        ToolSpec(
            "domain_rdap",
            "domain",
            "Читає RDAP: дату реєстрації, реєстратора, термін дії та статус домену.",
            _DOMAIN_SCHEMA,
        ),
        ToolSpec(
            "domain_dns",
            "domain",
            "Читає DNS-записи A, MX і NS домену.",
            _DOMAIN_SCHEMA,
        ),
        ToolSpec(
            "domain_txt",
            "domain",
            "Читає TXT, SPF, DMARC, MX і DNSSEC для аудиту поштової безпеки домену.",
            _DOMAIN_SCHEMA,
        ),
        ToolSpec(
            "username_search",
            "username",
            "Шукає публічні акаунти за нікнеймом на популярних сайтах. Повертає лише "
            "факт наявності профілю та посилання; не доводить, що акаунт належить людині.",
            _USERNAME_SCHEMA,
        ),
    )
}

DOMAIN_TOOLS: tuple[str, ...] = ("vt_domain_report", "domain_rdap", "domain_dns")
URL_TOOLS: tuple[str, ...] = ("vt_url_report", "urlscan_search", "urlscan_result", *DOMAIN_TOOLS)

INTENT_TOOLS: dict[Intent, tuple[str, ...]] = {
    Intent.URL: URL_TOOLS,
    Intent.DOMAIN: DOMAIN_TOOLS,
    Intent.EMAIL: ("hibp_breaches",),
    Intent.MESSAGE: URL_TOOLS,
    Intent.USERNAME: ("username_search",),
    Intent.ADVICE: (),
    Intent.HISTORY: (),
    Intent.SMALL_TALK: (),
}

LOCAL_ANALYSES: dict[Intent, tuple[str, ...]] = {
    Intent.URL: ("normalize_url", "ssrf_guard", "lookalike_check"),
    Intent.DOMAIN: ("normalize_domain", "lookalike_check"),
    Intent.EMAIL: ("mask_email", "hash_target"),
    Intent.MESSAGE: ("extract_links", "message_cues", "lookalike_check"),
    Intent.USERNAME: ("normalize_username", "hash_target"),
    Intent.ADVICE: (),
    Intent.HISTORY: (),
    Intent.SMALL_TALK: (),
}


def allowed_tool_names(intent: Intent, *, include_side_effects: bool = False) -> tuple[str, ...]:
    names = INTENT_TOOLS.get(intent, ())
    if include_side_effects:
        return names
    return tuple(name for name in names if not TOOLS[name].side_effect)


def model_tool_specs(intent: Intent) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for name in allowed_tool_names(intent):
        tool = TOOLS[name]
        specs.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            }
        )
    return specs
