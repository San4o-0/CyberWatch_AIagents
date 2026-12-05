# CHANGE-SPEC

Специфікація змін до фінальної версії. Повне ТЗ: [CyberWatch_TZ.pdf](CyberWatch_TZ.pdf).

## Рішення щодо відкритих питань (розділ 17 ТЗ)

| Питання | Рішення |
|---|---|
| Модель ШІ | `OPENAI_MODEL`, типово `gpt-4o-mini`; будь-яка OpenAI-сумісна модель через `OPENAI_BASE_URL`. Без ключа працює детермінований режим. |
| Реєстрація | Повна реєстрація/вхід (FR-10) + окремий демо-акаунт `demo@cyberwatch.local`. |
| HIBP для справжніх адрес | Для демо — тестовий ключ і `@hibp-integration-tests.com`; платний Core 1 не купується. |
| Vue чи React | Vue 3 + TypeScript + Vite. |
| Прогрес довгих перевірок | Індикатор етапів у чаті; контракт `POST /chat` лишається синхронним. |
| Eval-дані | Офлайн-фікстури в `evals/recordings/`; живий прогін — окремо з ключами. |

## Обсяг фінальної версії

Реалізовано MVP M1–M10:

- чат із контекстом розмови (таблиці `conversations`, `chat_messages`);
- URL: наявні звіти VirusTotal/URLScan, згода на submit, URLScan `unlisted`;
- домен: RDAP, DNS, VirusTotal, lookalike (Levenshtein, гомогліфи, punycode);
- пошта: HIBP, маска й хеш, повна адреса не передається моделі;
- повідомлення: витягування посилань, ознаки маніпуляції з дослівними цитатами;
- детермінований `risk_score` і шаблонний звіт;
- JWT-авторизація, історія, видалення, ізоляція користувачів;
- деградація: `partial`, `refused`, `budget_exceeded`, `failed`, `awaiting_consent`;
- Vue 3 UI: чат, звіт, картка згоди, історія, мобільна верстка;
- офлайн-evals і CI-гейт, JSON-логи, `/metrics`, `/health`;
- ADR, release manifest, інструкція відкату.

## Розширення: пасивний аудит сайту

Додано `/audit` і вкладку «Аудит сайту»:

- HTTPS, TLS-сертифікат;
- HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy;
- прапорці cookies, CORS, Server/X-Powered-By;
- RDAP, DNS, SPF, DMARC, DNSSEC;
- сторонні домени/IP, трекери за категоріями (аналітика, реклама, соцмережі, CDN,
  платежі, моніторинг), ASN/хостинг, DNS- і MX-провайдери;
- URLScan submit — лише з `allow_urlscan=true`, типово `unlisted`, з polling;
- потенційні точки входу з URLScan — лише інформаційно;
- окрема таблиця `site_audits`, історія `/audits`.

Це пасивний режим: backend не відкриває сторінку й не надсилає атакуючі payloads.
SQL injection, XSS, brute force, packet spoofing і port scan не перевіряються.

## Поза обсягом

- Telegram-бот;
- серверна генерація PDF (є друк/збереження PDF з браузера);
- платний HIBP Core 1;
- перевірка паролів і файлів.

## Відомі обмеження

- Офлайн-фікстури синтетичні; живий прогін потребує ключів.
- VirusTotal Public API має ліміт 4 запити/хв; кеш 24 год і черга зменшують ризик 429.
- URLScan може не встигнути за 60 с; результат дочитується за збереженим uuid.
- Реєстрація відкрита; для публічного розгортання потрібні email-верифікація й антиабюз.
