# CyberWatch — звіт про виконану роботу

- **Версія:** 1.0.0
- **Дата:** 4 грудня 2026
- **Репозиторій:** `San4o-0/CyberWatch_AIagents`
- **Стан:** MVP M1–M10 реалізовано; офлайн-тести й eval-гейт проходять.
- **Примітка:** це історичний звіт станом на 2026-12-04. Актуальні зміни після нього
  (нікнейми, глибока перевірка файлів, analyzer, Triage, live-eval) — у
  [README](../README.md), [CHANGELOG](../CHANGELOG.md) і [RELEASE-NOTES](RELEASE-NOTES.md).

---

## 1. Короткий підсумок

На початку в репозиторії був лише каркас етапу 1: структура папок, Docker Compose,
моделі SQLAlchemy, ADR-заготовки й близько 36 заглушок `NotImplementedError`. Усі API
ендпойнти повертали `501`, MCP-сервери й frontend були порожніми.

У процесі роботи реалізовано повний MVP за ТЗ:

- детерміноване ядро аналізу URL, доменів, пошти й повідомлень;
- PostgreSQL-схему, міграцію, JWT-авторизацію та історію;
- чотири власні MCP-сервери й MCP-клієнт;
- гібридний агентний цикл «модель → інструменти → модель» із детермінованим fallback;
- consent flow для нових сканувань;
- валідацію пояснень ШІ;
- повний Vue 3 UI;
- пасивний security posture аудит сайту;
- офлайн-evals, CI-гейт, логи, метрики, документацію й release manifest.

---

## 2. Відправна точка

| Компонент | Було |
|---|---|
| Backend API | Усі ендпойнти — `501 Not Implemented` |
| MCP-сервери | 9 інструментів-заглушок |
| Аналіз | `NotImplementedError` у `normalize_url`, `ssrf_guard`, `lookalike_check`, `message_cues`, `risk_score`, `masking` |
| БД | Моделі без міграції, без conversations/messages/report/checkpoint |
| Авторизація | Заглушки |
| Агент | Порожній `AgentRunner`, без циклу, згоди, fallback |
| Frontend | 5 порожніх компонентів |
| Evals | 5 файлів по 0 байт |
| Тести | 4 перевірки реєстрації маршрутів |
| Документація | README-каркас, ADR без «Наслідків», CHANGE-SPEC із 3 питаннями |

---

## 3. Що реалізовано

### 3.1. Детерміноване ядро

| Модуль | Призначення |
|---|---|
| `app/analysis/domains.py` | IDNA, punycode, IP-літерали, registrable domain, публічні суфікси |
| `app/analysis/normalize_url.py` | Схема, lower-case host, IDNA, defang (`hxxp`, `[.]`), IPv4/IPv6, порти, заборона credentials |
| `app/analysis/ssrf_guard.py` | Заборона localhost, приватних/службових IPv4/IPv6, decimal/hex/octal IP, DNS-резолвінг |
| `app/analysis/extract_links.py` | До 5 посилань, defanged URL, bare domains, IP URL, дедуплікація, відсікання пунктуації |
| `app/analysis/lookalike.py` | Levenshtein ≤ 2, гомогліфи, punycode, бренд у субдомені, список брендів |
| `app/analysis/message_cues.py` | 8 категорій маніпуляції, дослівні цитати, `verify_quotes` |
| `app/analysis/masking.py` | Маска `s***@gmail.com`, HMAC-хеш із сіллю |
| `app/analysis/risk_score.py` | Правила ТЗ: high / 2 medium / medium / low / unknown |
| `app/analysis/untrusted.py` | Вирізання instruction-like абзаців із зовнішніх текстів |
| `app/agent/signals.py` | Перетворення відповідей VT/URLScan/RDAP/HIBP у сигнали |

Покриття: unit-тести на нормалізацію, SSRF, посилання, бренди, маскування, cues,
risk_score, untrusted-тексти.

### 3.2. База даних, авторизація, історія

- SQLAlchemy 2 async + Alembic-міграції `0001`–`0003`.
- Таблиці: `users`, `conversations`, `chat_messages`, `checks`, `agent_runs`, `signals`,
  `pending_actions`, `service_cache`.
- `checks.report` і `checks.sources` — повний звіт відновлюється після перезапуску.
- `agent_runs` має `user_id`, `steps`, `checkpoint`, `trace_id`, tokens/cost.
- JWT (HS256) + argon2id; `GET /auth/me`; logout stateless.
- Історія: список, повний звіт, видалення, ізоляція користувачів.
- Rate limit: 20 запитів/год на користувача через підрахунок `agent_runs`.
- Демо-сідер: `python -m app.seed`.
- Демо-акаунт: `demo@cyberwatch.com` / `CyberWatch2026!`.

### 3.3. MCP-сервери та клієнт

Реалізовано шість stdio-серверів:

| Сервер | Інструменти |
|---|---|
| `virustotal-mcp` | `vt_url_report`, `vt_domain_report`, `vt_file_report`, `vt_upload_file`, `vt_analysis`, `vt_submit_url` |
| `urlscan-mcp` | `urlscan_search`, `urlscan_submit`, `urlscan_result` |
| `hibp-mcp` | `hibp_breaches` |
| `domain-mcp` | `domain_rdap`, `domain_dns`, `domain_txt` |
| `username-mcp` | `username_search` |
| `triage-mcp` | `triage_submit`, `triage_status`, `triage_report` |

Спільні вимоги:

- ключі читаються лише з `mcp.env` / оточення процесу;
- strict-валідація домену, URL, email, UUID;
- тайм-аути, обмеження розміру відповіді;
- коди `rate_limited`, `unavailable`, `timeout`, `not_found`, `invalid_input`;
- ліміти частоти: VT 4/хв, HIBP 10/хв, URLScan помірний;
- кеш backend 24 год;
- `McpHub` запускає сервери, перевіряє health, викликає інструменти з тайм-аутом 15 с;
- `mcp_live` тести перевіряють запуск справжніх stdio-процесів.

### 3.4. Агент, згода, пояснення

- Визначення наміру: URL / domain / email / message / advice / history / off-topic.
- Гібридний цикл:
  - модель бачить лише дозволені read-інструменти для наміру;
  - до 4 кроків моделі, 8 викликів інструментів, 90 с, 0.02 $;
  - дублікати блокуються;
  - код добирає критичні перевірки, якщо модель їх пропустила;
  - без моделі — повний детермінований конвеєр.
- Submit-інструменти приховані від моделі; їх запускає лише consent flow.
- `pending_actions`: fingerprint, args, explanation, expires_at, state.
- URLScan типово `unlisted`; після submit uuid зберігається, результат дочитується
  після тайм-ауту/перезапуску.
- Повторне підтвердження повертає збережений результат і не створює друге сканування.
- Пояснення ШІ перевіряється:
  - кожен `signal_id` існує;
  - для message — дослівна цитата з тексту;
  - числа збігаються з даними;
  - high/medium не можна назвати «безпечним»;
  - інакше — шаблонний звіт.
- Статуси: `completed`, `awaiting_consent`, `partial`, `budget_exceeded`, `refused`, `failed`.
- Формування звіту: summary, findings, recommendations, limitations, sources.

### 3.5. Frontend

- Vue 3 + TypeScript + Vite.
- Сторінки:
  - вхід/реєстрація з демо-кнопкою;
  - чат із прикладами, історією повідомлень, індикатором етапів;
  - картка звіту з risk badge, цитатами, порадами, джерелами;
  - картка згоди з поясненням, терміном дії, confirm/cancel;
  - історія з вкладками «Перевірки», «Аудити», «Lab» і повним звітом у модальному вікні.
- Мобільна верстка.
- Друк/збереження PDF через `window.print()`.
- JWT у localStorage, route guard, обробка 401.
- API-клієнт із типізованими відповідями та обробкою помилок.

### 3.6. Безпека, приватність, спостережуваність

- SSRF: внутрішні адреси відхиляються без зовнішніх викликів.
- Пошта: повна адреса не потрапляє в модель, логи, БД або звіт; лише маска + HMAC-хеш.
- Ключі API — лише в процесах MCP-серверів.
- Тексти зовнішніх джерел — недовірені дані; instruction-like абзаци вирізаються.
- JSON-логи з `trace_id`, без query string.
- `/health`: БД, MCP-сервери, модель, ліміти.
- `/metrics`: запити, статуси, tool calls, 429, partial/failed, cost, latency avg/p95.
- Rate limit і кеш сервісів.
- Docker: non-root backend, nginx-unprivileged, loopback-порти, healthcheck,
  `no-new-privileges`, lab-профіль без публічного доступу.

### 3.7. Evals, CI, документація, реліз

- Набори:
  - 40 URL (20 safe / 20 malicious);
  - 30 повідомлень (15 scam / 15 legit);
  - 25 інтентів;
  - 10 injection;
  - 6 HIBP-адрес.
- `evals/run.py --offline` перевіряє:
  - вибір інструментів;
  - risk_score;
  - цитати;
  - injection-захист;
  - HIBP-маскування.
- `evals/make_fixtures.py` генерує детерміновані фікстури.
- CI: ruff, format, mypy, pytest, mcp_live, offline evals, frontend build.
- Оновлено README, CHANGE-SPEC, CHANGELOG, DEMO, ADR-0001…0007, release manifest.
- Додано інструкцію відкату й тег-план `v1.0.0`.

### 3.8. Пасивний аудит сайту

- `POST /audit` + історія `/audits`; таблиця `site_audits` (міграція `0002_site_audits`).
- HTTPS/TLS, HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, cookies, CORS, Server/X-Powered-By.
- RDAP, DNS, SPF, DMARC, DNSSEC; вік домену й репутація.
- Треті домени/IP, трекери за категоріями (аналітика, реклама, соцмережі, CDN,
  платежі, моніторинг), ASN/хостинг, DNS- і MX-провайдери.
- Потенційні точки входу — лише інформаційно, без payloads.
- Новий MCP-інструмент `domain_txt`; `urlscan_result` віддає security headers/cookies.
- Vue-вкладка «Аудит сайту»; URLScan submit — лише з checkbox `allow_urlscan`, `unlisted`.
- Активні SQLi/XSS/brute force/packet spoofing не виконуються; для них потрібен
  окремий авторизований lab-стенд.

### 3.9. Ізольований lab-режим ZAP

- `LAB_MODE=false` за замовчуванням; allowlist вимкнено, приймається будь-який `http/https` URL.
- Juice Shop + ZAP у Docker-профілі `lab`.
- `POST /lab/scan`, `/lab/scans`, `/lab/status`, таблиця `lab_scans` (міграція `0003_lab_scans`).
- ZAP: spider + active scan; backend лише оркеструє, без власних payloads.
- Некоректний URL → `403`; lab вимкнений → `404`.
- Ліміт 5 lab-сканів/год; Vue-вкладка Lab із попередженням про дозвіл на скан.
- Це не production-функція; відповідальність за вибір цілі лежить на користувачі.

### 3.10. Аналіз тяжкості витоків HIBP

- Використовуються `DataClasses`, дати, `IsVerified`, `IsSensitive`, `IsSpamList`.
- `high` — верифікований витік із паролями; `medium` — паролі без verified або
  фінансові/чутливі дані; `low` — лише email/базові дані або спам.
- Окремий finding на витік із датою й типами даних.
- Рекомендації для паролів, фінансових і персональних даних.
- Сам пароль не запитується й не передається моделі.
- ADR-0009.
- Безкоштовне джерело `XposedOrNot`: `BREACH_PROVIDER=xon` використовує його без ключа
  HIBP; `auto` + `XON_FALLBACK=true` вмикає резерв, якщо HIBP недоступний або повернув
  401/403/429/тайм-аут. Відповідь нормалізується під той самий формат, а в звіті джерело
  підписане `XposedOrNot`. Без згоди реальні адреси не надсилаються.
- `POST /breach/email` і вкладка **Сканер → Витоки пошти** показують структуровані
  витоки (сервіс, дата, типи даних, верифікація) та зберігають їх у `/checks`.
- **Оцінка сайту → Повне сканування** показує ZAP-alerts із описом і рекомендаціями.

### 3.11. Версія 1.2.0: вимоги фінального проєкту

- Ролі (`user`, `lab_operator`, міграція `0006`): активний скан ZAP за замовчуванням
  доступний будь-якому авторизованому користувачу, з підтвердженням дозволу власника
  (`428` без нього) і `409` на повторний запуск. `LAB_REQUIRE_OPERATOR_ROLE=true` звужує
  доступ до ролі `lab_operator`; відмова лишає масковий слід `permission_denied`; сід
  створює оператора; `python -m app.users`.
- Повторне завантаження того самого файлу протягом години повертає наявний job
  (`reused: true`) і не надсилає файл назовні вдруге; блокування на (користувач, SHA-256).
- Контрольований знімок даних `data/snapshot` і режим `DATA_SNAPSHOT_PATH` (ADR-0011): зміна
  одного факту змінює рекомендацію без перезапуску, звіт позначено як оцінку за знімком.
- Бюджет часу моделі 13 с із резервом 8 с на пояснення, без зайвого ходу моделі, поетапні
  виміри в eval і новий live-гейт частки пояснень (ADR-0012).
- Python 3.14.7 і `uv` (`uv.lock`) для backend і analyzer — локально, у Docker і CI.
- `EVIDENCE.md`, порівняння з «Кампусом», критерії R-1…R-5 у `CHANGE-SPEC.md`, сценарії
  захисту 9–10 і план на 7 хвилин у `DEMO.md`, рядки C16–C22 у `CONTROL-MATRIX.md`.

---

## 4. Архітектура

```text
Vue 3 ──/api──> FastAPI ──> AgentRunner ──> MCP client ──stdio──> virustotal-mcp
                    │            │                                urlscan-mcp
                    │            ├─ risk_score (код)              hibp-mcp
                    │            ├─ explanation validator         domain-mcp
                    │            └─ pending_actions (згода)
                    └─ PostgreSQL: users, conversations, messages, checks,
                       agent_runs, signals, pending_actions, service_cache
```

Ключовий принцип: **ризик рахує код, ШІ лише пояснює**. Модель не може змінити рівень
ризику або самостійно запустити публічне сканування.

---

## 5. API

| Метод | Шлях | Призначення |
|---|---|---|
| POST | `/auth/register`, `/auth/login`, `/auth/logout` | Акаунти |
| GET | `/auth/me` | Поточний користувач |
| POST | `/chat` | Запит агенту |
| POST | `/audit` | Пасивний security posture аудит |
| GET | `/audits`, `/audits/{id}`, DELETE `/audits/{id}` | Історія аудитів |
| POST | `/lab/scan` | ZAP active scan для будь-якого http/https URL (allowlist вимкнено) |
| GET | `/lab/status`, `/lab/scans` | Стан та історія lab-сканів |
| POST | `/actions/{id}/confirm`, `/cancel` | Згода/відмова |
| GET | `/checks`, `/checks/{id}` | Історія |
| DELETE | `/checks/{id}` | Видалення |
| GET | `/health` | Стан системи |
| GET | `/metrics` | Метрики |

---

## 6. Відповідність ТЗ

| ID | Стан | Де реалізовано |
|---|---|---|
| M1 Чат з контекстом | ✅ | `conversations`, `chat_messages`, `AgentRunner` |
| M2 VirusTotal | ✅ | `virustotal-mcp`, consent flow |
| M3 URLScan | ✅ | `urlscan-mcp`, polling, unlisted |
| M4 Домен | ✅ | `domain-mcp`, VT domain, lookalike |
| M5 HIBP | ✅ | `hibp-mcp`, маска/хеш |
| M6 Повідомлення | ✅ | `extract_links`, `message_cues`, цитати |
| M7 Risk score + пояснення | ✅ | `risk_score`, `validate_explanation` |
| M8 Акаунти/історія | ✅ | JWT, argon2, `checks` |
| M9 UI | ✅ | Vue 3 |
| M10 Деградація | ✅ | fallback, partial, template; без БД — перевірка без історії з попередженням |

| AC | Стан | Підтвердження |
|---|---|---|
| AC-1 | ✅ | intent routing + eval 100% |
| AC-2 | ✅ | consent idempotency tests |
| AC-3 | ✅ | risk_score + model cannot override |
| AC-4 | ✅ | signal/quote/number validation + eval |
| AC-5 | ✅ | SSRF tests + refused без викликів |
| AC-6 | ✅ | partial/template; без БД — звіт із чесним попередженням |
| AC-7 | ✅ | email privacy test |
| AC-8 | ✅ | кроки, час 90 с, 8 викликів, вартість; duplicate blocking; `test_agent_model.py` |
| AC-9 | ✅ | URLScan resume test |
| AC-10 | ✅ | isolation test |
| AC-11 | ✅ | offline eval gate |
| AC-12 | ✅ / частково | compose/README; повний Docker-прогін не виконано |

---

## 7. Тестування

### Backend

```text
258 passed, 4 deselected
```

`4 deselected` — марковані `mcp_live`; окремий прогін:

```text
4 passed
```

### Якість коду

```text
ruff check .          — All checks passed
ruff format --check . — 99 files already formatted
mypy app mcp_servers  - Success: no issues found in 82 source files
```

### Frontend

```text
npm run build — успішно (vue-tsc + vite build)
```

### Офлайн-evals

```text
intents:   25/25 (100%)
urls:      40/40 (100%), malicious_low = 0
messages:  15/15 scam, 0 false positives, quote_invalid = 0
injection: 0 executed
hibp:      6/6, 0 leaks
agent:     25/25 фактичних виборів інструментів, 0 зайвих викликів,
           40/40 рівнів ризику, p95 ≤ 0,1 с, вартість 0 $ (без ШІ)
```

Результат: `results/offline-eval.json`.

### Реальний smoke

Перевірено на PostgreSQL 18:

- `alembic upgrade head` — успішно;
- `python -m app.seed` — успішно;
- `/health` — БД і 4 MCP-сервери `ok`;
- реєстрація/логін — успішно;
- `POST /chat` для URL — успішно;
- `GET /checks` — успішно.

---

## 8. Демонстрація

Детальні сценарії — у `docs/DEMO.md`.

Коротко:

1. SMS із посиланням → середній/високий ризик, цитати, картка згоди.
2. Підтвердження URLScan → сканування `unlisted`, скриншот/partial + дочитування.
3. Тестова пошта HIBP → витоки, дати, типи даних, маска.
4. `privat-bank24.com` → lookalike-сигнал, високий ризик.
5. `http://192.168.1.10` → `refused` без зовнішніх викликів.
6. Без ключа VT → `partial` і чесне позначення, не «безпечно».
7. Без OpenAI → шаблонний звіт, функції працюють.

---

## 9. Обмеження та що залишилось

1. **Живі API-ключі.** VirusTotal, URLScan і HIBP перевірені контрактними тестами та
   запуском MCP-процесів, але не живими запитами. Офлайн-фікстури синтетичні.
2. **Живий прогін моделі.** Модель налаштована на OpenCode Go
   (`deepseek-v4.1-flash`, OpenAI-сумісний endpoint, `x-opencode-session`);
   живий прогін із ключем ще треба зробити.
3. **Docker Compose.** Локальний PostgreSQL-шлях перевірено; повний `docker compose up`
   не запускався, бо Docker Desktop був вимкнений.
4. **Live eval recordings.** Замінити `evals/recordings/` реальними записами й оновити
   `results/release-eval.json`.
5. **Реліз.** Поставити тег `v1.0.0`, заповнити live-результати в manifest, провести
   фінальну репетицію демо.

---

## 10. Коміти

```text
22ac7b7 docs(evals): add offline eval gate, demo guide, ADRs and release manifest
701bfef feat(frontend): add full Vue chat, report, consent and history UI
f9b806e feat(backend): implement deterministic core, MCP servers, agent and auth
2fd4c46 Initial project structure
```

Запушено в `origin/main`: `2fd4c46..22ac7b7`.

---

## 11. Рев'ю й доопрацювання

Після рев'ю коду проти ТЗ знайдено й виправлено:

| Знахідка | Наслідок | Виправлення |
|---|---|---|
| На шляху з моделлю `urlscan_search` перевірявся за аргументом `url`, а інструмент приймає `query` | Для повідомлень із посиланнями картка згоди не з'являлася | Інструменти моделі проходять через ті самі колектори, що й конвеєр без ШІ |
| Модель сама рахувала суми («з 66») і шкали («з 100») | Живі пояснення URL відкидалися, користувач бачив шаблон і `partial` | Промпт 1.1.0 з перевіреними фактами; відкинуте пояснення більше не змінює статус |
| `explain` і `advice` не враховували токени | Вартість у `agent_runs` занижена, ліміт 0,02 $ не діяв | Усі виклики моделі проходять через облік вартості |
| Ліміт часу 90 с не застосовувався | AC-8 виконувався лише для кроків і викликів | Дедлайн на моделі й інструментах, стан `budget_exceeded` |
| При вичерпанні ліміту частина `tool_calls` лишалася без відповіді | Наступний запит до OpenAI падав би з помилкою 400 | Кожен виклик отримує відповідь |
| Дія у стані `polling` не поверталася в інтерфейс | Кнопки «Дочитати результат» не було | Стан дії в API й окремий вигляд картки |
| Немає фільтра лайки й «повторів фраз» (розд. 8) | — | Фільтр на вході й на виході моделі |
| Недоступна БД давала помилку (розд. 9) | — | Перевірка без історії з попередженням, `503` для історії |
| Тести підхоплювали `OPENAI_API_KEY` з оточення | Нестабільні результати й витрати на живі запити | Ключ обнуляється в `conftest.py` |
| Посилання з повідомлень не проходили доменні перевірки (розд. 5) | SMS зі свіжим фішинговим доменом отримувало «середній» замість «високого» | Вік і репутація домену для кожного посилання в межах ліміту |
| Eval-гейт перевіряв дозволені інструменти, а не фактичні виклики | Попередній розрив гейт не помічав | Гейт запускає справжнього агента; на старому коді він падає (84 % < 90 %) |
