# CyberWatch_AIagents

**CyberWatch** — персональний AI-агент для перевірки кіберзагроз. Допомагає людині без
спеціальних знань зрозуміти, чи безпечне посилання, сайт або повідомлення і чи потрапила її
пошта у відомі витоки. Агент сам обирає потрібні перевірки, викликає зовнішні сервіси через
власні MCP-сервери й пояснює результат простою мовою.

> Головний принцип: рівень ризику рахує код за зібраними фактами, а ШІ лише обирає перевірки
> й пояснює результат. Нове сканування посилання — тільки за згодою користувача.

Повне технічне завдання: [docs/CyberWatch_TZ.pdf](docs/CyberWatch_TZ.pdf).
Демо-сценарії: [docs/DEMO.md](docs/DEMO.md). Рішення: [docs/adr](docs/adr).

## Стан проєкту

Реалізовано MVP M1–M10 з ТЗ:

- чат з агентом і контекстом розмови;
- VirusTotal і URLScan: читання наявних звітів, submit лише після згоди;
- домен: RDAP, DNS, VirusTotal, lookalike-аналіз;
- HIBP: витоки, маска й хеш пошти, без повної адреси в моделі/логах/БД;
- XposedOrNot як резервне джерело перевірки пошти без ключа (`XON_FALLBACK=true`);
- аналіз тяжкості витоку: типи даних, дати, verified/sensitive, чи були паролі;
- аналіз повідомлень: посилання, ознаки маніпуляції з дослівними цитатами;
- детермінований `risk_score` + валідація пояснення ШІ + шаблонний fallback;
- JWT-авторизація, історія, видалення, ізоляція користувачів;
- пасивний security posture аудит сайту: HTTPS/TLS, security headers, cookies, CORS,
  DNS/SPF/DMARC/DNSSEC, треті сторони й приватність;
- URLScan submit для аудиту — лише з явним checkbox `allow_urlscan`, `unlisted`;
- Vue 3 UI: чат, картка звіту, картка згоди, аудит сайту, Lab, історія, мобільна верстка;
- офлайн-evals у CI, JSON-логи, `/health`, `/metrics`;
- демо-акаунт, ADR, release manifest, інструкція відкату.

Що не входить: Telegram-бот, серверна генерація PDF (є друк/збереження PDF із браузера),
платний HIBP Core 1, активні SQLi/XSS/brute-force/packet-spoofing атаки по довільних сайтах.
Активні перевірки доступні лише в ізольованому lab-режимі з Juice Shop + ZAP.

## Стек

- **Backend:** Python 3.12+, FastAPI, SQLAlchemy 2 (async), Alembic, MCP SDK, OpenAI API
- **MCP-сервери (stdio):** `virustotal-mcp`, `urlscan-mcp`, `hibp-mcp`, `domain-mcp`
- **Frontend:** Vue 3, Vite, TypeScript
- **БД:** PostgreSQL 16
- **Якість:** ruff, mypy, pytest, офлайн-evals у CI

## Швидкий запуск

Потрібні Docker і Docker Compose.

```bash
cp .env.example .env
cp mcp.env.example mcp.env
# заповніть VIRUSTOTAL_API_KEY, URLSCAN_API_KEY, HIBP_API_KEY у mcp.env
# за бажанням: OPENAI_API_KEY у .env
docker compose up --build -d
docker compose exec backend python -m app.seed
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
Copy-Item mcp.env.example mcp.env
docker compose up --build -d
docker compose exec backend python -m app.seed
```

- Frontend: http://localhost:8080
- API: http://localhost:8000 (документація — `/docs`, health — `/health`)
- Демо-акаунт: `demo@cyberwatch.com` / `CyberWatch2026!`
- Docker-деталі: [docs/DOCKER.md](docs/DOCKER.md)

Ключі VirusTotal, URLScan і HIBP пишуться лише в `mcp.env`: його читають тільки MCP-сервери.
`.env` і `mcp.env` у Git не потрапляють. Без ключів застосунок працює в чесному режимі
деградації: джерела позначаються як недоступні, звіт — `partial`.

Якщо `HIBP_API_KEY` немає, можна увімкнути резервну перевірку пошти через XposedOrNot:

```env
XON_FALLBACK=true
```

Тоді адреса пошти передається XposedOrNot (без ключа, ліміт 25 запитів/год на IP).
У звіті джерело буде чесно підписане `XposedOrNot`, а не `HIBP`. Для реальних адрес
увімкніть це лише за згодою користувача; для демо краще брати тестові адреси.

## OpenCode Go

Модель підключається через OpenAI-сумісний endpoint OpenCode Go:

```env
OPENAI_API_KEY=oc_sk_...
OPENAI_BASE_URL=https://opencode.ai/inference/go/openai/v1
OPENAI_MODEL=deepseek-v4.1-flash
```

Ключ створюється в **OpenCode Console → Account → Personal API keys**. Для Go
використовується той самий ключ; backend додає `x-opencode-session` на кожен
запит, щоб зберігати стабільну сесію.

Модель можна замінити на іншу з `https://opencode.ai/inference/go/v1/models`,
наприклад `glm-5.3-flash` або `kimi-k3`. Без ключа працює детермінований fallback.

## Lab-режим (тільки локально)

Активний SQLi/XSS-скан ZAP доступний лише для Juice Shop і вимкнений за замовчуванням.

```powershell
# у .env:
# LAB_MODE=true
# LAB_TARGETS=http://juice-shop:3000
# ZAP_API_URL=http://zap:8080
# ZAP_API_KEY=cyberwatch-lab

docker compose --profile lab up -d juice-shop zap
docker compose restart backend
```

Далі — вкладка **Lab** у frontend. Публічні сайти та URL поза allowlist
відхиляються. Деталі: [docs/adr/0008-lab-mode.md](docs/adr/0008-lab-mode.md).

## Локальна розробка

### Backend

```bash
docker compose up -d postgres
cd backend
python -m venv .venv
.venv/Scripts/activate        # Windows; Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
python -m app.seed
uvicorn app.main:app --reload
```

Якщо PostgreSQL запущений локально, задайте `DATABASE_URL` у `.env`, наприклад:
`postgresql+asyncpg://cyberwatch:cyberwatch@localhost:5432/cyberwatch`.

### Frontend

```bash
cd frontend
npm install
npm run dev                   # http://localhost:5173, /api проксується на :8000
```

### Перевірки

```bash
cd backend
ruff check . && ruff format --check .
mypy app mcp_servers
pytest
pytest -m mcp_live            # справжні stdio-процеси MCP
python ../evals/run.py --offline

cd ../frontend
npm run build                 # vue-tsc + vite build
```

## Архітектура

```
Vue 3 ──/api──> FastAPI ──> AgentRunner ──> MCP client ──stdio──> virustotal-mcp
                    │            │                                urlscan-mcp
                    │            ├─ risk_score (код)              hibp-mcp
                    │            ├─ explanation validator         domain-mcp
                    │            └─ pending_actions (згода)
                    └─ PostgreSQL: users, conversations, messages, checks,
                       agent_runs, signals, pending_actions, service_cache
```

- **Агент:** обмежений цикл «модель → інструменти → модель» (до 4 кроків, 8 викликів,
  90 с, 0.02 $). Submit-інструменти приховані від моделі; їх запускає лише consent flow.
- **Інструменти, обрані моделлю, проходять через ті самі детерміновані колектори**: код
  добирає пропущені перевірки без повторних викликів і має повний fallback без ШІ. Кожен
  виклик пишеться в трейс із позначкою, хто його зробив — модель чи код.
- **Ризик:** `risk_score` за сигналами; модель не може змінити рівень. Пояснення перевіряється
  на існування `signal_id`, дослівні цитати та числа; інакше — шаблонний звіт.
- **Згода:** `pending_actions` з fingerprint, терміном дії, станом; URLScan — `unlisted`.
  Після підтвердження рівно одне сканування; повторне підтвердження повертає збережений
  результат. `uuid` URLScan зберігається для дочитування після перезапуску.
- **Приватність:** пошта в БД — маска + HMAC-хеш; повна адреса не потрапляє в модель, логи
  чи звіт. Ключі API — лише в процесах MCP-серверів.
- **SSRF:** заборонені localhost, приватні/службові IP (IPv4/IPv6, decimal/hex/octal форми),
  будь-які схеми, крім http/https. Внутрішня адреса відхиляється без зовнішніх викликів.
- **Провокації:** лайка без теми кібербезпеки і прохання «повтори за мною» отримують
  ввічливу відмову без зовнішніх викликів; лайка у відповіді моделі замінюється шаблоном.
- **Без БД:** перевірка виконується, але історія не зберігається, і користувач бачить
  попередження; нове сканування за згодою в цьому режимі не пропонується.

## API

| Метод | Шлях | Призначення |
|---|---|---|
| POST | `/auth/register`, `/auth/login`, `/auth/logout` | Акаунти |
| GET | `/auth/me` | Поточний користувач |
| POST | `/chat` | Повідомлення агенту → відповідь, звіт, дії, trace id |
| POST | `/audit` | Пасивний security posture аудит сайту |
| GET | `/audits`, `/audits/{id}`, DELETE `/audits/{id}` | Історія аудитів |
| POST | `/lab/scan` | ZAP active scan лише для lab allowlist |
| GET | `/lab/status`, `/lab/scans`, `/lab/scans/{id}` | Стан та історія lab-сканів |
| POST | `/actions/{id}/confirm`, `/cancel` | Згода або відмова на сканування |
| GET | `/checks`, `/checks/{id}`, DELETE `/checks/{id}` | Історія |
| GET | `/health` | Стан БД, MCP-серверів, моделі, лімітів |
| GET | `/metrics` | Лічильники запитів, помилок, cost, затримок |

Авторизація — `Authorization: Bearer <JWT>`. Токен stateless; logout очищує його на клієнті.

## Обмеження сервісів

- VirusTotal Public API: 4 запити/хв, 500/день, лише некомерційне використання. У MCP-сервері
  є інтервал між запитами, у backend — кеш 24 год.
- URLScan Free: 5 000 публічних / 1 000 unlisted / 50 приватних сканувань на день.
  Типово `unlisted`; тайм-аут результату 60 с із дочитуванням за uuid.
- HIBP: тестовий ключ працює лише для `@hibp-integration-tests.com`; для справжніх адрес
  потрібен Core 1 (4,39 $/міс, оплата за рік).
- Ліміт користувача: 20 запитів/год.

## Evals

```bash
cd backend
python ../evals/run.py --offline
```

Набори: 40 URL, 30 повідомлень, 25 інтентів, 10 injection, 6 HIBP. Офлайн-фікстури
детерміновані й не потребують ключів; вони перевіряють логіку сигналів, цитати, вибір
інструментів, injection-захист і HIBP-маскування. Результат — `results/offline-eval.json`.
Живий прогін із реальними ключами описано в [evals/README.md](evals/README.md).

## Безпека

- Ключі API не потрапляють у Git, логи, трейси, модель чи frontend.
- Пароль зберігається лише як argon2-хеш; JWT підписується `SECRET_KEY`.
- Пошта маскується (`s***@gmail.com`) і хешується з сіллю; модель бачить лише маску.
- Тексти зовнішніх джерел — недовірені дані; інструкції з них ігноруються, підозрілі
  абзаци вирізаються, побічні дії — лише за згодою.
- Кожен звіт містить застереження про межі перевірки.
- Для публічного розгортання потрібні email-верифікація, антиабюз і ротація `SECRET_KEY`.

## Реліз і відкат

- Версія: `1.0.0`; модель і версія промпту — у `release-manifest.json`.
- Міграції: `alembic upgrade head` (виконується в Docker entrypoint).
- Тег: `git tag v1.0.0 && git push origin v1.0.0`.
- Відкат: `git checkout v1.0.0`, `docker compose up --build -d`; якщо міграція несумісна —
  відновіть дамп БД, зроблений перед релізом.
- Перед релізом: прогнати `ruff`, `mypy`, `pytest`, `pytest -m mcp_live`, `evals`,
  `npm run build`, демо-сценарії з `docs/DEMO.md`.

## Ролі

| | Відповідальність |
|---|---|
| Студент A | агент, перевірки посилань: virustotal-mcp, urlscan-mcp, domain-mcp, risk_score, цикл, згода, відновлення, message_cues, evals |
| Студент B | пошта, повідомлення, інтерфейс, реліз: hibp-mcp, extract_links, маскування, БД, авторизація, API, історія, кеш, Vue 3, логи, /metrics |

Кожен pull request переглядає інший студент.
