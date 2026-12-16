# CyberWatch_AIagents

**CyberWatch** — персональний AI-агент для перевірки кіберзагроз. Допомагає людині без
спеціальних знань зрозуміти, чи безпечне посилання, сайт або повідомлення і чи потрапила її
пошта у відомі витоки. Агент сам обирає потрібні перевірки, викликає зовнішні сервіси через
власні MCP-сервери й пояснює результат простою мовою.

> Головний принцип: рівень ризику рахує код за зібраними фактами, а ШІ лише обирає перевірки
> й пояснює результат. Нове сканування посилання — тільки за згодою користувача.

Повне технічне завдання: [docs/CyberWatch_TZ.pdf](docs/CyberWatch_TZ.pdf).
Демо-сценарії: [docs/DEMO.md](docs/DEMO.md). Рішення: [docs/adr](docs/adr).
Коротко про проєкт для захисту, простими словами:
[docs/DEFENSE.md](docs/DEFENSE.md).
Карта доказів для фінального проєкту (критерій → тест, сценарій, результат):
[EVIDENCE.md](EVIDENCE.md). Дані й контрольований знімок: [data/README.md](data/README.md).

## Стан проєкту

Реалізовано MVP M1–M10 з ТЗ:

- чат з агентом, який тримає розмову: уточнення до щойно отриманого звіту («чому?»,
  «поясни простіше»), загальні питання з безпеки («що таке SQL injection?») і пояснення
  останнього скану ZAP («що знайшов скан?»); рівень ризику завжди з коду;
- один чат для всіх інструментів: файл можна перетягнути, вставити або вибрати кнопкою
  «+»; «аудит https://…» запускає пасивний аудит; «повне сканування …» лише пропонує
  скан ZAP, який стартує після підтвердження в картці; уточнення стосуються найновішого
  результату, хоч би звідки він прийшов ([ADR-0014](docs/adr/0014-single-chat-for-every-tool.md));
- VirusTotal і URLScan: читання наявних звітів, submit лише після згоди;
- домен: RDAP, DNS, VirusTotal, lookalike-аналіз;
- HIBP: витоки, маска й хеш пошти, без повної адреси в моделі/логах/БД;
- XposedOrNot як безкоштовне джерело перевірки пошти без ключа (`BREACH_PROVIDER=xon`
  або резерв через `XON_FALLBACK=true`);
- пошук публічних акаунтів за нікнеймом через Maigret (`username-mcp`): список
  профілів, посилання, категорії сайтів, окремий ліміт 5 перевірок/год;
- аналіз тяжкості витоку: типи даних, дати, verified/sensitive, чи були паролі;
- аналіз повідомлень: посилання, ознаки маніпуляції з дослівними цитатами;
- перевірка файлів: SHA-256 без завантаження, глибока перевірка до 150 МБ в
  ізольованому analyzer (PE, архіви, скрипти) і локальний антивірус ClamAV із сигнатурами
  у Docker без інтернету й без ключів; надсилання самого файлу у VirusTotal — лише за
  окремою згодою;
- детермінований `risk_score` + валідація пояснення ШІ + шаблонний fallback;
- JWT-авторизація, історія, видалення, ізоляція користувачів;
- пасивний security posture аудит сайту: HTTPS/TLS, security headers, cookies, CORS,
  DNS/SPF/DMARC/DNSSEC, треті сторони й приватність;
- URLScan submit для аудиту — лише з явним checkbox `allow_urlscan`, `unlisted`;
- Vue 3 UI у єдиній редакційній паперовій темі: продуктовий лендінг на `/` з
  3D-полем частинок (Three.js), а також чат, аудит, сканер, поради, історія та вхід
  на `/chat`, `/engagement`, `/tips`, `/history`, `/login` (`/audit` і `/scan` ведуть у чат);
- офлайн-evals у CI, JSON-логи, `/health`, `/metrics`;
- ролі: активний скан ZAP за замовчуванням дозволено будь-якому авторизованому
  користувачу (можна обмежити роллю `lab_operator` через `LAB_REQUIRE_OPERATOR_ROLE=true`),
  з явним підтвердженням дозволу власника системи й захистом від повторного запуску;
- повторне завантаження того самого файлу повертає наявну перевірку замість другого
  надсилання у VirusTotal;
- контрольований знімок даних (`DATA_SNAPSHOT_PATH`): відтворюване демо без мережі,
  «змінив факт → змінилась рекомендація», звіт позначено як оцінку за знімком;
- бюджет часу на модель (13 с) з резервом на пояснення й шаблонним fallback;
- демо-акаунти (користувач і оператор лабораторії), ADR, release manifest, інструкція відкату.

Що не входить: Telegram-бот, серверна генерація PDF (є друк/збереження PDF із браузера),
платний HIBP Core 1, активні SQLi/XSS/brute-force/packet-spoofing атаки по довільних сайтах.
Активні перевірки доступні лише в ізольованому lab-режимі з Juice Shop + ZAP.

## Стек

- **Backend:** Python 3.14.7 і `uv` (залежності зафіксовано в `uv.lock`), FastAPI,
  SQLAlchemy 2 (async), Alembic, MCP SDK, OpenAI API
- **MCP-сервери (stdio):** `virustotal-mcp`, `urlscan-mcp`, `hibp-mcp`, `domain-mcp`,
  `username-mcp` (Maigret)
- **Analyzer:** окремий FastAPI-сервіс статичного аналізу файлів в ізольованій мережі
  разом із локальним антивірусом ClamAV (Docker, без інтернету, без ключів)
- **Frontend:** Vue 3, Vite, TypeScript, Three.js (3D-щит на лендінгу)
- **БД:** PostgreSQL 16
- **Якість:** ruff, mypy, pytest, офлайн-evals у CI

## Швидкий запуск

Потрібні Docker і Docker Compose. Python і `uv` для запуску в Docker не потрібні: образи
самі ставлять Python 3.14.7 і залежності з `uv.lock`.

```bash
cd CyberWatch_AIagents          # корінь репозиторію
cp .env.example .env
cp mcp.env.example mcp.env
# заповніть безкоштовні ключі VirusTotal і URLScan у mcp.env — див. docs/KEYS.md
# за бажанням: OPENAI_API_KEY у .env
docker compose up --build -d
docker compose exec backend python -m app.seed
```

Windows PowerShell:

```powershell
cd CyberWatch_AIagents
Copy-Item .env.example .env
Copy-Item mcp.env.example mcp.env
docker compose up --build -d
docker compose exec backend python -m app.seed
```

- Frontend: http://localhost:8080
- API через frontend: http://localhost:8080/api/health, документація — http://localhost:8080/api/docs
- Демо-акаунт (роль `user`): `demo@cyberwatch.com` / `CyberWatch2026!`
- Оператор лабораторії (роль `lab_operator`): `operator@cyberwatch.com` / той самий пароль
- Docker-деталі: [docs/DOCKER.md](docs/DOCKER.md)

**Очікуваний результат:** `http://localhost:8080/api/health` повертає `"status": "ok"`,
`"database": "ok"` і стан кожного MCP-сервера. **Типові збої:** `database: unavailable` —
зачекайте, поки `postgres` стане healthy (`docker compose ps`); MCP-сервер `unavailable` —
перевірте `mcp.env`; без ключів сервіси позначаються недоступними, а звіт — `partial`.

**Без мережі або ключів (наприклад, на захисті):** у `.env` задайте
`DATA_SNAPSHOT_PATH=/snapshot/services.json` і перезапустіть backend. Перевірки беруть
синтетичні записи з [data/snapshot/services.json](data/snapshot/services.json), а кожен звіт
позначено як «оцінка за знімком». Деталі й сценарії — у [data/README.md](data/README.md).

На ноутбуці з обмеженою пам'яттю використовуйте полегшений профіль: усі функції
залишаються, але допоміжні контейнери мають менші ліміти RAM. Lab-профіль у нього
не входить.

```powershell
cd CyberWatch_AIagents
docker compose -f docker-compose.yml -f docker-compose.lite.yml up -d
```

У звичайному запуску назовні відкритий лише `127.0.0.1:8080`. Порти backend `8000`
і ZAP `8090` не публікуються; вони доступні всередині Docker-мережі. Для прямого
доступу до них під час розробки є окремий override:

```powershell
cd CyberWatch_AIagents
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

Усі потрібні ключі безкоштовні; де їх узяти і що працює без них — [docs/KEYS.md](docs/KEYS.md).
Ключі VirusTotal і URLScan пишуться лише в `mcp.env`: його читають тільки MCP-сервери.
`.env` і `mcp.env` у Git не потрапляють. Без ключів застосунок працює в чесному режимі
деградації: джерела позначаються як недоступні, звіт — `partial`.

HIBP-ключ платний, але є безкоштовна альтернатива — XposedOrNot без ключа
(ліміт 25 запитів/год на IP). Щоб взагалі не використовувати HIBP:

```env
BREACH_PROVIDER=xon
```

Тоді запити йдуть тільки в XposedOrNot. Альтернативно можна залишити HIBP
основним, а XposedOrNot — резервним:

```env
BREACH_PROVIDER=auto
XON_FALLBACK=true
```

У режимах `auto`/`xon` адреса пошти передається XposedOrNot, а джерело в звіті
чесно підписується `XposedOrNot`. Увімкніть це лише за згодою користувача; для
демо краще брати тестові адреси.

## Модель

**Перевірена конфігурація релізу 1.2.0** (live eval 2026-12-11: усі гейти, p95 9.9 с,
0.0007 $ на запит):

```env
OPENAI_API_KEY=sk-...
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=gpt-4o-mini-2024-07-18
OPENAI_INPUT_PRICE_PER_1M=0.15
OPENAI_OUTPUT_PRICE_PER_1M=0.60
```

Ключ, адреса й ціни мають бути від одного провайдера: ключ OpenAI з адресою OpenCode
піде чужому сервісу. Порожній `OPENAI_BASE_URL=` означає адресу OpenAI.

### OpenCode Go

Альтернатива — OpenAI-сумісний endpoint OpenCode Go. `deepseek-v4.1-flash` на 1.1.0
провалив гейт затримки (p95 53.5 с), тож перед випуском з ним потрібен новий live-прогін:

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

## Перевірки з чату: витоки пошти, файли, нікнейм

Усе це робиться в **Чаті**; окремих сторінок «Сканер» і «Аудит сайту» більше немає,
`/scan` і `/audit` ведуть у чат. Три перевірки:

- **Витоки пошти** — перевірка через HIBP або безкоштовний XposedOrNot. Показує
  сервіси, дати, типи даних, кількість постраждалих, галузь, опис інциденту, прапорці
  (верифікований, malware, вигаданий, закритий), посилання на офіційне розкриття та
  конкретні дії для кожного витоку. Повна адреса маскується; самі паролі не показуються —
  лише факт їхнього витоку. Також перевіряє домен адреси: одноразова пошта, підробка
  поштового сервісу, неіснуючий домен, немає MX.
- **Файли** — спершу файл не залишає комп'ютер: браузер рахує SHA-256, VirusTotal шукає
  звіт за хешем, а код ловить подвійні розширення, замасковані програми, скрипти й макроси.
  **Глибока перевірка** (до 150 МБ): ізольований контейнер без інтернету розпаковує архіви,
  розбирає `.exe`, аналізує вміст скриптів без запуску й сканує файл локальним антивірусом
  **ClamAV** (сигнатури в Docker-контейнері, без ключа й без передачі файлу назовні); за
  окремою згодою файл надсилається у VirusTotal. Сам сервер файли не запускає.
- **Нікнейм** — пошук публічних акаунтів через Maigret; окремий ліміт і попередження
  про приватність.

Власникам сайтів призначена окрема сторінка **«Для власників сайтів»** (`/engagement`):
швидка read-only оцінка з RoE і повне ZAP-сканування, обидва — після однієї картки
підтвердження. Обговорення результату йде в чаті («Поясни результати останнього огляду
сайту», «Що знайшов ZAP?»): окремого чату на тій сторінці більше немає.

Усе те саме доступно з **Чату**: файл — кнопкою «+», перетягуванням або вставкою з
буфера (той самий `POST /files/check`, глибока перевірка — з панелі звіту); пасивний
аудит — фразою «аудит https://…»; повне сканування — фразою «повне сканування …», після
якої з'являється картка підтвердження (скан іде через `POST /lab/scan` з усіма його
перевірками ролі, згоди й квоти). Результат залишається в чаті, тож «А чому?» або «Що це
означає?» стосуються саме його.

## Оцінка (RoE)

Окрема сторінка `/engagement` об'єднує scope-bound posture-огляд і повне
ZAP-сканування. Код перевіряє Rules of Engagement (точні хости, `*.wildcard`, порти,
схеми, path-prefix, exclude), вікно дії, підпис для `mode=live`, фази
`recon`/`posture` і бюджет запитів. Агент робить лише `GET` до базової сторінки,
`robots.txt` і `/.well-known/security.txt`; кожен крок пише в hash-chained
audit-ledger, а `verify()` виявляє редагування чи видалення записів.

На сторінці RoE генерується з URL автоматично, а поруч є чат з агентом: він
пояснює знахідки останнього звіту, підказує порядок виправлень і відповідає на
загальні питання безпеки. Без моделі відповідь формує детермінований шаблон.

Є два режими: **швидка оцінка** (3 read-only запити) і **повне сканування** —
ZAP spider + active scan (SQLi, XSS, traversal, injection). Повний режим потребує
`LAB_MODE=true` і запущеного ZAP, надсилає тестові payload-и та запускається лише
після підтвердження дозволу власника:

```powershell
docker compose --profile lab up -d zap
```

Повний режим виконує:
- нова сесія ZAP перед кожним скануванням: у звіт не потрапляють знахідки попередніх
  сканів тієї ж адреси, а пам'ять ZAP не росте від скану до скану; пропущений запит
  статусу під час активного скану повторюється, а не зриває скан;
- spider і **AJAX spider** (headless Firefox), щоб знайти API односторінкових застосунків;
- активний скан лише правилами справжніх вразливостей: SQLi, XSS, traversal, command,
  code і template injection, XXE, CRLF, open redirect, Log4Shell; статика виключена;
- однакові сповіщення **групуються** в одну проблему з кількістю й прикладами URL;
- **пояснення ШІ** (або шаблон): що виправити першим.

На Juice Shop скан триває ~2.5 хв і знаходить SQL Injection (High) у
`/rest/products/search`. Бюджет — `LAB_SCAN_TIMEOUT_S=240`, ліміт — 5 сканів/год,
повторний запуск тієї самої адреси під час скану отримує `409`.

```env
ENGAGEMENT_ENABLED=true
ENGAGEMENT_REQUIRE_OPERATOR_ROLE=false
ENGAGEMENT_RATE_LIMIT_PER_HOUR=5
ENGAGEMENT_MAX_REQUESTS=20
# для mode=live:
CYBERWATCH_ROE_SECRET=
```

Окремий контейнер без БД і ключів:

```powershell
Copy-Item data/engagement/roe.example.json data/engagement/roe.json
docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /roe/roe.json --url https://example.com --ledger /ledger/run.jsonl
```

Деталі, API, CLI та обмеження — [docs/ENGAGEMENT.md](docs/ENGAGEMENT.md).

## Ролі й дозволи

| Роль | Хто | Що може |
|---|---|---|
| `user` | кожен новий акаунт, `demo@cyberwatch.com` | усі пасивні перевірки, свою історію, файли, згоду на зовнішні сканування, активний скан ZAP після підтвердження |
| `lab_operator` | `operator@cyberwatch.com` або призначений вручну | те саме; якщо `LAB_REQUIRE_OPERATOR_ROLE=true`, активний скан ZAP дозволено лише цій ролі |

Рішення про дозвіл ухвалює код (`backend/app/api/lab.py`), а не модель. Якщо
`LAB_REQUIRE_OPERATOR_ROLE=true`, відмова повертає `403` зі зрозумілим текстом, нічого не
записує в `lab_scans` і лишає в лозі масковий слід `permission_denied` без пошти й адреси
цілі (лише короткі хеші).

```bash
cd CyberWatch_AIagents
docker compose exec backend python -m app.users show operator@cyberwatch.com
docker compose exec backend python -m app.users set-role someone@example.com lab_operator
```

Усі результати зберігаються в історії. Сторінка сканера не підвантажує
старі результати автоматично: звіт з’являється лише після нового скану. Доступність
ZAP перевіряється наживо через `/lab/status`; якщо контейнер `zap` не відповідає,
кнопка сканування вимкнена, а стан можна оновити кнопкою «Оновити стан ZAP».
Деталі ZAP: [docs/adr/0008-lab-mode.md](docs/adr/0008-lab-mode.md).

## Перевірка нікнейма

Чат (`Перевір нікнейм soxoj`) запускає Maigret:
він перевіряє популярні сайти (типово топ-300 за рангом), а також окремо Instagram,
TikTok, Threads, Facebook, X/Twitter, Telegram, YouTube, LinkedIn, GitHub, Reddit,
Pinterest, Snapchat, Tumblr, Bluesky і Discord. Показує лише підтверджені публічні
профілі з посиланнями й категоріями. Мережі без відповіді та російські сайти
(`.ru`, `.su`, `.рф`, VK, OK, Mail.ru, Yandex тощо) у список не потрапляють.
Результат зберігається в історії як `username`.

- Нікнейм не є доказом належності акаунта людині; звіт це прямо зазначає.
- Перевірка надсилає нікнейм на багато сторонніх сайтів. Використовуйте її для власного
  нікнейма або з дозволу людини.
- Ліміт — 5 перевірок/год на користувача, кеш — 24 год.
- Maigret не замінює HIBP: він не перевіряє витоки, а лише наявність профілів.

Налаштування Maigret — у `mcp.env` (див. `mcp.env.example`): `MAIGRET_TOP_SITES`
(типово 300), `MAIGRET_TIMEOUT_S`, `MAIGRET_MAX_CONNECTIONS`, `MAIGRET_HARD_TIMEOUT_S`
(типово 45 с), `MAIGRET_MAX_ACCOUNTS` (типово 500) і `MAIGRET_EXCLUDED_TAGS`.

## Поради з кібергігієни

Вкладка **Поради** містить практичний чекліст і правила:

- паролі, менеджер паролів, 2FA/passkeys;
- розпізнавання фішингу в листах, SMS і QR-кодах;
- захист від шахраїв і банківських схем;
- безпека застосунків, дозволів і пристроїв;
- приватність у соцмережах;
- порядок дій, якщо акаунт уже зламали.

На сторінці також є посилання на офіційні джерела: CERT-UA, CISA, NCSC, NIST,
Google Security Checkup, EFF та інші.

## Локальна розробка

### Backend

Потрібні [`uv`](https://docs.astral.sh/uv/) і Python 3.14.7 (`uv python install 3.14.7`;
версію задає `backend/.python-version`).

```bash
cd CyberWatch_AIagents
docker compose up -d postgres
cd backend
uv sync --locked              # .venv з точними версіями з uv.lock, разом із dev-інструментами
uv run alembic upgrade head
uv run python -m app.seed
uv run uvicorn app.main:app --reload
```

Якщо PostgreSQL запущений локально, задайте `DATABASE_URL` у `.env`, наприклад:
`postgresql+asyncpg://cyberwatch:cyberwatch@localhost:5432/cyberwatch`.

Локальний backend без Docker не бачить контейнер `analyzer`, тому базова перевірка файлів
за SHA-256 працює, а глибока перевірка покаже «analyzer недоступний». Для повного
функціоналу запускайте backend через `docker compose`.

### Frontend

```bash
cd frontend
npm install
npm run dev                   # http://localhost:5173, /api проксується на :8000
```

- `/` — продуктовий лендінг із 3D-щитом (Three.js);
- `/chat` — основний застосунок після входу.

### Перевірки

```bash
cd CyberWatch_AIagents/backend
uv run ruff check . && uv run ruff format --check .
uv run mypy app mcp_servers
uv run pytest
uv run pytest -m mcp_live     # справжні stdio-процеси MCP
uv run python ../evals/run.py --offline

cd ../analyzer
uv run pytest -q

cd ../frontend
npm run build                 # vue-tsc + vite build
```

Залежності оновлюються лише через `uv lock` (або `uv lock --upgrade-package <name>`), після
чого треба повторити перевірки й закомітити `uv.lock`.

## Архітектура

```
Браузер
  │
  ▼
frontend (nginx :8080) ──/api──> FastAPI backend :8000
                                      │
                                      ├─ AgentRunner ──> MCP client ──stdio──> virustotal-mcp
                                      │                                      urlscan-mcp
                                      │                                      hibp-mcp
                                      │                                      domain-mcp
                                      │                                      username-mcp
                                      ├─ risk_score (код)
                                      ├─ explanation validator
                                      ├─ consent / pending_actions
                                      ├─ PostgreSQL: users, conversations, messages,
                                      │   checks, agent_runs, site_audits, lab_scans,
                                      │   file_jobs, pending_actions, service_cache
                                      ├─ analyzer (внутрішня мережа, без інтернету) ──> clamav :3310
                                      └─ ZAP :8080 (лише lab) ──> Juice Shop / ваша ціль
```

- **Агент:** обмежений цикл «модель → інструменти → модель» (до 4 кроків, 8 викликів,
  90 с, 0.02 $). Submit-інструменти приховані від моделі; їх запускає лише consent flow.
  Усі виклики моделі в одному запиті вкладаються в бюджет 13 с: вибір інструментів має лише
  частину понад 8-секундний резерв на пояснення, а пояснення, що не встигло, замінюється
  шаблоном. Якщо модель уже викликала всі доступні інструменти, зайвого ходу немає.
- **Дані:** живі API через MCP або контрольований знімок (`DATA_SNAPSHOT_PATH`): той самий
  хаб відповідає із синтетичного JSON, нічого не надсилає назовні, не кешує, а звіт позначено
  як оцінку за знімком.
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
| GET | `/auth/options` | Доступні OAuth-провайдери й демо-режим |
| GET | `/auth/oauth/{provider}/start` | Початок входу через GitHub/Google |
| POST | `/chat` | Повідомлення агенту → відповідь, звіт, дії, trace id; «аудит …» → `audit_report`, «повне сканування …» → `lab_offer` (скан не стартує) |
| POST | `/audit` | Пасивний security posture аудит сайту |
| GET | `/audits`, `/audits/{id}`, DELETE `/audits/{id}` | Історія аудитів |
| POST | `/lab/scan` | ZAP active scan (`confirmed: true`; за замовчуванням будь-який авторизований користувач, `LAB_REQUIRE_OPERATOR_ROLE=true` → лише `lab_operator`; `403`/`428`/`409`); необов'язковий `conversation_id` лишає результат у чаті |
| GET | `/lab/status`, `/lab/scans`, `/lab/scans/{id}` | Стан lab-режиму + live-перевірка ZAP, історія сканів |
| POST | `/engagement/run` | Scope-bound read-only огляд (`roe`, `url`, `confirmed`) |
| POST | `/engagement/chat` | Чат про знахідки останнього огляду |
| GET | `/engagement/status`, `/engagement/runs`, `/engagement/runs/{id}` | Стан режиму та історія оглядів |
| POST | `/breach/email` | Витоки пошти через HIBP/XposedOrNot, структурований звіт |
| POST | `/files/check` | Перевірка файлу за SHA-256 у VirusTotal без завантаження файлу; необов'язковий `conversation_id` лишає результат у чаті (так само для `/files/analyze`) |
| GET | `/files/options` | Доступність analyzer і VirusTotal, ліміт розміру |
| POST | `/files/analyze` | Завантаження до 150 МБ, статичний аналіз, опційний submit за згодою; той самий файл протягом години → наявний job (`reused: true`) |
| GET | `/files/jobs/{id}` | Стан фонового файлового job і результат |
| POST | `/username/check` | Публічні акаунти за нікнеймом через Maigret |
| GET | `/checks`, `/checks/{id}` | Історія перевірок, зокрема витоків пошти й нікнеймів |
| POST | `/actions/{id}/confirm`, `/cancel` | Згода або відмова на сканування |
| GET | `/checks`, `/checks/{id}`, DELETE `/checks/{id}` | Історія |
| GET | `/health` | Стан БД, MCP-серверів, моделі, лімітів; `data_mode`: `live` або `snapshot` |
| GET | `/metrics` | Лічильники запитів, помилок, cost, затримок |

Авторизація — `Authorization: Bearer <JWT>`. Токен stateless; logout очищує його на клієнті.

## Обмеження сервісів

Джерела, поля, актуальність і спосіб відтворення даних: [docs/DATA-SOURCES.md](docs/DATA-SOURCES.md).

- VirusTotal Public API: 4 запити/хв, 500/день, лише некомерційне використання. MCP-сервер
  тримає ковзне вікно «не більше 4 запитів за 61 с»: поки квота є, запити йдуть одразу, а не
  з паузою 15 с між ними. У backend — кеш 24 год.
- Згода на нове сканування не пропонується, якщо домен не існує (NXDOMAIN) або в сервісу
  немає ключа (`vt_configured`, `urlscan_configured`), бо таке сканування однаково не вдалося б.
- URLScan Free: 5 000 публічних / 1 000 unlisted / 50 приватних сканувань на день.
  Типово `unlisted`; тайм-аут результату 60 с із дочитуванням за uuid.
- HIBP: тестовий ключ працює лише для `@hibp-integration-tests.com`; для справжніх адрес
  потрібен Core 1 (4,39 $/міс, оплата за рік). Безкоштовно — `BREACH_PROVIDER=xon`
  (XposedOrNot, без ключа, 25 запитів/год на IP).
- Maigret: без ключа; перевіряє популярні сайти, частина з них блокує запити або
  показує CAPTCHA. Результат може бути неповним, а наявність профілю не доводить
  належності акаунта. Ліміт — 5 перевірок/год.
- Ліміт користувача: 20 запитів/год.

## Evals

```bash
cd CyberWatch_AIagents/backend
uv run python ../evals/run.py --offline
uv run python ../evals/run.py --live
```

Набори: 40 URL, 30 повідомлень, 25 інтентів, 10 injection, 6 HIBP. Офлайн-фікстури
детерміновані й не потребують ключів; вони перевіряють логіку сигналів, цитати, вибір
інструментів, injection-захист і HIBP-маскування. Результат — `results/offline-eval.json`.
`--live` використовує ту саму базу й записані відповіді сервісів, але викликає живу
модель; результат — `results/release-eval.json`. Перший live-прогін (1.1.0,
deepseek-v4.1-flash) провалив latency: p95 53.5 с > 15 с. Після цього агент отримав
бюджет часу на модель, а eval — поетапні виміри й гейт «≥ 80 % звітів пояснила модель».
Live-прогін 1.2.0 з `gpt-4o-mini-2024-07-18` пройшов усі гейти: p95 9.9 с, 100 %
пояснень моделлю, 0.0007 $ на запит. Деталі — в
[evals/README.md](evals/README.md) і [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md).

## Контрольні приклади та готовність до випуску

- Матриця контрольних прикладів: [docs/CONTROL-MATRIX.md](docs/CONTROL-MATRIX.md).
- Наскрізний прогін розгорнутого застосунку через його API — живі сервіси, ZAP і знімок:
  `cd backend && uv run python ../evals/live_app_run.py [--lab | --mode snapshot]`, результати
  в `results/live-app-run-live.json` і `results/live-app-run-snapshot.json`.
- Звіт про оцінювання AI: [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md).
- Офлайн-гейт: `results/offline-eval.json` — пройдено.
- Live-прогін моделі 1.2.0: `results/release-eval.json` — 65 запусків, `gpt-4o-mini`,
  точність 100 %, p95 **9.9 с**, 0.0007 $ на запит, усі гейти пройдено. Попередній
  невдалий прогін (deepseek, p95 53.5 с) — `results/release-eval-1.1.0-deepseek.json`.
- Статус релізу: **release-ready** для `gpt-4o-mini` через OpenAI і для
  детермінованого шляху без моделі; deepseek через OpenCode потребує нового прогону.
- Критичні блокери: витік повної пошти, зовнішній submit без згоди, доступ до чужої
  історії, шкідливий URL/файл із рівнем `low`, дубль після повторного підтвердження,
  latency live-моделі понад поріг.

## Порівняння з «Кампусом»

«Кампус» — наскрізний лекційний приклад курсу: помічник, що відповідає за документами
університету. CyberWatch розв'язує іншу задачу (перевірка загроз за структурованими даними
зовнішніх API), тому деякі прийоми курсу тут змінені під предметну область.

| Що показано в «Кампусі» | Що реалізовано в CyberWatch | Чим доведено |
|---|---|---|
| Відповіді з перевіреними цитатами документів (RAG) | RAG не потрібен: джерело — структуровані API, а не тексти. Натомість валідатор пояснення: кожен пункт має посилатися на наявний `signal_id`, цитати з повідомлення — дослівні, числа звіряються з даними; інакше — шаблонний звіт | [explanation.py](backend/app/agent/explanation.py), `tests/unit/test_explanation.py` |
| Один сервер MCP з інструментами | 5 власних stdio-серверів (VirusTotal, URLScan, HIBP/XposedOrNot, RDAP/DNS, Maigret). Ключі живуть лише в процесах MCP, є спільний контракт помилок і ліміт частоти | [backend/mcp_servers](backend/mcp_servers), `tests/mcp_live/test_servers_boot.py` (кожен сервер відкриває рівно інструменти з реєстру) |
| Обмежений цикл агента | Цикл з лімітами кроків, викликів, часу й вартості. Код сам добирає пропущені перевірки, тож модель не може «забути» джерело. Бюджет часу моделі — 13 с з резервом на пояснення | [loop.py](backend/app/agent/loop.py), `tests/integration/test_agent_budget.py` |
| Пауза перед записом і підтвердження | Згода з fingerprint і TTL перед кожним зовнішнім скануванням; окрема згода на VirusTotal для файлу; підтвердження дозволу власника перед активним сканом | `test_agent_model.py`, `test_file_jobs.py`, `test_lab.py` |
| Опційна роль для активного скану | За замовчуванням скан ZAP може запустити будь-який авторизований користувач; `LAB_REQUIRE_OPERATOR_ROLE=true` повертає обмеження роллю `lab_operator` з `403` і масковим слідом `permission_denied` | [api/lab.py](backend/app/api/lab.py), `test_lab.py::test_regular_user_cannot_start_active_scan_when_operator_role_required` |
| Захист від повтору після збою | Повторне підтвердження повертає збережений результат; той самий файл не надсилається двічі; другий скан тієї самої адреси — `409` | `test_file_jobs.py::test_same_file_is_not_submitted_twice`, `test_lab.py::test_same_scan_cannot_run_twice` |
| Записані відповіді для контрольованих показів | Контрольований знімок `data/snapshot` з датою: вік домену рахується від дати знімка, кеш вимкнено, відсутній запис дає `unknown`. Зміна одного факту змінює вердикт без перезапуску | [data/README.md](data/README.md), `tests/integration/test_snapshot.py` |
| Набір випуску й рішення `allow` / `block` / `incomplete` | Офлайн- і live-гейти; провал latency на 1.1.0 → бюджет моделі й гейт частки пояснень, зафіксований до прогону → `release-ready` на 1.2.0 | [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md), `results/*.json` |
| Журнал перебігу із затримкою, token і вартістю | `agent_runs.steps`: хто викликав інструмент (модель чи код), `duration_ms` для кожного кроку моделі, інструменту й пояснення, token і cost | `test_agent_budget.py`, `/metrics` |
| Відкат версії | Тег + інструкція; LLM вимикається змінною, і застосунок переходить на детермінований шлях | розділ «Реліз і відкат» |

**Чого немає в «Кампусі» і що додано для цієї задачі:**
- детермінований `risk_score`, який модель не може змінити;
- SSRF-захист;
- статичний аналіз файлів в ізольованому контейнері без мережі й root;
- пасивний аудит сайту;
- lab-режим ZAP + Juice Shop;
- вхід через GitHub і Google.

## Порівняння з початковим каркасом

Початковий commit: **`2fd4c46`** — каркас із заглушками `NotImplementedError`, без
робочих API, MCP-серверів, аналізу й фронтенду.

| Напрям | Було на старті | Реалізовано | Доказ |
|---|---|---|---|
| Backend API | `501` на всіх маршрутах | JWT, чат, історія, аудит, lab, файли, нікнейм | `backend/app/api`, `backend/tests/integration` |
| Аналіз | Заглушки | URL, домен, пошта, повідомлення, файли, risk score | `backend/app/analysis`, `backend/tests/unit` |
| MCP | 9 інструментів-заглушок | 5 stdio-серверів: VT, URLScan, HIBP, domain, username | `backend/mcp_servers`, `backend/tests/mcp_live` |
| Агент | Порожній `AgentRunner` | Гібридний цикл, consent, ліміти, fallback | `backend/app/agent`, ADR-0005 |
| UI | 5 порожніх компонентів | Повний Vue 3 UI: чат, аудит, сканер, історія, поради, вхід | `frontend/src` |
| Аудит і lab | Не було | Пасивний аудит сайту + ізольований ZAP lab | `backend/app/audit`, `backend/app/lab` |
| Файли | Не було | SHA-256, deep check до 150 МБ, analyzer, VT за згодою | `backend/app/services/file_jobs.py`, `analyzer/` |
| Якість | Не було evals | Офлайн-eval-гейт, тести, CI, release manifest | `evals/`, `.github/workflows/ci.yml` |

Детальний звіт про виконану роботу: [docs/WORK-REPORT.md](docs/WORK-REPORT.md).

## Використання AI під час розробки

- AI-асистент використовувався для каркасу, тестів, документації та рев'ю коду.
- Runtime-модель (OpenCode Go, `deepseek-v4.1-flash`) лише обирає інструменти й пише
  пояснення. Рівень ризику, права, SSRF-захист, згоду й збереження виконує код.
- Згенерований код перевірявся вручну та через `ruff`, `mypy`, `pytest`,
  `pytest -m mcp_live`, `python ../evals/run.py --offline`, `npm run build`.
- Секрети не передавалися в модель і не комітяться; ключі живуть лише в `.env` і
  `mcp.env`.
- Відхилені або переписані AI-пропозиції зафіксовані в розділі «Рев'ю й доопрацювання»
  у [docs/WORK-REPORT.md](docs/WORK-REPORT.md).

## Безпека

- Ключі API не потрапляють у Git, логи, трейси, модель чи frontend.
- Пароль зберігається лише як argon2-хеш; JWT підписується `SECRET_KEY`.
- Пошта маскується (`s***@gmail.com`) і хешується з сіллю; модель бачить лише маску.
- Тексти зовнішніх джерел — недовірені дані; інструкції з них ігноруються, підозрілі
  абзаци вирізаються, побічні дії — лише за згодою.
- Maigret надсилає лише нікнейм, не пошту чи інші дані; сирий HTML профілів не
  передається моделі. Перевірка нікнейма є opt-in і має окремий ліміт.
- Кожен звіт містить застереження про межі перевірки.
- Режим `ENVIRONMENT=production` не дає стартувати з дефолтним `SECRET_KEY`, увімкненим
  демо-акаунтом чи без HTTPS; вимикає `/docs`.
- Ліміти входу та реєстрації за поштою й IP, CSP та інші заголовки безпеки в nginx.
- Розгортання на сервері з доменом і HTTPS — чекліст у [docs/PRODUCTION.md](docs/PRODUCTION.md).

## Реліз і відкат

- Версія: `1.1.0`; модель, prompt version і статус релізу — у `release-manifest.json`.
- Міграції: `alembic upgrade head` (виконується в Docker entrypoint); актуальна —
  `0006_user_roles`.
- Залежності: Python 3.14.7, `backend/uv.lock` і `analyzer/uv.lock`; Docker-образи
  ставлять рівно ці версії (`uv sync --locked`).
- Тег: `git tag v1.1.0 && git push origin v1.1.0`.
- Відкат: `git checkout v1.1.0`, `docker compose up --build -d`; якщо міграція несумісна —
  відновіть дамп БД, зроблений перед релізом.
- Перед релізом: прогнати `uv run ruff`, `uv run mypy`, `uv run pytest`,
  `uv run pytest -m mcp_live`, `uv run python ../evals/run.py --offline`,
  `uv run python ../evals/run.py --live`, `npm run build`, демо-сценарії з `docs/DEMO.md`.
- Вимкнути проблемну функцію без відкату коду: LLM — прибрати `OPENAI_API_KEY`;
  повільну модель — зменшити `AGENT_MODEL_BUDGET_S`; lab — `LAB_MODE=false`;
  зовнішні API — `DATA_SNAPSHOT_PATH` (лише знімок).
- Live-eval 1.2.0 (`gpt-4o-mini-2024-07-18`): усі гейти пройдено, p95 9.9 с. Модель для
  релізу: `OPENAI_BASE_URL=https://api.openai.com/v1`, `OPENAI_MODEL=gpt-4o-mini-2024-07-18`.
  Деталі — [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md).

## Команда і внесок

Проєкт виконано командою з двох осіб за дозволом викладача. Нижче — розподіл
відповідальності; конкретні зміни, коміти й докази — у
[docs/WORK-REPORT.md](docs/WORK-REPORT.md).

| Учасник | Зона | Основні файли | Доказ |
|---|---|---|---|
| Учасник A | Агент і перевірки посилань: `virustotal-mcp`, `urlscan-mcp`, `domain-mcp`, `risk_score`, цикл, згода, відновлення, `message_cues`, evals | `backend/app/agent`, `backend/app/analysis`, `backend/mcp_servers`, `evals/` | `backend/tests/unit`, `backend/tests/integration/test_agent*.py`, `results/offline-eval.json` |
| Учасник B | Пошта, повідомлення, інтерфейс і реліз: `hibp-mcp`, `extract_links`, маскування, БД, авторизація, API, історія, кеш, Vue 3, логи, `/metrics` | `backend/app/api`, `backend/app/db`, `backend/app/services`, `frontend/src` | `backend/tests/integration/test_auth*.py`, `test_breach.py`, `frontend/`, `docs/DOCKER.md` |

Кожен pull request переглядає інший учасник.
