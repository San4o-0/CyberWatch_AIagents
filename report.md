# Звіт: сторінка «Оцінка (RoE)» + Docker-середовище агента

Дата: 2026-12-12

## Що зроблено

1. **Окрема сторінка `/engagement`** у Vue 3:
   - єдиний робочий екран: URL, підтвердження дозволу, кнопка перевірки;
   - RoE генерується з URL автоматично, JSON схований у згорнутих
     «Розширених налаштуваннях»;
   - звіт: ризик, картки знахідок, probes, ledger head;
   - **два режими**: «Швидка оцінка» (3 read-only запити) і «Повне сканування»
     (ZAP spider + active scan: SQLi, XSS, traversal, injection);
   - **чат з AI-агентом** про знахідки, пріоритет виправлень і ризики — працює
     і для posture-звіту, і для ZAP-звіту;
   - компактна історія запусків із відкриттям звіту та видаленням.
2. **Backend-модуль `app/engagement`**:
   - `roe.py` — валідація RoE, вікно дії, фази, HMAC-підпис для `live`;
   - `scope.py` — точні хости, `*.wildcard`, порти, схеми, path-prefix, exclude;
     відмова для private/loopback/link-local/metadata хостів;
   - `ledger.py` — append-only hash-chained JSONL, `verify()` виявляє редагування
     та видалення; там же `RequestBudget` із pacing;
   - `tools.py` — `GuardedHttp`: scope-check перед кожним запитом, бюджет,
     redirect-контроль, обмеження розміру тіла, ledger;
   - `posture.py` — пасивні перевірки заголовків, cookies, HTTPS;
   - `report.py` — знахідки `F-001...`, severity, ризик, Markdown;
   - `agent.py` — 3 read-only запити: базова сторінка, `robots.txt`,
     `/.well-known/security.txt`;
   - `cli.py` — `sign`, `verify-ledger`, `run`.
3. **API**:
   - `GET /engagement/status`, `POST /engagement/run`, `POST /engagement/chat`,
     `GET /engagement/runs`, `GET/DELETE /engagement/runs/{id}`;
   - чат спирається на останній звіт; без моделі — детермінований шаблон;
   - модель `EngagementRun` + міграція `0008_engagement_runs`;
   - годинна квота `check_engagement_quota`.
4. **Docker-середовище**:
   - `docker-compose.engagement.yml` — окремий контейнер `engagement-agent`
     без БД, API-ключів і доступу на запис до коду;
   - `read_only`, `cap_drop: ALL`, `no-new-privileges`, tmpfs, ліміти RAM/CPU;
   - запис лише в named volume `engagement_ledger`, `/roe` — read-only;
   - у main `docker-compose.yml` додано `engagement_ledger:/ledger` для UI.
5. **Шаблон RoE** — `data/engagement/roe.example.json` та інструкція
   `data/engagement/README.md`.
6. **Сканер** тепер має три вкладки: «Витоки пошти», «Файли», «Нікнейм».
   Вкладку «Вразливості сайту» прибрано — активне ZAP-сканування перенесено на
   сторінку «Оцінка сайту», у заголовку Сканера є посилання туди.
7. **Чат `/chat` перероблено під довгі розмови**:
   - окрема прокрутка повідомлень у чаті, composer завжди внизу;
   - після першого повідомлення великий hero і стартові картки зникають,
     залишається компактний topbar із «Новий чат»;
   - швидкі приклади згорнуті в «Швидкі приклади»;
   - повні картки звітів більше не розтягують переписку: у чаті лише короткий
     підсумок і «Відкрити звіт», а сам звіт — у правій панелі;
   - на вузьких екранах звіт відкривається як окрема панель поверх чату;
   - друк показує лише панель звіту, без повідомлень, composer і навігації.
8. **Пошук нікнеймів**:
   - показуються лише підтверджені профілі; «не знайдено» й мережі без відповіді
     більше не виводяться;
   - російські сайти приховані за `.ru`, `.su`, `.рф` і списком платформ
     (VK, OK, Mail.ru, Yandex, Rutube, Habr, LiveJournal тощо);
   - глибина пошуку збільшена: до 300 сайтів за рангом + пріоритетні мережі,
     до 500 акаунтів, hard-timeout 45 с;
   - у звіті видно покриття: «Перевірено N сайтів · відповіли M».
9. **Аналіз витоків пошти**:
   - для кожного витоку показуються домен, дата, кількість постраждалих, дата додавання,
     галузь, опис інциденту, прапорці (верифікований, чутливий, spam, malware,
     вигаданий, закритий) і посилання на офіційне розкриття;
   - типи даних перекладено природною українською («Пошта», «Телефон», «Ім'я»,
     «Адреса», «Дата народження») і зведено в блок «Що саме було у витоках»;
   - для кожного витоку формуються конкретні дії (пароль, фішинг, SMS, банк, адреса);
   - самі паролі не показуються — лише факт їхнього витоку та пояснення.
10. **Актуалізація UI під поточний стан**:
    - у «Історії» з’явилася вкладка **«Оцінки»** з реальними `engagement_runs`,
      відкриттям звіту та видаленням;
    - вкладку ZAP перейменовано на **«ZAP-скани»**, посилання ведуть на «Оцінку сайту»;
    - у навігації `Оцінка (RoE)` перейменовано на **«Оцінка сайту»**;
    - у чаті тег «Локальний ZAP» замінено на «Повне сканування»;
    - на сторінці «Аудит сайту» додано перехід до активної оцінки;
    - історія ZAP-сканів тепер веде в «Історію → ZAP-скани», а не в «Сканер».
11. **Документація** — `docs/ENGAGEMENT.md`, розділ у `README.md`,
    `.env.example`, оновлені сценарії `docs/DEMO.md`.

## Виконані команди та результат

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest tests/test_engagement.py `
  tests/test_engagement_http.py tests/test_engagement_agent.py `
  tests/integration/test_engagement_api.py -q
# 60 passed

.\.venv\Scripts\python.exe -m pytest -q
# 542 passed, 6 deselected

.\.venv\Scripts\ruff.exe check .
# All checks passed!
.\.venv\Scripts\ruff.exe format --check .
# 190 files already formatted

.\.venv\Scripts\mypy.exe app mcp_servers
# Success: no issues found in 114 source files
```

```powershell
cd frontend
npm.cmd run build
# vue-tsc --noEmit + vite build: успішно, EngagementView у dist
```

Перевірка в браузері:
- `example.com` → швидка оцінка, 3 read-only запити, ризик `medium`, 7 знахідок;
- ізольований `http://juice-shop:3000` → повне ZAP-сканування, ризик `high`,
  знайдено SQL Injection та інші сповіщення; чат пояснив пріоритет виправлень.

Повне сканування виконується лише після підтвердження дозволу власника, потребує
`LAB_MODE=true` і запущеного ZAP, триває 2–4 хвилини й має ліміт 5 сканів/год.
Тестовий ZAP-скан Juice Shop видалено з історії; дані користувача не змінювалися.

Сторінку «Сканер» перевірено в браузері: залишилися лише три вкладки
(«Витоки пошти», «Файли», «Нікнейм»), вікна «Вразливості сайту» більше немає,
у заголовку є посилання на «Оцінку сайту».

Чат перевірено в браузері на кількох повідомленнях і звіті:
- повідомлення прокручуються всередині чату, сторінка не росте;
- після першого повідомлення hero і стартові картки зникають;
- звіт відкривається в правій панелі, у чаті залишається лише короткий підсумок;
- «Надрукувати» використовує print-CSS, який приховує чат і залишає тільки звіт.

Пошук нікнейма перевірено в браузері на `soxoj`:
- перевірено 312 сайтів, відповіли 243;
- показано 27 підтверджених акаунтів;
- VK та інші російські сайти відсутні;
- секції «Не вдалося перевірити» більше немає.

Витоки пошти перевірено в браузері на `test@example.com`:
- 217 витоків, показано перші 10 із деталями;
- блок «Що саме було у витоках»: Пошта, Телефон, Ім'я, Адреса, Дата народження,
  Місцезнаходження;
- для кожного витоку — домен, кількість постраждалих, галузь, типи даних, дії та
  «Деталі витоку»;
- самі паролі не виводяться, лише позначка «Паролі» й порада змінити їх.

Тестові записи з історії видалено; дані користувача не змінювалися.

Історію перевірено в браузері: вкладки «Перевірки», «Оцінки», «Аудити»,
«ZAP-скани»; оцінка `https://oceanofpdf.com/` відкривається з повним звітом
(ризик, знахідки, probes, ledger).

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.engagement.cli --help
# sign / verify-ledger / run

$env:CYBERWATCH_ROE_SECRET = 'local-cli-check'
.\.venv\Scripts\python.exe -m app.engagement.cli sign `
  --roe roe.json --out roe.signed.json
# signed RoE written

.\.venv\Scripts\python.exe -m app.engagement.cli verify-ledger --ledger ledger.jsonl
# ok: 1 records, head ...
```

```powershell
cd ..
docker compose config --quiet
# main compose: OK
docker compose -f docker-compose.engagement.yml config --quiet
# engagement compose: OK

docker compose up -d --build backend frontend
# postgres, analyzer, backend, frontend — healthy

docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent --help
# sign / verify-ledger / run
```

Стек піднято: `http://localhost:8080/engagement` (демо-акаунт
`demo@cyberwatch.com`). Окремий `engagement-agent` зібрано й перевірено.

## Безпека виконання

- Агент не робить SQLi/XSS/brute-force, не перебирає директорії, не сканує порти,
  не надсилає payload-и, не виконує DELETE/UPDATE/upload.
- Кожен запит проходить scope-check; вихід за межі RoE — `403` до першого запиту.
- Приватні, loopback, link-local і metadata-хости відхиляються.
- `mode=lab` не приймається у production; `mode=live` потребує HMAC-підпису й
  `CYBERWATCH_ROE_SECRET`.
- Ліміт `evidence_rows` — максимум 3, як у вимозі до звіту.

## Живий запуск

У повідомленні ціль задана як плейсхолдер `[Домен]`, тому конкретний домен не
підставлявся і зовнішній скан не запускався. Робочий журнал і докази:
`%TEMP%\opencode\engagement-scan\` (`journal.md`, `scope.md`, `asset-map.md`,
`findings.jsonl`, `artifacts/`). Щоб виконати перевірку для свого домену:

```powershell
Copy-Item data/engagement/roe.example.json data/engagement/roe.json
# у roe.json: targets=["your-domain.example"], operator, authorized_by, дати

docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /roe/roe.json --url https://your-domain.example --ledger /ledger/run.jsonl
```

Потім перевірити ланцюжок:

```powershell
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  verify-ledger --ledger /ledger/run.jsonl
```

Для UI: `ENGAGEMENT_ENABLED=true` у `.env`, перезапуск backend, сторінка
`http://localhost:8080/engagement`.
