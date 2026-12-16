# Docker: безпечний запуск CyberWatch

## Що підготовлено

- `backend` — non-root користувач `cyberwatch`;
- `frontend` — `nginx-unprivileged`, слухає `8080` всередині контейнера;
- PostgreSQL без відкритого назовні порту;
- усі host-порти прив'язані до `127.0.0.1`;
- `security_opt: no-new-privileges:true`;
- healthcheck для PostgreSQL, backend і frontend;
- ключі сервісів — через Docker secret `mcp_env` (`mcp.env`);
- lab-профіль (`juice-shop`, `zap`) вимкнений за замовчуванням і доступний лише на loopback.

## Підготовка

```powershell
cd CyberWatch_AIagents
Copy-Item .env.example .env
Copy-Item mcp.env.example mcp.env
```

Заповніть:

- `SECRET_KEY` — довгий випадковий рядок;
- `POSTGRES_PASSWORD` — не залишайте `cyberwatch` для чогось, крім локальної демонстрації;
- `VIRUSTOTAL_API_KEY`, `URLSCAN_API_KEY` — у `mcp.env`;
- `HIBP_API_KEY` — необов'язково: платний ключ HIBP;
- `BREACH_PROVIDER=xon` — безкоштовна перевірка пошти через XposedOrNot без ключа
  (адреса передається XposedOrNot); `auto` + `XON_FALLBACK=true` — HIBP з резервом;
- `OPENAI_API_KEY` — у `.env`, якщо потрібен ШІ;
- `OPENAI_BASE_URL=https://opencode.ai/inference/go/openai/v1`,
  `OPENAI_MODEL=deepseek-v4.1-flash` — для OpenCode Go;
- `ZAP_API_KEY`, якщо будете використовувати lab.

`.env` і `mcp.env` уже в `.gitignore`.

## Перевірка конфігурації без запуску

```powershell
cd CyberWatch_AIagents
docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.lite.yml config --quiet
docker compose --profile lab config --quiet
docker compose -f docker-compose.engagement.yml config --quiet
```

Обидві команди мають завершитися без помилок.

## Звичайний запуск

```powershell
cd CyberWatch_AIagents
docker compose build
docker compose up -d
docker compose exec backend python -m app.seed
```

Перевірка:

```powershell
cd CyberWatch_AIagents
docker compose ps
curl http://127.0.0.1:8080/api/health
```

- Frontend: http://127.0.0.1:8080
- API health через frontend: http://127.0.0.1:8080/api/health
- Swagger через frontend: http://127.0.0.1:8080/api/docs
- Демо: `demo@cyberwatch.com` / `CyberWatch2026!`

Назовні відкритий лише `127.0.0.1:8080`. Backend `:8000` і ZAP `:8090` не
публікуються в звичайному запуску — frontend проксує `/api` до backend усередині
Docker-мережі.

Для розробки, коли потрібен прямий доступ до `:8000` або ZAP API `:8090`:

```powershell
cd CyberWatch_AIagents
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

## Окремий агент оцінки (RoE)

`docker-compose.engagement.yml` запускає scope-bound read-only агента без БД,
OAuth-ключів і ключа моделі. Він має `read_only`, `cap_drop: ALL`,
`no-new-privileges`, tmpfs для `/tmp` і пише лише в named volume
`engagement_ledger`. Каталог `data/engagement` змонтований у `/roe` read-only.

```powershell
Copy-Item data/engagement/roe.example.json data/engagement/roe.json
# відредагуйте targets, operator, authorized_by, дати
docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /roe/roe.json --url https://example.com --ledger /ledger/run.jsonl
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  verify-ledger --ledger /ledger/run.jsonl
```

Для `mode=live` спочатку задайте `CYBERWATCH_ROE_SECRET` у `.env`, підпишіть RoE
командою `sign --roe /roe/roe.json --out /ledger/roe.signed.json` і передайте
`--roe /ledger/roe.signed.json`. Деталі — [ENGAGEMENT.md](ENGAGEMENT.md).

## Ноутбук і мало RAM

Стандартний запуск (`docker compose up -d`) не піднімає lab-профіль. ZAP і Juice Shop
стартують лише з `--profile lab` — саме вони займають найбільше пам'яті.

Полегшений режим з усім функціоналом, але меншими лімітами допоміжних сервісів:

```powershell
cd CyberWatch_AIagents
docker compose -f docker-compose.yml -f docker-compose.lite.yml up -d
```

У ньому працюють UI, API, PostgreSQL, analyzer і MCP-сервери
(`virustotal`, `urlscan`, `hibp`, `domain`, `username`). Тобто перевірка
нікнеймів, файлів, пошти й URL не вимикається.

Якщо RAM зовсім мало, можна прибрати окремі сервери:

```env
# без Maigret
LITE_MCP_SERVERS=virustotal,urlscan,hibp,domain
```

Або змінити ліміт завантаження (типово 150 МБ, як у повному профілі):

```env
LITE_MAX_UPLOAD_MB=64
```

Якщо аналізуєте великі архіви, підніміть `mem_limit` для `analyzer` у
`docker-compose.lite.yml` з 512m до 768m, як у повному профілі.

Ще агресивніше — взагалі без MCP-серверів (застосунок працює в чесному режимі
деградації, лише локальні перевірки й історія):

```env
MCP_AUTOSTART=false
```

Перевірити фактичне споживання:

```powershell
cd CyberWatch_AIagents
docker stats --no-stream
```

Ліміти в `docker-compose.yml` уже задані: PostgreSQL 384 МБ, backend 768 МБ,
analyzer 768 МБ, frontend 64 МБ. Для полегшеного профілю — 320/768/512/48 МБ.
Якщо Docker Desktop на Windows сам з'їдає пам'ять, обмежте WSL2 у
`%USERPROFILE%\.wslconfig`:

```ini
[wsl2]
memory=4GB
processors=4
swap=2GB
```

Для lab-профілю з ZAP підніміть `memory` до `6GB`, але тоді закрийте зайві
застосунки у Windows.

Після зміни файлу: `wsl --shutdown`, потім перезапустіть Docker Desktop.

Логи контейнерів обмежені 10 МБ × 3 файли, щоб `docker` не роздував диск.

## Вхід через GitHub і Google

Кнопки з'являються на сторінці входу, лише коли в `.env` заповнені ключі відповідного сервісу.
Відкривайте застосунок саме за адресою з `PUBLIC_BASE_URL` (типово `http://127.0.0.1:8080`, а не
`localhost`), інакше cookie захисту входу не збережеться.

**GitHub.** Settings → Developer settings → OAuth Apps → New OAuth App:

- Homepage URL: `http://127.0.0.1:8080`
- Authorization callback URL: `http://127.0.0.1:8080/api/auth/oauth/github/callback`

Скопіюйте Client ID і згенеруйте Client secret у `GITHUB_CLIENT_ID` та `GITHUB_CLIENT_SECRET`.

**Google.** [console.cloud.google.com](https://console.cloud.google.com) → APIs & Services:

1. OAuth consent screen → External, додайте свою пошту в Test users.
2. Credentials → Create credentials → OAuth client ID → Web application.
3. Authorized redirect URI: `http://127.0.0.1:8080/api/auth/oauth/google/callback`.

Скопіюйте ключі в `GOOGLE_CLIENT_ID` та `GOOGLE_CLIENT_SECRET` і перезапустіть backend:
`docker compose up -d backend`.

Як це працює: після входу провайдер повертає підтверджену пошту. Якщо акаунт із такою поштою вже
є, вхід прив'язується до нього; інакше створюється новий акаунт без пароля. Захист від CSRF —
підписаний `state` і `HttpOnly`-cookie з одноразовим значенням; токен CyberWatch повертається у
фрагменті URL (`#`), тож не потрапляє в логи сервера.

## Аналізатор файлів

Сервіс `analyzer` розбирає завантажені файли без запуску. Він підключений лише до внутрішньої
мережі `analysis` (без виходу в інтернет), працює з файловою системою лише для читання, без
root і Linux-привілеїв, з лімітами 768 МБ RAM, 0.75 CPU і 64 процеси. Backend тримає файли
тільки в `tmpfs`-карантині `/quarantine` з `noexec`; файли створюються одразу з правами `0600`
і видаляються після аналізу або надсилання. `analyzer` обробляє один файл за раз
(`ANALYZER_MAX_CONCURRENCY`, типово `1`), щоб паралельні завантаження не вичерпали пам'ять
контейнера. Чужий `conversation_id` відхиляється до зовнішніх запитів і створення job.

Окрім PE-програм і архівів, `analyzer` статично переглядає перші 1 МБ скриптів (batch,
PowerShell, shell, VBScript, Python): визначає мову, кількість рядків і типові підозрілі
команди (закодовані команди, завантаження з інтернету, прихований запуск, автозапуск,
вимкнення захисту, доступ до паролів). Скрипт не виконується; коментарі ігноруються, а
знайдені команди показуються у звіті з номером рядка.

**Локальний антивірус ClamAV.** Сервіс `clamav` (`clamav/clamav:stable`) підключений лише
до внутрішньої мережі `analysis`, не має опублікованих портів і томів хоста та працює без
оновлення з інтернету (`CLAMAV_NO_FRESHCLAMD=true`) — база сигнатур у самому образі.
`analyzer` передає файл у `clamav:3310` потоком (INSTREAM) і додає у звіт статус
`clean`/`infected`/`unavailable`; виявлення сигнатури дає ризик `high`. Якщо ClamAV
недоступний, звіт чесно попереджає, що файл перевірено лише статично. Оновити базу
сигнатур: `docker compose pull clamav && docker compose up -d clamav analyzer`. ClamAV
споживає близько 1 ГБ RAM, тому в полегшеному профілі йому також виділено 1280 МБ.

## Lab-профіль

```powershell
cd CyberWatch_AIagents
# у .env:
# LAB_MODE=true
# ZAP_API_URL=http://zap:8080
# ZAP_API_KEY=...
# LAB_TARGETS=http://juice-shop:3000  # лише типова ціль для UI
# LAB_REQUIRE_OPERATOR_ROLE=false     # true — активний скан лише для lab_operator

docker compose --profile lab up -d juice-shop zap
docker compose up -d --force-recreate backend
```

- Juice Shop: `http://127.0.0.1:3000`
- ZAP API всередині мережі — `http://zap:8080`.
- ZAP API на хості `http://127.0.0.1:8090` — лише з `docker-compose.dev.yml`.
- `LAB_TARGETS` більше не обмежує цілі: це лише підказка для UI.
- Приймається будь-який `http/https` URL, зокрема зовнішній сайт; домен без схеми
  отримує `https://`. Скануйте лише системи, на які маєте дозвіл.

Не відкривайте порти lab-сервісів на `0.0.0.0`.

## Корисні команди

```powershell
cd CyberWatch_AIagents
docker compose logs -f backend
docker compose logs -f frontend
docker compose exec backend alembic current
docker compose exec backend python -m app.seed
```

Зупинка без видалення даних:

```powershell
cd CyberWatch_AIagents
docker compose down
```

Повне видалення разом із БД:

```powershell
cd CyberWatch_AIagents
docker compose down -v
```

## Оновлення

```powershell
cd CyberWatch_AIagents
git pull
docker compose build
docker compose up -d
```

Міграції виконуються в entrypoint backend: `alembic upgrade head`.

## Оновлення залежностей

Backend і analyzer ставлять точні версії з `uv.lock` (`uv sync --locked` у Dockerfile), тож
збірка не змінюється від нових релізів бібліотек. Python — 3.14.7 (`.python-version`,
базовий образ `python:3.14.7-slim`). Щоб оновити залежності:

```bash
cd CyberWatch_AIagents/backend
uv lock --upgrade-package fastapi   # одну бібліотеку; `uv lock --upgrade` — усі
uv sync --locked
uv run pytest && uv run pytest -m mcp_live
```

Для `analyzer/` — те саме в його каталозі. Закомітьте змінений `uv.lock` і перезберіть
образи (`docker compose build`).

## Відкат

```powershell
cd CyberWatch_AIagents
git checkout v1.0.0
docker compose build
docker compose up -d
```

Якщо міграція несумісна — відновіть дамп БД, зроблений перед оновленням.
