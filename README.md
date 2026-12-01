# CyberWatch_AIagents

**CyberWatch** — персональний AI-агент для перевірки кіберзагроз. Допомагає людині без спеціальних
знань зрозуміти, чи безпечне посилання, сайт або повідомлення і чи потрапила її пошта у відомі витоки.
Агент сам обирає потрібні перевірки, викликає зовнішні сервіси через власні MCP-сервери й пояснює
результат простою мовою.

> Головний принцип: рівень ризику рахує код за зібраними фактами, а ШІ лише обирає перевірки й
> пояснює результат. Нове сканування посилання — тільки за згодою користувача.

Повне технічне завдання: [docs/CyberWatch_TZ.pdf](docs/CyberWatch_TZ.pdf).

## Стек

- **Backend:** Python 3.12+, FastAPI, SQLAlchemy 2 (async), Alembic, MCP SDK, OpenAI API
- **MCP-сервери (stdio):** `virustotal-mcp`, `urlscan-mcp`, `hibp-mcp`, `domain-mcp`
- **Frontend:** Vue 3, Vite, TypeScript
- **БД:** PostgreSQL 16
- **Якість:** ruff, mypy, pytest, офлайн-evals у CI

## Структура

```
.
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI-роутери: auth, chat, actions, checks, health/metrics
│   │   ├── agent/          # цикл агента, реєстр інструментів, ліміти, згода, конвеєр без ШІ
│   │   ├── analysis/       # детерміновані функції: normalize_url, ssrf_guard, extract_links,
│   │   │                   #   lookalike_check, message_cues, risk_score, маскування пошти
│   │   ├── mcp_client/     # запуск MCP-серверів і виклики інструментів
│   │   ├── db/             # моделі SQLAlchemy і сесія
│   │   ├── schemas/        # Pydantic-схеми API
│   │   ├── services/       # авторизація, кеш сервісів, ліміт запитів
│   │   └── observability/  # JSON-логи, трейси, метрики
│   ├── mcp_servers/        # власні MCP-сервери: virustotal, urlscan, hibp, domain
│   ├── migrations/         # Alembic
│   └── tests/              # unit, contract, integration, mcp_live
├── frontend/               # Vue 3: чат, картка звіту, картка згоди, історія
├── evals/                  # eval-набори й записані відповіді сервісів
├── results/                # результати живих прогонів evals
├── docs/                   # ТЗ, CHANGE-SPEC, ADR
└── docker-compose.yml      # postgres, backend, frontend
```

## Запуск

```bash
cp .env.example .env
cp mcp.env.example mcp.env
docker compose up --build
```

- Frontend: http://localhost:8080
- API: http://localhost:8000 (документація — `/docs`)

Ключі VirusTotal, URLScan і HIBP пишуться лише в `mcp.env`: його читають тільки MCP-сервери.
`.env` і `mcp.env` у Git не потрапляють.

### Локальна розробка

```bash
cd backend
python -m venv .venv
.venv/Scripts/activate        # Windows; на Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload

cd frontend
npm install
npm run dev                   # http://localhost:5173, /api проксується на :8000
```

Перевірки: `ruff check .`, `mypy app mcp_servers`, `pytest` (у `backend/`), `npm run build` (у `frontend/`).

## Ролі

| | Відповідальність |
|---|---|
| Студент A | агент, перевірки посилань: virustotal-mcp, urlscan-mcp, domain-mcp, risk_score, цикл, згода, відновлення, message_cues, evals |
| Студент B | пошта, повідомлення, інтерфейс, реліз: hibp-mcp, extract_links, маскування, БД, авторизація, API, історія, кеш, Vue 3, логи, /metrics |

Кожен pull request переглядає інший студент.

## Обмеження

VirusTotal Public API дозволений лише для некомерційного використання (4 запити/хв, 500/день).
HIBP для справжніх адрес платний; для розробки й демо — тестовий ключ і адреси
`@hibp-integration-tests.com`.
