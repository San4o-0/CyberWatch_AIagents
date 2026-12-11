# Розгортання в production

Чекліст для запуску CyberWatch на сервері з власним доменом. Базові команди Docker — у
[DOCKER.md](DOCKER.md).

## 1. Сервер, домен і HTTPS

- Linux-сервер з Docker Engine і плагіном Compose, домен з A-записом на IP сервера.
- Застосунок слухає лише `127.0.0.1:8080`. Перед ним потрібен reverse proxy з TLS. Найпростіше —
  Caddy на хості, він сам отримує й оновлює сертифікати Let's Encrypt. Приклад `Caddyfile`:

  ```
  cyberwatch.example.com {
      reverse_proxy 127.0.0.1:8080
  }
  ```

- Не відкривайте `8080` назовні (`0.0.0.0`): nginx довіряє заголовку `X-Forwarded-For` лише від
  локальних і приватних адрес, і саме з нього бере IP для лімітів входу.

## 2. Налаштування `.env`

| Змінна | Значення |
|---|---|
| `ENVIRONMENT` | `production` — застосунок не стартує з небезпечними налаштуваннями |
| `SECRET_KEY` | випадковий рядок ≥ 32 символів: `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `DEMO_ENABLED` | `false` — пароль демо-акаунта відомий усім |
| `PUBLIC_BASE_URL` | `https://cyberwatch.example.com` |
| `POSTGRES_PASSWORD` | довгий випадковий пароль |
| `GITHUB_*`, `GOOGLE_*` | callback-адреси з доменом: `https://cyberwatch.example.com/api/auth/oauth/<github|google>/callback` |
| `OPENAI_API_KEY` | за потреби ШІ-пояснень |

Якщо `ENVIRONMENT=production`, а `SECRET_KEY` дефолтний, демо ввімкнене або `PUBLIC_BASE_URL`
не `https://`, backend зупиняється на старті з переліком проблем. У production також вимкнені
`/docs`, `/redoc` і `/openapi.json`.

Ключі сервісів — у `mcp.env` (див. `mcp.env.example`). VirusTotal Public API дозволений лише для
некомерційного використання.

## 3. Запуск

```bash
cd CyberWatch_AIagents
docker compose build
docker compose up -d
curl https://cyberwatch.example.com/api/health
```

`docker compose exec backend python -m app.seed` у production нічого не створює, бо демо вимкнене.

## 4. Резервні копії

```bash
cd CyberWatch_AIagents
docker compose exec -T postgres pg_dump -U cyberwatch -Fc cyberwatch > backup-$(date +%F).dump
```

Відновлення:

```bash
cd CyberWatch_AIagents
docker compose exec -T postgres pg_restore -U cyberwatch -d cyberwatch --clean < backup-YYYY-MM-DD.dump
```

Робіть копію перед кожним оновленням: міграції виконуються автоматично під час старту backend.

## 5. Моніторинг

- `GET /api/health` — стан БД, MCP-серверів, моделі й лімітів.
- `/metrics` назовні закритий (nginx повертає 404). Читайте його зсередини мережі:
  `docker compose exec backend python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/metrics').read().decode())"`.
- Логи — JSON у stdout контейнерів: `docker compose logs -f backend`.

## 6. Що вже захищено

- Завантажені файли: карантин у пам'яті (`tmpfs`, `noexec`), видалення одразу після
  надсилання; розбір у контейнері `analyzer` без інтернету, без root і привілеїв, з лімітами;
  наш сервер файли не запускає. Пісочниця Triage потребує `TRIAGE_API_KEY` у `mcp.env`.

- Заголовки безпеки: CSP (скрипти лише з власного домену), HSTS, `X-Frame-Options`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`.
- Ліміти входу: 5 невдалих спроб на пошту й 20 на IP за 15 хв; 5 реєстрацій з IP на годину.
- Python 3.14.7 і зафіксовані версії залежностей (`backend/uv.lock`, `analyzer/uv.lock`),
  контейнери без root.
- Вхід через GitHub/Google лише з підтвердженою поштою, захист `state` + `HttpOnly`-cookie.

## 7. Відомі обмеження

- Ліміти входу й ліміти частоти до VirusTotal зберігаються в пам'яті процесу. Запускайте один
  екземпляр backend (так налаштовано за замовчуванням); для кількох потрібне спільне сховище,
  наприклад Redis.
- Токен входу зберігається в `localStorage`. Від крадіжки через XSS його захищає суворий CSP;
  перехід на `HttpOnly`-cookie — наступний крок.
- Вихід із акаунта не відкликає токен: він діє до кінця `ACCESS_TOKEN_TTL_MINUTES` (24 год).
- Реєстрація поштою без підтвердження адреси.
