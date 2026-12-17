# Оцінка (RoE): сторінка, агент і Docker-середовище

Сторінка `/engagement` — окремий, scope-bound режим перевірки. Він не замінює
ZAP-сканер і не запускає payload-атаки: агент робить лише read-only GET-запити
до цілі, `robots.txt` і `/.well-known/security.txt`, а кожен крок пише в
hash-chained audit-ledger.

## Модель дозволу

Перед першим запитом код перевіряє:

1. **RoE** — `engagement_id`, `operator`, `authorized_by`, вікно `issued_at`/`expires_at`,
   `mode` (`lab`/`live`), `targets`, `exclude`, `phases`, `read_only`, `limits`.
2. **Scope** — точний хост, `*.wildcard`, явний порт, схема http/https, path-prefix,
   exclude. За замовчуванням (`ALLOW_LOCAL_TARGETS=true`) дозволено локальні та приватні
   цілі для оцінки й аудиту власних сайтів: `localhost`, `127.0.0.1`, `192.168.*`, `10.*`,
   `*.local`, `host.docker.internal` (порт треба вказувати явно, наприклад
   `localhost:5173`). Хмарні metadata-хости й link-local адреси (`169.254.*`) завжди
   заблоковані. Для повного ZAP-сканування локального сайту на хості передавайте
   `http://host.docker.internal:<порт>`, бо ZAP працює в контейнері. Щоб повернути старе
   обмеження, виставте `ALLOW_LOCAL_TARGETS=false`.
3. **Підпис** — `mode=live` приймається лише з HMAC-підписом і
   `CYBERWATCH_ROE_SECRET`; `mode=lab` у production заборонений.
4. **Бюджет** — `limits.max_requests` (з жорстким серверним стелею
   `ENGAGEMENT_MAX_REQUESTS`) і `requests_per_second`; після вичерпання —
   `BudgetExceeded`, без запиту.
5. **Ledger** — кожен `scope.check`, `scope.denied`, `http.request`,
   `redirect.blocked`, `budget.exhausted` пишеться в JSONL-ланцюжок; `verify()`
   виявляє редагування або видалення записів.

`read_only` мусить бути `true`, фази — лише `recon`/`posture`. Запити тільки `GET`,
без тіла, upload, DELETE, UPDATE або автентифікованих дій.

## Сторінка

`/engagement` — один робочий екран:

- URL цілі, чекбокс підтвердження дозволу й кнопка «Перевірити сайт»;
- RoE генерується автоматично з URL; сирий JSON схований у згорнутих
  «Розширених налаштуваннях»;
- звіт: ризик, картки знахідок із поясненням і виправленням, probes, ledger head;
- **AI-агент поруч**: чат про знахідки, пріоритет виправлень і загальні ризики;
  відповідь спирається на останній звіт, а без моделі працює детермінований
  шаблон;
- компактна історія запусків: відкрити звіт або видалити.

## Режими

| Режим | Що робить | Час | Вимоги |
|---|---|---|---|
| Швидка оцінка | 3 read-only `GET`: базова сторінка, `robots.txt`, `security.txt`; заголовки, cookies, HTTPS | секунди | `ENGAGEMENT_ENABLED=true` |
| Повне сканування | ZAP spider + AJAX spider + active scan: SQLi, XSS, traversal, injection | 2–4 хв | `LAB_MODE=true`, запущений `zap` |

Повне сканування активне: ZAP надсилає тестові payload-и. Запускайте його лише
для сайту, на який маєте письмовий дозвіл. Чат приймає і posture-звіт, і ZAP-звіт:
для ZAP поля `alerts` нормалізуються в ті самі знахідки. Ліміт — 5 сканів/год.

```powershell
# один раз підняти ZAP для повного режиму
docker compose --profile lab up -d zap
```

Увімкнення в `.env`:

```env
ENGAGEMENT_ENABLED=true
ENGAGEMENT_REQUIRE_OPERATOR_ROLE=false
ENGAGEMENT_RATE_LIMIT_PER_HOUR=5
ENGAGEMENT_MAX_REQUESTS=20
# для mode=live:
CYBERWATCH_ROE_SECRET=change-me
```

## API

| Метод | Шлях | Призначення |
|---|---|---|
| GET | `/engagement/status` | режим, стеля запитів, вимога ролі/підпису |
| POST | `/engagement/run` | `{roe, url, confirmed}` → звіт |
| POST | `/engagement/chat` | `{message, report, history}` → відповідь агента (posture або ZAP) |
| POST | `/lab/scan` | Повне ZAP-сканування (використовує сторінка в режимі «Повне сканування») |
| GET | `/engagement/runs` | історія користувача |
| GET | `/engagement/runs/{id}` | деталі запуску |
| DELETE | `/engagement/runs/{id}` | видалити свій запуск |

Помилки: `404` режим вимкнений, `403` роль/scope/підпис/фази, `422` невалідний RoE,
`428` немає підтвердження, `429` квота або бюджет, `503` немає секрету для live,
`502` ціль не відповіла. Чат не запускає нових запитів до сайту: він лише пояснює
переданий звіт і загальні практики безпеки.

## Docker

`docker-compose.engagement.yml` — окремий контейнер без БД і без API-ключів:

```powershell
Copy-Item data/engagement/roe.example.json data/engagement/roe.json
# відредагуйте targets, operator, authorized_by, дати

docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /roe/roe.json --url https://example.com --ledger /ledger/run.jsonl
```

Контейнер: `read_only`, `cap_drop: ALL`, `no-new-privileges`, tmpfs для `/tmp`,
запис лише в named volume `engagement_ledger`, `/roe` змонтований read-only.

Перевірка ланцюжка:

```powershell
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  verify-ledger --ledger /ledger/run.jsonl
```

Підпис live-RoE:

```powershell
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  sign --roe /roe/roe.json --out /ledger/roe.signed.json
```

## CLI без Docker

```powershell
cd backend
uv run python -m app.engagement.cli run --roe ..\data\engagement\roe.json `
  --url https://example.com --ledger ..\data\engagement\run.jsonl
```

## Межі

- Це posture-огляд, а не повний пентест: немає SQLi/XSS/brute-force, перебору
  директорій, port scan або exploitation.
- Знайдений профіль/заголовок не доводить відсутність інших проблем.
- `mode=lab` — для локальних і навчальних перевірок; `mode=live` — лише для
  цілей, на які є письмовий дозвіл.
