# Ключі й зовнішні сервіси

CyberWatch не потребує платних сервісів. Кожне джерело без ключа деградує чесно: у звіті
воно позначено як «не підключено», а рівень ризику не стає «безпечно». Ключі зовнішніх
перевірок пишуться в `mcp.env`, ключі входу й моделі — в `.env`. Обидва файли в Git не
потрапляють.

## Що потрібно і скільки коштує

Стан — на живому прогоні 2026-12-11 (`results/live-app-run-live-model.json`, сценарій L24).

| Сервіс | Для чого | Ціна | Куди | Без ключа |
|---|---|---|---|---|
| VirusTotal | репутація URL, домену, файлу; надсилання файлу за згодою | безкоштовно (Public API: 4 запити/хв, 500/день, некомерційно) | `mcp.env` `VIRUSTOTAL_API_KEY` | джерело «не підключено» |
| URLScan.io | попередні сканування, скриншот; нове сканування за згодою | безкоштовно (акаунт) | `mcp.env` `URLSCAN_API_KEY` | лише пошук із малою квотою; нове сканування недоступне, галочка в аудиті вимкнена |
| XposedOrNot | витоки пошти | безкоштовно, ключ не потрібен | `mcp.env` `BREACH_PROVIDER=xon` | — |
| Have I Been Pwned | витоки пошти | **платний** — не використовуємо | — | замінено XposedOrNot |
| RDAP / DNS | вік і записи домену | безкоштовно, без ключа | — | — |
| Maigret | публічні акаунти за нікнеймом | безкоштовно, без ключа | — | — |
| Triage (tria.ge) | запуск файлу в ізольованій VM | безкоштовно (публічна пісочниця) | `mcp.env` `TRIAGE_API_KEY` | галочка Triage вимкнена; статичний аналіз і VirusTotal працюють |
| ZAP + Juice Shop | активний lab-скан | локально, безкоштовно | `.env` `ZAP_API_KEY` (локальний пароль) | — |
| GitHub OAuth | вхід через GitHub | безкоштовно | `.env` `GITHUB_CLIENT_ID/SECRET` | вхід поштою й паролем |
| Google OAuth | вхід через Google | безкоштовно | `.env` `GOOGLE_CLIENT_ID/SECRET` | вхід поштою й паролем |
| Модель (OpenAI-сумісна) | вибір перевірок і пояснення простою мовою | залежить від провайдера, див. нижче | `.env` `OPENAI_*` | шаблонний звіт; усі перевірки працюють |

## Як отримати безкоштовні ключі

### URLScan.io

1. Зареєструйтеся на [urlscan.io](https://urlscan.io/) і підтвердіть пошту.
2. **Settings & API → API Keys → Create new key**.
3. `mcp.env`: `URLSCAN_API_KEY=...`, потім `docker compose up -d backend`.
4. Перевірка: на сторінці «Аудит сайту» галочка URLScan стала активною (`GET /api/audit/options` → `{"urlscan": true}`).

Без ключа квоти малі, а результат сканування (`getResult`) з травня 2026 року без ключа
повертає `403`. Новому акаунту ліміти можуть видати не одразу; тоді сервіс тимчасово
відповідає помилкою, а звіт позначає URLScan як недоступний.

### Triage (tria.ge)

1. Зареєструйтеся на [tria.ge](https://tria.ge/).
2. Звичайний акаунт (`user`) ключа не має: у **Account → API Access** натисніть
   **Apply for a Researcher license** і вкажіть мету (навчальний проєкт, автоматизація
   через REST API). Заявку розглядають вручну — кілька днів, схвалення не гарантоване.
3. Після схвалення ключ з'являється там само; `mcp.env`: `TRIAGE_API_KEY=...`, потім
   `docker compose up -d backend`.
4. Перевірка: у «Сканер → Файли» галочка Triage стала активною (`GET /api/files/options` → `"triage": true`).

Без ключа все інше з файлами працює: статичний аналіз, VirusTotal за хешем і надсилання
файлу у VirusTotal за згодою; галочка Triage вимкнена з поясненням.

**Важливо:** у безкоштовній пісочниці файл і звіт бачать усі, і видалити їх не можна.
Інтерфейс про це попереджає; не надсилайте туди особисті документи.

### Вхід через GitHub

1. [GitHub → Settings → Developer settings → OAuth Apps → New OAuth App](https://github.com/settings/developers).
2. Homepage URL: `http://127.0.0.1:8080`; Authorization callback URL:
   `http://127.0.0.1:8080/api/auth/oauth/github/callback`.
3. Скопіюйте Client ID, згенеруйте Client secret → `.env`: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`.

### Вхід через Google

1. [Google Cloud Console](https://console.cloud.google.com/) → APIs & Services → OAuth consent
   screen (External, додайте свою пошту як тестового користувача).
2. Credentials → Create credentials → OAuth client ID → Web application.
3. Authorized redirect URI: `http://127.0.0.1:8080/api/auth/oauth/google/callback`.
4. `.env`: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`. Платіжна картка для OAuth не потрібна.

Після змін у `.env`: `docker compose up -d backend`. Кнопки входу з'являються самі
(`GET /api/auth/options` перелічує налаштованих провайдерів).

## Модель

**Зараз:** OpenAI `gpt-4o-mini-2024-07-18`. Саме з нею пройдено live eval 1.2.0 (p95 9.9 с,
усі гейти). **Це платний API:** оплата за токени, приблизно 0.001 $ за одну перевірку в чаті.

Безкоштовні варіанти з OpenAI-сумісною адресою (CyberWatch підтримує будь-яку таку):

| Провайдер | `OPENAI_BASE_URL` | Ключ | Обмеження |
|---|---|---|---|
| [Groq](https://console.groq.com/) | `https://api.groq.com/openai/v1` | console.groq.com → API Keys, без картки | ліміти на модель і на день; понад ліміт — `429` |
| [Google Gemini](https://aistudio.google.com/) | `https://generativelanguage.googleapis.com/v1beta/openai/` | Google AI Studio → Get API key | ліміти безкоштовного рівня видно лише в AI Studio |

Для безкоштовного провайдера в `.env`:

```env
OPENAI_API_KEY=<ключ провайдера>
OPENAI_BASE_URL=<адреса з таблиці>
OPENAI_MODEL=<модель із підтримкою tool calling зі списку провайдера>
OPENAI_INPUT_PRICE_PER_1M=0
OPENAI_OUTPUT_PRICE_PER_1M=0
```

Ключ, адреса й модель мають бути від **одного** провайдера: інакше ключ піде чужому сервісу.

Висновок про готовність стосується лише перевіреної моделі. Після переходу на іншу модель
повторіть live eval (до 200 викликів моделі) і запишіть результат:

```bash
cd CyberWatch_AIagents/backend
uv run python ../evals/run.py --live
```

Якщо безкоштовний ліміт вичерпано, провайдер повертає `429`. CyberWatch тоді показує
шаблонний звіт; перевірки й рівень ризику від моделі не залежать.

Моделі надсилаються лише сигнали, маски пошти й цитати з повідомлення, без повної пошти й
ключів. Умови безкоштовних рівнів можуть дозволяти провайдеру використовувати ці запити,
тож перевірте їх перед вибором.
