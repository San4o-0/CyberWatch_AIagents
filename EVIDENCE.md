# EVIDENCE — карта доказів фінального проєкту

Кожен рядок веде від вимоги [умови фінального проєкту](https://github.com/oa-kn/ai-agents-course/blob/main/materials/final-project/FINAL_PROJECT_SPECIFICATION.md)
до коду, тесту, сценарію або збереженого результату, яким вона підтверджується.

## Версія і запуск

| Що | Де |
|---|---|
| Версія | `1.2.0` — [release-manifest.json](release-manifest.json), [CHANGELOG.md](CHANGELOG.md) |
| Python і залежності | Python 3.14.7, `uv`; [backend/uv.lock](backend/uv.lock), [analyzer/uv.lock](analyzer/uv.lock) |
| Приклад конфігурації без секретів | [.env.example](.env.example), [mcp.env.example](mcp.env.example) |
| Запуск і очікуваний результат | [README.md → Швидкий запуск](README.md#швидкий-запуск) |
| Підготовка даних | [data/README.md](data/README.md), `docker compose exec backend python -m app.seed` |
| Дії при типовому збої | README (типові збої після запуску), [docs/DEMO.md → Сценарій 8](docs/DEMO.md) |
| Відкат | README → «Реліз і відкат»; попередня стабільна версія — тег `v1.1.0` |

Одна команда для всіх перевірок коду й AI:

```bash
cd CyberWatch_AIagents/backend
uv sync --locked && uv run pytest && uv run pytest -m mcp_live && uv run python ../evals/run.py --offline
```

## Чотири складові проєкту

| Складова | Що реалізовано | Доказ |
|---|---|---|
| **Корисна AI-функція** | Людина без знань безпеки отримує рівень ризику, факти й поради щодо посилання, домену, повідомлення, пошти, нікнейма чи файлу. LLM обирає інструменти й пояснює; рівень ризику, права й побічні дії — код | [ADR-0005](docs/adr), `backend/app/agent/explanation.py`, `tests/unit/test_explanation.py`, `tests/unit/test_risk_score.py` |
| **Дані та інтеграція** | 6 MCP-серверів зовнішніх API зі структурованими записами; контрольований знімок для відтворення | [data/README.md](data/README.md), [docs/DATA-SOURCES.md](docs/DATA-SOURCES.md), `tests/mcp_live/test_servers_boot.py`, `tests/contract/` |
| ↳ зміна одного факту → інша рекомендація | `library.example`: `malicious` 0 → 5 у знімку → `low` → `high` без перезапуску | `tests/integration/test_snapshot.py::test_changing_one_fact_changes_the_verdict`, [DEMO → Сценарій 10](docs/DEMO.md) |
| **Безпека й керованість** | Права на дію (підтвердження дозволу; опційно роль `lab_operator`), захист від дублювання, SSRF, маскування пошти, ізоляція історії, недовірений зовнішній текст | `tests/integration/test_lab.py`, `test_file_jobs.py`, `test_auth_checks.py`, `tests/unit/test_ssrf_guard.py`, `test_untrusted.py`, [DEMO → Сценарій 9](docs/DEMO.md) |
| ↳ недозволена дія зупинена, доказ у стані й сліді | `LAB_REQUIRE_OPERATOR_ROLE=true`: `403`, `lab_scans` без змін, у лозі `permission_denied` лише з хешами | `test_lab.py::test_regular_user_cannot_start_active_scan_when_operator_role_required` |
| **Якість і відтворюваність** | Тести коду, offline/live eval, пороги до прогону, рішення про випуск і його межа | [docs/CONTROL-MATRIX.md](docs/CONTROL-MATRIX.md), [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md), `results/offline-eval.json`, `results/release-eval.json`, CI `.github/workflows/ci.yml` |
| ↳ live eval моделі (65 запусків) | 1.2.0, gpt-4o-mini, промпт 1.4.0: усі гейти, p95 9.9 с, 55/55 пояснень моделлю; невдала спроба 1.1.0 (deepseek, p95 53.5 с) збережена | `results/release-eval.json`, `results/release-eval.log`, `results/release-eval-1.1.0-deepseek.json` |
| ↳ наскрізний живий прогін розгорнутого застосунку | 16/16 на живих сервісах + ZAP без моделі, 24/24 із живою моделлю gpt-4o-mini (весь функціонал), 8/8 на знімку, збій БД, масковий слід відмови (2026-12-11) | [evals/live_app_run.py](evals/live_app_run.py), `results/live-app-run-live.json`, `results/live-app-run-live-model.json`, `results/live-app-run-snapshot.json`, `results/masked-trace-permission-denied.log`, [EVAL-REPORT → наскрізний прогін](docs/EVAL-REPORT.md) |

## Теми курсу 1–8

| Тема | Як застосовано | Доказ |
|---|---|---|
| 1. Вибір AI-рішення | Базовий варіант — детермінований конвеєр без LLM; LLM додає вибір інструментів і зрозуміле пояснення. Ціна помилки — «безпечно» для шкідливого, тому рішення про ризик лишається за кодом | [docs/EVAL-REPORT.md → Що порівнюємо](docs/EVAL-REPORT.md), ADR у [docs/adr](docs/adr) |
| 2. LLM як компонент | Контракт: JSON-пояснення з `signal_id`, дослівні цитати, перевірка чисел; невалідна відповідь, збій або перевищення бюджету → шаблон | `explanation.py`, `test_explanation.py`, `test_agent_model.py`, `test_agent_budget.py` |
| 3. Специфікація до реалізації | Критерії готовності R-1…R-5 для змін 1.2.0, кожен з перевіркою | [docs/CHANGE-SPEC.md](docs/CHANGE-SPEC.md) |
| 4. Контекст і RAG | Моделі передаються лише сигнали, маска пошти й цитати; тексти джерел — недовірені дані. RAG не застосовано: даних-документів немає, джерела структуровані. Брак даних → `unknown`, знімок має позначку актуальності | `test_untrusted.py`, `test_snapshot.py`, [data/README.md](data/README.md) |
| 5. Інструменти та інтеграція | Типізовані контракти інструментів, MCP stdio, ключі лише в MCP, тайм-аути на інструмент, рівно ті інструменти, що в реєстрі | `backend/app/agent/registry.py`, `tests/mcp_live/test_servers_boot.py`, `tests/unit/test_mcp_hub.py` |
| 6. Стан і межі виконання | Явний стан перевірки (`completed`/`partial`/`awaiting_consent`/`budget_exceeded`/`refused`), `agent_runs.steps`, ліміти кроків/викликів/часу/вартості, бюджет моделі, стан `file_jobs` | `backend/app/agent/loop.py`, `test_agent_budget.py`, `test_file_jobs.py` |
| 7. Безпека й відновлення | Права користувача окремо від моделі; підтвердження й ідемпотентність побічних дій; дочитування URLScan після перезапуску; робота без БД | `test_lab.py`, `test_agent_model.py`, `test_db_down.py` |
| 8. Оцінювання й випуск | Однаковий набір для бази й live, пороги до прогону, затримка й вартість, статус `conditional` і його межа, гейт частки пояснень моделі | [docs/EVAL-REPORT.md](docs/EVAL-REPORT.md), [release-manifest.json](release-manifest.json) |

## Сценарії короткого захисту

План на 7 хвилин і кроки — [docs/DEMO.md → План захисту](docs/DEMO.md).
Те саме простими словами, від першої особи, з відповідями на ймовірні питання — [docs/DEFENSE.md](docs/DEFENSE.md).

| Крок захисту | Сценарій | Автоматичний доказ |
|---|---|---|
| Звичайна взаємодія й уточнення | Сценарій 10 (знімок) або 1–4 наживо | `test_snapshot.py`, `test_chat_api.py` |
| Відмова в дії, стан і слід | Сценарій 9 (`LAB_REQUIRE_OPERATOR_ROLE=true`) | `test_lab.py::test_regular_user_cannot_start_active_scan_when_operator_role_required`, збережений слід `results/masked-trace-permission-denied.log` |
| Збій залежності | Сценарій 8: VirusTotal або модель недоступні, БД зупинена, запису немає в знімку | `test_db_down.py`, `test_agent_model.py`, `test_snapshot.py` |
| Власна технічна зміна | Див. нижче | тест і результат eval |

## Pre-check

| Пункт процедури | Де |
|---|---|
| Обов'язкові артефакти й evidence map | цей файл |
| Setup, tests/evals, replay/fallback | README, команда вище, режим знімка |
| Немає секретів і персональних даних | `.env` і `mcp.env` у `.gitignore`; знімок і фікстури синтетичні (`.example`, `school.example`) |
| Normal, failure/limitation, recovery | [docs/CONTROL-MATRIX.md](docs/CONTROL-MATRIX.md) C1–C22 |
| AI Usage & Verification Note | README → «Використання AI під час розробки» |

## Власний внесок

Проєкт виконано командою з двох осіб за дозволом викладача. Розподіл зон —
README → «Команда і внесок». Детальний звіт — [docs/WORK-REPORT.md](docs/WORK-REPORT.md).
Походження кожної зміни можна перевірити так:

```bash
cd CyberWatch_AIagents
git log --author="<ім'я автора>" --oneline
```

Зміни версії 1.2.0, зроблені під вимоги фінального проєкту:

| Зміна | Реалізація | Доказ перевірки | Межа |
|---|---|---|---|
| Ролі, підтвердження й захист від повтору для активного скану | `backend/app/api/lab.py`, міграція `0006_user_roles`, `LabView.vue` | `test_lab.py` (8 тестів), сценарій 9 | Блокування повтору діє в межах одного процесу backend (запускається один) |
| Повторне завантаження файлу не надсилає його вдруге | `backend/app/services/file_jobs.py` (`find_reusable_job`, `upload_locks`) | `test_file_jobs.py` | Вікно — 1 година; інший користувач з тим самим файлом отримує окремий job |
| Контрольований знімок даних | `backend/app/mcp_client/snapshot.py`, `data/snapshot/services.json` | `test_snapshot.py` (9 тестів), сценарій 10 | Аудит сайту й ZAP працюють лише наживо |
| Бюджет часу моделі | `backend/app/agent/loop.py`, `evals/run.py` | `test_agent_budget.py`, нові поля `results/offline-eval.json` | Live-latency на 1.2.0 ще не виміряно |
| Python 3.14.7 і `uv` | `pyproject.toml`, `uv.lock`, Dockerfile, CI | CI, `python --version` у контейнерах | — |

## Висновок про готовність

- **Детермінований шлях** (без моделі або коли модель не встигла): усі офлайн-гейти пройдено.
  Готовий до випуску.
- **LLM-шлях:** `release-ready` з `gpt-4o-mini-2024-07-18` через OpenAI. Live-eval 2026-12-11:
  усі гейти, p95 9.9 с (на 1.1.0 з deepseek було 53.5 с), 55/55 звітів пояснила модель,
  0.0007 $ на запит. **Межа:** висновок не переноситься на іншу модель; deepseek через
  OpenCode на 1.2.0 не вимірювався.
