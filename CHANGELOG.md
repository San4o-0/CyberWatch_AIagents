# Changelog

## [1.0.0] — 2026-12-03

### Added

- Повний MVP CyberWatch за ТЗ: чат, URL/домен/пошта/повідомлення, risk_score, звіт.
- Власні MCP-сервери `virustotal-mcp`, `urlscan-mcp`, `hibp-mcp`, `domain-mcp` зі strict-схемами,
  тайм-аутами, кодами помилок, кешем і лімітами.
- Детерміноване ядро: normalize_url, ssrf_guard, extract_links, lookalike_check, message_cues,
  mask_email, hash_target, risk_score.
- Гібридний агентний цикл «модель → інструменти → модель» із лімітами 8/4/90 с/0.02 $,
  дублікатами, cost tracking і детермінованим fallback без ШІ.
- Валідація пояснення ШІ: signal_id, дослівні цитати, числа, заборона «безпечно» для high/medium.
- Consent flow: pending_actions, fingerprint, idempotent confirm, URLScan unlisted, polling і
  дочитування за uuid після перезапуску.
- JWT-авторизація (argon2), історія перевірок, видалення, ізоляція користувачів.
- Vue 3 UI: чат, картка звіту, картка згоди, історія, мобільна верстка, друк/PDF.
- JSON-логи з trace id, `/health`, `/metrics`, рейт-ліміт 20/год, кеш 24 год.
- Офлайн-evals: 40 URL, 30 повідомлень, 25 інтентів, 10 injection, 6 HIBP; CI-гейт.
- Міграція Alembic, демо-сідер, ADR, CHANGE-SPEC, DEMO, release manifest.

### Changed

- Оновлено README, `.env.example`, `docker-compose.yml` (healthcheck, restart).
- `mcp>=2.3` stdio-сервери запускаються backend як дочірні процеси.
