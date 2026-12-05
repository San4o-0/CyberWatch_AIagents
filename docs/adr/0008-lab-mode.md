# ADR-0008: Ізольований lab-режим ZAP + Juice Shop

- Статус: прийнято
- Дата: 2026-12-05

## Контекст

Для навчання потрібно показати активні перевірки (SQL injection, XSS) на вразливому
застосунку. Запускати такі перевірки по довільних сайтах небезпечно й неприйнятно.

## Рішення

Додаємо окремий lab-режим, вимкнений за замовчуванням:

- `LAB_MODE=false` у production;
- `LAB_TARGETS` — явний allowlist origin-ів, типово `http://juice-shop:3000`;
- `ZAP_API_URL` і `ZAP_API_KEY` — доступ до ZAP API;
- `/lab/scan` приймає лише target з allowlist; публічні URL → `403`;
- активний скан виконує **ZAP** (spider + active scan), а не власні payloads;
- окрема таблиця `lab_scans`, ліміт 5 сканів/год;
- окрема вкладка UI з попередженням «тільки локальний стенд».

Juice Shop і ZAP піднімаються Docker-профілем `lab`:

```bash
docker compose --profile lab up -d juice-shop zap
```

## Наслідки

- Навчальний SQLi/XSS-демо можливе лише на локальному Juice Shop.
- У коді продукту немає SQLi payloads; активні запити генерує ZAP.
- Lab-режим не впливає на звичайний compose без `--profile lab`.
- ZAP може давати хибні спрацювання; звіт це зазначає.
- Публічні сайти, довільні IP та URL поза allowlist відхиляються до запуску ZAP.
- Для production lab-режим має бути вимкнений.
