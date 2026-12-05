# ADR-0007: Пасивний security posture audit

- Статус: прийнято
- Дата: 2026-12-04

## Контекст

Користувач хоче бачити не лише репутацію URL, а й базовий стан захисту сайту:
HTTPS, security headers, cookies, TLS, DNS/пошту, треті сторони й приватність.
Активні атаки (SQL injection, brute force, packet spoofing) не можна запускати
автоматично по довільних сайтах: це інший клас ризику й потребує письмового дозволу.

## Рішення

Додаємо окремий `/audit`, який працює **лише з пасивними даними**:

- URLScan: наявні сканування, заголовки, cookies, домени, IP, редиректи;
- VirusTotal: репутація URL/домену, сертифікат;
- RDAP: реєстрація домену;
- domain-mcp: DNS, TXT/SPF/DMARC, DNSSEC.

Прямий `GET` сторінки backend-ом не виконується. Якщо URLScan-скану немає,
відповідні перевірки отримують статус `unknown`, а звіт — `partial`.
URLScan submit виконується лише з явним `allow_urlscan=true` (checkbox у UI),
типово `unlisted`, з тайм-аутом очікування 60 с.

Нові сигнали (`audit_hsts`, `audit_cookies`, `audit_dmarc`, `audit_dnssec`,
`audit_server_banner`, `audit_cors`, `audit_third_party_trackers`) проходять
через той самий `risk_score`. Два medium → high, один medium → medium,
лише low → low. Це розширення розділу 7 ТЗ; воно зафіксоване тут.

## Наслідки

- Аудит безпечний для довільних URL: немає payloads, port scan, brute force.
- SQLi/XSS/авторизація чесно позначені як неперевірені.
- URLScan може бути застарілим; звіт це зазначає.
- Для header-перевірок потрібен наявний URLScan-скан або явний consent-submit.
- ASN/хостинг і категорії трекерів залежать від повноти URLScan-результату.
- Активний lab-режим (Juice Shop/ZAP) буде окремим ADR і не входить у production API.
