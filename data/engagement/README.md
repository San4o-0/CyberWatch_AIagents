# Engagement workspace

This directory holds the **Rules of Engagement (RoE)** and the local audit ledger
for the `/engagement` page and the isolated Docker runner.

- `roe.example.json` — safe template. Copy it to `roe.json` and replace the target,
  operator, signer and dates.
- `roe.json` — your real RoE. It is ignored by Git.
- `*.jsonl` — hash-chained audit ledgers. They are ignored by Git.

## Rules

1. `targets` must be hosts the owner explicitly authorized. Private, loopback,
   link-local and metadata hosts are rejected.
2. `mode: "lab"` is accepted only outside production. `mode: "live"` must be signed
   with `CYBERWATCH_ROE_SECRET`.
3. `phases` may contain `recon` and `posture`; `read_only` must stay `true`.
4. `limits.evidence_rows` is capped at 3 — that is a report rule, not a scan rule.
5. The agent only performs read-only GET requests to the base URL, `robots.txt` and
   `/.well-known/security.txt`. It never sends payloads, writes, uploads or DELETE.

## Docker runner

From the repository root:

```powershell
Copy-Item data/engagement/roe.example.json data/engagement/roe.json
# edit data/engagement/roe.json: targets, operator, authorized_by, dates

docker compose -f docker-compose.engagement.yml build
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /roe/roe.json --url https://example.com --ledger /ledger/run.jsonl
```

Verify the ledger chain afterwards:

```powershell
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  verify-ledger --ledger /ledger/run.jsonl
```

For a signed live RoE:

```powershell
# Put CYBERWATCH_ROE_SECRET=... in .env first.
docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  sign --roe /roe/roe.json --out /ledger/roe.signed.json

docker compose -f docker-compose.engagement.yml run --rm engagement-agent `
  run --roe /ledger/roe.signed.json --url https://example.com --ledger /ledger/live.jsonl
```

The container is read-only, drops all capabilities, has no DB and only writes to the
`engagement_ledger` volume.

## UI

Enable the page in `.env`:

```env
ENGAGEMENT_ENABLED=true
# optional:
ENGAGEMENT_REQUIRE_OPERATOR_ROLE=false
ENGAGEMENT_RATE_LIMIT_PER_HOUR=5
ENGAGEMENT_MAX_REQUESTS=20
```

Then open `http://localhost:8080/engagement`, paste the RoE JSON, confirm the owner
permission and run the assessment.
