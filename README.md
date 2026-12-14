# Guardian Integration Gateway

Secure middleware (Node.js + TypeScript + Express) that sits in front of an external AI:

1. **Sanitize** `message`: emails, credit cards (Luhn) and SSNs become `<REDACTED: TYPE>`.
2. **Mock AI call** (2 s `setTimeout`) that only ever sees the redacted text.
3. **Audit log** (JSON file): original message **AES-256-GCM encrypted**, redacted message in plaintext.
4. **Circuit breaker**: 3 consecutive AI failures -> instant `503 {"message":"Service Busy"}`.

Extras: API-key auth, Zod validation, helmet, rate limiting, body limit, PII-free logs, graceful shutdown,
non-root read-only container. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/AI_WORKFLOW.md](docs/AI_WORKFLOW.md).

## Run with Docker

```bash
cp .env.example .env        # then fill API_KEYS and AUDIT_ENCRYPTION_KEY (commands inside the file)
docker compose up -d --build
curl localhost:3000/health
```

## API

`POST /secure-inquiry` — header `x-api-key: <key>`

```json
{ "userId": "alice", "message": "mail bob@example.com, card 4111 1111 1111 1111, ssn 123-45-6789" }
```

| Status | Meaning |
|--------|---------|
| 200 | `{ answer, redactedMessage, redactions, requestId }` |
| 400 | Invalid body (unknown fields, wrong types, too long) |
| 401 | Missing / wrong API key |
| 502 | The AI call failed (counts toward the breaker) |
| 503 | `{ "message": "Service Busy" }` — breaker is open, returned instantly |

`GET /health` -> `{ status, breaker }`.
`POST /admin/mock-ai` `{ "mode": "ok" | "fail" | "hang" }` — demo only (`ENABLE_ADMIN_ROUTES=true`).

A ready-to-import Postman collection is in [postman/](postman/).

## Demo script (Postman)

1. `Health`, then `Secure inquiry - PII redaction` (takes ~2 s, redacted output).
2. Open `data/audit.json` (original is ciphertext) and run `npm run audit:decrypt` to prove it is reversible.
3. `Demo: force AI failures`, then send the inquiry 4 times: three `502` (~2 s each) and a **4th instant `503 Service Busy`**.
4. `Demo: restore AI`, wait the 30 s cooldown, send again: half-open probe succeeds and the circuit closes.

## Local development

```bash
npm install
node --env-file=.env --import tsx src/server.ts   # or: npm run dev
npm test                                           # node:test, no test framework needed
npm run typecheck
```

## Decrypting the audit log

```bash
node --env-file=.env --import tsx scripts/decrypt-audit.ts
```

## Layout

```
src/sanitizer.ts      PII redaction (NFKC, Luhn, bounded regex)
src/circuitBreaker.ts CLOSED / OPEN / HALF_OPEN
src/aiClient.ts       mock AI + <data_UUID> wrapper + timeout
src/auditLog.ts       AES-256-GCM, atomic JSON store
src/auth.ts           constant-time API key check
src/app.ts            routes + middleware
tests/                node:test suites (sanitizer, breaker, audit, API)
```
