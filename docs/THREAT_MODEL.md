# Threat model

| # | Threat | Mitigation | Where |
|---|--------|-----------|-------|
| 1 | PII (email / card / SSN) reaches the external AI | Sanitize **before** anything else; the AI client only ever receives the redacted text | `sanitizer.ts`, `app.ts` |
| 2 | Evasion of the sanitizer with Unicode (full-width digits, zero-width chars) | NFKC normalization + invisible-character stripping | `sanitizer.ts` |
| 3 | Evasion by obfuscation (`john [at] x [dot] com`) or gluing numbers together | Obfuscated-email pattern; group-aligned Luhn windows | `sanitizer.ts` |
| 4 | False positives from random long numbers | Cards need Luhn; only exactly 9 digits (or `###-##-####`) count as SSN | `sanitizer.ts` |
| 5 | ReDoS | All quantifiers bounded, body capped at 16 kB / `MAX_MESSAGE_CHARS`, test with pathological input | `sanitizer.ts`, tests |
| 6 | Prompt injection through the message | User text is wrapped in `<data_UUID>` delimiters with an unguessable random tag; delimiter occurrences stripped | `aiClient.ts` |
| 7 | Original PII leaked from the audit store | AES-256-GCM, fresh random IV per record, key only from env, file mode 0600 | `auditLog.ts` |
| 8 | Ciphertext tampering / swapping between records | GCM auth tag + AAD binding `id|userId|timestamp` | `auditLog.ts` |
| 9 | Lost / corrupted audit writes under concurrency | Serialized queue + atomic temp-file rename | `auditLog.ts` |
| 10 | Audit write fails but the user still gets an answer | Fail closed: respond 500, no answer without an audit record | `app.ts` |
| 11 | Upstream AI down makes every request wait for the timeout | Circuit breaker: 3 consecutive failures -> instant `Service Busy` | `circuitBreaker.ts` |
| 12 | Hanging upstream | Per-call timeout counts as a failure | `aiClient.ts` |
| 13 | Unauthenticated access / key brute force | `x-api-key` (hashed, constant-time compare), rate limit before auth | `auth.ts`, `app.ts` |
| 14 | PII or secrets in logs | Logs carry request id, status and counts only; pino redaction as a second layer | `app.ts`, `server.ts` |
| 15 | Container compromise blast radius | Non-root user, read-only root FS, `cap_drop: ALL`, `no-new-privileges` | `Dockerfile`, compose |
| 16 | Weak / missing secrets | Config validated at boot (key must be 32 bytes, API keys >= 16 chars); app refuses to start otherwise | `config.ts` |

## Known limits (accepted, documented)

- Regex-based detection is not exhaustive: names, addresses and phone numbers are out of scope.
  A 17-digit run that fails Luhn as a whole is left alone on purpose (order numbers).
- Digits of the ~35 most common Unicode scripts are folded to ASCII; exotic digit sets are not.
- Emails written in plain words ("john at example dot com") are not redacted (too many false positives);
  bracketed forms (`[at]`, `(dot)`) are.
- The demo admin route accepts the same API key as the main endpoint (no separate admin credential).
- The audit "database" is a JSON file; it is not safe for several instances writing the same file.
- `userId` is stored in plaintext in the audit record and is not sanitized.
- `/admin/mock-ai` exists only for the demo and is disabled unless `ENABLE_ADMIN_ROUTES=true`.
- Key rotation is not implemented (a `keyId` per record would be the next step).
