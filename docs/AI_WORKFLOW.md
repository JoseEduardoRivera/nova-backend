# How the AI was orchestrated

The assignment asks to show how AI is directed to handle security logic. The model (Claude) wrote most of
the code; the human decided the architecture, the threat model and what counts as "done".

## Division of work

| Step            | Human decided                                                                                                 | AI produced                             | Verified by                                          |
| --------------- | ------------------------------------------------------------------------------------------------------------- | --------------------------------------- | ---------------------------------------------------- |
| Plan            | Stack (Node/TS), built-in `node:test` instead of a test framework, API-key auth, `<data_uuid>` delimiter idea | Phase plan, threat model draft          | Human review of the plan before any code             |
| Sanitizer       | Types to redact, `<REDACTED: TYPE>` format, 9-digit SSN rule                                                  | Regex pipeline, Luhn, NFKC              | **Tests written first**, including adversarial cases |
| Circuit breaker | 3 consecutive failures, instant "Service Busy"                                                                | CLOSED/OPEN/HALF_OPEN state machine     | Tests with an injected fake clock                    |
| Audit log       | Original encrypted, redacted in plaintext                                                                     | AES-256-GCM, AAD binding, atomic writes | Tamper / wrong-key / concurrency tests               |
| Docker          | Already-running Docker Desktop                                                                                | Multi-stage, non-root, read-only FS     | End-to-end run against the container                 |

## Where the human-in-the-loop caught real problems

1. **Sanitizer false positive.** First version searched for _any_ Luhn-valid 13-19 digit window inside a
   digit run, so `1234567890123456` (not a card) became `12<REDACTED: CREDIT_CARD>`.
   Fix: windows must be aligned to group boundaries (start/end of the run or next to a separator).
2. **Glued numbers.** `123-45-6789 4111111111111111` was redacted at the wrong offset
   (`1<REDACTED: CREDIT_CARD>11111`). The same group-aligned fix solved it and the SSN is then caught by its own rule.
3. **Prompt discipline.** The AI client is only given the redacted text, and wraps it in `<data_UUID>` tags.
   A test asserts the original never appears in the audit file in plaintext.
4. **Fail closed.** If the audit write fails, the request returns 500 instead of answering without a record.

## Prompts that mattered

- "Plan first: stack, phases, security decisions, extra hardening. No code yet."
- "Write the sanitizer tests first, including evasion: full-width digits, zero-width characters, glued numbers, ReDoS."
- "Review `sanitizer.ts` as an attacker: how would you smuggle an SSN / card / email through it?"
- "Run a security review of the whole diff before the final commit."

## Final checklist before recording the video

- [ ] `npm test` is green (31+ tests)
- [ ] `docker compose up -d --build` is healthy
- [ ] `data/audit.json` shows encrypted original + plaintext redacted
- [ ] 3 failures -> 4th response is `Service Busy` in under ~50 ms
