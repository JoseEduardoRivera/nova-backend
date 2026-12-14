import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pino } from 'pino';
import { createApp } from '../src/app.js';
import { MockAiClient } from '../src/aiClient.js';
import { AuditLog, decryptRecord } from '../src/auditLog.js';
import { CircuitBreaker } from '../src/circuitBreaker.js';
import { loadConfig } from '../src/config.js';

const API_KEY = 'test-api-key-1234567890';
const KEY = randomBytes(32);
let server: Server;
let base: string;
let ai: MockAiClient;
let audit: AuditLog;

before(async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gw-'));
  const config = loadConfig({
    API_KEYS: API_KEY,
    AUDIT_ENCRYPTION_KEY: KEY.toString('base64'),
    AUDIT_FILE: join(dir, 'audit.json'),
    AI_DELAY_MS: '5',
    AI_TIMEOUT_MS: '100',
    BREAKER_COOLDOWN_MS: '300',
    ENABLE_ADMIN_ROUTES: 'true',
    RATE_LIMIT_PER_MINUTE: '1000',
  });
  ai = new MockAiClient(config.aiDelayMs);
  audit = new AuditLog(config.auditFile, config.auditKey);
  const app = createApp({
    config,
    ai,
    audit,
    breaker: new CircuitBreaker({
      failureThreshold: config.breakerFailureThreshold,
      cooldownMs: config.breakerCooldownMs,
    }),
    logger: pino({ level: 'silent' }),
  });
  await new Promise<void>((resolve) => {
    server = app.listen(0, () => resolve());
  });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => new Promise<void>((resolve) => server.close(() => resolve())));

const post = (body: unknown, key: string | null = API_KEY) =>
  fetch(`${base}/secure-inquiry`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(key ? { 'x-api-key': key } : {}) },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

const setMode = (mode: string) =>
  fetch(`${base}/admin/mock-ai`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
    body: JSON.stringify({ mode }),
  });

test('rejects missing or wrong API key', async () => {
  assert.equal((await post({ userId: 'u', message: 'hi' }, null)).status, 401);
  assert.equal((await post({ userId: 'u', message: 'hi' }, 'wrong-key-wrong-key')).status, 401);
});

test('validates the body', async () => {
  assert.equal((await post({ userId: 'u' })).status, 400);
  assert.equal((await post({ userId: 1, message: 'x' })).status, 400);
  assert.equal((await post({ userId: 'u', message: 'x', extra: true })).status, 400);
  assert.equal((await post({ userId: 'u', message: 'a'.repeat(5000) })).status, 400);
  assert.equal((await post('{not json')).status, 400);
});

test('happy path: redacts, answers and audits', async () => {
  const res = await post({ userId: 'alice', message: 'mail me at a@b.com, card 4111 1111 1111 1111, ssn 123-45-6789' });
  assert.equal(res.status, 200);
  const json = (await res.json()) as { answer: string; redactedMessage: string };
  assert.match(json.answer, /^Generated Answer/);
  assert.equal(json.redactedMessage, 'mail me at <REDACTED: EMAIL>, card <REDACTED: CREDIT_CARD>, ssn <REDACTED: SSN>');

  const records = await audit.readAll();
  const rec = records.at(-1)!;
  assert.equal(rec.status, 'ok');
  assert.equal(rec.redactedMessage, json.redactedMessage);
  assert.equal(decryptRecord(rec, KEY), 'mail me at a@b.com, card 4111 1111 1111 1111, ssn 123-45-6789');
});

test('circuit breaker: 3 failures trip it, then "Service Busy" is instant, then it recovers', async () => {
  await setMode('fail');
  for (let i = 0; i < 3; i++) assert.equal((await post({ userId: 'u', message: 'x' })).status, 502);

  const t0 = performance.now();
  const res = await post({ userId: 'u', message: 'x' });
  const elapsed = performance.now() - t0;
  assert.equal(res.status, 503);
  assert.equal(((await res.json()) as { message: string }).message, 'Service Busy');
  assert.ok(elapsed < 50, `fallback should be instant, took ${elapsed}ms`);

  // Cooldown passes, upstream is healthy again -> probe succeeds -> closed.
  await setMode('ok');
  await new Promise((r) => setTimeout(r, 350));
  assert.equal((await post({ userId: 'u', message: 'x' })).status, 200);
});

test('a hanging upstream counts as a failure via timeout', async () => {
  await setMode('hang');
  const res = await post({ userId: 'u', message: 'x' });
  assert.equal(res.status, 502);
  await setMode('ok');
});

test('fallback requests are audited too', async () => {
  const before = (await audit.readAll()).length;
  await setMode('fail');
  for (let i = 0; i < 4; i++) await post({ userId: 'u', message: 'secret bob@x.com' });
  const after = await audit.readAll();
  assert.equal(after.length - before, 4);
  assert.equal(after.at(-1)!.status, 'fallback');
  const raw = await readFile((audit as unknown as { file: string }).file, 'utf8');
  assert.ok(!raw.includes('bob@x.com'));
});
