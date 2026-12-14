import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditLog, decryptRecord } from '../src/auditLog.js';

const counts = { EMAIL: 1, CREDIT_CARD: 0, SSN: 0 };
const input = (n: number) => ({
  userId: `u${n}`,
  requestId: `r${n}`,
  status: 'ok' as const,
  redactions: counts,
  originalMessage: `secret original ${n} bob@example.com`,
  redactedMessage: `secret original ${n} <REDACTED: EMAIL>`,
});

async function setup() {
  const dir = await mkdtemp(join(tmpdir(), 'audit-'));
  const file = join(dir, 'nested', 'audit.json');
  const key = randomBytes(32);
  return { file, key, log: new AuditLog(file, key) };
}

test('stores the original encrypted and the redacted message in plaintext', async () => {
  const { file, key, log } = await setup();
  const rec = await log.append(input(1));
  const raw = await readFile(file, 'utf8');

  assert.ok(!raw.includes('bob@example.com'), 'original must not appear in plaintext');
  assert.ok(raw.includes('<REDACTED: EMAIL>'));
  assert.equal(decryptRecord(rec, key), 'secret original 1 bob@example.com');
});

test('uses a fresh IV for every record', async () => {
  const { log } = await setup();
  const a = await log.append(input(1));
  const b = await log.append(input(1));
  assert.notEqual(a.originalMessageEncrypted.iv, b.originalMessageEncrypted.iv);
});

test('decryption fails with the wrong key', async () => {
  const { log } = await setup();
  const rec = await log.append(input(1));
  assert.throws(() => decryptRecord(rec, randomBytes(32)));
});

test('detects tampering and ciphertext swapped between records', async () => {
  const { key, log } = await setup();
  const a = await log.append(input(1));
  const b = await log.append(input(2));
  assert.throws(() => decryptRecord({ ...a, originalMessageEncrypted: b.originalMessageEncrypted }, key));
  assert.throws(() => decryptRecord({ ...a, userId: 'someone-else' }, key));
});

test('concurrent appends are not lost', async () => {
  const { log } = await setup();
  await Promise.all(Array.from({ length: 25 }, (_, i) => log.append(input(i))));
  assert.equal((await log.readAll()).length, 25);
});
