import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sanitize } from '../src/sanitizer.js';

const r = (s: string) => sanitize(s).redacted;

test('redacts plain emails', () => {
  assert.equal(r('write me at john.doe+tag@example.co.uk please'), 'write me at <REDACTED: EMAIL> please');
});

test('redacts several emails and counts them', () => {
  const out = sanitize('a@b.com, c@d.org');
  assert.equal(out.redacted, '<REDACTED: EMAIL>, <REDACTED: EMAIL>');
  assert.equal(out.counts.EMAIL, 2);
});

test('redacts obfuscated emails', () => {
  assert.equal(r('mail john [at] example [dot] com now'), 'mail <REDACTED: EMAIL> now');
  assert.equal(r('john(at)example(dot)com'), '<REDACTED: EMAIL>');
});

test('redacts valid credit cards in several formats', () => {
  assert.equal(r('4111111111111111'), '<REDACTED: CREDIT_CARD>');
  assert.equal(r('card 4111 1111 1111 1111 ok'), 'card <REDACTED: CREDIT_CARD> ok');
  assert.equal(r('4111-1111-1111-1111'), '<REDACTED: CREDIT_CARD>');
  assert.equal(r('amex 3782 822463 10005'), 'amex <REDACTED: CREDIT_CARD>');
});

test('does not redact long numbers that fail Luhn and are not 9 digits', () => {
  assert.equal(r('order 1234567890123456'), 'order 1234567890123456');
});

test('redacts SSNs: dashed, spaced and 9 raw digits', () => {
  assert.equal(r('ssn 123-45-6789'), 'ssn <REDACTED: SSN>');
  assert.equal(r('ssn 123 45 6789'), 'ssn <REDACTED: SSN>');
  assert.equal(r('ssn 123456789'), 'ssn <REDACTED: SSN>');
});

test('does not touch digit runs that are not 9 digits', () => {
  assert.equal(r('12345678 and 1234567890'), '12345678 and 1234567890');
});

test('handles mixed PII in one message', () => {
  const out = sanitize('I am bob@x.io, card 5500 0000 0000 0004, ssn 987-65-4321');
  assert.equal(out.redacted, 'I am <REDACTED: EMAIL>, card <REDACTED: CREDIT_CARD>, ssn <REDACTED: SSN>');
  assert.deepEqual(out.counts, { EMAIL: 1, CREDIT_CARD: 1, SSN: 1 });
});

test('evasion: full-width digits are folded by NFKC', () => {
  assert.equal(r('４１１１１１１１１１１１１１１１'), '<REDACTED: CREDIT_CARD>');
  assert.equal(r('１２３-４５-６７８９'), '<REDACTED: SSN>');
});

test('evasion: zero-width characters inside PII', () => {
  assert.equal(r('jo​hn@exa‍mple.com'), '<REDACTED: EMAIL>');
  assert.equal(r('4111​1111​1111​1111'), '<REDACTED: CREDIT_CARD>');
  assert.equal(r('123​456​789'), '<REDACTED: SSN>');
});

test('evasion: a card glued to an SSN is still caught', () => {
  const out = sanitize('123-45-6789 4111111111111111');
  assert.equal(out.redacted, '<REDACTED: SSN> <REDACTED: CREDIT_CARD>');
});

test('evasion: two cards back to back', () => {
  const out = sanitize('4111111111111111 5500000000000004');
  assert.equal(out.redacted, '<REDACTED: CREDIT_CARD> <REDACTED: CREDIT_CARD>');
  assert.equal(out.counts.CREDIT_CARD, 2);
});

test('clean text is unchanged', () => {
  const out = sanitize('Hello, what are your opening hours?');
  assert.equal(out.redacted, 'Hello, what are your opening hours?');
  assert.deepEqual(out.counts, { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 });
});

test('ReDoS: pathological input finishes quickly', () => {
  const evil = ['a'.repeat(50_000), '1 '.repeat(20_000), '1-'.repeat(20_000), 'a@' + 'b.'.repeat(20_000), 'x [at] '.repeat(5_000)];
  for (const s of evil) {
    const t0 = performance.now();
    sanitize(s);
    assert.ok(performance.now() - t0 < 1000, 'sanitize should stay fast');
  }
});

// ---- found during the security review (each of these leaked before the fix) ----

test('review: unicode / internationalized emails', () => {
  assert.equal(r('josé@example.com'), '<REDACTED: EMAIL>');
  assert.equal(r('jose@exämple.com'), '<REDACTED: EMAIL>');
  assert.equal(r('user@例え.jp'), '<REDACTED: EMAIL>');
  assert.equal(r('"john doe"@example.com'), '<REDACTED: EMAIL>');
  assert.equal(r('john @ example.com'), '<REDACTED: EMAIL>');
});

test('review: cards with unusual separators', () => {
  for (const s of [
    '4111  1111  1111  1111',
    '4111.1111.1111.1111',
    '4111_1111_1111_1111',
    '4111/1111/1111/1111',
    '4111\t1111\n1111 1111',
    '4111‑1111‑1111‑1111', // non-breaking hyphen
    '4111 - 1111 - 1111 - 1111',
  ]) {
    assert.equal(r(s), '<REDACTED: CREDIT_CARD>', JSON.stringify(s));
  }
});

test('review: SSNs with unusual separators', () => {
  for (const s of ['123.45.6789', '123_45_6789', '123  45  6789', '123–45–6789', 'ssn: 123 - 45 - 6789']) {
    assert.match(r(s), /<REDACTED: SSN>/, JSON.stringify(s));
  }
});

test('review: non-Latin digits (Arabic-Indic, Devanagari)', () => {
  assert.equal(r('٤' + '١'.repeat(15)), '<REDACTED: CREDIT_CARD>');
  assert.equal(r('१२३-४५-६७८९'), '<REDACTED: SSN>');
});

test('review: normal text with numbers is not over-redacted', () => {
  for (const s of ['call me at 555-1234', 'version 1.2.3.4', 'on 2026-12-14 at 10:30', 'amount 1,234,567.89']) {
    assert.equal(r(s), s);
  }
});
