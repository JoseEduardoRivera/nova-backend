import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CircuitBreaker, CircuitOpenError } from '../src/circuitBreaker.js';

const ok = async () => 'ok';
const boom = async () => {
  throw new Error('boom');
};

function make() {
  let t = 0;
  const breaker = new CircuitBreaker({ failureThreshold: 3, cooldownMs: 1000, now: () => t });
  return { breaker, advance: (ms: number) => (t += ms) };
}

test('stays CLOSED below the threshold', async () => {
  const { breaker } = make();
  await assert.rejects(breaker.exec(boom), /boom/);
  await assert.rejects(breaker.exec(boom), /boom/);
  assert.equal(breaker.state, 'CLOSED');
});

test('opens after 3 consecutive failures and then rejects without calling fn', async () => {
  const { breaker } = make();
  for (let i = 0; i < 3; i++) await assert.rejects(breaker.exec(boom), /boom/);
  assert.equal(breaker.state, 'OPEN');

  let called = false;
  await assert.rejects(
    breaker.exec(async () => {
      called = true;
    }),
    CircuitOpenError,
  );
  assert.equal(called, false);
});

test('a success resets the consecutive failure count', async () => {
  const { breaker } = make();
  await assert.rejects(breaker.exec(boom));
  await assert.rejects(breaker.exec(boom));
  await breaker.exec(ok);
  await assert.rejects(breaker.exec(boom));
  await assert.rejects(breaker.exec(boom));
  assert.equal(breaker.state, 'CLOSED');
});

test('HALF_OPEN after cooldown: successful probe closes the circuit', async () => {
  const { breaker, advance } = make();
  for (let i = 0; i < 3; i++) await assert.rejects(breaker.exec(boom));
  advance(1000);
  assert.equal(breaker.state, 'HALF_OPEN');
  assert.equal(await breaker.exec(ok), 'ok');
  assert.equal(breaker.state, 'CLOSED');
});

test('HALF_OPEN: failed probe re-opens for a new cooldown', async () => {
  const { breaker, advance } = make();
  for (let i = 0; i < 3; i++) await assert.rejects(breaker.exec(boom));
  advance(1000);
  await assert.rejects(breaker.exec(boom), /boom/);
  assert.equal(breaker.state, 'OPEN');
  advance(999);
  assert.equal(breaker.state, 'OPEN');
  advance(1);
  assert.equal(breaker.state, 'HALF_OPEN');
});

test('HALF_OPEN lets only one probe through at a time', async () => {
  const { breaker, advance } = make();
  for (let i = 0; i < 3; i++) await assert.rejects(breaker.exec(boom));
  advance(1000);

  let release!: () => void;
  const slow = breaker.exec(() => new Promise<string>((resolve) => (release = () => resolve('done'))));
  await assert.rejects(breaker.exec(ok), CircuitOpenError);
  release();
  assert.equal(await slow, 'done');
  assert.equal(breaker.state, 'CLOSED');
});
