import { test } from 'node:test';
import assert from 'node:assert/strict';
import { exposure } from '../src/exposure.mjs';

const base = { agents: 10, solo: 150000, periodSeconds: 86400, spanSeconds: 3600, lifetime: 4000000 };
test('inside one period an agent can spend the unattended cap once; a fleet is that times the agents', () => {
  assert.deepEqual(exposure(base), { ok: true, windows: 1, perAgent: 150000, fleet: 1500000, capped: false });
});
test('a longer span holds one cap per started period, and a span of zero still holds one', () => {
  assert.equal(exposure({ ...base, spanSeconds: 86400 }).windows, 1);
  assert.equal(exposure({ ...base, spanSeconds: 86401 }).windows, 2);
  assert.equal(exposure({ ...base, spanSeconds: 3 * 86400 }).perAgent, 450000);
  assert.equal(exposure({ ...base, spanSeconds: 0 }).windows, 1);
});
test('the lifetime cap bounds it, and says so', () => {
  const r = exposure({ ...base, spanSeconds: 30 * 86400 });
  assert.equal(r.perAgent, 4000000); assert.equal(r.capped, true); assert.equal(r.fleet, 40000000);
  assert.equal(exposure({ ...base, lifetime: 150000 }).capped, false, 'equal to the cap is not capped');
  assert.equal(exposure({ ...base, lifetime: 149999 }).capped, true);
});
test('zero agents or zero cap is zero exposure', () => {
  assert.equal(exposure({ ...base, agents: 0 }).fleet, 0); assert.equal(exposure({ ...base, solo: 0 }).perAgent, 0);
});
test('anything that is not five whole numbers is refused, never thrown', () => {
  for (const bad of [null, undefined, 5, 'x', {}, { ...base, agents: -1 }, { ...base, solo: 1.5 }, { ...base, periodSeconds: 0 }, { ...base, spanSeconds: '3' }, { ...base, lifetime: NaN }, { ...base, agents: 10n }]) { const r = exposure(bad); assert.equal(r.ok, false, Object.keys(Object(bad)).join()); assert.ok(r.why); }
  assert.equal(exposure({ get agents() { throw new Error('x'); } }).ok, false);
});

test('each refusal says why, in its own words, and a one-second period is allowed', () => {
  assert.equal(exposure(null).why, 'give the five figures'); assert.equal(exposure(5).why, 'give the five figures'); assert.equal(exposure('x').why, 'give the five figures'); assert.equal(exposure(undefined).why, 'give the five figures');
  assert.equal(exposure({ ...base, agents: 1.5 }).why, 'every figure is a whole number, zero or more');
  assert.equal(exposure({ ...base, periodSeconds: 0 }).why, 'a period is at least one second');
  assert.equal(exposure({ get agents() { throw new Error('x'); } }).why, 'the figures could not be read');
  assert.deepEqual(exposure({ ...base, periodSeconds: 1, spanSeconds: 5 }), { ok: true, windows: 5, perAgent: 750000, fleet: 7500000, capped: false });
});
