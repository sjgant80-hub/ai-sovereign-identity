import { test } from 'node:test';
import assert from 'node:assert/strict';
import { exposure } from '../src/exposure.mjs';

const base = { agents: 10, solo: 150000, periodSeconds: 86400, spanSeconds: 3600, lifetime: 4000000 };
test('inside one period an agent can spend the unattended cap once; a fleet is that times the agents', () => {
  assert.deepEqual(exposure(base), { ok: true, windows: 1, perAgent: 150000, fleet: 1500000, capped: false, binding: 'period' });
});
test('a longer span holds one cap per started period, and a span of zero still holds one', () => {
  assert.equal(exposure({ ...base, spanSeconds: 86400 }).windows, 1);
  assert.equal(exposure({ ...base, spanSeconds: 86401 }).windows, 2);
  assert.equal(exposure({ ...base, spanSeconds: 3 * 86400 }).perAgent, 450000);
  assert.equal(exposure({ ...base, spanSeconds: 0 }).windows, 1);
});
test('the lifetime cap bounds it, and says so', () => {
  const r = exposure({ ...base, spanSeconds: 30 * 86400 });
  assert.equal(r.perAgent, 4000000); assert.equal(r.capped, true); assert.equal(r.binding, 'lifetime'); assert.equal(r.fleet, 40000000);
  assert.equal(exposure({ ...base, lifetime: 150000 }).capped, false, 'equal to the cap is not capped');
  assert.equal(exposure({ ...base, lifetime: 150000 }).binding, 'period', 'and the daily limit, not the lifetime cap, is what binds');
  assert.equal(exposure({ ...base, lifetime: 149999 }).binding, 'lifetime');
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
  assert.deepEqual(exposure({ ...base, periodSeconds: 1, spanSeconds: 5 }), { ok: true, windows: 5, perAgent: 750000, fleet: 7500000, capped: false, binding: 'period' });
});

test('a burst limit lowers the bound: at most burstSolo in any burstSeconds, one cap per started window', () => {
  const b = { ...base, burstSolo: 50000, burstSeconds: 900 };
  assert.deepEqual(exposure({ ...b, spanSeconds: 600 }), { ok: true, windows: 1, perAgent: 50000, fleet: 500000, capped: false, binding: 'burst' });
  assert.equal(exposure({ ...b, spanSeconds: 900 }).perAgent, 50000, 'a span of exactly the window holds one cap');
  assert.equal(exposure({ ...b, spanSeconds: 901 }).perAgent, 100000, 'one second more starts a second window');
  assert.equal(exposure({ ...b, spanSeconds: 3600 }).perAgent, 150000, 'four windows would be 200000, but the daily cap is lower');
  assert.equal(exposure({ ...b, burstSolo: 30000, spanSeconds: 3600 }).perAgent, 120000, 'four windows of 30000');
  assert.equal(exposure({ ...b, spanSeconds: 0 }).perAgent, 50000, 'a span of zero still holds one window');
  assert.equal(exposure({ ...b, spanSeconds: 86400 }).perAgent, 150000, 'over a whole day the daily cap is the lower of the two');
  assert.equal(exposure({ ...b, spanSeconds: 86400 }).binding, 'period');
  assert.equal(exposure({ ...base, burstSolo: 150000, burstSeconds: 86399, spanSeconds: 3600 }).binding, 'period', 'a tie is the period');
  assert.equal(exposure({ ...b, spanSeconds: 3600, lifetime: 100000 }).binding, 'lifetime');
  assert.equal(exposure({ ...b, burstSolo: 0 }).perAgent, 0);
});
test('a cert lifetime ends the exposure when the cert ends, however long it takes to notice', () => {
  const l = { ...base, spanSeconds: 5 * 86400 };
  assert.equal(exposure(l).perAgent, 750000);
  assert.equal(exposure({ ...l, leaseSeconds: 3600 }).perAgent, 150000);
  assert.equal(exposure({ ...l, leaseSeconds: 2 * 86400 }).perAgent, 300000);
  assert.equal(exposure({ ...l, leaseSeconds: 99 * 86400 }).perAgent, 750000, 'a cert that outlasts the span changes nothing');
  assert.equal(exposure({ ...l, leaseSeconds: 0 }).perAgent, 150000, 'never below one window: it is a bound, not a promise');
  assert.equal(exposure({ ...l, leaseSeconds: 1800, burstSolo: 50000, burstSeconds: 900 }).perAgent, 100000, 'both together');
  assert.equal(exposure({ ...l, leaseSeconds: 1800, burstSolo: 50000, burstSeconds: 900 }).binding, 'burst');
});
test('a malformed burst or cert lifetime is refused in plain words', () => {
  assert.equal(exposure({ ...base, burstSolo: 5 }).why, 'a burst limit is two whole numbers: the amount and the seconds');
  assert.equal(exposure({ ...base, burstSeconds: 5 }).why, 'a burst limit is two whole numbers: the amount and the seconds');
  assert.equal(exposure({ ...base, burstSolo: 1.5, burstSeconds: 5 }).ok, false);
  assert.equal(exposure({ ...base, burstSolo: 5, burstSeconds: '5' }).ok, false);
  assert.equal(exposure({ ...base, burstSolo: 5, burstSeconds: 0 }).why, 'a burst window is at least one second');
  assert.equal(exposure({ ...base, burstSolo: 5, burstSeconds: 1 }).ok, true);
  assert.equal(exposure({ ...base, leaseSeconds: -1 }).why, 'the cert lifetime is a whole number of seconds');
  assert.equal(exposure({ ...base, leaseSeconds: 1.5 }).ok, false);
  assert.equal(exposure({ ...base, leaseSeconds: 0 }).ok, true);
});
