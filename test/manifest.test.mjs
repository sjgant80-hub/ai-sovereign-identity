import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validManifest, manifestHash, hasAction, resolveTier, roleKeys, MAX_ACTIONS, MAX_TIERS, MAX_ROLES, MAX_KEYS } from '../src/manifest.mjs';
import { manifest, GBP, MGR1, MGR2, DIR1 } from './helpers.mjs';

const clone = (x) => JSON.parse(JSON.stringify(x));
const spend = (m) => m.actions[1];
const key = (n) => n.toString(16).padStart(2, '0').repeat(32);

test('the standard manifest is valid', () => assert.equal(validManifest(manifest()), true));

test('every single fault makes a manifest invalid', () => {
  const faults = {
    'null': () => null, 'array': () => [], 'extra field': (m) => { m.extra = 1; }, 'missing limits': (m) => { delete m.limits; }, 'v 2': (m) => { m.v = 2; },
    'id bad': (m) => { m.id = 'a b'; }, 'currency lower': (m) => { m.currency = 'gbp'; }, 'currency long': (m) => { m.currency = 'GBPP'; }, 'currency number': (m) => { m.currency = 5; },
    'roles not list': (m) => { m.roles = {}; }, 'role bad shape': (m) => { m.roles[0].extra = 1; }, 'role name bad': (m) => { m.roles[0].name = 'A'; },
    'role keys not list': (m) => { m.roles[0].keys = 'x'; }, 'role no keys': (m) => { m.roles[0].keys = []; }, 'role bad key': (m) => { m.roles[0].keys[0] = 'k'; },
    'role duplicate key': (m) => { m.roles[0].keys[1] = m.roles[0].keys[0]; }, 'role duplicate name': (m) => { m.roles[1].name = 'manager'; },
    'actions not list': (m) => { m.actions = {}; }, 'no actions': (m) => { m.actions = []; }, 'action bad shape': (m) => { m.actions[0].extra = 1; }, 'action name bad': (m) => { m.actions[0].name = 'A'; },
    'action duplicate': (m) => { m.actions[1].name = m.actions[0].name; }, 'tiers not list': (m) => { spend(m).tiers = {}; }, 'no tiers': (m) => { spend(m).tiers = []; },
    'tier bad shape': (m) => { spend(m).tiers[0].extra = 1; }, 'tier upTo': (m) => { spend(m).tiers[0].upTo = -1; }, 'tier mode': (m) => { spend(m).tiers[0].mode = 'maybe'; },
    'auto with role': (m) => { spend(m).tiers[0] = { upTo: 100, mode: 'auto', role: 'manager', need: 1 }; }, 'approve without role': (m) => { spend(m).tiers[1] = { upTo: 600000, mode: 'approve' }; },
    'approve role bad name': (m) => { spend(m).tiers[1].role = 'M'; }, 'approve unknown role': (m) => { spend(m).tiers[1].role = 'nobody'; },
    'need 0': (m) => { spend(m).tiers[1].need = 0; }, 'need above keys': (m) => { spend(m).tiers[1].need = 3; }, 'need float': (m) => { spend(m).tiers[1].need = 1.5; },
    'tiers equal': (m) => { spend(m).tiers[1].upTo = spend(m).tiers[0].upTo; }, 'tiers falling': (m) => { spend(m).tiers[1].upTo = 10; },
    'limits shape': (m) => { m.limits.extra = 1; }, 'period shape': (m) => { m.limits.period.extra = 1; }, 'period seconds 0': (m) => { m.limits.period.seconds = 0; },
    'period seconds float': (m) => { m.limits.period.seconds = 1.5; }, 'period max': (m) => { m.limits.period.max = -1; }, 'solo missing': (m) => { delete m.limits.period.solo; }, 'solo negative': (m) => { m.limits.period.solo = -1; }, 'solo float': (m) => { m.limits.period.solo = 0.5; }, 'solo above max': (m) => { m.limits.period.solo = m.limits.period.max + 1; }, 'lifetime shape': (m) => { m.limits.lifetime.extra = 1; }, 'lifetime max': (m) => { m.limits.lifetime.max = 'x'; },
    'too many actions': (m) => { m.actions = Array.from({ length: MAX_ACTIONS + 1 }, (_, i) => ({ name: 'a' + i, tiers: [{ upTo: 1, mode: 'auto' }] })); },
    'too many tiers': (m) => { spend(m).tiers = Array.from({ length: MAX_TIERS + 1 }, (_, i) => ({ upTo: i + 1, mode: 'auto' })); },
    'too many roles': (m) => { m.roles = Array.from({ length: MAX_ROLES + 1 }, (_, i) => ({ name: 'r' + i, keys: [key(i + 20)] })); },
    'too many keys': (m) => { m.roles[0].keys = Array.from({ length: MAX_KEYS + 1 }, (_, i) => key(i + 20)); },
  };
  for (const [label, f] of Object.entries(faults)) { const m = clone(manifest()); const r = f(m); assert.equal(validManifest(r === undefined ? m : r), false, label); }
});

test('the limits of each size are inclusive', () => {
  const at = (f) => { const m = clone(manifest()); f(m); return validManifest(m); };
  assert.equal(at((m) => { m.actions = Array.from({ length: MAX_ACTIONS }, (_, i) => ({ name: 'a' + i, tiers: [{ upTo: 1, mode: 'auto' }] })); }), true);
  assert.equal(at((m) => { spend(m).tiers = Array.from({ length: MAX_TIERS }, (_, i) => ({ upTo: i + 1, mode: 'auto' })); }), true);
  assert.equal(at((m) => { m.roles = Array.from({ length: MAX_ROLES }, (_, i) => ({ name: 'r' + i, keys: [key(i + 20)] })); m.actions = [{ name: 'a', tiers: [{ upTo: 1, mode: 'auto' }] }]; }), true);
  assert.equal(at((m) => { m.roles[0].keys = Array.from({ length: MAX_KEYS }, (_, i) => key(i + 20)); }), true);
  assert.equal(at((m) => { m.roles = []; m.actions = [{ name: 'a', tiers: [{ upTo: 0, mode: 'auto' }] }]; }), true, 'no roles is fine when nothing needs one');
  assert.equal(at((m) => { m.limits.period.seconds = 1; m.limits.period.max = 0; m.limits.period.solo = 0; m.limits.lifetime.max = 0; }), true);
  assert.equal(at((m) => { spend(m).tiers[1].need = 2; }), true, 'need may equal the number of keys');
  assert.equal(at((m) => { m.limits.period.solo = m.limits.period.max; }), true, 'the unattended cap may equal the period cap');
  assert.equal(at((m) => { m.limits.period.solo = 0; }), true, 'or be nothing at all');
});

test('manifestHash covers every field', () => {
  const m = manifest(), h = manifestHash(m);
  assert.equal(h.length, 64); assert.equal(h, manifestHash(clone(m)));
  for (const f of [(x) => { x.id = 'zz'; }, (x) => { x.actions[1].tiers[0].upTo = 1; }, (x) => { x.roles[0].keys.reverse(); }, (x) => { x.limits.lifetime.max = 1; }, (x) => { x.currency = 'EUR'; }]) { const x = clone(m); f(x); assert.notEqual(manifestHash(x), h); }
});

test('hasAction and roleKeys', () => {
  const m = manifest();
  assert.equal(hasAction(m, 'procure.spend'), true); assert.equal(hasAction(m, 'procure.sp'), false); assert.equal(hasAction(m, 'x'), false);
  assert.deepEqual(roleKeys(m, 'manager'), [MGR1.pub, MGR2.pub]); assert.deepEqual(roleKeys(m, 'director').length, 2); assert.ok(roleKeys(m, 'director').includes(DIR1.pub)); assert.deepEqual(roleKeys(m, 'nobody'), []);
});

test('resolveTier: a tier covers everything up to and including its upTo', () => {
  const m = manifest();
  assert.deepEqual(resolveTier(m, 'procure.spend', 0), { index: 0, mode: 'auto', role: null, need: 0 });
  assert.deepEqual(resolveTier(m, 'procure.spend', GBP(500)), { index: 0, mode: 'auto', role: null, need: 0 });
  assert.deepEqual(resolveTier(m, 'procure.spend', GBP(500) + 1), { index: 1, mode: 'approve', role: 'manager', need: 1 });
  assert.deepEqual(resolveTier(m, 'procure.spend', GBP(5000)), { index: 1, mode: 'approve', role: 'manager', need: 1 });
  assert.equal(resolveTier(m, 'procure.spend', GBP(5000) + 1), null, 'above the ceiling');
  assert.equal(resolveTier(m, 'procure.nothing', 1), null, 'no such action');
  assert.deepEqual(resolveTier(m, 'procure.large', 1), { index: 0, mode: 'approve', role: 'director', need: 2 });
  assert.deepEqual(resolveTier(m, 'procure.quote', 0), { index: 0, mode: 'auto', role: null, need: 0 });
  assert.equal(resolveTier(m, 'procure.quote', 1), null);
});
test('a hostile manifest is invalid, not an exception', () => {
  assert.equal(validManifest({ get v() { throw new Error('x'); } }), false);
  assert.equal(validManifest(undefined), false); assert.equal(validManifest(10n), false);
});

test('a role is judged on its own, whether or not any tier uses it', () => {
  const extra = (r) => { const m = clone(manifest()); m.roles.push(r); return validManifest(m); };
  assert.equal(extra({ name: 'auditor', keys: [key(40)] }), true);
  assert.equal(extra({ name: 'Auditor', keys: [key(40)] }), false, 'a bad name');
  assert.equal(extra({ name: 'auditor', keys: [] }), false, 'no keys');
});

test('a getter that throws on a manifest that has all the right keys is still just invalid', () => {
  const m = manifest(), trap = { get v() { throw new Error('x'); }, id: m.id, currency: m.currency, actions: m.actions, roles: m.roles, limits: m.limits };
  assert.equal(validManifest(trap), false);
  const t2 = clone(m); Object.defineProperty(t2.limits.period, 'max', { get() { throw new Error('x'); }, enumerable: true });
  assert.equal(validManifest(t2), false);
});

test('an optional burst limit: a shorter unattended cap, strictly shorter than the period and no larger than the daily unattended cap', () => {
  const at = (f) => { const m = clone(manifest()); f(m); return validManifest(m); };
  const burst = (b) => (m) => { m.limits.burst = b; };
  assert.equal(at(() => {}), true, 'it is optional');
  assert.equal(at(burst({ seconds: 900, solo: GBP(500) })), true);
  assert.equal(at(burst({ seconds: 1, solo: 0 })), true, 'one second and nothing is the narrowest it can be');
  assert.equal(at(burst({ seconds: 86399, solo: GBP(1500) })), true, 'a second short of the period, and equal to the daily unattended cap');
  assert.equal(at(burst({ seconds: 86400, solo: 0 })), false, 'as long as the period is not shorter');
  assert.equal(at(burst({ seconds: 86401, solo: 0 })), false);
  assert.equal(at(burst({ seconds: 0, solo: 0 })), false, 'zero seconds');
  assert.equal(at(burst({ seconds: 900, solo: GBP(1500) + 1 })), false, 'more than the daily unattended cap');
  assert.equal(at(burst({ seconds: 900.5, solo: 100 })), false);
  assert.equal(at(burst({ seconds: 900, solo: 1.5 })), false);
  assert.equal(at(burst({ seconds: '900', solo: 100 })), false);
  assert.equal(at(burst({ seconds: 900, solo: -1 })), false);
  assert.equal(at(burst({ seconds: 900 })), false, 'both figures are needed');
  assert.equal(at(burst({ solo: 100 })), false);
  assert.equal(at(burst({ seconds: 900, solo: 100, extra: 1 })), false);
  assert.equal(at(burst(null)), false);
  assert.equal(at(burst(undefined)), false, 'a burst key that holds nothing is not the same as no burst key');
  assert.equal(at((m) => { m.limits.burst = { seconds: 900, solo: 100 }; m.limits.other = 1; }), false);
});
