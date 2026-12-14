import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { judge, inLane, health } from '../genome/cell.mjs';

const seed = JSON.parse(readFileSync(new URL('../seed.json', import.meta.url), 'utf8'));
test('the genome cell tells the seed\'s good ledger from its bad one, and refuses what is not a ledger', async () => {
  assert.equal(await judge(seed.judge.cases.good), 'verified');
  assert.equal(await judge(seed.judge.cases.bad), 'unverified');
  for (const x of [null, undefined, 5, 'x', [], {}, { entries: [] }, { entries: [], trust: null }, { entries: [], trust: { recorder: 'k', orgs: {} } }, { entries: [], trust: { recorder: 'ab'.repeat(32) } }, { entries: 'x', trust: seed.judge.cases.good.trust }]) assert.equal(await judge(x), 'refused', String(JSON.stringify(x)).slice(0, 40));
  assert.equal(await judge({ entries: [], trust: seed.judge.cases.good.trust }), 'verified', 'an empty ledger audits clean');
});
test('the lane is a ledger with a pinned trust', async () => {
  assert.equal(await inLane(seed.boundary.inLane), true); assert.equal(await inLane(seed.boundary.outOfLane), false);
  assert.equal(await inLane({ entries: [], trust: { recorder: 'ab'.repeat(32), orgs: {} } }), true);
  assert.equal(await inLane({ entries: [], trust: { recorder: 'ab'.repeat(32), orgs: null } }), false);
  assert.equal(await inLane({ entries: [], trust: { recorder: 'ab'.repeat(32) } }), false);
  assert.equal(await inLane({ entries: [], trust: { recorder: 'zz', orgs: {} } }), false);
  assert.equal(await inLane({ entries: [], trust: null }), false);
  assert.equal(await inLane(null), false); assert.equal(await inLane({ entries: {}, trust: { recorder: 'ab'.repeat(32), orgs: {} } }), false);
  assert.deepEqual(await health(), { used: null, dependedOn: null, lastEarned: null });
  assert.ok(seed.purpose.length >= 20 && seed.purpose.length <= 400);
});
test('a good ledger with the anchor of another is unverified', async () => {
  const g = seed.judge.cases.good;
  assert.equal(await judge({ ...g, anchor: { seq: 3, hash: 'ab'.repeat(32) } }), 'unverified');
  assert.equal(await judge({ ...g, anchor: null }), 'verified');
});
test('a ledger whose recorder key is not a usable key is unverified, not an exception', async () => {
  const g = seed.judge.cases.good;
  assert.equal(await judge({ entries: g.entries, trust: { ...g.trust, recorder: '00'.repeat(32) } }), 'unverified');
  assert.equal(await judge({ entries: g.entries, trust: { ...g.trust, recorder: 'ff'.repeat(32) } }), 'unverified');
});
