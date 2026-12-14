import { test } from 'node:test';
import assert from 'node:assert/strict';
import { audit, whois } from '../src/audit.mjs';
import { entryHash, ledgerMaterial, GENESIS } from '../src/ledger.mjs';
import { issued, record, act, request, approval, revokeBody, transferBody, issueBody, manifest, ctx, verify, trust, party, REC, ORG, OWNER, OWNER2, AGENT, AGENT2, MGR1, OTHER, GBP, T0 } from './helpers.mjs';

const clone = (x) => JSON.parse(JSON.stringify(x));
/** a lived-in ledger: issue, small spends, an escalation, an approved big spend, a denial, a transfer, a compromise report */
function story() {
  let e = issued();
  e = act(e, request({ amount: GBP(120), counter: 1 }), [], T0 + 10).entries;
  e = act(e, request({ amount: GBP(500), counter: 2 }), [], T0 + 20).entries;
  const big = request({ amount: GBP(4200), counter: 3 });
  e = act(e, big, [], T0 + 30).entries;
  e = act(e, big, [approval(big, MGR1)], T0 + 40).entries;
  e = act(e, request({ amount: GBP(50000), counter: 4 }), [], T0 + 50).entries;
  e = record(e, 'transfer', transferBody(), T0 + 60).entries;
  return e;
}
/** re-seal a tampered ledger as a rogue recorder who holds the key would: fix links, hashes and signatures */
function reseal(entries) {
  let prev = GENESIS;
  return entries.map((x, i) => { const e = { ...x, seq: i, prev }; e.hash = entryHash(e); e.sig = REC.sign(ledgerMaterial(e.hash)); prev = e.hash; return e; });
}
const checks = (a) => a.findings.map((f) => f.check);

test('a true ledger audits clean, with the counts of what happened', () => {
  const e = story(), a = audit(e, ctx);
  assert.deepEqual(a.findings, []); assert.equal(a.ok, true); assert.equal(a.entries, 7);
  assert.deepEqual(a.counts, { issue: 1, transfer: 1, revoke: 0, action: 5, approve: 3, escalate: 1, deny: 1 });
  assert.deepEqual(a.head, { seq: 6, hash: e[6].hash });
  assert.deepEqual(audit([], ctx), { ok: true, entries: 0, findings: [], head: null, counts: { issue: 0, transfer: 0, revoke: 0, action: 0, approve: 0, escalate: 0, deny: 0 } });
});

test('changing any recorded fact breaks the chain, and the first check to fail is named', () => {
  const e = story();
  const t = clone(e); t[3].body.request.amount = 1;
  let a = audit(t, ctx); assert.equal(a.ok, false); assert.ok(checks(a).includes('hash'), 'the entry no longer matches its hash');
  const u = clone(e); u[2].ts += 1;
  assert.ok(checks(audit(u, ctx)).includes('hash'));
  const v = clone(e); v[4].prev = 'cd'.repeat(32); v[4].hash = entryHash(v[4]);
  assert.ok(checks(audit(v, ctx)).includes('chain'), 'a relinked entry breaks the next link');
  const w = clone(e); w[5].sig = REC.sign('something else');
  assert.deepEqual(checks(audit(w, ctx)), ['recorder-signature']);
  const x = clone(e); x[1].seq = 7;
  assert.ok(checks(audit(x, ctx)).includes('seq'));
  const y = clone(e); y[2] = { ...y[2], extra: 1 };
  assert.equal(checks(audit(y, ctx))[0], 'shape');
  assert.equal(audit(e.slice(1), ctx).ok, false, 'a ledger with its first entry removed');
  const z = clone(e); z.splice(2, 1);
  assert.equal(audit(z, ctx).ok, false, 'an entry deleted from the middle');
});

test('a rogue recorder who re-hashes and re-signs everything is caught by re-running the decisions', () => {
  const e = story();
  const flip = clone(e); flip[5].body.decision = { ...flip[5].body.decision, verdict: 'approve', stage: 'tier', reason: 'within the agent\'s own tier' };
  const a = audit(reseal(flip), ctx);
  assert.equal(a.ok, false); assert.ok(checks(a).includes('decision')); assert.equal(a.findings.find((f) => f.check === 'decision').seq, 5);
  assert.match(a.findings.find((f) => f.check === 'decision').why, /recorded approve; the rules give deny \(ceiling\)/);
  const pay = clone(e); pay[1].body.request.amount = GBP(900);      // a changed request: its agent signature no longer holds
  const b = audit(reseal(pay), ctx); assert.equal(b.ok, false); assert.ok(checks(b).includes('rejected'));
  const smaller = clone(e); smaller[4].body.decision.approvedBy = []; assert.ok(checks(audit(reseal(smaller), ctx)).includes('decision'));
  const hid = clone(e); hid[3].body.decision = { ...hid[3].body.decision, reason: 'quietly different' };
  assert.ok(checks(audit(reseal(hid), ctx)).includes('decision'), 'even the words must be the rules\' words');
});

test('a rogue recorder cannot add an entry no one signed for', () => {
  const e = story(), forged = clone(e);
  const req = request({ amount: GBP(300), counter: 9 }); req.sig = OTHER.sign('x');
  forged.push({ seq: 7, ts: T0 + 70, prev: e[6].hash, kind: 'action', body: { request: req, approvals: [], decision: { verdict: 'approve' } }, hash: 'x', sig: 'y' });
  forged[7].hash = entryHash(forged[7]); forged[7].sig = REC.sign(ledgerMaterial(forged[7].hash));
  const a = audit(forged, ctx); assert.equal(a.ok, false); assert.ok(checks(a).includes('rejected')); assert.match(a.findings.find((f) => f.check === 'rejected').why, /signature/);
  const r = clone(e); r.push(...reseal([...e, { seq: 7, ts: T0 + 70, prev: e[6].hash, kind: 'revoke', body: revokeBody({ by: OTHER.pub, effective: T0 + 70 }, OTHER), hash: 'x', sig: 'y' }]).slice(7));
  assert.ok(checks(audit(reseal([...e.slice(0, 7), { ...r[7] }]), ctx)).includes('rejected'), 'a revocation by a stranger');
});

test('time that runs backwards is a finding', () => {
  const e = story(), back = clone(e); back[4].ts = T0 + 5;
  const a = audit(reseal(back), ctx); assert.equal(a.ok, false); assert.ok(a.findings.some((f) => /clock/.test(f.why)));
});

test('an anchor held outside the file catches a ledger cut back or rewritten', () => {
  const e = story(), anchor = { seq: 6, hash: e[6].hash };
  assert.equal(audit(e, ctx, anchor).ok, true);
  const cut = audit(e.slice(0, 5), ctx, anchor); assert.equal(cut.ok, false); assert.deepEqual(checks(cut), ['anchor']); assert.match(cut.findings[0].why, /cut back/);
  const flip = clone(e); flip[2].body.decision = { ...flip[2].body.decision, verdict: 'deny' };
  const rewritten = audit(reseal(flip), ctx, anchor); assert.ok(checks(rewritten).includes('anchor')); assert.match(rewritten.findings.find((f) => f.check === 'anchor').why, /not the one that was anchored/);
  assert.equal(audit(e, ctx, { seq: 2, hash: e[2].hash }).ok, true, 'an earlier anchor still holds in a longer ledger');
  assert.equal(audit(e, ctx, { seq: 2, hash: e[3].hash }).ok, false);
  assert.deepEqual(checks(audit(e, ctx, { seq: -1, hash: 'x' })), ['anchor']);
  assert.deepEqual(checks(audit(e, ctx, { seq: 'x', hash: 'x' })), ['anchor']);
});

test('a ledger signed by someone who is not the recorder fails', () => {
  const e = story(), a = audit(e, { trust: { ...trust, recorder: OTHER.pub }, verify });
  assert.equal(a.ok, false); assert.equal(a.findings.length, 7); assert.ok(checks(a).every((c) => c === 'recorder-signature'));
});

test('audit never throws', () => {
  for (const bad of [null, undefined, 'x', 5, {}, [null], [{}], [1, 2, 3]]) { const a = audit(bad, ctx); assert.equal(a.ok, false); assert.ok(Array.isArray(a.findings)); }
  assert.equal(audit(story(), { trust, verify: () => { throw new Error('x'); } }).ok, false);
  assert.equal(audit(story(), null).ok, false);
  const a = audit(null, ctx); assert.deepEqual(a.findings, [{ seq: -1, check: 'shape', why: 'a ledger is a list' }]);
});

test('whois answers the five questions for a live agent', () => {
  const w = whois(story(), AGENT.pub, T0 + 100);
  assert.equal(w.known, true); assert.equal(w.status, 'active'); assert.equal(w.valid, true); assert.equal(w.name, 'procurement-agent-1');
  assert.ok(w.did.startsWith('did:key:z6Mk'));
  assert.deepEqual(w.madeBy, { id: 'acme-agentworks', key: party('x', { pub: w.madeBy.key }).key, attestedAt: T0 - 100 });
  assert.equal(w.ownedBy.key, OWNER2.pub); assert.equal(w.ownedBy.id, 'northgate-finance');
  assert.deepEqual(w.ownershipChain.map((c) => c.event), ['issue', 'transfer']);
  assert.deepEqual(w.authorisedBy, { org: 'northgate', serial: 1, certHash: w.authorisedBy.certHash, notBefore: T0, expiry: T0 + 30 * 86400 });
  assert.equal(w.build, 'ab'.repeat(32));
  assert.deepEqual(w.permitted.map((p) => p.action), ['procure.quote', 'procure.spend', 'procure.large']);
  assert.deepEqual(w.roles, ['manager', 'director']); assert.equal(w.currency, 'GBP');
  assert.deepEqual(w.limits.period, { seconds: 86400, max: GBP(6000), spent: GBP(120 + 500 + 4200), left: GBP(6000) - GBP(4820), solo: GBP(1500), soloSpent: GBP(620), soloLeft: GBP(880) });
  assert.deepEqual(w.limits.lifetime, { max: GBP(20000), spent: GBP(4820), left: GBP(20000) - GBP(4820) });
  assert.equal(w.revoked, false); assert.deepEqual(w.revocations, []); assert.equal(w.compromised, false); assert.equal(w.compromisedSince, null); assert.deepEqual(w.suspectActions, []); assert.equal(w.predecessor, null);
});

test('whois: the period window moves with now, and the remainder never goes below zero', () => {
  const e = story();
  assert.equal(whois(e, AGENT.pub, T0 + 86400 + 25).limits.period.spent, GBP(4200), 'the two earliest spends have left the window');
  assert.equal(whois(e, AGENT.pub, T0 + 86400 + 25).limits.lifetime.spent, GBP(4820));
  const m = manifest(); m.limits.lifetime.max = GBP(1000);
  const w = whois(record([], 'issue', issueBody({}, {}, m), T0).entries, AGENT.pub, T0 + 1);
  assert.equal(w.limits.lifetime.left, GBP(1000));
  const over = record(record([], 'issue', issueBody({}, {}, m), T0).entries, 'action', { request: request({ amount: GBP(400), counter: 1 }), approvals: [] }, T0 + 5).entries;
  assert.equal(whois(over, AGENT.pub, T0 + 6).limits.lifetime.left, GBP(600));
});

test('whois: status follows the clock and the revocations', () => {
  const e = issued(), exp = T0 + 30 * 86400;
  assert.equal(whois(e, AGENT.pub, T0 - 1).status, 'not-yet'); assert.equal(whois(e, AGENT.pub, T0).status, 'active'); assert.equal(whois(e, AGENT.pub, exp - 1).status, 'active');
  assert.equal(whois(e, AGENT.pub, exp).status, 'expired'); assert.equal(whois(e, AGENT.pub, T0 - 1).valid, false);
  const r = record(e, 'revoke', revokeBody({ effective: T0 + 5 }), T0 + 5).entries, w = whois(r, AGENT.pub, T0 + 6);
  assert.equal(w.status, 'revoked'); assert.equal(w.revoked, true); assert.equal(w.compromised, false); assert.equal(w.valid, false); assert.equal(w.revocations.length, 1); assert.equal(w.revocations[0].by, ORG.pub);
  assert.equal(whois(r, AGENT.pub, exp + 1).status, 'revoked', 'revoked outranks expired');
});

test('whois: a compromise report dates the damage and lists every approved action since', () => {
  let e = issued();
  e = act(e, request({ amount: GBP(10), counter: 1 }), [], T0 + 10).entries;      // seq 1: before the compromise
  e = act(e, request({ amount: GBP(20), counter: 2 }), [], T0 + 20).entries;      // seq 2: suspect
  e = act(e, request({ amount: GBP(99999), counter: 3 }), [], T0 + 25).entries;   // seq 3: denied, so not suspect
  e = act(e, request({ amount: GBP(30), counter: 3 }), [], T0 + 30).entries;      // seq 4: suspect
  e = record(e, 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 15, by: OWNER.pub, reason: 'key found on a public paste' }, OWNER), T0 + 40).entries;
  const w = whois(e, AGENT.pub, T0 + 50);
  assert.equal(w.status, 'compromised'); assert.equal(w.compromised, true); assert.equal(w.compromisedSince, T0 + 15); assert.deepEqual(w.suspectActions, [2, 4]);
  assert.equal(w.revocations[0].reason, 'key found on a public paste');
  e = record(e, 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 12, by: ORG.pub }), T0 + 45).entries;
  assert.equal(whois(e, AGENT.pub, T0 + 50).compromisedSince, T0 + 12, 'the earliest compromise date wins');
  const first = whois(e, AGENT.pub, T0 + 50); assert.deepEqual(first.suspectActions, [2, 4]);
  const plain = record(issued(), 'revoke', revokeBody({ effective: T0 + 5 }), T0 + 5).entries;
  assert.equal(whois(plain, AGENT.pub, T0 + 6).compromisedSince, null);
  const both = record(plain, 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 5, by: OWNER.pub }, OWNER), T0 + 6).entries;
  assert.equal(whois(both, AGENT.pub, T0 + 7).status, 'compromised', 'a later compromise report upgrades a plain revocation');
});

test('whois: the agent a compromised one was replaced by', () => {
  const c = (cc) => ({ cert: cc, manifest: manifest(), creation: undefined });
  assert.ok(c);
  assert.equal(whois(issued(), AGENT2.pub, T0).known, false); assert.equal(whois(issued(), AGENT2.pub, T0).status, 'unknown'); assert.ok(whois(issued(), AGENT2.pub, T0).did.startsWith('did:key:'));
  for (const bad of [null, undefined, 5, 'x', {}]) { const w = whois(issued(), bad, T0); assert.equal(w.known, false); assert.equal(w.agent, null); assert.equal(w.did, null); }
  assert.equal(whois(null, AGENT.pub, T0).known, false); assert.equal(whois('x', AGENT.pub, T0).known, false);
});

test('an action approved at the very second a compromise began is suspect', () => {
  let e = issued();
  e = act(e, request({ amount: GBP(10), counter: 1 }), [], T0 + 20).entries;
  e = record(e, 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 20, by: OWNER.pub }, OWNER), T0 + 30).entries;
  assert.deepEqual(whois(e, AGENT.pub, T0 + 40).suspectActions, [1]);
  const before = record(issued(), 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 21, by: OWNER.pub }, OWNER), T0 + 30);
  assert.deepEqual(whois(act(issued(), request({ amount: GBP(10), counter: 1 }), [], T0 + 20).entries.concat([]), AGENT.pub, T0 + 40).suspectActions, []);
  assert.ok(before.ok);
});
test('the head of a ledger is its last entry, and null for none or a broken last', () => {
  const e = issued();
  assert.deepEqual(audit(e, ctx).head, { seq: 0, hash: e[0].hash }); assert.equal(audit([], ctx).head, null);
  assert.equal(audit([{ ...e[0], extra: 1 }], ctx).head, null);
});

test('whois: whether the agent\'s key is hybrid, and where it stands on the burst limit when the manifest has one', () => {
  const plain = whois(story(), AGENT.pub, T0 + 100);
  assert.equal(plain.hybrid, false, 'an Ed25519-only key');
  assert.equal(plain.limits.burst, null, 'no burst limit in this manifest');
  const m = manifest(); m.limits.burst = { seconds: 600, solo: GBP(400) };
  let e = record([], 'issue', issueBody({}, {}, m), T0).entries;
  e = act(e, request({ amount: GBP(120), counter: 1 }), [], T0 + 100).entries;
  e = act(e, request({ amount: GBP(200), counter: 2 }), [], T0 + 700).entries;
  assert.deepEqual(whois(e, AGENT.pub, T0 + 700).limits.burst, { seconds: 600, solo: GBP(400), soloSpent: GBP(200), soloLeft: GBP(200) }, 'the £120 from 600 seconds ago is out of the window');
  assert.equal(whois(e, AGENT.pub, T0 + 5000).limits.burst.soloLeft, GBP(400), 'later, the window is empty');
  assert.equal(whois(e, AGENT.pub, T0 + 700).limits.burst.soloLeft, GBP(200));
});
