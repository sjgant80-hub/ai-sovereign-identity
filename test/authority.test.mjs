import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decideAction, STAGES, UNRECORDED, keyRevoked, spentSince, spentTotal, soloSince, money, lapse } from '../src/authority.mjs';
import { foldState } from '../src/ledger.mjs';
import { issued, record, act, issueBody, request, approval, revokeBody, manifest, ctx, verify, GBP, T0, AGENT, OTHER, MGR1, MGR2, DIR1, DIR2, reqDigest, hex } from './helpers.mjs';

const NOW = T0 + 100;
const state0 = () => foldState(issued());
const D = (req, approvals = [], now = NOW, st = state0()) => decideAction(st, req, approvals, now, ctx);
const clone = (x) => JSON.parse(JSON.stringify(x));

test('a request inside the agent\'s own tier is approved, and the decision names everything', () => {
  const r = request({ amount: GBP(500), memo: 'm' }), d = D(r);
  assert.deepEqual({ ...d }, { verdict: 'approve', stage: 'tier', reason: 'within the agent\'s own tier', agent: AGENT.pub, action: 'procure.spend', amount: GBP(500), counter: 1,
    digest: reqDigest(r), tier: 0, role: null, need: 0, approvedBy: [], invalid: [] });
  assert.equal(Object.isFrozen(d), true);
});

test('the stages are listed in the order they run, and three are never recorded', () => {
  assert.deepEqual([...STAGES], ['shape', 'unknown', 'signature', 'superseded', 'revoked', 'not-yet', 'expired', 'scope', 'replay', 'ceiling', 'limit', 'tier']);
  assert.deepEqual([...UNRECORDED], ['shape', 'unknown', 'signature']);
});

test('stage 1 shape: anything malformed is denied with no agent named', () => {
  const r = request();
  const none = { verdict: 'deny', stage: 'shape', agent: null, action: null, amount: null, counter: null, digest: null, tier: null, role: null, need: 0, approvedBy: [], invalid: [] };
  assert.deepEqual({ ...D(null), reason: '' }, { ...none, reason: '' });
  assert.equal(D({ ...r, amount: -1 }).stage, 'shape');
  const a = approval(r, MGR1);
  assert.equal(D(r, 'x').stage, 'shape'); assert.equal(D(r, null).stage, 'shape'); assert.equal(D(r, [{ ...a, sig: 'k' }]).stage, 'shape');
  assert.equal(D(r, Array.from({ length: 9 }, () => a)).stage, 'shape');
  assert.equal(D(r, Array.from({ length: 8 }, () => a)).stage, 'tier', 'eight approvals is the most');
  assert.equal(D(r, [], 1.5).stage, 'shape'); assert.equal(D(r, [], '100').stage, 'shape'); assert.equal(D(r, [], -1).stage, 'shape');
  assert.equal(D(r, [], 0).stage, 'not-yet', 'time zero is a time');
  const bad = D({ ...r, amount: 'x' }); assert.equal(bad.amount, null);
  const withAgent = D(r, 'x'); assert.equal(withAgent.agent, AGENT.pub); assert.equal(withAgent.amount, GBP(100)); assert.equal(withAgent.counter, 1);
});

test('stage 2 unknown and stage 3 signature', () => {
  assert.equal(D(request({}, OTHER)).stage, 'signature', 'a known agent key, someone else\'s signature');
  const stranger = request({ agent: OTHER.pub }, OTHER);
  const u = D(stranger); assert.equal(u.stage, 'unknown'); assert.equal(u.verdict, 'deny'); assert.equal(u.digest, null);
  assert.equal(D(request({ amount: GBP(50) })).verdict, 'approve');
  const forged = request(); forged.amount = 1; assert.equal(D(forged).stage, 'signature', 'a field changed after signing');
  assert.equal(decideAction(state0(), request(), [], NOW, { verify: () => { throw new Error('x'); } }).stage, 'shape', 'a throwing verifier fails closed');
  assert.equal(decideAction(state0(), request(), [], NOW, { verify: () => 'true' }).stage, 'signature', 'only true counts');
});

test('stage 4 superseded: only the current cert serial counts', () => {
  assert.equal(D(request({ serial: 2 })).stage, 'superseded'); assert.equal(D(request({ serial: 0 })).stage, 'superseded');
  assert.match(D(request({ serial: 2 })).reason, /cert 2.*current one is 1/);
  assert.equal(D(request({ serial: 1 })).verdict, 'approve');
});

test('stage 5 revoked: after any revocation, every request is denied', () => {
  const e = record(issued(), 'revoke', revokeBody({ effective: T0 + 50 }), T0 + 50).entries;
  const d = D(request(), [], T0 + 60, foldState(e)); assert.equal(d.stage, 'revoked'); assert.equal(d.verdict, 'deny');
  const e2 = record(issued(), 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 10 }, AGENT), T0 + 50).entries;
  assert.equal(D(request(), [], T0 + 60, foldState(e2)).stage, 'revoked', 'a self-reported compromise also stops it');
});

test('stage 6 time-limited authority: the window is notBefore ≤ now < expiry', () => {
  const m = manifest(), life = 1000;
  const st = foldState(record([], 'issue', issueBody({}, { notBefore: T0 + 500, expiry: T0 + 500 + life }), T0).entries);
  assert.equal(D(request(), [], T0 + 499, st).stage, 'not-yet');
  assert.equal(D(request(), [], T0 + 500, st).verdict, 'approve');
  assert.equal(D(request(), [], T0 + 500 + life - 1, st).verdict, 'approve');
  assert.equal(D(request(), [], T0 + 500 + life, st).stage, 'expired');
  assert.equal(D(request(), [], T0 + 500 + life + 1, st).stage, 'expired');
  assert.ok(m);
});

test('stage 7 scope and stage 8 replay', () => {
  assert.equal(D(request({ action: 'procure.wire' })).stage, 'scope');
  assert.equal(D(request({ action: 'procure.quote', amount: 0 })).verdict, 'approve');
  const e = act(issued(), request({ counter: 5 }), [], NOW).entries, st = foldState(e);
  assert.equal(D(request({ counter: 5 }), [], NOW + 1, st).stage, 'replay');
  assert.equal(D(request({ counter: 4 }), [], NOW + 1, st).stage, 'replay');
  assert.equal(D(request({ counter: 6 }), [], NOW + 1, st).verdict, 'approve');
  assert.equal(D(request({ counter: 0 })).stage, 'replay', 'the first counter must be above zero');
  assert.equal(D(request({ counter: 5 }), [], NOW + 1, st).reason, 'counter 5 is not above the last approved one, 5: a repeat or an old request');
});

test('a denied or escalated request does not use up its counter', () => {
  const big = request({ amount: GBP(4000), counter: 1 });
  const e = act(issued(), big, [], NOW).entries;                    // escalate
  assert.equal(foldState(e).agents[AGENT.pub].counter, 0);
  assert.equal(D(big, [approval(big, MGR1)], NOW + 1, foldState(e)).verdict, 'approve', 'the same request, now approved');
});

test('stage 9 ceiling: the highest tier is inclusive, one penny above is refused', () => {
  const at = request({ amount: GBP(5000) }), over = request({ amount: GBP(5000) + 1 });
  assert.equal(D(at).verdict, 'escalate'); assert.equal(D(over).stage, 'ceiling'); assert.equal(D(over).verdict, 'deny');
  assert.equal(D(request({ amount: GBP(50000) })).stage, 'ceiling');
  assert.equal(D(over).reason, 'GBP 5,000.01 is above the highest tier for procure.spend');
  assert.equal(D(request({ amount: GBP(50000) })).reason, 'GBP 50,000 is above the highest tier for procure.spend');
  assert.equal(D(request({ action: 'procure.quote', amount: 1 })).stage, 'ceiling');
});

function limited(period, seconds, lifetime) { const m = manifest(); m.limits = { period: { seconds, max: period, solo: period }, lifetime: { max: lifetime } }; return foldState(record([], 'issue', issueBody({}, {}, m), T0).entries); }
const spendAt = (st, ts, amount, solo = 0) => { st.agents[AGENT.pub].spend.push([ts, amount, solo]); return st; };

test('stage 10 limit: the rolling period, inclusive of the maximum, exclusive of the window start', () => {
  const st = limited(GBP(1000), 100, GBP(5000)), t = T0 + 1050;
  spendAt(st, t - 100, GBP(400)); spendAt(st, t - 10, GBP(100));   // the first is exactly one window ago
  assert.equal(D(request({ amount: GBP(900) }), [], t, st).verdict, 'escalate', '100 + 900 == 1000 is inside the limit');
  const over = D(request({ amount: GBP(900) + 1 }), [], t, st); assert.equal(over.stage, 'limit'); assert.match(over.reason, /period limit: GBP 1,000.01 of GBP 1,000$/);
  st.agents[AGENT.pub].spend[0][0] = t - 99;                       // one second inside the window now: 500 counts
  assert.equal(D(request({ amount: GBP(500) }), [], t, st).verdict, 'approve', '500 + 500 == 1000');
  assert.equal(D(request({ amount: GBP(500) + 1 }), [], t, st).stage, 'limit');
  assert.equal(D(request({ amount: GBP(500) }), [], t + 1, st).verdict, 'approve', 'a second later the first spend has aged out');
});

test('stage 10 limit: the lifetime ceiling counts everything ever approved', () => {
  const st = limited(GBP(5000), 100, GBP(1000)), t = T0 + 10;
  spendAt(st, T0 - 100000, GBP(600));                              // long out of any period
  assert.equal(D(request({ amount: GBP(400) }), [], t, st).verdict, 'approve', '600 + 400 == 1000');
  const over = D(request({ amount: GBP(400) + 1 }), [], t, st); assert.equal(over.stage, 'limit'); assert.match(over.reason, /lifetime limit: GBP 1,000.01 of GBP 1,000$/);
});

test('stage 10 limit: what an agent may spend UNATTENDED is capped on its own, and only own-tier spends count toward it', () => {
  const st = state0(), t = T0 + 1000, solo = (ts, amount) => spendAt(st, ts, amount, 1);
  solo(t - 50, GBP(1000));
  assert.equal(D(request({ amount: GBP(500) }), [], t, st).verdict, 'approve', '1000 + 500 == the 1500 cap');
  solo(t - 40, 1);
  const over = D(request({ amount: GBP(500) }), [], t, st); assert.equal(over.stage, 'limit'); assert.match(over.reason, /unattended limit: GBP 1,500.01 of GBP 1,500$/);
  st.agents[AGENT.pub].spend[1][2] = 0;                             // that penny was attended: it does not count
  assert.equal(D(request({ amount: GBP(500) }), [], t, st).verdict, 'approve');
  const big = request({ amount: GBP(2000) });
  solo(t - 30, GBP(500));                                           // unattended now stands at 1500: the cap
  assert.equal(D(request({ amount: 1 }), [], t, st).stage, 'limit', 'a penny more, alone, is over');
  assert.equal(D(big, [approval(big, MGR1)], t, st).verdict, 'approve', 'a human-approved spend is not held to the unattended cap');
  assert.equal(D(request({ action: 'procure.quote', amount: 0 }), [], t, st).verdict, 'approve', 'zero adds nothing');
  st.agents[AGENT.pub].spend[0][0] = t - 86400;                     // the 1000 is exactly one period ago: out of the window
  assert.equal(D(request({ amount: GBP(1000) }), [], t, st).verdict, 'escalate', 'above own tier: the cap does not apply, a human is asked');
  assert.equal(D(request({ amount: GBP(500) }), [], t, st).verdict, 'approve', '500 + 500 == 1000 now');
});

test('money writes minor units the way a person reads them', () => {
  assert.equal(money(0, 'GBP'), 'GBP 0'); assert.equal(money(5, 'GBP'), 'GBP 0.05'); assert.equal(money(100, 'GBP'), 'GBP 1'); assert.equal(money(101, 'EUR'), 'EUR 1.01'); assert.equal(money(110, 'GBP'), 'GBP 1.10');
  assert.equal(money(99999, 'GBP'), 'GBP 999.99'); assert.equal(money(100000, 'GBP'), 'GBP 1,000'); assert.equal(money(123456789, 'USD'), 'USD 1,234,567.89'); assert.equal(money(5000000, 'GBP'), 'GBP 50,000');
});

test('spentSince, soloSince and spentTotal', () => {
  const rec2 = { spend: [[10, 5, 1], [20, 7, 0], [30, 11, 1]] };
  assert.equal(soloSince(rec2, 9), 16); assert.equal(soloSince(rec2, 10), 11); assert.equal(soloSince(rec2, 30), 0); assert.equal(soloSince(rec2, 19), 11);
  const rec = { spend: [[10, 5], [20, 7], [30, 11]] };
  assert.equal(spentSince(rec, 10), 18); assert.equal(spentSince(rec, 9), 23); assert.equal(spentSince(rec, 30), 0); assert.equal(spentTotal(rec), 23); assert.equal(spentTotal({ spend: [] }), 0);
});

test('stage 11 tier: above the agent\'s own tier it escalates, and says who must approve', () => {
  const r = request({ amount: GBP(501) }), d = D(r);
  assert.equal(d.verdict, 'escalate'); assert.equal(d.stage, 'tier'); assert.equal(d.tier, 1); assert.equal(d.role, 'manager'); assert.equal(d.need, 1); assert.deepEqual(d.approvedBy, []);
  assert.match(d.reason, /needs 1 approval from manager, has 0/);
  const l = D(request({ action: 'procure.large', amount: GBP(1) })); assert.match(l.reason, /needs 2 approvals from director, has 0/);
});

test('a valid signed approval approves it; each way an approval can be wrong is named', () => {
  const r = request({ amount: GBP(2000) }), other = request({ amount: GBP(2001) });
  const ok = D(r, [approval(r, MGR1)]); assert.equal(ok.verdict, 'approve'); assert.deepEqual(ok.approvedBy, [MGR1.pub]); assert.deepEqual(ok.invalid, []); assert.match(ok.reason, /approved by 1 of the manager role/);
  const why = (a, st) => D(r, [a], NOW, st).invalid.map((x) => x.why)[0];
  assert.equal(why(approval(other, MGR1)), 'wrong-request');
  assert.equal(why(approval(r, MGR1, { role: 'director' })), 'wrong-role');
  assert.equal(why(approval(r, OTHER)), 'not-an-approver');
  assert.equal(why(approval(r, DIR1)), 'not-an-approver', 'a director key is not a manager key');
  assert.equal(why(approval(r, MGR1, { expiry: NOW })), 'expired', 'an approval expires AT its expiry');
  assert.equal(D(r, [approval(r, MGR1, { expiry: NOW + 1 })]).verdict, 'approve');
  assert.equal(why({ ...approval(r, MGR1), sig: approval(r, MGR2).sig }), 'bad-signature');
  assert.equal(D(r, [{ ...approval(r, MGR1), sig: approval(r, MGR2).sig }]).verdict, 'escalate');
  const st = state0(); st.agents[AGENT.pub].manifest.roles[0].keys.push(AGENT.pub);
  assert.equal(why(approval(r, AGENT), st), 'self-approval', 'an agent never approves itself, even if a manifest said so');
});

test('an approver whose key was withdrawn no longer counts, from the moment it was withdrawn', () => {
  const r = request({ amount: GBP(2000) }), a = approval(r, MGR1), st = state0();
  st.keys[MGR1.pub] = [{ effective: NOW + 1, mode: 'authority' }];
  assert.equal(D(r, [a], NOW, st).verdict, 'approve', 'effective in the future: still good');
  st.keys[MGR1.pub] = [{ effective: NOW, mode: 'authority' }];
  const d = D(r, [a], NOW, st); assert.equal(d.verdict, 'escalate'); assert.equal(d.invalid[0].why, 'approver-revoked');
  st.keys[MGR1.pub] = [{ effective: NOW + 9 }, { effective: NOW - 1 }];
  assert.equal(D(r, [a], NOW, st).verdict, 'escalate', 'any one withdrawal in effect is enough');
  assert.equal(keyRevoked(st, MGR2.pub, NOW), false); assert.equal(keyRevoked(st, MGR1.pub, NOW), true); assert.equal(keyRevoked(st, MGR1.pub, NOW - 2), false);
});

test('two-person approval: distinct approvers only, a repeat is a duplicate', () => {
  const r = request({ action: 'procure.large', amount: GBP(1000) });
  const one = D(r, [approval(r, DIR1, { role: 'director' })]); assert.equal(one.verdict, 'escalate'); assert.deepEqual(one.approvedBy, [DIR1.pub]); assert.match(one.reason, /needs 2 approvals from director, has 1/);
  const twice = D(r, [approval(r, DIR1, { role: 'director' }), approval(r, DIR1, { role: 'director' })]);
  assert.equal(twice.verdict, 'escalate'); assert.deepEqual(twice.invalid, [{ approver: DIR1.pub, why: 'duplicate' }]);
  const two = D(r, [approval(r, DIR1, { role: 'director' }), approval(r, DIR2, { role: 'director' })]);
  assert.equal(two.verdict, 'approve'); assert.deepEqual(two.approvedBy, [DIR1.pub, DIR2.pub]); assert.equal(two.need, 2); assert.match(two.reason, /approved by 2 of the director role/);
  const mixed = D(r, [approval(r, OTHER, { role: 'director' }), approval(r, DIR1, { role: 'director' }), approval(r, DIR2, { role: 'director' })]);
  assert.equal(mixed.verdict, 'approve'); assert.deepEqual(mixed.invalid, [{ approver: OTHER.pub, why: 'not-an-approver' }]);
});

test('an approval for a different request, even a similar one, cannot be reused', () => {
  const a = request({ amount: GBP(2000), counter: 1 }), b = request({ amount: GBP(2000), counter: 2 });
  assert.equal(D(b, [approval(a, MGR1)]).verdict, 'escalate');
  assert.equal(D(request({ amount: GBP(2000), memo: 'x' }), [approval(a, MGR1)]).verdict, 'escalate');
});

test('the order of the stages: the first failing stage names the refusal', () => {
  const st = foldState(record(issued(), 'revoke', revokeBody({ effective: T0 + 50 }), T0 + 50).entries);
  assert.equal(D(request({ serial: 3 }), [], T0 + 60, st).stage, 'superseded', 'superseded before revoked');
  assert.equal(D(request({ action: 'zz', amount: GBP(9e6) }), [], T0 + 60, st).stage, 'revoked', 'revoked before scope');
  assert.equal(D(request({ action: 'zz', counter: 0 })).stage, 'scope', 'scope before replay');
  assert.equal(D(request({ counter: 0, amount: GBP(9e6) })).stage, 'replay', 'replay before ceiling');
});

test('a hostile state or request fails closed', () => {
  assert.equal(decideAction({}, request(), [], NOW, ctx).verdict, 'deny');
  assert.equal(decideAction(null, request(), [], NOW, ctx).stage, 'shape');
  assert.equal(decideAction(state0(), request(), [], NOW, null).verdict, 'deny');
  const trap = { get agent() { throw new Error('x'); } };
  assert.equal(decideAction(state0(), trap, [], NOW, ctx).verdict, 'deny');
  assert.ok(hex && verify);
});

// ── the burst limit: a shorter unattended cap, so a stolen key cannot take the whole day's allowance in the first minutes ──
function bursty(burst) { const m = manifest(); m.limits.burst = burst; return foldState(record([], 'issue', issueBody({}, {}, m), T0).entries); }
test('stage 10 limit: the burst cap counts own-tier spends in its short window, inclusive of the cap, exclusive of the window start', () => {
  const st = bursty({ seconds: 600, solo: GBP(400) }), t = T0 + 5000;
  spendAt(st, t - 600, GBP(300), 1);                               // exactly one burst window ago: already out
  assert.equal(D(request({ amount: GBP(400) }), [], t, st).verdict, 'approve', 'the spend a full window ago does not count: 0 + 400 == 400');
  spendAt(st, t - 599, GBP(100), 1);                               // one second inside the window: counts
  assert.equal(D(request({ amount: GBP(300) }), [], t, st).verdict, 'approve', '100 + 300 == 400, inside');
  const over = D(request({ amount: GBP(300) + 1 }), [], t, st);
  assert.equal(over.verdict, 'deny'); assert.equal(over.stage, 'limit');
  assert.equal(over.reason, 'over the burst limit: GBP 400.01 of GBP 400 unattended in 10 minutes');
  assert.equal(D(request({ amount: GBP(300) }), [], t + 1, st).verdict, 'approve', 'a second later still the same: the 100 is 600 seconds old at t+1 and counts no more');
});
test('stage 10 limit: the burst cap binds own-tier spends only, and never loosens the daily unattended cap', () => {
  const st = bursty({ seconds: 600, solo: GBP(400) }), t = T0 + 5000;
  spendAt(st, t - 10, GBP(400), 1);
  const big = request({ amount: GBP(600) });
  assert.equal(D(big, [approval(big, MGR1, { expiry: t + 100 })], t, st).verdict, 'approve', 'a spend a manager signed is not unattended: the burst cap does not apply');
  spendAt(st, t - 10000, GBP(1000), 1);                            // 1000 unattended earlier today, outside the burst window
  assert.equal(D(request({ amount: GBP(100) }), [], t + 700, st).verdict, 'approve', 'the burst window is empty again, daily 1400 + 100 is inside 1500');
  assert.equal(D(request({ amount: GBP(101) }), [], t + 700, st).reason, 'over the unattended limit: GBP 1,501 of GBP 1,500', 'the daily unattended cap still binds first');
});
test('stage 10 limit: a manifest with no burst behaves exactly as before', () => {
  const st = state0(), t = T0 + 1000;
  spendAt(st, t - 5, GBP(1000), 1);
  assert.equal(D(request({ amount: GBP(500) }), [], t, st).verdict, 'approve');
});
test('lapse: a length of time in words', () => {
  assert.equal(lapse(1), '1 seconds'); assert.equal(lapse(59), '59 seconds'); assert.equal(lapse(60), '1 minutes'); assert.equal(lapse(90), '2 minutes');
  assert.equal(lapse(3599), '60 minutes'); assert.equal(lapse(3600), '1 hours'); assert.equal(lapse(7200), '2 hours'); assert.equal(lapse(86400), '24 hours');
});
