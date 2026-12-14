import { test } from 'node:test';
import assert from 'node:assert/strict';
import { prepare, commit, evaluate, foldState, emptyState, applyEntry, entryHash, ledgerMaterial, validEntry, GENESIS, KINDS } from '../src/ledger.mjs';
import { certMaterial, ownMaterial, acceptMaterial, createMaterial, transferMaterial } from '../src/wire.mjs';
import { manifestHash } from '../src/manifest.mjs';
import { issued, record, act, issueBody, request, approval, revokeBody, transferBody, creation, cert, manifest, ctx, verify, trust, party,
  ORG, CREATOR, OWNER, OWNER2, AGENT, AGENT2, MGR1, REC, OTHER, GBP, T0 } from './helpers.mjs';

const clone = (x) => JSON.parse(JSON.stringify(x));
const ev = (entries, kind, body, ts, c = ctx) => evaluate(foldState(entries), kind, body, ts, c);
const expectNo = (r, stage, label) => { assert.equal(r.ok, false, label); assert.equal(r.stage, stage, label + ' → ' + r.stage + ': ' + r.reason); };
const trust2 = { orgs: { northgate: ORG.pub, other: OTHER.pub }, recorder: REC.pub };
const ctx2 = { trust: trust2, verify };

test('an issue is recorded, and the ledger folds into the agent\'s record', () => {
  const e = issued(); assert.equal(e.length, 1);
  assert.equal(e[0].seq, 0); assert.equal(e[0].ts, T0); assert.equal(e[0].prev, GENESIS); assert.equal(e[0].kind, 'issue'); assert.equal(e[0].hash, entryHash(e[0]));
  const st = foldState(e), r = st.agents[AGENT.pub];
  assert.deepEqual(st.head, { seq: 0, hash: e[0].hash }); assert.equal(st.lastTs, T0);
  assert.equal(r.serial, 1); assert.equal(r.org, 'northgate'); assert.equal(r.name, 'procurement-agent-1'); assert.deepEqual(r.owner, party('northgate-procurement', OWNER)); assert.deepEqual(r.creator, party('acme-agentworks', CREATOR));
  assert.equal(r.counter, 0); assert.deepEqual(r.spend, []); assert.deepEqual(r.revocations, []); assert.equal(r.transfers, 0); assert.equal(r.predecessor, null);
  assert.equal(r.build, 'ab'.repeat(32)); assert.equal(r.certHash.length, 64);
  assert.deepEqual(r.chain, [{ seq: 0, ts: T0, event: 'issue', serial: 1, owner: party('northgate-procurement', OWNER) }]);
});

test('every way an issue can be wrong is refused at its own stage', () => {
  const body = (o, c, m) => issueBody(o, c, m), base = () => issueBody();
  const cases = [
    ['extra field', { ...base(), extra: 1 }, 'shape'], ['missing sig', (() => { const b = base(); delete b.agentSig; return b; })(), 'shape'], ['null', null, 'shape'],
    ['bad cert', (() => { const b = base(); b.cert.v = 2; return b; })(), 'cert'], ['bad manifest', (() => { const b = base(); b.manifest.v = 2; return b; })(), 'manifest'],
    ['bad creation', (() => { const b = base(); b.creation.sig = 'k'; return b; })(), 'creation'],
    ['bad orgSig shape', body({ orgSig: 'k' }), 'shape'], ['bad ownerSig shape', body({ ownerSig: 'k' }), 'shape'], ['bad agentSig shape', body({ agentSig: 'k' }), 'shape'],
    ['manifest not the one named', body({}, { manifest: 'cd'.repeat(32) }), 'manifest'],
    ['untrusted org', body({}, { org: 'rogue' }), 'org'],
    ['creation for another agent', body({ creation: creation({ ...cert(), agent: OTHER.pub }) }), 'creation'],
    ['creation for another build', body({ creation: creation({ ...cert(), build: 'cd'.repeat(32) }) }), 'creation'],
    ['creation by another creator', body({ creation: creation({ ...cert(), creator: party('x', OTHER) }, OTHER) }), 'creation'],
    ['creator did not sign', body({ creation: creation(cert(), OTHER) }), 'creator-signature'],
    ['org did not sign', body({ orgSig: OTHER.sign(certMaterial(cert())) }), 'org-signature'],
    ['owner did not sign', body({ ownerSig: OTHER.sign(ownMaterial(cert())) }), 'owner-signature'],
    ['agent did not accept', body({ agentSig: OTHER.sign(acceptMaterial(cert())) }), 'agent-signature'],
    ['org signed another cert', body({ orgSig: ORG.sign(certMaterial(cert({ serial: 9 }))) }), 'org-signature'],
    ['first cert not serial 1', (() => { const c = { serial: 2 }; return { ...body({}, c), orgSig: ORG.sign(certMaterial(cert(c))), ownerSig: OWNER.sign(ownMaterial(cert(c))), agentSig: AGENT.sign(acceptMaterial(cert(c))) }; })(), 'serial'],
  ];
  for (const [label, b, stage] of cases) expectNo(ev([], 'issue', b, T0), stage, label);
  const m = manifest(); m.roles[0].keys.push(AGENT.pub);
  expectNo(ev([], 'issue', issueBody({}, {}, m), T0), 'manifest', 'agent as its own approver');
  assert.equal(ev([], 'issue', issueBody(), T0).ok, true);
});

test('a cert that has already expired is not issued; the last second before expiry is', () => {
  const exp = T0 + 30 * 86400;
  expectNo(ev([], 'issue', issueBody(), exp), 'expiry', 'at expiry'); expectNo(ev([], 'issue', issueBody(), exp + 5), 'expiry', 'after');
  assert.equal(ev([], 'issue', issueBody(), exp - 1).ok, true);
});

function withSecondOrg(certOver) {
  const c = cert(certOver), b = issueBody({}, certOver);
  return { ...b, cert: c, orgSig: ORG.sign(certMaterial(c)), ownerSig: OWNER.sign(ownMaterial(c)), agentSig: AGENT.sign(acceptMaterial(c)), creation: creation(c) };
}
function reissue(certOver, m = manifest(), signers = {}) {
  const c = cert({ serial: 2, ...certOver }, m), cr = creation(c, signers.creator || CREATOR);
  return { cert: c, manifest: m, creation: cr, orgSig: (signers.org || ORG).sign(certMaterial(c)), ownerSig: (signers.owner || OWNER).sign(ownMaterial(c)), agentSig: AGENT.sign(acceptMaterial(c)) };
}

test('re-issue: serial n+1, same org, same creator, the CURRENT owner, same predecessor — and it keeps the counter and spend', () => {
  let e = act(issued(), request({ amount: GBP(100), counter: 1 }), [], T0 + 5).entries;
  const tight = manifest(); tight.limits.lifetime.max = GBP(150);
  const r = record(e, 'issue', reissue({}, tight), T0 + 10); assert.equal(r.ok, true, r.stage);
  const st = foldState(r.entries), rec = st.agents[AGENT.pub];
  assert.equal(rec.serial, 2); assert.equal(rec.counter, 1); assert.deepEqual(rec.spend, [[T0 + 5, GBP(100), 1]]); assert.equal(rec.manifest.limits.lifetime.max, GBP(150)); assert.equal(rec.chain.length, 2); assert.equal(rec.chain[1].serial, 2);
  assert.equal(rec.revocations.length, 0);
  const cases = [['serial skipped', reissue({ serial: 3 }), 'serial'], ['serial repeated', reissue({ serial: 1 }), 'serial'],
    ['creator changed', reissue({ creator: party('someone-else', OTHER) }, manifest(), { creator: OTHER }), 'creator'],
    ['owner changed', reissue({ owner: party('x', OWNER2) }, manifest(), { owner: OWNER }), 'owner-signature'],
    ['predecessor changed', reissue({ predecessor: 'cd'.repeat(32) }), 'predecessor']];
  for (const [label, b, stage] of cases) expectNo(ev(issued(), 'issue', b, T0 + 10), stage, label);
  const c = cert({ serial: 2, owner: party('x', OWNER2) }); const b = { ...reissue({}), cert: c, creation: creation(c), orgSig: ORG.sign(certMaterial(c)), ownerSig: OWNER2.sign(ownMaterial(c)), agentSig: AGENT.sign(acceptMaterial(c)) };
  expectNo(ev(issued(), 'issue', b, T0 + 10), 'owner', 'a different owner who signs it themselves');
  const other = { ...reissue({ org: 'other' }), }; const co = cert({ serial: 2, org: 'other' });
  expectNo(evaluate(foldState(issued()), 'issue', { ...other, cert: co, creation: creation(co), orgSig: OTHER.sign(certMaterial(co)), ownerSig: OWNER.sign(ownMaterial(co)), agentSig: AGENT.sign(acceptMaterial(co)) }, T0 + 10, ctx2), 'org', 'the authorising org cannot change');
});

test('a revoked agent cannot be re-issued', () => {
  const e = record(issued(), 'revoke', revokeBody({ effective: T0 + 5 }), T0 + 5).entries;
  expectNo(ev(e, 'issue', reissue({}), T0 + 10), 'revoked', 'revoked');
});

test('predecessor: a successor names the agent it replaces, which must already be on the ledger', () => {
  const c = cert({ agent: AGENT2.pub, predecessor: AGENT.pub, name: 'procurement-agent-2' });
  const succ = (pred) => { const cc = cert({ agent: AGENT2.pub, predecessor: pred, name: 'procurement-agent-2' }); return { cert: cc, manifest: manifest(), creation: creation(cc), orgSig: ORG.sign(certMaterial(cc)), ownerSig: OWNER.sign(ownMaterial(cc)), agentSig: AGENT2.sign(acceptMaterial(cc)) }; };
  assert.ok(c);
  expectNo(ev([], 'issue', succ(AGENT.pub), T0), 'predecessor', 'not on the ledger');
  expectNo(ev(issued(), 'issue', succ(AGENT2.pub), T0), 'predecessor', 'itself');
  const r = record(issued(), 'issue', succ(AGENT.pub), T0 + 1); assert.equal(r.ok, true);
  assert.equal(foldState(r.entries).agents[AGENT2.pub].predecessor, AGENT.pub);
});

test('transfer: old owner, new owner and org all sign; the sequence number stops a replay', () => {
  const r = record(issued(), 'transfer', transferBody(), T0 + 10); assert.equal(r.ok, true);
  const rec = foldState(r.entries).agents[AGENT.pub];
  assert.deepEqual(rec.owner, party('northgate-finance', OWNER2)); assert.equal(rec.transfers, 1);
  assert.deepEqual(rec.chain[1], { seq: 1, ts: T0 + 10, event: 'transfer', from: party('northgate-procurement', OWNER), to: party('northgate-finance', OWNER2) });
  expectNo(ev(r.entries, 'transfer', transferBody(), T0 + 20), 'sequence', 'the same transfer replayed');
  expectNo(ev(r.entries, 'transfer', transferBody({ n: 1 }), T0 + 20), 'owner', 'from is no longer the owner');
  const back = transferBody({ n: 1, from: party('northgate-finance', OWNER2), to: party('northgate-procurement', OWNER) });
  const b = { ...back, sigFrom: OWNER2.sign(transferMaterial(back, 'from')), sigTo: OWNER.sign(transferMaterial(back, 'to')), sigOrg: ORG.sign(transferMaterial(back, 'org')) };
  assert.equal(ev(r.entries, 'transfer', b, T0 + 20).ok, true, 'and it can go back');
});

test('every way a transfer can be wrong', () => {
  const e = issued(), t0 = () => transferBody();
  expectNo(ev(e, 'transfer', { ...t0(), extra: 1 }, T0 + 1), 'shape', 'shape');
  expectNo(ev(e, 'transfer', transferBody({ agent: AGENT2.pub }), T0 + 1), 'unknown', 'unknown agent');
  expectNo(ev(e, 'transfer', transferBody({ n: 1 }), T0 + 1), 'sequence', 'wrong n');
  expectNo(ev(e, 'transfer', transferBody({ from: party('x', OWNER2) }), T0 + 1), 'owner', 'not from the owner');
  expectNo(ev(e, 'transfer', transferBody({ to: party('y', OWNER) }), T0 + 1), 'owner', 'to the same key');
  const sigs = (k, signer, role) => ({ ...t0(), [k]: signer.sign(transferMaterial(t0(), role)) });
  expectNo(ev(e, 'transfer', sigs('sigFrom', OTHER, 'from'), T0 + 1), 'from-signature', 'from');
  expectNo(ev(e, 'transfer', sigs('sigTo', OTHER, 'to'), T0 + 1), 'to-signature', 'to');
  expectNo(ev(e, 'transfer', sigs('sigOrg', OTHER, 'org'), T0 + 1), 'org-signature', 'org');
  expectNo(ev(e, 'transfer', { ...t0(), sigFrom: OWNER.sign(transferMaterial(t0(), 'to')) }, T0 + 1), 'from-signature', 'a signature for another role');
  expectNo(evaluate(foldState(e), 'transfer', t0(), T0 + 1, { trust: { orgs: {}, recorder: REC.pub }, verify }), 'org', 'the org is no longer trusted');
  const rv = record(e, 'revoke', revokeBody({ effective: T0 + 1 }), T0 + 1).entries;
  expectNo(ev(rv, 'transfer', t0(), T0 + 2), 'revoked', 'revoked');
  assert.equal(ev(e, 'transfer', t0(), T0 + 1).ok, true);
});

test('after a transfer a re-issue must name the new owner', () => {
  const e = record(issued(), 'transfer', transferBody(), T0 + 10).entries;
  expectNo(ev(e, 'issue', reissue({}), T0 + 20), 'owner', 'the old owner');
  const c = cert({ serial: 2, owner: party('northgate-finance', OWNER2) }), b = { cert: c, manifest: manifest(), creation: creation(c), orgSig: ORG.sign(certMaterial(c)), ownerSig: OWNER2.sign(ownMaterial(c)), agentSig: AGENT.sign(acceptMaterial(c)) };
  assert.equal(ev(e, 'issue', b, T0 + 20).ok, true);
});

test('revoke: the org, the owner and the agent itself may withdraw an agent; nobody else', () => {
  for (const [who, signer] of [['org', ORG], ['owner', OWNER], ['agent', AGENT]]) assert.equal(ev(issued(), 'revoke', revokeBody({ effective: T0 + 5, by: signer.pub }, signer), T0 + 5).ok, true, who);
  expectNo(ev(issued(), 'revoke', revokeBody({ effective: T0 + 5, by: OTHER.pub }, OTHER), T0 + 5), 'standing', 'a stranger');
  expectNo(ev(issued(), 'revoke', revokeBody({ effective: T0 + 5, by: CREATOR.pub }, CREATOR), T0 + 5), 'standing', 'the creator has no standing once it is out of their hands');
  expectNo(ev(issued(), 'revoke', revokeBody({ effective: T0 + 5, by: OWNER2.pub }, OWNER2), T0 + 5), 'standing', 'not the current owner');
  expectNo(ev(issued(), 'revoke', { ...revokeBody({ effective: T0 + 5 }), sig: OTHER.sign('x') }, T0 + 5), 'signature', 'the author did not sign');
  expectNo(ev(issued(), 'revoke', revokeBody({ effective: T0 + 5, target: AGENT2.pub }), T0 + 5), 'unknown', 'no such agent');
  expectNo(ev(issued(), 'revoke', { ...revokeBody({ effective: T0 + 5 }), extra: 1 }, T0 + 5), 'shape', 'shape');
  const e = record(issued(), 'transfer', transferBody(), T0 + 3).entries;
  assert.equal(ev(e, 'revoke', revokeBody({ effective: T0 + 5, by: OWNER2.pub }, OWNER2), T0 + 5).ok, true, 'the NEW owner can');
  expectNo(ev(e, 'revoke', revokeBody({ effective: T0 + 5, by: OWNER.pub }, OWNER), T0 + 5), 'standing', 'the old owner cannot');
});

test('revoke: authority ends when recorded; a compromise may be dated back, never forward', () => {
  expectNo(ev(issued(), 'revoke', revokeBody({ mode: 'authority', effective: T0 + 4 }), T0 + 5), 'effective', 'authority backdated');
  expectNo(ev(issued(), 'revoke', revokeBody({ mode: 'authority', effective: T0 + 6 }), T0 + 5), 'effective', 'authority forward');
  assert.equal(ev(issued(), 'revoke', revokeBody({ mode: 'authority', effective: T0 + 5 }), T0 + 5).ok, true);
  assert.equal(ev(issued(), 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 1 }), T0 + 5).ok, true);
  assert.equal(ev(issued(), 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 5 }), T0 + 5).ok, true);
  expectNo(ev(issued(), 'revoke', revokeBody({ mode: 'compromise', effective: T0 + 6 }), T0 + 5), 'effective', 'compromise forward');
});

test('revoke a key: the key itself or an org may withdraw an approver key; the owner may not', () => {
  const k = (by, signer) => revokeBody({ scope: 'key', target: MGR1.pub, effective: T0 + 5, by }, signer);
  assert.equal(ev(issued(), 'revoke', k(MGR1.pub, MGR1), T0 + 5).ok, true, 'the key itself');
  assert.equal(ev(issued(), 'revoke', k(ORG.pub, ORG), T0 + 5).ok, true, 'an org');
  expectNo(ev(issued(), 'revoke', k(OWNER.pub, OWNER), T0 + 5), 'standing', 'the owner');
  expectNo(ev(issued(), 'revoke', k(OTHER.pub, OTHER), T0 + 5), 'standing', 'a stranger');
  expectNo(evaluate(foldState(issued()), 'revoke', k(ORG.pub, ORG), T0 + 5, { trust: { orgs: {}, recorder: REC.pub }, verify }), 'standing', 'no trusted org');
  expectNo(evaluate(foldState(issued()), 'revoke', k(ORG.pub, ORG), T0 + 5, { trust: null, verify }), 'standing', 'no trust at all');
  let e = record(issued(), 'revoke', k(MGR1.pub, MGR1), T0 + 5).entries; e = record(e, 'revoke', { ...revokeBody({ scope: 'key', target: MGR1.pub, effective: T0 + 6, by: ORG.pub }, ORG) }, T0 + 6).entries;
  assert.equal(foldState(e).keys[MGR1.pub].length, 2); assert.equal(foldState(e).keys[MGR1.pub][0].by, MGR1.pub);
  assert.equal(foldState(e).agents[AGENT.pub].revocations.length, 0, 'the agent itself is not revoked');
});

test('action: recorded with its decision; a request nobody can show the agent made is not recorded', () => {
  const r = act(issued(), request({ amount: GBP(50) }), [], T0 + 5); assert.equal(r.ok, true);
  const last = r.entries[1]; assert.equal(last.kind, 'action'); assert.equal(last.body.decision.verdict, 'approve'); assert.deepEqual(last.body.approvals, []);
  const st = foldState(r.entries).agents[AGENT.pub]; assert.equal(st.counter, 1); assert.deepEqual(st.spend, [[T0 + 5, GBP(50), 1]]);
  expectNo(ev(issued(), 'action', { request: request({}, OTHER), approvals: [] }, T0 + 5), 'signature', 'forged');
  expectNo(ev(issued(), 'action', { request: request({ agent: OTHER.pub }, OTHER), approvals: [] }, T0 + 5), 'unknown', 'stranger');
  expectNo(ev(issued(), 'action', { request: { agent: 1 }, approvals: [] }, T0 + 5), 'shape', 'malformed');
  expectNo(ev(issued(), 'action', null, T0 + 5), 'shape', 'null body');
  expectNo(ev(issued(), 'action', 'x', T0 + 5), 'shape', 'string body');
  for (const [req, verdict, stage] of [[request({ action: 'zz' }), 'deny', 'scope'], [request({ amount: GBP(99999) }), 'deny', 'ceiling'], [request({ amount: GBP(1000) }), 'escalate', 'tier']]) {
    const d = ev(issued(), 'action', { request: req, approvals: [] }, T0 + 5); assert.equal(d.ok, true); assert.equal(d.decision.verdict, verdict); assert.equal(d.decision.stage, stage);
  }
});

test('a human-approved spend is recorded as attended, an own-tier one as unattended', () => {
  const big = request({ amount: GBP(2000), counter: 1 });
  let e = act(issued(), big, [approval(big, MGR1)], T0 + 5).entries; e = act(e, request({ amount: GBP(10), counter: 2 }), [], T0 + 6).entries;
  assert.deepEqual(foldState(e).agents[AGENT.pub].spend, [[T0 + 5, GBP(2000), 0], [T0 + 6, GBP(10), 1]]);
});

test('only an approve moves the counter and the spend', () => {
  let e = act(issued(), request({ amount: GBP(1000), counter: 1 }), [], T0 + 5).entries;       // escalate
  e = act(e, request({ amount: GBP(99999), counter: 1 }), [], T0 + 6).entries;                 // deny
  const rec = foldState(e).agents[AGENT.pub]; assert.equal(rec.counter, 0); assert.deepEqual(rec.spend, []);
  assert.equal(e.length, 3);
});

test('clock: time never runs backwards, and is an integer', () => {
  const e = issued();
  expectNo(ev(e, 'revoke', revokeBody({ effective: T0 - 1 }), T0 - 1), 'clock', 'before the last entry');
  expectNo(ev(e, 'action', { request: request(), approvals: [] }, T0 - 1), 'clock', 'action before the last entry');
  assert.equal(act(e, request(), [], T0).ok, true, 'the same second is fine');
  expectNo(ev(e, 'action', { request: request(), approvals: [] }, 1.5), 'clock', 'not an integer');
  expectNo(ev(e, 'action', { request: request(), approvals: [] }, '5'), 'clock', 'a string');
  expectNo(ev(e, 'banana', {}, T0 + 1), 'kind', 'unknown kind');
  assert.deepEqual([...KINDS], ['issue', 'transfer', 'revoke', 'action']);
  expectNo(ev(e, 'action', { request: request(), approvals: [] }, T0 + 1, { trust, verify: null }), 'shape', 'a broken verifier fails closed');
});

test('prepare builds an unsigned entry that chains to the head and does not touch its input', () => {
  const e = issued(), before = JSON.stringify(e);
  const p = prepare(e, 'action', { request: request({ amount: GBP(50) }), approvals: [] }, T0 + 5, ctx);
  assert.equal(p.ok, true); assert.equal(p.entry.seq, 1); assert.equal(p.entry.prev, e[0].hash); assert.equal(p.entry.hash, entryHash(p.entry)); assert.equal(p.decision.verdict, 'approve');
  assert.deepEqual(Object.keys(p.entry).sort(), ['body', 'hash', 'kind', 'prev', 'seq', 'ts']);
  assert.equal(JSON.stringify(e), before);
  assert.equal(prepare([], 'issue', issueBody(), T0, ctx).entry.prev, GENESIS);
  assert.equal(prepare(e, 'issue', null, T0 + 5, ctx).ok, false);
  assert.equal(prepare(e, 'revoke', revokeBody({ effective: T0 + 5 }), T0 + 5, ctx).decision, null);
  assert.equal(prepare(null, 'issue', issueBody(), T0, ctx).ok, false);
});

test('commit appends only a correctly signed, correctly chained, correctly hashed next entry', () => {
  const e = issued(), p = prepare(e, 'action', { request: request({ amount: GBP(50) }), approvals: [] }, T0 + 5, ctx).entry, good = REC.sign(ledgerMaterial(p.hash));
  const ok = commit(e, p, good, ctx); assert.equal(ok.ok, true); assert.equal(ok.entries.length, 2); assert.equal(ok.entries[1].sig, good); assert.equal(e.length, 1);
  const bad = (entry, sig, reason) => { const r = commit(e, entry, sig, ctx); assert.equal(r.ok, false, reason); assert.ok(r.reason.length > 0); };
  bad(p, OTHER.sign(ledgerMaterial(p.hash)), 'signed by someone else'); bad(p, 'k', 'malformed signature'); bad(p, REC.sign('x'), 'signed something else');
  bad({ ...p, extra: 1 }, good, 'extra field'); bad({ ...p, seq: 5 }, good, 'seq'); bad({ ...p, prev: 'cd'.repeat(32) }, good, 'prev'); bad({ ...p, hash: 'cd'.repeat(32) }, REC.sign(ledgerMaterial('cd'.repeat(32))), 'hash');
  bad({ ...p, ts: p.ts + 1 }, good, 'a field changed after hashing');
  assert.equal(commit(e, p, good, { trust, verify: () => { throw new Error('x'); } }).ok, false);
  assert.equal(commit([], null, good, ctx).ok, false);
  assert.equal(commit([], prepare([], 'issue', issueBody(), T0, ctx).entry, REC.sign(ledgerMaterial(prepare([], 'issue', issueBody(), T0, ctx).entry.hash)), ctx).ok, true, 'a first entry chains to genesis');
});

test('validEntry and entryHash', () => {
  const e = issued()[0];
  assert.equal(validEntry(e), true);
  for (const [k, v] of [['seq', -1], ['ts', 1.5], ['prev', 'k'], ['kind', 'banana'], ['hash', 'k'], ['sig', 'k'], ['body', null], ['body', 'x']]) assert.equal(validEntry({ ...e, [k]: v }), false, k);
  assert.equal(validEntry({ ...e, extra: 1 }), false); assert.equal(validEntry(null), false); assert.equal(validEntry({ get seq() { throw new Error('x'); } }), false);
  for (const [k, v] of [['seq', 9], ['ts', 9], ['prev', 'cd'.repeat(32)], ['kind', 'revoke'], ['body', {}]]) assert.notEqual(entryHash({ ...e, [k]: v }), e.hash, k);
  assert.equal(entryHash({ ...e, hash: 'x', sig: 'y' }), e.hash, 'the hash does not cover itself or the signature');
});

test('applyEntry is total and changes nothing for what it does not know', () => {
  const st = emptyState();
  applyEntry(st, { seq: 0, ts: 5, hash: 'ab'.repeat(32), kind: 'revoke', body: { scope: 'agent', target: AGENT.pub, mode: 'authority', effective: 5, by: ORG.pub, reason: 'x' } });
  applyEntry(st, { seq: 1, ts: 6, hash: 'cd'.repeat(32), kind: 'transfer', body: { agent: AGENT.pub, from: {}, to: {} } });
  applyEntry(st, { seq: 2, ts: 7, hash: 'ef'.repeat(32), kind: 'action', body: { request: { agent: AGENT.pub, counter: 1, amount: 1 }, decision: { verdict: 'approve' } } });
  assert.deepEqual(st.agents, {}); assert.deepEqual(st.head, { seq: 2, hash: 'ef'.repeat(32) }); assert.equal(st.lastTs, 7);
});

test('an org that is not pinned is no org, however the trust is broken', () => {
  for (const t of [null, undefined, {}, { orgs: null }, { orgs: {} }, { orgs: { northgate: 'k' } }, { orgs: { other: ORG.pub } }, 'x']) expectNo(evaluate(foldState([]), 'issue', issueBody(), T0, { trust: t, verify }), 'org', JSON.stringify(t));
  assert.equal(evaluate(foldState([]), 'issue', issueBody(), T0, { trust: { orgs: { northgate: ORG.pub } }, verify }).ok, true);
});
test('each refusal gives its own reason', () => {
  const r = (kind, body) => evaluate(foldState(issued()), kind, body, T0 + 5, ctx);
  assert.equal(r('action', null).reason, 'the action is malformed'); assert.equal(r('action', 'x').reason, 'the action is malformed'); assert.equal(r('action', 5).reason, 'the action is malformed');
  const c3 = cert({ serial: 3 }), b3 = { cert: c3, manifest: manifest(), creation: creation(c3), orgSig: ORG.sign(certMaterial(c3)), ownerSig: OWNER.sign(ownMaterial(c3)), agentSig: AGENT.sign(acceptMaterial(c3)) };
  assert.equal(r('issue', b3).reason, 'the next cert is serial 2');
});
test('validEntry is total even when a field throws after the shape passes', () => {
  const e = issued()[0], t = { ...e }; Object.defineProperty(t, 'ts', { get() { throw new Error('x'); }, enumerable: true });
  assert.equal(validEntry(t), false);
});
