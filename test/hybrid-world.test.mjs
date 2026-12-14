// hybrid-world.test.mjs — the whole system with every party holding a hybrid key (Ed25519 + ML-DSA-44), and the attack the
// hybrid exists for: a machine that has broken Ed25519 and holds every Ed25519 secret, but not one ML-DSA secret.
import test from 'node:test';
import assert from 'node:assert/strict';
import { hkp, kp, hybridVerify, manifest, party, T0, GBP } from './helpers.mjs';
import { certMaterial, ownMaterial, acceptMaterial, createMaterial, reqMaterial, reqDigest, approvalMaterial } from '../src/wire.mjs';
import { manifestHash } from '../src/manifest.mjs';
import { prepare, commit, ledgerMaterial, foldState } from '../src/ledger.mjs';
import { audit, whois } from '../src/audit.mjs';
import { decideAction } from '../src/authority.mjs';
import { didKey, parseDidKey } from '../src/did.mjs';
import { hybridSig, edPart } from '../src/hybrid.mjs';

const H = { org: hkp(31), creator: hkp(32), owner: hkp(33), agent: hkp(34), mgr1: hkp(35), mgr2: hkp(36), rec: hkp(37), thief: hkp(38) };
const m = () => { const x = manifest(); x.roles = [{ name: 'manager', keys: [H.mgr1.pub, H.mgr2.pub] }, { name: 'director', keys: [H.mgr2.pub, H.owner.pub] }]; return x; };
const trust = { orgs: { northgate: H.org.pub }, recorder: H.rec.pub };
const ctx = { trust, verify: hybridVerify(true) };
const cert = () => ({ v: 1, serial: 1, agent: H.agent.pub, name: 'hybrid-agent', creator: party('acme', H.creator), owner: party('northgate', H.owner), org: 'northgate', build: 'ab'.repeat(32), manifest: manifestHash(m()), notBefore: T0, expiry: T0 + 86400 * 30, predecessor: null });
const issueBody = () => {
  const c = cert(), cr = { agent: c.agent, build: c.build, creator: c.creator.key, createdAt: T0 - 100 };
  return { cert: c, manifest: m(), creation: { ...cr, sig: H.creator.sign(createMaterial(cr)) }, orgSig: H.org.sign(certMaterial(c)), ownerSig: H.owner.sign(ownMaterial(c)), agentSig: H.agent.sign(acceptMaterial(c)) };
};
const rec = (entries, kind, body, ts, c = ctx) => {
  const p = prepare(entries, kind, body, ts, c);
  if (!p.ok) return { ...p, entries };
  const d = commit(entries, p.entry, H.rec.sign(ledgerMaterial(p.entry.hash)), c);
  return { ok: d.ok, entries: d.ok ? d.entries : entries, decision: p.decision, reason: d.reason };
};
const req = (over = {}, signer = H.agent) => { const r = { agent: H.agent.pub, serial: 1, action: 'procure.spend', amount: GBP(100), counter: 1, memo: 'chairs', ...over }; return { ...r, sig: signer.sign(reqMaterial(r)) }; };
const appr = (r, signer) => { const a = { request: reqDigest(r), approver: signer.pub, role: 'manager', expiry: T0 + 5000 }; return { ...a, sig: signer.sign(approvalMaterial(a)) }; };

const build = () => {
  let e = rec([], 'issue', issueBody(), T0).entries;
  e = rec(e, 'action', { request: req({ counter: 1, amount: GBP(100) }), approvals: [] }, T0 + 10).entries;
  const big = req({ counter: 2, amount: GBP(900) });
  e = rec(e, 'action', { request: big, approvals: [appr(big, H.mgr1)] }, T0 + 20).entries;
  return e;
};

test('a ledger of hybrid keys works end to end: issue, an own-tier spend, an approved spend, and a clean audit', () => {
  const e = build();
  assert.equal(e.length, 3);
  assert.deepEqual(e.slice(1).map((x) => x.body.decision.verdict), ['approve', 'approve']);
  assert.equal(e[1].body.decision.need, 0);
  assert.deepEqual(e[2].body.decision.approvedBy, [H.mgr1.pub]);
  const a = audit(e, ctx);
  assert.equal(a.ok, true, JSON.stringify(a.findings));
  assert.equal(a.entries, 3);
  assert.equal(e[0].sig.split('+').length, 3, 'the recorder\'s signature is hybrid too');
});

test('the name is the Ed25519 half: a did:key a standard resolver reads, with the post-quantum half bound by the cert', () => {
  const w = whois(build(), H.agent.pub, T0 + 30);
  assert.equal(w.known, true);
  assert.equal(w.did, didKey(H.agent.ed.pub));
  assert.equal(parseDidKey(w.did), H.agent.ed.pub);
  assert.equal(edPart(H.agent.pub), H.agent.ed.pub);
  assert.equal(w.agent, H.agent.pub, 'the ledger names the agent by its whole hybrid key');
  assert.equal(w.hybrid, true);
  assert.equal(w.status, 'active');
});

test('BREAK Ed25519: a thief holding the agent\'s Ed25519 secret, and every other Ed25519 secret, still cannot act', () => {
  const e = build(), state = foldState(e), at = T0 + 40;
  const r = { agent: H.agent.pub, serial: 1, action: 'procure.spend', amount: GBP(400), counter: 3, memo: 'thief' };
  // 1. the Ed25519 half alone, as a classic signature
  const edOnly = H.agent.ed.sign(reqMaterial(r));
  assert.equal(decideAction(state, { ...r, sig: edOnly }, [], at, ctx).stage, 'signature');
  // 2. a hybrid signature with a made-up ML-DSA half (the thief's own post-quantum key)
  const own = H.thief.sign(reqMaterial(r)).split('+');
  const forged = hybridSig(H.agent.ed.sign(reqMaterial(r)), own[1], own[2]);
  assert.equal(decideAction(state, { ...r, sig: forged }, [], at, ctx).stage, 'signature');
  // 3. the agent's real ML-DSA key (public, it rides on every signature it has made) with the thief's signature
  const realPk = H.agent.sign('anything').split('+')[1];
  const mixed = hybridSig(H.agent.ed.sign(reqMaterial(r)), realPk, own[2]);
  assert.equal(decideAction(state, { ...r, sig: mixed }, [], at, ctx).stage, 'signature');
  // and the honest agent, with both halves, is approved
  assert.equal(decideAction(state, req({ counter: 3, amount: GBP(400) }), [], at, ctx).verdict, 'approve');
});

test('BREAK Ed25519 against an approver: a forged manager approval does not count', () => {
  const state = foldState(build()), r = req({ counter: 3, amount: GBP(2000) });
  const a = { request: reqDigest(r), approver: H.mgr1.pub, role: 'manager', expiry: T0 + 5000 };
  const forged = { ...a, sig: H.mgr1.ed.sign(approvalMaterial(a)) };
  const d = decideAction(state, r, [forged], T0 + 40, ctx);
  assert.equal(d.verdict, 'escalate');
  assert.deepEqual(d.invalid, [{ approver: H.mgr1.pub, why: 'bad-signature' }]);
  assert.equal(decideAction(state, r, [appr(r, H.mgr1)], T0 + 40, ctx).verdict, 'approve');
});

test('BREAK Ed25519 against the record: a ledger entry re-signed with only the Ed25519 half is found by the audit', () => {
  const e = build();
  const forged = e.map((x, i) => (i === 1 ? { ...x, sig: H.rec.ed.sign(ledgerMaterial(x.hash)) } : x));
  const a = audit(forged, ctx);
  assert.equal(a.ok, false);
  assert.deepEqual(a.findings.map((f) => [f.seq, f.check]), [[1, 'recorder-signature']]);
  const down = rec([], 'issue', { ...issueBody(), orgSig: H.org.ed.sign(certMaterial(cert())) }, T0);
  assert.equal(down.ok, false);
  assert.equal(down.stage, 'org-signature');
});

test('the deployment can refuse classic keys: with requirePq a plain Ed25519 party is rejected, and without it they still work', () => {
  const classic = kp(50), strict = { trust: { orgs: { northgate: classic.pub }, recorder: H.rec.pub }, verify: hybridVerify(true) };
  const body = { ...issueBody(), orgSig: classic.sign(certMaterial(cert())) };
  assert.equal(prepare([], 'issue', body, T0, strict).stage, 'org-signature', 'requirePq: the classic org is refused');
  const lax = { trust: strict.trust, verify: hybridVerify(false) };
  assert.equal(prepare([], 'issue', body, T0, lax).ok, true, 'without requirePq the same issue is accepted');
});

test('a hybrid key is not a digest: every digest field refuses it', () => {
  const body = issueBody();
  assert.equal(prepare([], 'issue', { ...body, cert: { ...body.cert, build: H.agent.pub } }, T0, ctx).stage, 'cert');
  assert.equal(prepare([], 'issue', { ...body, cert: { ...body.cert, manifest: H.agent.pub } }, T0, ctx).stage, 'cert');
  assert.equal(prepare([], 'issue', { ...body, creation: { ...body.creation, build: H.agent.pub } }, T0, ctx).stage, 'creation');
  assert.equal(prepare([], 'issue', body, T0, ctx).ok, true);
});

test('a hybrid signature is accepted wherever a signature is: a malformed one is refused at the shape stage', () => {
  const body = issueBody();
  assert.equal(prepare([], 'issue', { ...body, orgSig: body.orgSig.slice(1) }, T0, ctx).stage, 'shape');
  assert.equal(prepare([], 'issue', { ...body, ownerSig: body.ownerSig + '0' }, T0, ctx).stage, 'shape');
  assert.equal(prepare([], 'issue', { ...body, agentSig: 'zz' }, T0, ctx).stage, 'shape');
});
