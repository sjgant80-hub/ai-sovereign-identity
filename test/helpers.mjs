// helpers.mjs — one deterministic world for every test: fixed keys, a standard manifest, builders for every signed
// message, and a recorder that prepares → signs → commits. Keys are derived from public seed bytes: demo keys only.
import { verify as edVerify } from 'node:crypto';
import { keyFromSeed, rawPublic, signWith, publicFromRaw } from '../src/keys.mjs';
import { certMaterial, ownMaterial, acceptMaterial, createMaterial, transferMaterial, revokeMaterial, approvalMaterial, reqMaterial, reqDigest, certHash } from '../src/wire.mjs';
import { manifestHash } from '../src/manifest.mjs';
import { prepare, commit, ledgerMaterial } from '../src/ledger.mjs';
import { makeVerify, hybridKey, hybridSig } from '../src/hybrid.mjs';
import { pqKeypair, pqSign, pqVerify, pqCommit } from '../src/pq.mjs';
import { sha } from '../src/hash.mjs';

export const hex = (u8) => Buffer.from(u8).toString('hex');
export const verify = (m, s, p) => { try { return edVerify(null, Buffer.from(m), publicFromRaw(Buffer.from(p, 'hex')), Buffer.from(s, 'hex')) === true; } catch { return false; } };
export const kp = (n) => { const priv = keyFromSeed(new Uint8Array(32).fill(n)); const sign = signWith(priv); return { pub: hex(rawPublic(priv)), sign: (m) => hex(sign(m)) }; };

/** a hybrid key pair (Ed25519 + ML-DSA-44) from public demo seeds: its pub is the hybrid key, its sign makes a hybrid signature */
export const hkp = (n) => {
  const ed = kp(n), pq = pqKeypair(sha('ASI test pq seed ' + n));
  return { pub: hybridKey(ed.pub, pqCommit(pq.pk)), sign: (m) => hybridSig(ed.sign(m), pq.pk, pqSign(m, pq.sk)), ed, pq };
};
export const hybridVerify = (requirePq = true) => makeVerify({ ed: verify, pq: pqVerify, commit: pqCommit, requirePq });

export const ORG = kp(1), CREATOR = kp(2), OWNER = kp(3), OWNER2 = kp(4), AGENT = kp(5), MGR1 = kp(6), MGR2 = kp(7), DIR1 = kp(8), DIR2 = kp(9), REC = kp(10), OTHER = kp(11), AGENT2 = kp(12);
export const trust = { orgs: { northgate: ORG.pub }, recorder: REC.pub };
export const ctx = { trust, verify };
export const T0 = 1000000;
export const GBP = (pounds) => pounds * 100;

export const manifest = () => ({
  v: 1, id: 'procure-v1', currency: 'GBP',
  actions: [
    { name: 'procure.quote', tiers: [{ upTo: 0, mode: 'auto' }] },
    { name: 'procure.spend', tiers: [{ upTo: GBP(500), mode: 'auto' }, { upTo: GBP(5000), mode: 'approve', role: 'manager', need: 1 }] },
    { name: 'procure.large', tiers: [{ upTo: GBP(10000), mode: 'approve', role: 'director', need: 2 }] },
  ],
  roles: [{ name: 'manager', keys: [MGR1.pub, MGR2.pub] }, { name: 'director', keys: [DIR1.pub, DIR2.pub] }],
  limits: { period: { seconds: 86400, max: GBP(6000), solo: GBP(1500) }, lifetime: { max: GBP(20000) } },
});
export const party = (id, k) => ({ id, key: k.pub });
export const cert = (over = {}, m = manifest()) => ({
  v: 1, serial: 1, agent: AGENT.pub, name: 'procurement-agent-1', creator: party('acme-agentworks', CREATOR), owner: party('northgate-procurement', OWNER),
  org: 'northgate', build: 'ab'.repeat(32), manifest: manifestHash(m), notBefore: T0, expiry: T0 + 30 * 86400, predecessor: null, ...over,
});
export const creation = (c, signer = CREATOR) => { const x = { agent: c.agent, build: c.build, creator: c.creator.key, createdAt: T0 - 100 }; return { ...x, sig: signer.sign(createMaterial(x)) }; };
/** a complete issue body, every signature made by its proper key unless overridden */
export const issueBody = (over = {}, certOver = {}, m = manifest()) => {
  const c = cert(certOver, m);
  return { cert: c, manifest: m, creation: creation(c), orgSig: ORG.sign(certMaterial(c)), ownerSig: OWNER.sign(ownMaterial(c)), agentSig: AGENT.sign(acceptMaterial(c)), ...over };
};
export const request = (over = {}, signer = AGENT) => { const r = { agent: AGENT.pub, serial: 1, action: 'procure.spend', amount: GBP(100), counter: 1, memo: 'office chairs', ...over }; return { ...r, sig: over.sig ?? signer.sign(reqMaterial(r)) }; };
export const approval = (req, signer = MGR1, over = {}) => { const a = { request: reqDigest(req), approver: signer.pub, role: 'manager', expiry: T0 + 5000, ...over }; return { ...a, sig: over.sig ?? signer.sign(approvalMaterial(a)) }; };
export const revokeBody = (over = {}, signer = ORG) => { const r = { target: AGENT.pub, scope: 'agent', mode: 'authority', effective: T0 + 100, by: signer.pub, reason: 'contract ended', ...over }; return { ...r, sig: over.sig ?? signer.sign(revokeMaterial(r)) }; };
export const transferBody = (over = {}) => {
  const t = { agent: AGENT.pub, n: 0, from: party('northgate-procurement', OWNER), to: party('northgate-finance', OWNER2), ...over };
  return { ...t, sigFrom: OWNER.sign(transferMaterial(t, 'from')), sigTo: OWNER2.sign(transferMaterial(t, 'to')), sigOrg: ORG.sign(transferMaterial(t, 'org')), ...(over.sigs || {}) };
};

/** record(entries, kind, body, ts) → { ok, entries, decision } — prepare, sign with the recorder, commit. */
export function record(entries, kind, body, ts, c = ctx) {
  const p = prepare(entries, kind, body, ts, c);
  if (!p.ok) return { ...p, entries };
  const done = commit(entries, p.entry, REC.sign(ledgerMaterial(p.entry.hash)), c);
  return { ok: done.ok, entries: done.ok ? done.entries : entries, decision: p.decision, reason: done.reason };
}
/** a ledger with the standard agent issued at T0 */
export const issued = () => record([], 'issue', issueBody(), T0).entries;
export const act = (entries, req, approvals, ts) => record(entries, 'action', { request: req, approvals }, ts);
export { certHash, reqDigest };
