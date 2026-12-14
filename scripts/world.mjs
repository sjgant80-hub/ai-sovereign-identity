// world.mjs — the made-up world the recorded run and the red-team live in. Node-only glue (it signs with node:crypto), so it
// is not mutation-gated; every decision it feeds is made by the gated kernels in src/. All names are invented. The keys are
// derived from public seed bytes: demo keys, so that anyone can re-make the run byte for byte. NEVER use them for anything real.
import { verify as edVerify } from 'node:crypto';
import { keyFromSeed, rawPublic, signWith, publicFromRaw } from '../src/keys.mjs';
import { certMaterial, ownMaterial, acceptMaterial, createMaterial, transferMaterial, revokeMaterial, approvalMaterial, reqMaterial, reqDigest } from '../src/wire.mjs';
import { manifestHash } from '../src/manifest.mjs';
import { prepare, commit, ledgerMaterial } from '../src/ledger.mjs';
import { makeVerify, hybridKey, hybridSig } from '../src/hybrid.mjs';
import { pqKeypair, pqSign, pqVerify, pqCommit } from '../src/pq.mjs';
import { sha } from '../src/hash.mjs';

const hex = (u8) => Buffer.from(u8).toString('hex');
const edVerifyHex = (m, s, p) => { try { return edVerify(null, Buffer.from(m), publicFromRaw(Buffer.from(p, 'hex')), Buffer.from(s, 'hex')) === true; } catch { return false; } };
/** every party's key is HYBRID: Ed25519 and ML-DSA-44, both made from the one public seed byte. requirePq: a plain Ed25519 key is refused. */
export const verify = makeVerify({ ed: edVerifyHex, pq: pqVerify, commit: pqCommit, requirePq: true });
export const pqSeed = (n) => sha('ASI demo pq seed ' + n);
export const kp = (n) => {
  const priv = keyFromSeed(new Uint8Array(32).fill(n)), sign = signWith(priv), edPub = hex(rawPublic(priv)), pq = pqKeypair(pqSeed(n));
  return { seed: n, pub: hybridKey(edPub, pqCommit(pq.pk)), edPub, pq, sign: (m) => hybridSig(hex(sign(m)), pq.pk, pqSign(m, pq.sk)), signEd: (m) => hex(sign(m)) };
};

/** who is who: the seed byte is the whole secret, on purpose */
export const ROLES = { org: 1, creator: 2, owner: 3, newOwner: 4, agent: 5, manager1: 6, manager2: 7, director1: 8, director2: 9, recorder: 10, stranger: 11, agent2: 12 };
export const K = Object.fromEntries(Object.entries(ROLES).map(([name, n]) => [name, kp(n)]));
export const PARTY = { org: 'northgate-treasury', creator: 'acme-agentworks', owner: 'northgate-procurement', newOwner: 'northgate-finance' };
export const trust = { orgs: { [PARTY.org]: K.org.pub }, recorder: K.recorder.pub };
export const ctx = { trust, verify };
export const T0 = Date.UTC(2026, 11, 1, 9, 0, 0) / 1000;           // 1 December 2026, 09:00 UTC
export const GBP = (pounds) => Math.round(pounds * 100);

export const manifest = () => ({
  v: 1, id: 'procurement-v1', currency: 'GBP',
  actions: [
    { name: 'procure.quote', tiers: [{ upTo: 0, mode: 'auto' }] },
    { name: 'procure.spend', tiers: [{ upTo: GBP(500), mode: 'auto' }, { upTo: GBP(5000), mode: 'approve', role: 'manager', need: 1 }] },
    { name: 'procure.large', tiers: [{ upTo: GBP(10000), mode: 'approve', role: 'director', need: 2 }] },
  ],
  roles: [{ name: 'manager', keys: [K.manager1.pub, K.manager2.pub] }, { name: 'director', keys: [K.director1.pub, K.director2.pub] }],
  limits: { period: { seconds: 86400, max: GBP(8000), solo: GBP(1500) }, lifetime: { max: GBP(40000) }, burst: { seconds: 600, solo: GBP(650) } },
});
export const party = (id, k) => ({ id, key: k.pub });
export const build = (n) => (n.toString(16).padStart(2, '0')).repeat(32);   // the "hash of the agent's code and model", a stand-in

export const issueFor = (agent, over = {}, m = manifest()) => {
  const c = { v: 1, serial: 1, agent: agent.pub, name: 'procurement-agent-1', creator: party(PARTY.creator, K.creator), owner: party(PARTY.owner, K.owner), org: PARTY.org,
    build: build(0xa1), manifest: manifestHash(m), notBefore: T0, expiry: T0 + 30 * 86400, predecessor: null, ...over };
  const x = { agent: c.agent, build: c.build, creator: c.creator.key, createdAt: T0 - 3600 };
  return { cert: c, manifest: m, creation: { ...x, sig: K.creator.sign(createMaterial(x)) }, orgSig: K.org.sign(certMaterial(c)), ownerSig: K.owner.sign(ownMaterial(c)), agentSig: agent.sign(acceptMaterial(c)) };
};
export const ask = (agent, over = {}) => { const r = { agent: agent.pub, serial: 1, action: 'procure.spend', amount: GBP(100), counter: 1, memo: '', ...over }; return { ...r, sig: agent.sign(reqMaterial(r)) }; };
export const approve = (req, who, role = 'manager', expiry = T0 + 86400) => { const a = { request: reqDigest(req), approver: who.pub, role, expiry }; return { ...a, sig: who.sign(approvalMaterial(a)) }; };
export const revokeBy = (signer, over) => { const r = { target: K.agent.pub, scope: 'agent', mode: 'authority', effective: 0, by: signer.pub, reason: '', ...over }; return { ...r, sig: signer.sign(revokeMaterial(r)) }; };
export const transfer = (over = {}) => {
  const t = { agent: K.agent.pub, n: 0, from: party(PARTY.owner, K.owner), to: party(PARTY.newOwner, K.newOwner), ...over };
  return { ...t, sigFrom: K.owner.sign(transferMaterial(t, 'from')), sigTo: K.newOwner.sign(transferMaterial(t, 'to')), sigOrg: K.org.sign(transferMaterial(t, 'org')) };
};

/** prepare → recorder signs → commit. Returns { ok, entries, decision, stage, reason } */
export function record(entries, kind, body, ts, c = ctx) {
  const p = prepare(entries, kind, body, ts, c);
  if (!p.ok) return { ok: false, entries, stage: p.stage, reason: p.reason };
  const done = commit(entries, p.entry, K.recorder.sign(ledgerMaterial(p.entry.hash)), c);
  return { ok: done.ok, entries: done.ok ? done.entries : entries, decision: p.decision, reason: done.reason };
}
