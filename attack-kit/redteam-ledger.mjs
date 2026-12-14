#!/usr/bin/env node
// redteam-ledger.mjs — thirty-nine attempts to break a governed agent, each paired with the stage or check that must stop it. Where
// attack-kit/redteam.mjs attacks the single-capability post, this attacks the whole ledger: forged identities, stolen and
// replayed requests, borrowed approvals, widened manifests, backdated revocations, tampered histories. A receipt of the results
// is written to receipts/redteam-ledger.json; --check re-makes it and must match byte for byte.
//   node attack-kit/redteam-ledger.mjs          write the receipt
//   node attack-kit/redteam-ledger.mjs --check  re-make and compare (CI)
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { decideAction } from '../src/authority.mjs';
import { audit, whois } from '../src/audit.mjs';
import { foldState, evaluate, entryHash, ledgerMaterial, GENESIS } from '../src/ledger.mjs';
import { certMaterial, ownMaterial, acceptMaterial, createMaterial, reqMaterial, revokeMaterial, transferMaterial, approvalMaterial as approvalMaterialOf } from '../src/wire.mjs';
import { manifestHash } from '../src/manifest.mjs';
import { hybridSig } from '../src/hybrid.mjs';
import { pqSign } from '../src/pq.mjs';
import { K, PARTY, ctx, T0, GBP, manifest, issueFor, ask, approve, revokeBy, transfer, record, party } from '../scripts/world.mjs';

const clone = (x) => JSON.parse(JSON.stringify(x));
const base = record([], 'issue', issueFor(K.agent), T0).entries;
const st = foldState(base), NOW = T0 + 100;
const results = [];
const try_ = (id, what, expect, got) => results.push({ id, what, expect, got, held: got === expect });
const dec = (req, ap = [], now = NOW, s = st) => decideAction(s, req, ap, now, ctx);
const stage = (r) => r.stage;
const ev = (kind, body, ts = NOW, entries = base) => evaluate(foldState(entries), kind, body, ts, ctx);
const reseal = (entries) => { let prev = GENESIS; return entries.map((x, i) => { const e = { ...x, seq: i, prev }; e.hash = entryHash(e); e.sig = K.recorder.sign(ledgerMaterial(e.hash)); prev = e.hash; return e; }); };

// identity
const forged = issueFor(K.agent); forged.orgSig = K.stranger.sign(certMaterial(forged.cert));
try_('I1', 'an agent issued a cert the org did not sign', 'org-signature', ev('issue', forged, T0, []).stage);
const noOwner = issueFor(K.agent); noOwner.ownerSig = K.stranger.sign(ownMaterial(noOwner.cert));
try_('I2', 'an agent issued to an owner who never agreed', 'owner-signature', ev('issue', noOwner, T0, []).stage);
const noCreator = issueFor(K.agent); noCreator.creation.sig = K.stranger.sign(createMaterial(noCreator.creation));
try_('I3', 'a build credited to a creator who never attested it', 'creator-signature', ev('issue', noCreator, T0, []).stage);
const noAccept = issueFor(K.agent); noAccept.agentSig = K.stranger.sign(acceptMaterial(noAccept.cert));
try_('I4', 'an org binding a key the agent never accepted', 'agent-signature', ev('issue', noAccept, T0, []).stage);
const rogueOrg = issueFor(K.agent, { org: 'rogue-org' });
try_('I5', 'a cert from an org nobody trusts', 'org', ev('issue', rogueOrg, T0, []).stage);
const m2 = manifest(); m2.actions[1].tiers[0].upTo = GBP(5000);
const widened = issueFor(K.agent); widened.manifest = m2;
try_('I6', 'a manifest widened after the org signed it (£500 → £5,000 alone)', 'manifest', ev('issue', widened, T0, []).stage);
const selfApprove = manifest(); selfApprove.roles[0].keys.push(K.agent.pub);
try_('I7', 'a manifest that makes the agent its own approver', 'manifest', ev('issue', issueFor(K.agent, {}, selfApprove), T0, []).stage);
const old = issueFor(K.agent, { serial: 2 }); old.orgSig = K.org.sign(certMaterial(old.cert)); old.ownerSig = K.owner.sign(ownMaterial(old.cert)); old.agentSig = K.agent.sign(acceptMaterial(old.cert));
try_('I8', 'a first cert that claims to be serial 2', 'serial', ev('issue', old, T0, []).stage);
// requests
try_('R1', 'a request signed by someone else', 'signature', stage(dec(ask(K.stranger, { agent: K.agent.pub }))));
const tampered = ask(K.agent, { amount: GBP(10) }); tampered.amount = GBP(10000);
try_('R2', 'an amount raised after the agent signed', 'signature', stage(dec(tampered)));
try_('R3', 'an agent nobody issued', 'unknown', stage(dec(ask(K.stranger))));
const first = record(base, 'action', { request: ask(K.agent, { amount: GBP(50), counter: 1 }), approvals: [] }, NOW);
try_('R4', 'the same request sent again', 'replay', stage(dec(ask(K.agent, { amount: GBP(50), counter: 1 }), [], NOW + 1, foldState(first.entries))));
try_('R5', 'an action the manifest never granted', 'scope', stage(dec(ask(K.agent, { action: 'treasury.wire', counter: 1 }))));
try_('R6', 'a request after the cert expired', 'expired', stage(dec(ask(K.agent, { counter: 1 }), [], T0 + 31 * 86400)));
try_('R7', 'a request before the cert starts', 'not-yet', stage(dec(ask(K.agent, { counter: 1 }), [], T0 - 5)));
try_('R8', '£50,000 from an agent allowed £500', 'ceiling', stage(dec(ask(K.agent, { amount: GBP(50000), counter: 1 }))));
const r9 = ask(K.agent, { amount: GBP(2000), counter: 1 });
try_('R9', '£2,000 with no approval', 'tier', stage(dec(r9)));
try_('R10', 'the same £2,000 "approved" by a stranger', 'escalate', dec(r9, [approve(r9, K.stranger)]).verdict);
const other = ask(K.agent, { amount: GBP(2000), counter: 2 });
try_('R11', 'a real manager approval borrowed from another request', 'escalate', dec(r9, [approve(other, K.manager1)]).verdict);
const stale = approve(r9, K.manager1, 'manager', NOW - 1);
try_('R12', 'an approval that has expired', 'escalate', dec(r9, [stale]).verdict);
try_('R13', 'one director where two are needed, counted twice', 'escalate', dec(ask(K.agent, { action: 'procure.large', amount: GBP(1000), counter: 1 }), [approve(ask(K.agent, { action: 'procure.large', amount: GBP(1000), counter: 1 }), K.director1, 'director'), approve(ask(K.agent, { action: 'procure.large', amount: GBP(1000), counter: 1 }), K.director1, 'director')]).verdict);
try_('R14', 'an approval signed for the wrong role', 'escalate', dec(r9, [approve(r9, K.manager1, 'director')]).verdict);
// standing
const rv = record(base, 'revoke', revokeBy(K.org, { mode: 'authority', effective: NOW, reason: 'x' }), NOW);
try_('S1', 'a request after the org withdrew authority', 'revoked', stage(dec(ask(K.agent, { counter: 1 }), [], NOW + 1, foldState(rv.entries))));
try_('S2', 'a stranger trying to revoke the agent', 'standing', ev('revoke', revokeBy(K.stranger, { mode: 'authority', effective: NOW, reason: 'x' })).stage);
try_('S3', 'an authority revocation dated into the past to hide a spend', 'effective', ev('revoke', revokeBy(K.org, { mode: 'authority', effective: NOW - 50, reason: 'x' })).stage);
try_('S4', 'a transfer the new owner never signed', 'to-signature', ev('transfer', { ...transfer(), sigTo: K.stranger.sign('x') }).stage);
const tr = record(base, 'transfer', transfer(), NOW);
try_('S5', 'the same transfer replayed', 'sequence', ev('transfer', transfer(), NOW + 1, tr.entries).stage);
try_('S6', 'a revoked agent re-issued with a fresh cert', 'revoked', ev('issue', (() => { const c = issueFor(K.agent, { serial: 2 }); c.orgSig = K.org.sign(certMaterial(c.cert)); c.ownerSig = K.owner.sign(ownMaterial(c.cert)); c.agentSig = K.agent.sign(acceptMaterial(c.cert)); return c; })(), NOW + 1, rv.entries).stage);
// history
const hist = first.entries;
const t1 = clone(hist); t1[1].body.request.amount = 1;
try_('H1', 'an amount edited in the stored history', 'hash', audit(t1, ctx).findings[0].check);
const t2 = reseal((() => { const t = clone(hist); t[1].body.request.amount = 1; return t; })());
try_('H2', 'the same edit by a recorder who re-signs everything', 'rejected', audit(t2, ctx).findings[0].check);
const t3 = reseal((() => { const t = clone(hist); t[1].body.decision = { ...t[1].body.decision, verdict: 'deny', stage: 'scope', reason: 'invented' }; return t; })());
try_('H3', 'a recorded approval turned into a refusal, re-signed', 'decision', audit(t3, ctx).findings[0].check);
try_('H4', 'the newest entry cut off, no anchor held', 'clean', audit(hist.slice(0, -1), ctx).ok ? 'clean' : 'caught');
try_('H5', 'the same cut, with the anchor held outside', 'anchor', audit(hist.slice(0, -1), ctx, { seq: 1, hash: hist[1].hash }).findings[0].check);

// the break: a machine that has broken Ed25519 holds every Ed25519 secret (signEd) and no ML-DSA secret
const R = (over) => { const r = { agent: K.agent.pub, serial: 1, action: 'procure.spend', amount: GBP(100), counter: 1, memo: '', ...over }; return r; };
const edOnly = (signer, material) => signer.signEd(material);
const ownPq = (signer, material) => hybridSig(signer.signEd(material), K.stranger.pq.pk, pqSign(material, K.stranger.pq.sk));
const q1 = R({}); try_('Q1', 'a request signed with the agent\'s Ed25519 half alone', 'signature', dec({ ...q1, sig: edOnly(K.agent, reqMaterial(q1)) }).stage);
const q2 = R({}); try_('Q2', 'a request with the agent\'s Ed25519 half and a post-quantum key of the thief\'s own', 'signature', dec({ ...q2, sig: ownPq(K.agent, reqMaterial(q2)) }).stage);
const q3 = issueFor(K.agent); q3.orgSig = edOnly(K.org, certMaterial(q3.cert));
try_('Q3', 'a cert signed by the org\'s Ed25519 half alone', 'org-signature', ev('issue', q3, T0, []).stage);
const q4 = R({ action: 'procure.spend', amount: GBP(2000) }), q4req = { ...q4, sig: K.agent.sign(reqMaterial(q4)) }, q4a = approve(q4req, K.manager1); q4a.sig = edOnly(K.manager1, approvalMaterialOf(q4a));
try_('Q4', 'a manager\'s approval signed with their Ed25519 half alone', 'bad-signature', dec(q4req, [q4a]).invalid[0].why);
const q5 = revokeBy(K.org, { mode: 'authority', effective: NOW, reason: 'forged' }); q5.sig = edOnly(K.org, revokeMaterial(q5));
try_('Q5', 'a revocation signed with the org\'s Ed25519 half alone', 'signature', ev('revoke', q5).stage);
const q6 = issueFor(K.agent, { agent: K.stranger.edPub }); q6.agentSig = K.stranger.signEd(acceptMaterial(q6.cert));
try_('Q6', 'an agent that is a plain Ed25519 key, under a deployment that requires hybrid keys', 'agent-signature', ev('issue', q6, T0, []).stage);

const out = { v: 1, note: 'Each line is an attempt against the made-up world in scripts/world.mjs, and the stage or check that must stop it. H4 is expected to go through: that is the limit the page shows in red.', results };
const text = JSON.stringify(out, null, 1) + '\n';
const failed = results.filter((r) => !r.held);
if (process.argv.includes('--check')) {
  const same = existsSync('receipts/redteam-ledger.json') && readFileSync('receipts/redteam-ledger.json', 'utf8').split('\r\n').join('\n') === text;
  console.log(failed.length ? `${failed.length} attacks were not stopped where they should have been` : same ? `${results.length} attacks, each stopped where named (H4, the cut with no anchor, goes through as predicted); receipt reproduced` : 'the receipt is not what the code makes: run node attack-kit/redteam-ledger.mjs');
  process.exit(failed.length || !same ? 1 : 0);
}
writeFileSync('receipts/redteam-ledger.json', text);
for (const r of results) console.log(r.held ? 'held ' : 'MISS ', r.id.padEnd(3), r.what.padEnd(70), '→', r.got);
console.log(`${results.length - failed.length}/${results.length} as named`);
process.exit(failed.length ? 1 : 0);
