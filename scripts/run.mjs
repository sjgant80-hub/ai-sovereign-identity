#!/usr/bin/env node
// run.mjs — the recorded run. A made-up procurement agent is issued an identity and tiered authority, asks to spend £0 to
// £50,000, is approved, escalated and refused by the gated rules, changes hands, has its key reported stolen, is revoked, and
// the whole history is audited. Then the history is attacked in nine ways and each attack's result is compared with the check
// that was named for it BEFORE it ran. Everything is deterministic (Ed25519 is), so the output is byte-for-byte reproducible.
//   node scripts/run.mjs            write data/run.json
//   node scripts/run.mjs --check    re-make it and compare with data/run.json byte for byte (CI does this)
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { audit, whois } from '../src/audit.mjs';
import { entryHash, ledgerMaterial, GENESIS } from '../src/ledger.mjs';
import { didKey } from '../src/did.mjs';
import { hybridSig } from '../src/hybrid.mjs';
import { pqSign } from '../src/pq.mjs';
import { K, PARTY, ctx, T0, GBP, manifest, issueFor, ask, approve, revokeBy, transfer, record, party, build } from './world.mjs';

const steps = [];
let ledger = [];
const M = (s) => { const t = s % 60; return `${String(Math.floor(s / 60) % 60).padStart(2, '0')}:${String(t).padStart(2, '0')}`; };
function say(label, kind, body, ts, extra = {}) {
  const r = record(ledger, kind, body, ts);
  if (!r.ok) steps.push({ n: steps.length, ts, label, kind, recorded: false, stage: r.stage, reason: r.reason, ...extra });
  else {
    ledger = r.entries;
    const d = r.decision;
    steps.push({ n: steps.length, ts, label, kind, recorded: true, seq: ledger.length - 1, ...(d ? { verdict: d.verdict, stage: d.stage, reason: d.reason, action: d.action, amount: d.amount, tier: d.tier, role: d.role, need: d.need, approvedBy: d.approvedBy, invalid: d.invalid } : {}), ...extra });
  }
  return r;
}

// ── the run ─────────────────────────────────────────────────────────────────────────────────────────────────────
const m = manifest();
say('Northgate Treasury issues its procurement agent an identity: made by Acme Agentworks, owned by Procurement, authorised by Treasury; four signatures', 'issue', issueFor(K.agent, {}, m), T0);
let c = 0;
const spend = (label, ts, amount, approvers = [], action = 'procure.spend', extra = {}) => {
  const req = ask(K.agent, { action, amount, counter: c + 1, memo: label.slice(0, 40) });
  const r = say(label, 'action', { request: req, approvals: approvers.map(([who, role]) => approve(req, who, role)) }, ts, { ...extra });
  if (r.decision && r.decision.verdict === 'approve') c += 1;
  return req;
};
spend('asks for a quote (no money)', T0 + 60, 0, [], 'procure.quote');
spend('buys office chairs, £120', T0 + 120, GBP(120));
spend('buys a licence, exactly £500: the edge of its own authority', T0 + 180, GBP(500));
const q = spend('wants £501: one pound over what it may do alone', T0 + 240, GBP(501));
say('the same £501, now with a manager\'s signed approval', 'action', { request: q, approvals: [approve(q, K.manager1)] }, T0 + 300);
c += 1;
const big = spend('asks to spend £4,200 (above £500, within £5,000)', T0 + 360, GBP(4200));
say('the manager signs for exactly that request', 'action', { request: big, approvals: [approve(big, K.manager2)] }, T0 + 420);
c += 1;
spend('asks to spend £5,000.01: above the highest tier', T0 + 480, GBP(5000) + 1);
spend('asks to spend £50,000', T0 + 540, GBP(50000));
const fake = spend('£2,000, "approved" by someone who is not a manager', T0 + 600, GBP(2000), [[K.stranger, 'manager']]);
const lg = spend('a £1,500 framework order: needs two directors', T0 + 660, GBP(1500), [[K.director1, 'director']], 'procure.large');
say('the second director signs', 'action', { request: lg, approvals: [approve(lg, K.director1, 'director'), approve(lg, K.director2, 'director')] }, T0 + 720);
c += 1;
spend('asks for £2,000 more: would take the day past £8,000', T0 + 780, GBP(2000), [[K.manager1, 'manager']]);
spend('buys another £500: each one is within its own tier', T0 + 800, GBP(500));
spend('and a third £500: each is fine alone, together they pass the £1,500 it may spend unattended', T0 + 810, GBP(500));
// a replay and an out-of-scope action, made by hand because spend() counts
say('replays an old request (same counter as before)', 'action', { request: ask(K.agent, { action: 'procure.spend', amount: GBP(50), counter: 1, memo: 'replay' }), approvals: [] }, T0 + 840);
say('tries an action it was never given: a bank transfer', 'action', { request: ask(K.agent, { action: 'treasury.wire', amount: GBP(10), counter: c + 1, memo: 'wire' }), approvals: [] }, T0 + 900);
say('Procurement hands the agent to Finance: old owner, new owner and Treasury all sign', 'transfer', transfer(), T0 + 960);
// the compromise: the key is stolen at T0+1000 (known only later)
const STOLEN = T0 + 1000;
spend('(the key is stolen about now) buys £90', STOLEN + 60, GBP(90), [], 'procure.spend', { note: 'suspect' });
spend('the thief tries £250 more: over the burst limit', STOLEN + 120, GBP(250));
say('Finance sees odd spending and reports the key compromised, dating it to when the key was taken', 'revoke', revokeBy(K.newOwner, { mode: 'compromise', effective: STOLEN, reason: 'key seen on a public paste site', by: K.newOwner.pub }), STOLEN + 600);
spend('the thief tries £60', STOLEN + 660, GBP(60));
// rotation: a successor with a fresh key, naming the dead one
const succ = issueFor(K.agent2, { name: 'procurement-agent-2', predecessor: K.agent.pub, owner: party(PARTY.newOwner, K.newOwner), notBefore: STOLEN + 700, expiry: STOLEN + 700 + 30 * 86400 }, m);
succ.ownerSig = K.newOwner.sign((await import('../src/wire.mjs')).ownMaterial(succ.cert));
say('Treasury issues a successor agent with a fresh key, naming the one it replaces', 'issue', succ, STOLEN + 700);

// ── the audit, and the five questions ───────────────────────────────────────────────────────────────────────
const anchor = { seq: ledger.length - 1, hash: ledger[ledger.length - 1].hash };
const clean = audit(ledger, ctx, anchor);
const now = STOLEN + 800;
const who = whois(ledger, K.agent.pub, now), who2 = whois(ledger, K.agent2.pub, STOLEN + 701);

// ── the attacks, each with the check that was named for it BEFORE it ran ─────────────────────────────────────────
const clone = (x) => JSON.parse(JSON.stringify(x));
const reseal = (entries, sign = K.recorder.sign) => { let prev = GENESIS; return entries.map((x, i) => { const e = { ...x, seq: i, prev }; e.hash = entryHash(e); e.sig = sign(ledgerMaterial(e.hash)); prev = e.hash; return e; }); };
// a machine that has broken Ed25519 holds every Ed25519 secret, the recorder's included, and none of the ML-DSA ones
const edOnlySign = (m) => K.recorder.signEd(m);
// …or it signs the ML-DSA half with a key of its own, and keeps the recorder's real Ed25519 half
const ownPqSign = (m) => hybridSig(K.recorder.signEd(m), K.stranger.pq.pk, pqSign(m, K.stranger.pq.sk));
const seqOf = (pred) => ledger.findIndex(pred);
const buy500 = seqOf((e) => e.kind === 'action' && e.body.request.amount === GBP(500));
const refused50k = seqOf((e) => e.kind === 'action' && e.body.request.amount === GBP(50000));
const EXPERIMENTS = [
  { id: 'A1', what: 'Change the £500 purchase to £5 in the stored history, touch nothing else.', expect: 'hash', build: () => { const t = clone(ledger); t[buy500].body.request.amount = GBP(5); return { entries: t }; } },
  { id: 'A2', what: 'Same edit, and recompute that one entry\'s hash so it looks consistent.', expect: 'chain', build: () => { const t = clone(ledger); t[buy500].body.request.amount = GBP(5); t[buy500].hash = entryHash(t[buy500]); return { entries: t }; } },
  { id: 'A3', what: 'A rogue recorder holding the signing key rewrites the £500 to £5 and re-hashes and re-signs the whole ledger.', expect: 'rejected', build: () => { const t = clone(ledger); t[buy500].body.request.amount = GBP(5); return { entries: reseal(t) }; } },
  { id: 'A4', what: 'The same rogue recorder changes the refusal of the £50,000 request to an approval, and re-seals everything.', expect: 'decision', build: () => { const t = clone(ledger); const d = t[refused50k].body.decision; t[refused50k].body.decision = { ...d, verdict: 'approve', stage: 'tier', reason: 'within the agent\'s own tier' }; return { entries: reseal(t) }; } },
  { id: 'A5', what: 'Swap the order of two entries, then re-hash and re-sign.', expect: 'rejected', build: () => { const t = clone(ledger); [t[3], t[4]] = [t[4], t[3]]; return { entries: reseal(t) }; } },
  { id: 'A6', what: 'Cut the last four entries off the end (the thief\'s spending and the revocation), and audit WITHOUT the anchor.', expect: null, build: () => ({ entries: ledger.slice(0, -4), noAnchor: true }) },
  { id: 'A7', what: 'The same cut, audited WITH the anchor held outside the file.', expect: 'anchor', build: () => ({ entries: ledger.slice(0, -4) }) },
  { id: 'A8', what: 'A machine that has broken Ed25519 (so it holds every Ed25519 secret, the recorder\'s too, and no ML-DSA one) rewrites the £500 to £5 and re-signs the whole ledger with the Ed25519 half alone.', expect: 'recorder-signature', build: () => { const t = clone(ledger); t[buy500].body.request.amount = GBP(5); return { entries: reseal(t, edOnlySign) }; } },
  { id: 'A9', what: 'The same machine keeps the recorder\'s Ed25519 half and signs the ML-DSA half with a post-quantum key of its own.', expect: 'recorder-signature', build: () => { const t = clone(ledger); t[buy500].body.request.amount = GBP(5); return { entries: reseal(t, ownPqSign) }; } },
];
const experiments = EXPERIMENTS.map((x) => {
  const t = x.build(), a = audit(t.entries, ctx, t.noAnchor ? null : anchor), checks = [...new Set(a.findings.map((f) => f.check))];
  const caught = a.ok === false, pass = x.expect === null ? a.ok === true : checks.includes(x.expect);
  return { id: x.id, what: x.what, expected: x.expect, caught, checks, pass, first: a.findings[0] ? { seq: a.findings[0].seq, check: a.findings[0].check, why: a.findings[0].why } : null, entries: t.entries.length };
});

// ── the numbers the page leads with ─────────────────────────────────────────────────────────────────────────
const acts = ledger.filter((e) => e.kind === 'action');
const sum = (xs) => xs.reduce((a, e) => a + e.body.request.amount, 0);
const by = (v) => acts.filter((e) => e.body.decision.verdict === v);
const stolen = ledger.filter((e) => who.suspectActions.includes(e.seq));
const summary = {
  entries: ledger.length, actions: acts.length, approved: by('approve').length, escalated: by('escalate').length, denied: by('deny').length,
  approvedPence: sum(by('approve')), refusedAbove500Pence: sum(acts.filter((e) => e.body.decision.verdict !== 'approve' && e.body.request.amount > GBP(500))),
  suspect: stolen.length, suspectPence: sum(stolen), auditClean: clean.ok,
  attacksCaughtAsNamed: experiments.filter((e) => e.pass).length, attacks: experiments.length,
};
const run = {
  v: 1, note: 'A made-up world. Every name is invented; every key is derived from a public seed byte, so anyone can re-make this file byte for byte. Not for real use.',
  t0: T0, now, stolenAt: STOLEN, keys: Object.fromEntries(Object.entries(K).map(([n, k]) => [n, k.pub])), seeds: Object.fromEntries(Object.entries(K).map(([n, k]) => [n, k.seed])),
  parties: PARTY, trust: ctx.trust, dids: { agent: didKey(K.agent.pub), agent2: didKey(K.agent2.pub) }, manifest: m, steps, entries: ledger, anchor, audit: clean, whois: who, whoisSuccessor: who2, experiments, summary,
};
const text = JSON.stringify(run, null, 1) + '\n';
if (process.argv.includes('--check')) {
  const same = existsSync('data/run.json') && readFileSync('data/run.json', 'utf8').split('\r\n').join('\n') === text;
  console.log(same ? `data/run.json is exactly what the code makes: ${ledger.length} entries, head ${anchor.hash.slice(0, 16)}…` : 'data/run.json is NOT what the code makes: run node scripts/run.mjs and commit the difference');
  process.exit(same ? 0 : 1);
}
writeFileSync('data/run.json', text);
console.log(`wrote data/run.json: ${ledger.length} entries; approved ${summary.approved}, escalated ${summary.escalated}, denied ${summary.denied}; audit ${clean.ok ? 'clean' : 'NOT CLEAN'}; attacks caught as named ${summary.attacksCaughtAsNamed}/${summary.attacks}`);
for (const s of steps) console.log(String(s.n).padStart(2), M(s.ts - T0), (s.verdict || (s.recorded ? 'ok' : 'not recorded')).padEnd(9), (s.stage || '').padEnd(10), s.label.slice(0, 78));
for (const e of experiments) console.log(e.id, e.pass ? 'as named' : 'NOT as named', 'expected', e.expected, 'got', e.checks.join(','));
