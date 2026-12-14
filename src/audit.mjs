// ════════════════════════════════════════════════════════════════
// audit.mjs — the independent check, and the five questions. Pure and total.
//
// audit(entries, ctx, anchor) re-runs the ledger from nothing. For every entry it checks the sequence, the link to the
// one before, the hash, the recorder's signature, that time never ran backwards — and then it takes the entry's own
// signed inputs (the cert and its four signatures, the request and its approvals) and RE-DECIDES them with the same
// rules. A decision that differs from the recorded one is a finding. So the recorder is not trusted: not to sign what it
// should not (the chain and signatures say so), and not to decide what it should not (the re-run says so). With an anchor
// (the head hash held somewhere outside the file) a ledger cut short or rewritten from some point is caught too.
//
// whois(entries, agent, now) answers: who made it, who owns it, who authorised it, what may it do, is it compromised,
// has its authority been revoked. It reads a ledger; audit first if you do not trust the one you were handed.
// ════════════════════════════════════════════════════════════════
import { canon } from './hash.mjs';
import { didKey } from './did.mjs';
import { isInt, isKey } from './wire.mjs';
import { isHybridKey } from './hybrid.mjs';
import { emptyState, evaluate, applyEntry, entryHash, ledgerMaterial, validEntry, foldState, GENESIS } from './ledger.mjs';
import { spentSince, spentTotal, soloSince } from './authority.mjs';

export function audit(entries, ctx, anchor = null) {
  const findings = [], counts = { issue: 0, transfer: 0, revoke: 0, action: 0, approve: 0, escalate: 0, deny: 0 };
  let head = null;
  try {
    if (!Array.isArray(entries)) return { ok: false, entries: 0, findings: [{ seq: -1, check: 'shape', why: 'a ledger is a list' }], head, counts };
    const state = emptyState(), find = (seq, check, why) => findings.push({ seq, check, why });
    entries.forEach((e, i) => {
      if (!validEntry(e)) { find(i, 'shape', 'the entry is malformed'); return; }
      if (e.seq !== i) find(i, 'seq', 'the entry says it is number ' + e.seq);
      if (e.prev !== (i === 0 ? GENESIS : entries[i - 1].hash)) find(i, 'chain', 'the link to the entry before is broken');
      if (entryHash(e) !== e.hash) find(i, 'hash', 'the entry no longer matches its hash');
      if (ctx.verify(ledgerMaterial(e.hash), e.sig, ctx.trust.recorder) !== true) find(i, 'recorder-signature', 'the recorder did not sign this entry');
      const ev = evaluate(state, e.kind, e.body, e.ts, ctx);
      if (!ev.ok) { find(i, 'rejected', 'the rules refuse this entry now: ' + ev.stage + ' — ' + ev.reason); return; }
      let applied = e;
      if (e.kind === 'action') {
        const recorded = e.body.decision;
        if (canon(ev.decision) !== canon(recorded)) find(i, 'decision', 'recorded ' + (recorded && recorded.verdict) + '; the rules give ' + ev.decision.verdict + ' (' + ev.decision.stage + ')');
        applied = { ...e, body: { ...e.body, decision: ev.decision } };
        counts[ev.decision.verdict] += 1;
      }
      counts[e.kind] += 1;
      applyEntry(state, applied);
    });
    const last = entries[entries.length - 1];
    head = validEntry(last) ? { seq: last.seq, hash: last.hash } : null;
    if (anchor !== null) {
      const at = isInt(anchor.seq) && entries[anchor.seq] ? entries[anchor.seq] : null;
      if (at === null) find(anchor.seq, 'anchor', 'the ledger is shorter than the anchor: it has been cut back');
      else if (at.hash !== anchor.hash) find(anchor.seq, 'anchor', 'the entry at the anchor is not the one that was anchored');
    }
    return { ok: findings.length === 0, entries: entries.length, findings, head, counts };
  } catch {
    return { ok: false, entries: Array.isArray(entries) ? entries.length : 0, findings: [{ seq: -1, check: 'audit', why: 'the audit failed closed' }], head, counts };
  }
}

/** The five questions about one agent, from a ledger. */
export function whois(entries, agent, now) {
  try {
    if (!isKey(agent)) return { known: false, agent: null, did: null, status: 'unknown' };
    const state = foldState(entries), rec = Object.hasOwn(state.agents, agent) ? state.agents[agent] : null;
    if (rec === null) return { known: false, agent, did: didKey(agent), status: 'unknown' };
    const compromises = rec.revocations.filter((r) => r.mode === 'compromise');
    const since = compromises.length > 0 ? Math.min(...compromises.map((r) => r.effective)) : null;
    const c = rec.cert, lim = rec.manifest.limits;
    let status = 'active';
    if (now >= c.expiry) status = 'expired';
    if (now < c.notBefore) status = 'not-yet';
    if (rec.revocations.length > 0) status = since === null ? 'revoked' : 'compromised';
    const suspect = since === null ? [] : entries.filter((e) => e.kind === 'action' && e.body.request.agent === agent && e.body.decision.verdict === 'approve' && e.ts >= since).map((e) => e.seq);
    const inPeriod = spentSince(rec, now - lim.period.seconds), inLife = spentTotal(rec), alone = soloSince(rec, now - lim.period.seconds);
    return {
      known: true, agent, did: didKey(agent), hybrid: isHybridKey(agent), name: rec.name, status, valid: status === 'active',
      madeBy: { id: rec.creator.id, key: rec.creator.key, attestedAt: rec.creation.createdAt }, build: rec.build,
      ownedBy: rec.owner, ownershipChain: rec.chain,
      authorisedBy: { org: rec.org, serial: rec.serial, certHash: rec.certHash, notBefore: c.notBefore, expiry: c.expiry },
      permitted: rec.manifest.actions.map((a) => ({ action: a.name, tiers: a.tiers })), roles: rec.manifest.roles.map((r) => r.name), currency: rec.manifest.currency,
      limits: { period: { seconds: lim.period.seconds, max: lim.period.max, spent: inPeriod, left: Math.max(0, lim.period.max - inPeriod), solo: lim.period.solo, soloSpent: alone, soloLeft: Math.max(0, lim.period.solo - alone) }, lifetime: { max: lim.lifetime.max, spent: inLife, left: Math.max(0, lim.lifetime.max - inLife) }, burst: lim.burst === undefined ? null : { seconds: lim.burst.seconds, solo: lim.burst.solo, soloSpent: soloSince(rec, now - lim.burst.seconds), soloLeft: Math.max(0, lim.burst.solo - soloSince(rec, now - lim.burst.seconds)) } },
      revoked: rec.revocations.length > 0, revocations: rec.revocations, compromised: since !== null, compromisedSince: since, suspectActions: suspect, predecessor: rec.predecessor,
    };
  } catch { return { known: false, agent: null, did: null, status: 'unknown' }; }
}
