// ════════════════════════════════════════════════════════════════
// authority.mjs — ENFORCEABLE TIERED AUTHORITY. Pure, total, fail-closed. Extends perimeter-post's post.mjs (shape →
// operator → holder → scope → expiry → revoked → budget → replay) from one flat budget to tiers, approvals and limits.
//
// One question: may THIS agent do THIS action for THIS amount, right now, and if not alone, who must say yes?
// In order, nothing acted on until every stage passes:
//   1  shape        the request and each approval are well-formed
//   2  unknown      the agent has an identity on the ledger
//   3  signature    the request is signed by the agent's own key
//   ── from here a decision is recorded: the agent really asked ──
//   4  superseded   the request names the agent's CURRENT cert serial (a tightened cert cannot be dodged by an old one)
//   5  revoked      authority has not been withdrawn, and no compromise reported
//   6  not-yet / expired   now is inside the cert's validity window (time-limited authority)
//   7  scope        the action is in the manifest
//   8  replay       the counter is strictly after the agent's last approved counter
//   9  ceiling      the amount is within the highest tier of that action
//   10 limit        the rolling-period and lifetime limits hold, and an own-tier spend keeps within the unattended limit
//                  and, when the manifest sets one, the shorter burst limit: what a stolen key can do before anyone looks
//   11 tier         auto → APPROVE · approve → APPROVE with enough valid signed approvals, else ESCALATE
// A decision is one of approve / deny / escalate, and is a pure function of (ledger state, request, approvals, now):
// that is what lets an auditor re-run every decision and find any that were not what the rules say.
// ════════════════════════════════════════════════════════════════
import { validRequest, validApproval, reqMaterial, reqDigest, approvalMaterial, MAX_APPROVALS, isInt } from './wire.mjs';
import { hasAction, resolveTier, roleKeys } from './manifest.mjs';

export const STAGES = Object.freeze(['shape', 'unknown', 'signature', 'superseded', 'revoked', 'not-yet', 'expired', 'scope', 'replay', 'ceiling', 'limit', 'tier']);
/** A decision at one of these stages is never recorded: nobody has shown the agent really asked. */
export const UNRECORDED = Object.freeze(['shape', 'unknown', 'signature']);

const make = (verdict, stage, reason, r, o) => Object.freeze({
  verdict, stage, reason,
  agent: r && typeof r.agent === 'string' ? r.agent : null, action: r && typeof r.action === 'string' ? r.action : null,
  amount: r && isInt(r.amount) ? r.amount : null, counter: r && isInt(r.counter) ? r.counter : null,
  digest: o && o.digest ? o.digest : null, tier: o && isInt(o.tier) ? o.tier : null, role: o && o.role ? o.role : null,
  need: o && isInt(o.need) ? o.need : 0, approvedBy: o && o.approvedBy ? o.approvedBy : [], invalid: o && o.invalid ? o.invalid : [],
});
const deny = (stage, reason, r, o) => make('deny', stage, reason, r, o);
/** minor units as words a person reads: 5000000 in GBP → "GBP 50,000", 50001 → "GBP 500.01" */
export const money = (minor, currency) => currency + ' ' + String(Math.floor(minor / 100)).replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (minor % 100 === 0 ? '' : '.' + String(minor % 100).padStart(2, '0'));

/** What the agent has been approved to spend since a moment (exclusive), and in all. */
export const spentSince = (rec, from) => rec.spend.filter((s) => s[0] > from).reduce((a, s) => a + s[1], 0);
export const spentTotal = (rec) => rec.spend.reduce((a, s) => a + s[1], 0);
/** …of which was spent with no human in the loop (a spend is [time, amount, 1 if own-tier]). */
export const soloSince = (rec, from) => rec.spend.filter((s) => s[0] > from && s[2] === 1).reduce((a, s) => a + s[1], 0);

/** a length of time in words: 90 → "2 minutes" (rounded), 7200 → "2 hours", 30 → "30 seconds" */
export const lapse = (s) => (s < 60 ? s + ' seconds' : s < 3600 ? Math.round(s / 60) + ' minutes' : Math.round(s / 3600) + ' hours');

/** The key was withdrawn by the time of this decision. */
export const keyRevoked = (state, key, now) => {
  const rv = Object.hasOwn(state.keys, key) ? state.keys[key] : null;
  return rv !== null && rv.some((x) => x.effective <= now);
};

/** Why one approval does not count (a short fixed word), or null when it counts. */
function approvalFault(a, digest, req, tier, rec, state, now, ctx) {
  if (a.request !== digest) return 'wrong-request';
  if (a.role !== tier.role) return 'wrong-role';
  if (!roleKeys(rec.manifest, tier.role).includes(a.approver)) return 'not-an-approver';
  if (a.approver === req.agent) return 'self-approval';
  if (keyRevoked(state, a.approver, now)) return 'approver-revoked';
  if (!(now < a.expiry)) return 'expired';
  if (ctx.verify(approvalMaterial(a), a.sig, a.approver) !== true) return 'bad-signature';
  return null;
}

/**
 * state: the folded ledger (ledger.foldState). req: a request. approvals: [approval]. now: integer seconds.
 * ctx: { verify(material, sigHex, pubHex) → boolean, sync, never throws }.
 * → a frozen decision { verdict, stage, reason, agent, action, amount, counter, digest, tier, role, need, approvedBy, invalid }
 */
export function decideAction(state, req, approvals, now, ctx) {
  try {
    if (!validRequest(req)) return deny('shape', 'the request is malformed', null);
    if (!Array.isArray(approvals)) return deny('shape', 'the approvals are not a list', req);
    if (approvals.length > MAX_APPROVALS) return deny('shape', 'too many approvals', req);
    if (!approvals.every(validApproval)) return deny('shape', 'an approval is malformed', req);
    if (!isInt(now)) return deny('shape', 'the clock is not an integer', req);
    const rec = Object.hasOwn(state.agents, req.agent) ? state.agents[req.agent] : null;
    if (rec === null) return deny('unknown', 'no such agent on the ledger', req);
    if (ctx.verify(reqMaterial(req), req.sig, req.agent) !== true) return deny('signature', 'the request is not signed by the agent', req);
    const digest = reqDigest(req), o = { digest }, cur = rec.manifest.currency;
    if (req.serial !== rec.serial) return deny('superseded', 'the request relies on cert ' + req.serial + ', the current one is ' + rec.serial, req, o);
    if (rec.revocations.length > 0) return deny('revoked', 'the agent\'s authority has been withdrawn', req, o);
    if (now < rec.cert.notBefore) return deny('not-yet', 'the agent\'s authority has not started', req, o);
    if (now >= rec.cert.expiry) return deny('expired', 'the agent\'s authority has expired', req, o);
    if (!hasAction(rec.manifest, req.action)) return deny('scope', 'the manifest does not grant ' + req.action, req, o);
    if (!(req.counter > rec.counter)) return deny('replay', 'counter ' + req.counter + ' is not above the last approved one, ' + rec.counter + ': a repeat or an old request', req, o);
    const tier = resolveTier(rec.manifest, req.action, req.amount);
    if (tier === null) return deny('ceiling', money(req.amount, cur) + ' is above the highest tier for ' + req.action, req, o);
    const { period, lifetime } = rec.manifest.limits;
    const inPeriod = spentSince(rec, now - period.seconds);
    if (inPeriod + req.amount > period.max) return deny('limit', 'over the period limit: ' + money(inPeriod + req.amount, cur) + ' of ' + money(period.max, cur), req, o);
    const total = spentTotal(rec);
    if (total + req.amount > lifetime.max) return deny('limit', 'over the lifetime limit: ' + money(total + req.amount, cur) + ' of ' + money(lifetime.max, cur), req, o);
    const t = { digest, tier: tier.index, role: tier.role, need: tier.need };
    if (tier.mode === 'auto') {
      const alone = soloSince(rec, now - period.seconds);
      if (alone + req.amount > period.solo) return deny('limit', 'over the unattended limit: ' + money(alone + req.amount, cur) + ' of ' + money(period.solo, cur), req, o);
      const burst = rec.manifest.limits.burst;
      if (burst !== undefined) {
        const quick = soloSince(rec, now - burst.seconds);
        if (quick + req.amount > burst.solo) return deny('limit', 'over the burst limit: ' + money(quick + req.amount, cur) + ' of ' + money(burst.solo, cur) + ' unattended in ' + lapse(burst.seconds), req, o);
      }
    }
    if (tier.mode === 'auto') return make('approve', 'tier', 'within the agent\'s own tier', req, t);
    const good = [], invalid = [];
    for (const a of approvals) {
      const why = good.includes(a.approver) ? 'duplicate' : approvalFault(a, digest, req, tier, rec, state, now, ctx);
      if (why === null) good.push(a.approver); else invalid.push({ approver: a.approver, why });
    }
    if (good.length >= tier.need) return make('approve', 'tier', 'approved by ' + good.length + ' of the ' + tier.role + ' role', req, { ...t, approvedBy: good, invalid });
    return make('escalate', 'tier', 'needs ' + tier.need + ' approval' + (tier.need === 1 ? '' : 's') + ' from ' + tier.role + ', has ' + good.length, req, { ...t, approvedBy: good, invalid });
  } catch {
    return deny('shape', 'the checkpoint failed closed', null);
  }
}
