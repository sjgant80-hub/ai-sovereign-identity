// ════════════════════════════════════════════════════════════════
// ledger.mjs — the identity ledger: one hash-chained, recorder-signed list of everything that ever happened to an agent.
// Pure and total. Four kinds of entry:
//   issue     an org issues (or re-issues) an agent's cert and manifest. Four signatures: org, creator, owner, agent.
//   transfer  ownership moves: old owner, new owner and org all sign.
//   revoke    authority withdrawn, or a key reported compromised.
//   action    an agent asked to do something, with the decision (approve / deny / escalate) and why.
// An entry is { seq, ts, prev, kind, body, hash, sig }: hash = SHA-256 over (seq, ts, prev, kind, body); sig is the
// recorder's Ed25519 signature over the hash. Nothing here signs: prepare() builds the unsigned entry (and, for an action,
// the decision), the host signs the hash, commit() appends it. The ledger IS the state: foldState() derives everything
// from the entries, and the SAME rules are re-run on every entry by audit.mjs, so no decision has to be taken on trust.
//
// ctx: { trust: { orgs: { orgId: pubHex }, recorder: pubHex }, verify(material, sigHex, pubHex) → boolean (sync, total) }
// ════════════════════════════════════════════════════════════════
import { canon, sha } from './hash.mjs';
import { DOM, isInt, isKey, isHash, isSig, exact, validCert, validCreation, validTransfer, validRevoke, certMaterial, certHash, ownMaterial, acceptMaterial, createMaterial, transferMaterial, revokeMaterial } from './wire.mjs';
import { validManifest, manifestHash } from './manifest.mjs';
import { decideAction, UNRECORDED } from './authority.mjs';

export const GENESIS = '0'.repeat(64);
export const KINDS = Object.freeze(['issue', 'transfer', 'revoke', 'action']);
const no = (stage, reason) => ({ ok: false, stage, reason });

export const emptyState = () => ({ head: null, lastTs: 0, agents: {}, keys: {} });
export const entryHash = (e) => sha(DOM.entry + canon([e.seq, e.ts, e.prev, e.kind, e.body]));
export const ledgerMaterial = (hash) => DOM.ledger + hash;
const orgKey = (trust, id) => (trust && trust.orgs && Object.hasOwn(trust.orgs, id) && isKey(trust.orgs[id]) ? trust.orgs[id] : null);
const agentOf = (state, key) => (Object.hasOwn(state.agents, key) ? state.agents[key] : null);

export function validEntry(e) {
  try {
    return exact(e, ['seq', 'ts', 'prev', 'kind', 'body', 'hash', 'sig']) && isInt(e.seq) && isInt(e.ts) && isHash(e.prev) && KINDS.includes(e.kind) && isHash(e.hash) && isSig(e.sig) && e.body !== null && typeof e.body === 'object';
  } catch { return false; }
}

/** Apply one VALIDATED entry to a state (in place). Total: an entry that names nothing known changes nothing. */
export function applyEntry(state, e) {
  state.head = { seq: e.seq, hash: e.hash };
  state.lastTs = e.ts;
  const b = e.body;
  if (e.kind === 'issue') {
    const c = b.cert, prev = agentOf(state, c.agent);
    state.agents[c.agent] = {
      serial: c.serial, cert: c, certHash: certHash(c), manifest: b.manifest, name: c.name, org: c.org, creator: c.creator, build: c.build,
      owner: c.owner, predecessor: c.predecessor, creation: b.creation, counter: prev ? prev.counter : 0, spend: prev ? prev.spend : [],
      revocations: [], transfers: prev ? prev.transfers : 0,
      chain: [...(prev ? prev.chain : []), { seq: e.seq, ts: e.ts, event: 'issue', serial: c.serial, owner: c.owner }],
    };
    return state;
  }
  if (e.kind === 'revoke') {
    const rv = { seq: e.seq, ts: e.ts, mode: b.mode, effective: b.effective, by: b.by, reason: b.reason };
    if (b.scope === 'key') { state.keys[b.target] = [...(Object.hasOwn(state.keys, b.target) ? state.keys[b.target] : []), rv]; return state; }
    const rec = agentOf(state, b.target);
    if (rec) rec.revocations.push(rv);
    return state;
  }
  if (e.kind === 'transfer') {
    const rec = agentOf(state, b.agent);
    if (rec) { rec.owner = b.to; rec.transfers += 1; rec.chain.push({ seq: e.seq, ts: e.ts, event: 'transfer', from: b.from, to: b.to }); }
    return state;
  }
  const rec = agentOf(state, b.request.agent);
  if (rec && b.decision.verdict === 'approve') { rec.counter = b.request.counter; rec.spend.push([e.ts, b.request.amount, b.decision.need === 0 ? 1 : 0]); }
  return state;
}

export function foldState(entries) {
  const state = emptyState();
  for (const e of entries) applyEntry(state, e);
  return state;
}

function evalIssue(state, b, ts, ctx) {
  if (!exact(b, ['cert', 'manifest', 'creation', 'orgSig', 'ownerSig', 'agentSig'])) return no('shape', 'the issue is malformed');
  const { cert: c, manifest: m, creation: cr } = b;
  if (!validCert(c)) return no('cert', 'the cert is malformed');
  if (!validManifest(m)) return no('manifest', 'the manifest is malformed');
  if (!validCreation(cr)) return no('creation', 'the creation attestation is malformed');
  if (![b.orgSig, b.ownerSig, b.agentSig].every(isSig)) return no('shape', 'a signature is malformed');
  if (c.manifest !== manifestHash(m)) return no('manifest', 'the cert does not name this manifest');
  if (m.roles.some((r) => r.keys.includes(c.agent))) return no('manifest', 'the agent is listed as its own approver');
  const org = orgKey(ctx.trust, c.org);
  if (org === null) return no('org', 'the authorising org is not trusted');
  if (!(ts < c.expiry)) return no('expiry', 'the cert has already expired');
  if (cr.agent !== c.agent) return no('creation', 'the attestation is for another agent');
  if (cr.build !== c.build) return no('creation', 'the attestation is for another build');
  if (cr.creator !== c.creator.key) return no('creation', 'the attestation is by someone other than the named creator');
  if (ctx.verify(createMaterial(cr), cr.sig, cr.creator) !== true) return no('creator-signature', 'the creator did not sign this');
  if (ctx.verify(certMaterial(c), b.orgSig, org) !== true) return no('org-signature', 'the org did not sign this cert');
  if (ctx.verify(ownMaterial(c), b.ownerSig, c.owner.key) !== true) return no('owner-signature', 'the owner did not sign this cert');
  if (ctx.verify(acceptMaterial(c), b.agentSig, c.agent) !== true) return no('agent-signature', 'the agent did not accept this cert');
  const rec = agentOf(state, c.agent);
  if (rec === null) {
    if (c.serial !== 1) return no('serial', 'a first cert is serial 1');
    if (c.predecessor === c.agent) return no('predecessor', 'an agent cannot succeed itself');
    if (c.predecessor !== null && agentOf(state, c.predecessor) === null) return no('predecessor', 'the predecessor is not on the ledger');
    return { ok: true };
  }
  if (rec.revocations.length > 0) return no('revoked', 'a revoked agent cannot be re-issued');
  if (c.serial !== rec.serial + 1) return no('serial', 'the next cert is serial ' + (rec.serial + 1));
  if (c.org !== rec.org) return no('org', 'the authorising org cannot change');
  if (c.creator.key !== rec.creator.key) return no('creator', 'the creator cannot change');
  if (c.owner.key !== rec.owner.key) return no('owner', 'the owner on the cert is not the current owner');
  if (c.predecessor !== rec.predecessor) return no('predecessor', 'the predecessor cannot change');
  return { ok: true };
}

function evalTransfer(state, t, ctx) {
  if (!validTransfer(t)) return no('shape', 'the transfer is malformed');
  const rec = agentOf(state, t.agent);
  if (rec === null) return no('unknown', 'no such agent');
  if (rec.revocations.length > 0) return no('revoked', 'a revoked agent cannot change hands');
  if (t.n !== rec.transfers) return no('sequence', 'this is transfer ' + rec.transfers + ', not ' + t.n);
  if (t.from.key !== rec.owner.key) return no('owner', 'the transfer is not from the current owner');
  if (t.to.key === t.from.key) return no('owner', 'a transfer needs a new owner');
  const org = orgKey(ctx.trust, rec.org);
  if (org === null) return no('org', 'the authorising org is not trusted');
  if (ctx.verify(transferMaterial(t, 'from'), t.sigFrom, t.from.key) !== true) return no('from-signature', 'the old owner did not sign');
  if (ctx.verify(transferMaterial(t, 'to'), t.sigTo, t.to.key) !== true) return no('to-signature', 'the new owner did not sign');
  if (ctx.verify(transferMaterial(t, 'org'), t.sigOrg, org) !== true) return no('org-signature', 'the org did not sign');
  return { ok: true };
}

function evalRevoke(state, r, ts, ctx) {
  if (!validRevoke(r)) return no('shape', 'the revocation is malformed');
  if (r.mode === 'authority' && r.effective !== ts) return no('effective', 'authority ends when the entry is recorded');
  if (r.mode === 'compromise' && r.effective > ts) return no('effective', 'a compromise cannot start in the future');
  if (ctx.verify(revokeMaterial(r), r.sig, r.by) !== true) return no('signature', 'the revocation is not signed by its author');
  if (r.scope === 'key') {
    const orgs = ctx.trust && ctx.trust.orgs ? Object.values(ctx.trust.orgs) : [];
    if (r.by !== r.target && !orgs.includes(r.by)) return no('standing', 'only the key itself or an org may withdraw a key');
    return { ok: true };
  }
  const rec = agentOf(state, r.target);
  if (rec === null) return no('unknown', 'no such agent');
  if (![orgKey(ctx.trust, rec.org), rec.owner.key, r.target].includes(r.by)) return no('standing', 'only the org, the owner or the agent itself may revoke an agent');
  return { ok: true };
}

function evalAction(state, b, ts, ctx) {
  if (b === null || typeof b !== 'object') return no('shape', 'the action is malformed');
  const d = decideAction(state, b.request, b.approvals, ts, ctx);
  if (UNRECORDED.includes(d.stage)) return no(d.stage, d.reason);
  return { ok: true, decision: d };
}

/** Would this body be accepted at time ts? → { ok:true, decision? } | { ok:false, stage, reason }. Total. */
export function evaluate(state, kind, body, ts, ctx) {
  try {
    if (!isInt(ts)) return no('clock', 'the time is not an integer');
    if (ts < state.lastTs) return no('clock', 'time cannot run backwards');
    if (kind === 'issue') return evalIssue(state, body, ts, ctx);
    if (kind === 'transfer') return evalTransfer(state, body, ctx);
    if (kind === 'revoke') return evalRevoke(state, body, ts, ctx);
    if (kind === 'action') return evalAction(state, body, ts, ctx);
    return no('kind', 'unknown kind');
  } catch { return no('shape', 'the checkpoint failed closed'); }
}

/** Build the next entry, unsigned: → { ok:true, entry:{seq,ts,prev,kind,body,hash}, decision } | { ok:false, stage, reason }. */
export function prepare(entries, kind, body, ts, ctx) {
  try {
    const state = foldState(entries), ev = evaluate(state, kind, body, ts, ctx);
    if (!ev.ok) return ev;
    const full = kind === 'action' ? { request: body.request, approvals: body.approvals, decision: ev.decision } : body;
    const e = { seq: entries.length, ts, prev: state.head ? state.head.hash : GENESIS, kind, body: full };
    return { ok: true, entry: { ...e, hash: entryHash(e) }, decision: ev.decision || null };
  } catch { return no('shape', 'the checkpoint failed closed'); }
}

/** Append a prepared entry once the recorder has signed its hash → { ok:true, entries } | { ok:false, reason }. */
export function commit(entries, entry, sig, ctx) {
  try {
    const head = entries.length > 0 ? entries[entries.length - 1].hash : GENESIS;
    if (!isSig(sig)) return { ok: false, reason: 'the signature is malformed' };
    if (!exact(entry, ['seq', 'ts', 'prev', 'kind', 'body', 'hash'])) return { ok: false, reason: 'the entry is malformed' };
    if (entry.seq !== entries.length) return { ok: false, reason: 'the entry is not the next one' };
    if (entry.prev !== head) return { ok: false, reason: 'the entry does not follow the head' };
    if (entry.hash !== entryHash(entry)) return { ok: false, reason: 'the hash is not the entry\'s hash' };
    if (ctx.verify(ledgerMaterial(entry.hash), sig, ctx.trust.recorder) !== true) return { ok: false, reason: 'the recorder did not sign this' };
    return { ok: true, entries: [...entries, { ...entry, sig }] };
  } catch { return { ok: false, reason: 'the checkpoint failed closed' }; }
}
