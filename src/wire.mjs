// ════════════════════════════════════════════════════════════════
// wire.mjs — every signed message in the system: its shape check and the exact bytes a signature covers.
// Pure, total, browser-safe. Extends perimeter-post's token.mjs (a signed capability, domain-separated, canonical):
// the same discipline, now for seven kinds of message instead of two.
//
//   cert       the org's statement: this agent key, made by this creator, owned by this owner, under this manifest,
//              valid from → until, serial n. Signed by the ORG (the authority), the OWNER and the AGENT itself.
//   creation   the creator's signed statement: "I made this agent, this build". Signed by the CREATOR.
//   transfer   a change of owner: signed by the old owner, the new owner and the org.
//   revoke     a withdrawal of authority, or a report that a key is compromised.
//   approval   one human's signed yes to ONE exact request (named by its digest).
//   request    an agent's ask: an action, an amount in minor units, a counter. Signed by the AGENT.
//
// Money is an integer count of minor units (pence). Time is integer seconds. There are no floats anywhere.
// ════════════════════════════════════════════════════════════════
import { canon, sha } from './hash.mjs';
import { HEX64 } from './did.mjs';
import { isClassicKey, isHybridKey, isClassicSig, isHybridSig } from './hybrid.mjs';

export const DOM = Object.freeze({
  cert: 'ASI/cert/v1\u0000', own: 'ASI/own/v1\u0000', accept: 'ASI/accept/v1\u0000', create: 'ASI/create/v1\u0000',
  transfer: 'ASI/transfer/v1\u0000', revoke: 'ASI/revoke/v1\u0000', approval: 'ASI/approval/v1\u0000',
  req: 'ASI/req/v1\u0000', entry: 'ASI/entry/v1\u0000', ledger: 'ASI/ledger/v1\u0000', manifest: 'ASI/manifest/v1\u0000',
});
export const MAX_APPROVALS = 8, MAX_TEXT = 200, MAX_INT = Number.MAX_SAFE_INTEGER;
const ID = /^[a-zA-Z0-9_.:-]{1,64}$/;
const NAME = /^[a-z][a-z0-9_.:-]{0,63}$/;

export const isInt = (x) => Number.isSafeInteger(x) && x >= 0;
/** A public key: Ed25519 (64 hex) or hybrid (Ed25519 + a commitment to an ML-DSA-44 key), see hybrid.mjs. */
export const isKey = (x) => isClassicKey(x) || isHybridKey(x);
/** A SHA-256 digest: 64 hex. Keys and digests used to share one test; a digest is never a hybrid key. */
export const isHash = (x) => typeof x === 'string' && HEX64.test(x);
/** A signature: Ed25519 (128 hex) or hybrid (Ed25519, the ML-DSA-44 key, the ML-DSA-44 signature). */
export const isSig = (x) => isClassicSig(x) || isHybridSig(x);
export const isId = (x) => typeof x === 'string' && ID.test(x);
export const isName = (x) => typeof x === 'string' && NAME.test(x);
export const isText = (x) => typeof x === 'string' && x.length <= MAX_TEXT;
/** A plain object (not null, not an array) whose own keys are exactly these. */
export const exact = (o, keys) => {
  try {
    if (o === null) return false;
    if (typeof o !== 'object') return false;
    if (Array.isArray(o)) return false;
    const have = Object.keys(o);
    return have.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
  } catch { return false; }
};
const guard = (fn) => { try { return fn() === true; } catch { return false; } };
/** A party is someone with a name and a key: the creator, the owner, the org. */
export const isParty = (p) => guard(() => exact(p, ['id', 'key']) && isId(p.id) && isKey(p.key));

export const CERT_KEYS = ['v', 'serial', 'agent', 'name', 'creator', 'owner', 'org', 'build', 'manifest', 'notBefore', 'expiry', 'predecessor'];
export function validCert(c) {
  return guard(() => {
    if (!exact(c, CERT_KEYS)) return false;
    if (c.v !== 1) return false;
    if (!isInt(c.serial)) return false;
    if (c.serial < 1) return false;
    if (!isKey(c.agent)) return false;
    if (!isId(c.name)) return false;
    if (!isParty(c.creator)) return false;
    if (!isParty(c.owner)) return false;
    if (!isId(c.org)) return false;
    if (!isHash(c.build)) return false;
    if (!isHash(c.manifest)) return false;
    if (!isInt(c.notBefore)) return false;
    if (!isInt(c.expiry)) return false;
    if (!(c.notBefore < c.expiry)) return false;
    if (c.predecessor !== null && !isKey(c.predecessor)) return false;
    return true;
  });
}

export function validCreation(c) {
  return guard(() => exact(c, ['agent', 'build', 'creator', 'createdAt', 'sig']) && isKey(c.agent) && isHash(c.build) && isKey(c.creator) && isInt(c.createdAt) && isSig(c.sig));
}

export function validTransfer(t) {
  return guard(() => exact(t, ['agent', 'n', 'from', 'to', 'sigFrom', 'sigTo', 'sigOrg']) && isKey(t.agent) && isInt(t.n) && isParty(t.from) && isParty(t.to) && isSig(t.sigFrom) && isSig(t.sigTo) && isSig(t.sigOrg));
}

export const SCOPES = ['agent', 'key'], MODES = ['authority', 'compromise'];
export function validRevoke(r) {
  return guard(() => exact(r, ['target', 'scope', 'mode', 'effective', 'by', 'reason', 'sig']) && isKey(r.target) && SCOPES.includes(r.scope) && MODES.includes(r.mode) && isInt(r.effective) && isKey(r.by) && isText(r.reason) && isSig(r.sig));
}

export function validApproval(a) {
  return guard(() => exact(a, ['request', 'approver', 'role', 'expiry', 'sig']) && isHash(a.request) && isKey(a.approver) && isName(a.role) && isInt(a.expiry) && isSig(a.sig));
}

export function validRequest(r) {
  return guard(() => exact(r, ['agent', 'serial', 'action', 'amount', 'counter', 'memo', 'sig']) && isKey(r.agent) && isInt(r.serial) && isName(r.action) && isInt(r.amount) && isInt(r.counter) && isText(r.memo) && isSig(r.sig));
}

// ── the exact bytes each signature covers (domain tag ‖ canonical fields) ─────────────────────────────────────────
export const certMaterial = (c) => DOM.cert + canon(c);
export const certHash = (c) => sha(certMaterial(c));
export const ownMaterial = (c) => DOM.own + certHash(c);
export const acceptMaterial = (c) => DOM.accept + certHash(c);
export const createMaterial = (c) => DOM.create + canon([c.agent, c.build, c.creator, c.createdAt]);
export const transferMaterial = (t, role) => DOM.transfer + canon([role, t.agent, t.n, t.from, t.to]);
export const revokeMaterial = (r) => DOM.revoke + canon([r.target, r.scope, r.mode, r.effective, r.by, r.reason]);
export const approvalMaterial = (a) => DOM.approval + canon([a.request, a.approver, a.role, a.expiry]);
export const reqMaterial = (r) => DOM.req + canon([r.agent, r.serial, r.action, r.amount, r.counter, r.memo]);
/** The name of one exact request: what an approver signs a yes to. */
export const reqDigest = (r) => sha(reqMaterial(r));
