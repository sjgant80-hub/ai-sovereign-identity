// cell.mjs — this build's three answers for the estate genome's birth check (seed.json, genome/).
//
// judge  its own audit of one ledger { entries, trust, anchor }: verified when the audit is clean; unverified when it finds
//        anything; refused when what is given is not a ledger with a pinned trust.
// lane   in lane when what is given is a ledger: a list of entries and the trust that pins the recorder and the orgs.
// health the repository cannot see its page's visitors or callers from inside it, so it says so.
import { verify as edVerify } from 'node:crypto';
import { audit } from '../src/audit.mjs';
import { isKey } from '../src/wire.mjs';
import { publicFromRaw } from '../src/keys.mjs';

// a verifier that throws is a ledger that does not verify: audit() answers any throw with a finding
const verify = (m, s, p) => edVerify(null, Buffer.from(m), publicFromRaw(Buffer.from(p, 'hex')), Buffer.from(s, 'hex')) === true;
const isLedger = (x) => x !== null && typeof x === 'object' && Array.isArray(x.entries) && x.trust !== null && typeof x.trust === 'object' && isKey(x.trust.recorder) && x.trust.orgs !== null && typeof x.trust.orgs === 'object';

export async function judge(input) {
  if (!isLedger(input)) return 'refused';
  return audit(input.entries, { trust: input.trust, verify }, input.anchor || null).ok ? 'verified' : 'unverified';
}

export async function inLane(input) {
  return isLedger(input);
}

export async function health() {
  return { used: null, dependedOn: null, lastEarned: null };
}
