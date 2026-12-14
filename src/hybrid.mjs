// ════════════════════════════════════════════════════════════════
// hybrid.mjs — a key and a signature that are BOTH Ed25519 and a post-quantum signature (ML-DSA-44, FIPS 204).
// Pure and total. No cryptography is written here: the two signature checks and the hash are injected, so this file only
// holds the format and the rule "both must hold".
//
//   classic key   64 hex          an Ed25519 public key                                   (the old format, still valid)
//   hybrid key    64 hex + "+" + 64 hex   the Ed25519 public key, then the SHA-256 commitment to the ML-DSA-44 public key
//   classic sig   128 hex         an Ed25519 signature
//   hybrid sig    128 hex + "+" + 2624 hex + "+" + 4840 hex   the Ed25519 signature, the ML-DSA-44 public key, the ML-DSA-44 signature
//
// A hybrid key is a promise made by its owner at issue time: "my signatures carry an Ed25519 signature AND an ML-DSA one
// under the key this commitment names". makeVerify holds them to it: a hybrid key is accepted only with a hybrid signature
// whose post-quantum key matches the commitment, and only when BOTH signatures verify. So a machine that breaks Ed25519
// still cannot forge as a hybrid key (it has no ML-DSA signature), and a flaw in the new scheme alone cannot either.
// A deployment that wants no classical keys at all sets requirePq: every classic key then fails.
// ════════════════════════════════════════════════════════════════
const H64 = '[0-9a-f]{64}';
export const PQ_PK_BYTES = 1312, PQ_SIG_BYTES = 2420;
const CLASSIC_KEY = new RegExp('^' + H64 + '$');
const HYBRID_KEY = new RegExp('^' + H64 + '\\+' + H64 + '$');
const CLASSIC_SIG = /^[0-9a-f]{128}$/;
const HYBRID_SIG = new RegExp('^[0-9a-f]{128}\\+[0-9a-f]{' + PQ_PK_BYTES * 2 + '}\\+[0-9a-f]{' + PQ_SIG_BYTES * 2 + '}$');

export const isClassicKey = (x) => typeof x === 'string' && CLASSIC_KEY.test(x);
export const isHybridKey = (x) => typeof x === 'string' && HYBRID_KEY.test(x);
export const isClassicSig = (x) => typeof x === 'string' && CLASSIC_SIG.test(x);
export const isHybridSig = (x) => typeof x === 'string' && HYBRID_SIG.test(x);

/** The Ed25519 half of a key, classic or hybrid, or null for anything else. */
export const edPart = (key) => (isClassicKey(key) || isHybridKey(key) ? key.slice(0, 64) : null);
/** A hybrid key from its two halves, or null when either is not 64 lowercase hex. */
export function hybridKey(edHex, commitHex) {
  if (!isClassicKey(edHex) || !isClassicKey(commitHex)) return null;
  return edHex + '+' + commitHex;
}
/** A hybrid signature from its three parts, or null when they do not have the right shape. */
export function hybridSig(edSig, pqPk, pqSig) {
  const s = [edSig, pqPk, pqSig].join('+');
  return isHybridSig(s) ? s : null;
}

/**
 * makeVerify({ ed, pq, commit, requirePq }) → verify(material, sig, key) → boolean. Total: never throws, never returns a
 * non-boolean. ed(material, sig128, key64), pq(material, sigHex, pkHex) and commit(pkHex) → 64 hex are the injected
 * primitives (each may throw or return anything: only === true counts).
 */
export function makeVerify({ ed, pq, commit, requirePq = false }) {
  return (material, sig, key) => {
    try {
      if (typeof material !== 'string') return false;
      if (isClassicKey(key)) return requirePq === true ? false : isClassicSig(sig) && ed(material, sig, key) === true;
      if (!isHybridKey(key) || !isHybridSig(sig)) return false;
      const [edKey, want] = key.split('+'), [edSig, pk, pqSig] = sig.split('+');
      if (commit(pk) !== want) return false;
      const first = ed(material, edSig, edKey) === true, second = pq(material, pqSig, pk) === true;
      return first && second;
    } catch { return false; }
  };
}
