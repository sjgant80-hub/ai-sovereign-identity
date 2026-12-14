// ════════════════════════════════════════════════════════════════
// pq.mjs — the post-quantum half, in one place for Node and the browser alike. ML-DSA-44 (FIPS 204) is NOT written here:
// it is the vendored @noble/post-quantum build (vendor/pq/mldsa44.mjs, pinned by hash, checked against NIST's published test
// vectors and against Node's own OpenSSL ML-DSA in test/pq.test.mjs). This file only turns hex text into the bytes it takes
// and back, fixes the signing context, and names the public-key commitment a hybrid key carries.
// Pure JavaScript, no Node-only calls, so the page inlines it unchanged.
// ════════════════════════════════════════════════════════════════
import { ML_DSA_44 } from '../vendor/pq/mldsa44.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';
import { utf8 } from './hash.mjs';
import { fromHex, toHex } from './did.mjs';

/** FIPS 204 lets a signer bind a context string. This one keeps these signatures from being valid anywhere else. */
export const PQ_CONTEXT = utf8('ASI/hybrid/v1');
const COMMIT_TAG = utf8('ASI/pq-key/ml-dsa-44/v1\u0000');

/** A key pair from a 32-byte seed (64 hex): { pk, sk } as hex. The seed IS the secret: demo seeds are public, on purpose. */
export function pqKeypair(seedHex) {
  const k = ML_DSA_44.keygen(fromHex(seedHex));
  return { pk: toHex(k.publicKey), sk: toHex(k.secretKey) };
}
/** Sign text. Deterministic unless hedged: a recorded run must reproduce byte for byte; a live signer should hedge. */
export function pqSign(material, skHex, hedged = false) {
  return toHex(ML_DSA_44.sign(utf8(material), fromHex(skHex), { context: PQ_CONTEXT, extraEntropy: hedged === true ? undefined : false }));
}
/** Does this ML-DSA-44 signature (hex) verify over this text under this public key (hex)? Never throws. */
export function pqVerify(material, sigHex, pkHex) {
  try {
    return ML_DSA_44.verify(fromHex(sigHex), utf8(material), fromHex(pkHex), { context: PQ_CONTEXT }) === true;
  } catch { return false; }
}
/** The 64-hex commitment to an ML-DSA-44 public key (hex) that goes into a hybrid key. */
export function pqCommit(pkHex) {
  const pk = fromHex(pkHex);
  if (pk === null) return null;
  return hex(sha256(Uint8Array.from([...COMMIT_TAG, ...pk])));
}
