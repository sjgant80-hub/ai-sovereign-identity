// pq.test.mjs — the post-quantum primitive is vendored, not written here, so it is held to outside evidence:
// NIST's published ML-DSA-44 test vectors (ACVP), and a second, unrelated implementation (Node's own OpenSSL ML-DSA).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ML_DSA_44 } from '../vendor/pq/mldsa44.mjs';
import { pqKeypair, pqSign, pqVerify, pqCommit, PQ_CONTEXT } from '../src/pq.mjs';
import { fromHex, toHex } from '../src/did.mjs';
import { sha } from '../src/hash.mjs';

const V = JSON.parse(readFileSync(new URL('../vendor/pq/acvp-mldsa44.json', import.meta.url), 'utf8'));
const lo = (h) => h.toLowerCase(); // NIST writes hex in capitals; this code takes lowercase
const sha256hex = (hex) => crypto.createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');

test('NIST ACVP key generation: 12 seeds give exactly the published public and secret keys', () => {
  assert.equal(V.keyGen.length, 12);
  for (const t of V.keyGen) {
    const k = ML_DSA_44.keygen(fromHex(lo(t.seed)));
    assert.equal(sha256hex(toHex(k.publicKey)), lo(t.pkSha256), 'public key, vector ' + t.tcId);
    assert.equal(sha256hex(toHex(k.secretKey)), lo(t.skSha256), 'secret key, vector ' + t.tcId);
  }
});

test('NIST ACVP signature verification: all 15 vectors, passing and failing, come out as published', () => {
  assert.equal(V.sigVer.length, 15);
  assert.ok(V.sigVer.some((t) => t.testPassed) && V.sigVer.some((t) => !t.testPassed), 'the set holds both kinds');
  for (const t of V.sigVer) {
    let got = false;
    try { got = ML_DSA_44.verify(fromHex(lo(t.signature)), fromHex(lo(t.message)), fromHex(lo(t.pk)), { context: fromHex(lo(t.context)) }) === true; } catch { got = false; }
    assert.equal(got, t.testPassed, 'vector ' + t.tcId);
  }
});

// Node's OpenSSL ML-DSA, reached through DER: SubjectPublicKeyInfo and a seed-form PKCS#8, OID 2.16.840.1.101.3.4.3.17
const OID = Buffer.from('0609608648016503040311', 'hex');
const nativePub = (pkHex) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from('30820532300b', 'hex'), OID, Buffer.from('0382052100', 'hex'), Buffer.from(pkHex, 'hex')]), format: 'der', type: 'spki' });
const nativePriv = (seedHex) => crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('3034020100300b', 'hex'), OID, Buffer.from('04228020', 'hex'), Buffer.from(seedHex, 'hex')]), format: 'der', type: 'pkcs8' });

test('a second implementation agrees: Node\'s OpenSSL ML-DSA and the vendored one verify each other and derive the same key', () => {
  const seed = sha('interop seed'), msg = 'a message the two implementations both read';
  const mine = pqKeypair(seed), priv = nativePriv(seed);
  const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  assert.equal(spki.subarray(spki.length - 1312).toString('hex'), mine.pk, 'the same public key from the same seed');
  const raw = ML_DSA_44.sign(Buffer.from(msg), fromHex(mine.sk), { extraEntropy: false });
  assert.equal(crypto.verify(null, Buffer.from(msg), nativePub(mine.pk), Buffer.from(raw)), true, 'OpenSSL accepts the vendored signature');
  assert.equal(crypto.verify(null, Buffer.from(msg + '!'), nativePub(mine.pk), Buffer.from(raw)), false);
  const theirs = crypto.sign(null, Buffer.from(msg), priv);
  assert.equal(ML_DSA_44.verify(new Uint8Array(theirs), Buffer.from(msg), fromHex(mine.pk)), true, 'the vendored code accepts the OpenSSL signature');
  assert.equal(ML_DSA_44.verify(new Uint8Array(theirs), Buffer.from(msg + '!'), fromHex(mine.pk)), false);
});

test('our signing context is honoured by both implementations, and binds the signature to this system', () => {
  const seed = sha('context seed'), k = pqKeypair(seed), msg = 'bound to a context';
  const sig = pqSign(msg, k.sk);
  assert.equal(pqVerify(msg, sig, k.pk), true);
  assert.equal(ML_DSA_44.verify(fromHex(sig), Buffer.from(msg), fromHex(k.pk)), false, 'no context: not the same signature');
  assert.equal(ML_DSA_44.verify(fromHex(sig), Buffer.from(msg), fromHex(k.pk), { context: Buffer.from('another system') }), false);
  assert.equal(ML_DSA_44.verify(fromHex(sig), Buffer.from(msg), fromHex(k.pk), { context: PQ_CONTEXT }), true);
  const nativeSig = crypto.sign(null, Buffer.from(msg), { key: nativePriv(seed), context: Buffer.from(PQ_CONTEXT) });
  assert.equal(pqVerify(msg, toHex(new Uint8Array(nativeSig)), k.pk), true, 'OpenSSL signs under our context; ours verifies');
  assert.equal(crypto.verify(null, Buffer.from(msg), { key: nativePub(k.pk), context: Buffer.from(PQ_CONTEXT) }, Buffer.from(sig, 'hex')), true, 'and the other way');
});

test('signing: deterministic by default so a recorded run reproduces; hedged on request', () => {
  const k = pqKeypair(sha('determinism')), m = 'same text';
  assert.equal(pqSign(m, k.sk), pqSign(m, k.sk));
  assert.equal(pqSign(m, k.sk, false), pqSign(m, k.sk));
  const h1 = pqSign(m, k.sk, true), h2 = pqSign(m, k.sk, true);
  assert.notEqual(h1, h2, 'a hedged signature differs each time');
  assert.equal(pqVerify(m, h1, k.pk), true);
  assert.equal(pqVerify(m, h2, k.pk), true);
  assert.notEqual(h1, pqSign(m, k.sk));
  assert.equal(pqSign(m, k.sk, 'yes'), pqSign(m, k.sk), 'only true hedges');
});

test('verify is total: wrong sizes, bad hex, the wrong key or text are false, never an exception', () => {
  const k = pqKeypair(sha('total')), s = pqSign('t', k.sk), other = pqKeypair(sha('total 2'));
  assert.equal(pqVerify('t', s, k.pk), true);
  assert.equal(pqVerify('u', s, k.pk), false);
  assert.equal(pqVerify('t', s, other.pk), false);
  assert.equal(pqVerify('t', s.slice(2), k.pk), false);
  assert.equal(pqVerify('t', s, k.pk.slice(2)), false);
  assert.equal(pqVerify('t', 'zz', k.pk), false);
  assert.equal(pqVerify('t', s, 'zz'), false);
  assert.equal(pqVerify('t', s.replace(/^../, (b) => (b === '00' ? '01' : '00')), k.pk), false);
  assert.equal(pqVerify(undefined, s, k.pk), false);
  assert.equal(pqVerify('t', null, k.pk), false);
});

test('the key commitment: 64 hex, tied to the key bytes and to this system\'s tag', () => {
  const k = pqKeypair(sha('commit')), c = pqCommit(k.pk);
  assert.match(c, /^[0-9a-f]{64}$/);
  assert.equal(c, pqCommit(k.pk));
  assert.notEqual(c, pqCommit(pqKeypair(sha('commit 2')).pk));
  assert.notEqual(c, sha256hex(k.pk), 'not the bare hash of the key: it carries a domain tag');
  const flipped = k.pk.replace(/^../, (b) => (b === '00' ? '01' : '00'));
  assert.notEqual(c, pqCommit(flipped));
  assert.equal(pqCommit('not hex'), null);
  assert.equal(pqCommit(7), null);
});

test('a key pair is made from its seed alone: same seed, same keys; different seed, different keys', () => {
  const a = pqKeypair(sha('seed a')), b = pqKeypair(sha('seed a')), c = pqKeypair(sha('seed c'));
  assert.deepEqual(a, b);
  assert.notEqual(a.pk, c.pk);
  assert.equal(a.pk.length, 2624);
  assert.equal(a.sk.length, 5120);
});
