// hybrid.test.mjs — the format and the "both must hold" rule, with stub primitives so every branch is pinned,
// then once with the real Ed25519 and ML-DSA-44.
import test from 'node:test';
import assert from 'node:assert/strict';
import { isClassicKey, isHybridKey, isClassicSig, isHybridSig, edPart, hybridKey, hybridSig, makeVerify, PQ_PK_BYTES, PQ_SIG_BYTES } from '../src/hybrid.mjs';
import { hkp, kp, verify as edVerify, hybridVerify } from './helpers.mjs';
import { pqVerify, pqCommit } from '../src/pq.mjs';

const A = 'a'.repeat(64), B = 'b'.repeat(64), E = 'e'.repeat(128), PK = 'c'.repeat(PQ_PK_BYTES * 2), PS = 'd'.repeat(PQ_SIG_BYTES * 2);
const HK = A + '+' + B, HS = E + '+' + PK + '+' + PS;

test('the sizes are those of Ed25519 and ML-DSA-44 (FIPS 204)', () => {
  assert.equal(PQ_PK_BYTES, 1312);
  assert.equal(PQ_SIG_BYTES, 2420);
});

test('what is a key and what is a signature: exact lengths, lowercase hex, one plus sign', () => {
  assert.equal(isClassicKey(A), true);
  assert.equal(isClassicKey(A + '0'), false);
  assert.equal(isClassicKey(A.slice(1)), false);
  assert.equal(isClassicKey(A.toUpperCase()), false);
  assert.equal(isClassicKey(HK), false);
  assert.equal(isClassicKey(7), false);
  assert.equal(isHybridKey(HK), true);
  assert.equal(isHybridKey(A), false);
  assert.equal(isHybridKey(A + '+' + B.slice(1)), false);
  assert.equal(isHybridKey(A.slice(1) + '+' + B), false);
  assert.equal(isHybridKey(A + '-' + B), false);
  assert.equal(isHybridKey(HK + '+' + B), false);
  assert.equal(isHybridKey(null), false);
  assert.equal(isClassicSig(E), true);
  assert.equal(isClassicSig(E.slice(1)), false);
  assert.equal(isClassicSig(E + '0'), false);
  assert.equal(isClassicSig(HS), false);
  assert.equal(isClassicSig(undefined), false);
  assert.equal(isHybridSig(HS), true);
  assert.equal(isHybridSig(E), false);
  assert.equal(isHybridSig(E + '+' + PK.slice(1) + '+' + PS), false);
  assert.equal(isHybridSig(E + '+' + PK + '+' + PS.slice(1)), false);
  assert.equal(isHybridSig(E.slice(1) + '+' + PK + '+' + PS), false);
  assert.equal(isHybridSig(E + '+' + PK), false);
  assert.equal(isHybridSig(HS + '0'), false);
  assert.equal(isHybridSig({}), false);
});

test('the Ed25519 half of a key, and building a hybrid key and signature from parts', () => {
  assert.equal(edPart(A), A);
  assert.equal(edPart(HK), A);
  assert.equal(edPart(A + 'x'), null);
  assert.equal(edPart('+' + B), null);
  assert.equal(edPart(5), null);
  assert.equal(hybridKey(A, B), HK);
  assert.equal(hybridKey(A, B.slice(1)), null);
  assert.equal(hybridKey(A.slice(1), B), null);
  assert.equal(hybridKey(HK, B), null);
  assert.equal(hybridSig(E, PK, PS), HS);
  assert.equal(hybridSig(E, PK, PS.slice(1)), null);
  assert.equal(hybridSig(E, PK.slice(1), PS), null);
  assert.equal(hybridSig(E.slice(1), PK, PS), null);
});

// stub primitives that record what they were asked and answer as told
const rig = (over = {}) => {
  const calls = [];
  const p = { edOk: true, pqOk: true, commitOf: B, ...over };
  const v = makeVerify({
    ed: (...a) => { calls.push(['ed', ...a]); if (p.edThrows) throw new Error('x'); return p.edOk; },
    pq: (...a) => { calls.push(['pq', ...a]); return p.pqOk; },
    commit: (pk) => { calls.push(['commit', pk]); return p.commitOf; },
    requirePq: p.requirePq,
  });
  return { v, calls };
};

test('a classic key: its Ed25519 signature decides, and only a classic signature will do', () => {
  const { v, calls } = rig();
  assert.equal(v('m', E, A), true);
  assert.deepEqual(calls, [['ed', 'm', E, A]]);
  assert.equal(rig({ edOk: false }).v('m', E, A), false);
  assert.equal(rig().v('m', HS, A), false, 'a hybrid signature does not stand in for a classic one');
  assert.equal(rig().v('m', 'zz', A), false);
});

test('requirePq refuses every classic key, however good its signature', () => {
  assert.equal(rig({ requirePq: true }).v('m', E, A), false);
  assert.equal(rig({ requirePq: false }).v('m', E, A), true);
  assert.equal(rig({ requirePq: true }).v('m', HS, HK), true, 'a hybrid key still passes');
});

test('a hybrid key needs BOTH signatures, the right commitment, and a hybrid signature', () => {
  const ok = rig();
  assert.equal(ok.v('m', HS, HK), true);
  assert.deepEqual(ok.calls, [['commit', PK], ['ed', 'm', E, A], ['pq', 'm', PS, PK]]);
  assert.equal(rig({ edOk: false }).v('m', HS, HK), false, 'Ed25519 broken: refused');
  assert.equal(rig({ pqOk: false }).v('m', HS, HK), false, 'ML-DSA broken: refused');
  assert.equal(rig({ edOk: false, pqOk: false }).v('m', HS, HK), false);
  const swapped = rig({ commitOf: A });
  assert.equal(swapped.v('m', HS, HK), false, 'a post-quantum key the key did not commit to');
  assert.deepEqual(swapped.calls, [['commit', PK]], 'nothing else is checked once the commitment fails');
  assert.equal(rig().v('m', E, HK), false, 'a classic signature cannot stand in for a hybrid one: no downgrade');
  assert.equal(rig().v('m', HS, 'nonsense'), false);
  assert.equal(rig().v('m', 'nonsense', HK), false);
});

test('only === true counts, and nothing throws', () => {
  assert.equal(rig({ edOk: 'yes' }).v('m', E, A), false);
  assert.equal(rig({ edOk: 1 }).v('m', HS, HK), false);
  assert.equal(rig({ pqOk: 'yes' }).v('m', HS, HK), false);
  assert.equal(rig({ edThrows: true }).v('m', E, A), false);
  assert.equal(rig({ edThrows: true }).v('m', HS, HK), false);
  assert.equal(rig().v(42, E, A), false);
  assert.equal(rig().v(undefined, HS, HK), false);
  const boom = makeVerify({ ed: () => true, pq: () => true, commit: () => { throw new Error('x'); } });
  assert.equal(boom('m', HS, HK), false);
  assert.equal(makeVerify({ ed: () => true, pq: () => true, commit: () => B })('m', HS, HK), true, 'requirePq defaults to off');
});

test('with the real primitives: a hybrid key signs, and every part of it matters', () => {
  const k = hkp(21), v = hybridVerify(true);
  const s = k.sign('pay 500');
  assert.equal(v('pay 500', s, k.pub), true);
  assert.equal(v('pay 501', s, k.pub), false);
  const [e, pk, ps] = s.split('+');
  assert.equal(v('pay 500', [e.replace(/^./, (c) => (c === '0' ? '1' : '0')), pk, ps].join('+'), k.pub), false, 'a flipped Ed25519 signature');
  assert.equal(v('pay 500', [e, pk, ps.replace(/^./, (c) => (c === '0' ? '1' : '0'))].join('+'), k.pub), false, 'a flipped ML-DSA signature');
  const other = hkp(22), os = other.sign('pay 500').split('+');
  assert.equal(v('pay 500', [e, os[1], os[2]].join('+'), k.pub), false, 'someone else\'s post-quantum key and signature on this key');
  assert.equal(v('pay 500', [e, pk, os[2]].join('+'), k.pub), false, 'someone else\'s ML-DSA signature');
  const classic = kp(21);
  assert.equal(v('pay 500', classic.sign('pay 500'), classic.pub), false, 'requirePq: a plain Ed25519 key is refused');
  assert.equal(hybridVerify(false)('pay 500', classic.sign('pay 500'), classic.pub), true, 'unless the deployment still allows them');
  assert.equal(pqCommit(pk), k.pub.split('+')[1]);
  assert.equal(pqVerify('pay 500', ps, pk), true);
  assert.equal(edVerify('pay 500', e, k.pub.slice(0, 64)), true);
});
