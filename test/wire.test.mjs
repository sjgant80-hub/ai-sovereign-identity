import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validCert, validCreation, validTransfer, validRevoke, validApproval, validRequest, exact, isParty, isInt, isKey, isHash, isSig, isId, isName, isText, MAX_INT,
  certMaterial, certHash, ownMaterial, acceptMaterial, createMaterial, transferMaterial, revokeMaterial, approvalMaterial, reqMaterial, reqDigest, DOM, MAX_TEXT } from '../src/wire.mjs';
import { cert, creation, request, approval, revokeBody, transferBody, AGENT, MGR1, CREATOR, T0 } from './helpers.mjs';

const clone = (x) => JSON.parse(JSON.stringify(x));
/** every fault must make the validator say no; the untouched base must say yes */
function table(name, valid, base, faults) {
  test(name, () => {
    assert.equal(valid(base()), true, 'the base is valid');
    for (const [label, f] of faults) { const x = clone(base()); const r = f(x); assert.equal(valid(r === undefined ? x : r), false, label); }
  });
}
const K = 'ab'.repeat(32), S = 'cd'.repeat(64);

test('primitives: each says yes to the good and no to every neighbour', () => {
  assert.equal(isInt(0) && isInt(5) && isInt(MAX_INT), true);
  for (const bad of [-1, 1.5, MAX_INT + 1, NaN, Infinity, '1', null, undefined, 10n]) assert.equal(isInt(bad), false, String(bad));
  assert.equal(isKey(K), true); assert.equal(isKey('AB'.repeat(32)), false); assert.equal(isKey(K + '0'), false); assert.equal(isKey(K.slice(2)), false); assert.equal(isKey(5), false);
  const HK = K + '+' + K2, HS = S + '+' + 'c'.repeat(2624) + '+' + 'd'.repeat(4840);
  assert.equal(isKey(HK), true); assert.equal(isKey(K + '+'), false); assert.equal(isKey(HK + '0'), false); assert.equal(isKey(S), false);
  assert.equal(isHash(K), true); assert.equal(isHash(HK), false); assert.equal(isHash(K + '0'), false); assert.equal(isHash(5), false); assert.equal(isHash('AB'.repeat(32)), false);
  assert.equal(isSig(HS), true); assert.equal(isSig(HS.slice(1)), false); assert.equal(isSig(S + '+' + 'c'.repeat(2624)), false);
  assert.equal(isSig(S), true); assert.equal(isSig(S + '0'), false); assert.equal(isSig(S.slice(2)), false); assert.equal(isSig(K), false); assert.equal(isSig(null), false);
  assert.equal(isId('a'), true); assert.equal(isId('a.b:c_d-9'), true); assert.equal(isId('a'.repeat(64)), true);
  assert.equal(isId('a'.repeat(65)), false); assert.equal(isId(''), false); assert.equal(isId('a b'), false); assert.equal(isId(5), false);
  assert.equal(isName('a'), true); assert.equal(isName('procure.spend'), true); assert.equal(isName('a'.repeat(64)), true);
  assert.equal(isName('a'.repeat(65)), false); assert.equal(isName('Abc'), false); assert.equal(isName('1abc'), false); assert.equal(isName(''), false);
  assert.equal(isText(''), true); assert.equal(isText('x'.repeat(MAX_TEXT)), true); assert.equal(isText('x'.repeat(MAX_TEXT + 1)), false); assert.equal(isText(5), false);
  assert.equal(exact({ a: 1, b: 2 }, ['a', 'b']), true); assert.equal(exact({ a: 1 }, ['a', 'b']), false); assert.equal(exact({ a: 1, b: 2, c: 3 }, ['a', 'b']), false);
  assert.equal(exact({ a: 1, c: 2 }, ['a', 'b']), false); assert.equal(exact([], []), false); assert.equal(exact(null, []), false); assert.equal(exact('x', []), false);
  assert.equal(isParty({ id: 'x', key: K }), true); assert.equal(isParty({ id: 'x', key: K, z: 1 }), false); assert.equal(isParty({ id: 'x y', key: K }), false); assert.equal(isParty({ id: 'x', key: 'k' }), false);
});

table('validCert', validCert, () => cert(), [
  ['extra field', (x) => { x.extra = 1; }], ['missing field', (x) => { delete x.name; }], ['v 2', (x) => { x.v = 2; }], ['serial 0', (x) => { x.serial = 0; }], ['serial float', (x) => { x.serial = 1.5; }],
  ['agent not hex', (x) => { x.agent = 'zz'; }], ['name bad', (x) => { x.name = 'a b'; }], ['creator bad', (x) => { x.creator = { id: 'x' }; }], ['owner bad', (x) => { x.owner.key = 'k'; }],
  ['org bad', (x) => { x.org = ''; }], ['build bad', (x) => { x.build = 'k'; }], ['manifest bad', (x) => { x.manifest = 'k'; }], ['notBefore neg', (x) => { x.notBefore = -1; }],
  ['expiry str', (x) => { x.expiry = '5'; }], ['expiry equals notBefore', (x) => { x.expiry = x.notBefore; }], ['expiry before notBefore', (x) => { x.expiry = x.notBefore - 1; }],
  ['predecessor bad', (x) => { x.predecessor = 'k'; }], ['predecessor undefined', (x) => { x.predecessor = undefined; }], ['null', () => null], ['array', () => []], ['string', () => 'x'],
]);
test('validCert accepts a predecessor key and one second of validity', () => {
  assert.equal(validCert(cert({ predecessor: K })), true);
  assert.equal(validCert(cert({ expiry: T0 + 1 })), true);
});

table('validCreation', validCreation, () => creation(cert()), [
  ['extra', (x) => { x.extra = 1; }], ['agent', (x) => { x.agent = 'k'; }], ['build', (x) => { x.build = 'k'; }], ['creator', (x) => { x.creator = 'k'; }], ['createdAt', (x) => { x.createdAt = -1; }], ['sig', (x) => { x.sig = 'k'; }], ['null', () => null],
]);
table('validTransfer', validTransfer, () => transferBody(), [
  ['extra', (x) => { x.extra = 1; }], ['agent', (x) => { x.agent = 'k'; }], ['n', (x) => { x.n = -1; }], ['from', (x) => { x.from = 'x'; }], ['to', (x) => { x.to = { id: 'x' }; }],
  ['sigFrom', (x) => { x.sigFrom = 'k'; }], ['sigTo', (x) => { x.sigTo = 'k'; }], ['sigOrg', (x) => { x.sigOrg = 'k'; }], ['null', () => null],
]);
table('validRevoke', validRevoke, () => revokeBody(), [
  ['extra', (x) => { x.extra = 1; }], ['target', (x) => { x.target = 'k'; }], ['scope', (x) => { x.scope = 'world'; }], ['mode', (x) => { x.mode = 'soft'; }], ['effective', (x) => { x.effective = -2; }],
  ['by', (x) => { x.by = 'k'; }], ['reason', (x) => { x.reason = 5; }], ['reason long', (x) => { x.reason = 'x'.repeat(MAX_TEXT + 1); }], ['sig', (x) => { x.sig = 'k'; }], ['null', () => null],
]);
test('validRevoke accepts both scopes and both modes', () => {
  for (const scope of ['agent', 'key']) for (const mode of ['authority', 'compromise']) assert.equal(validRevoke(revokeBody({ scope, mode })), true, scope + mode);
});
table('validApproval', validApproval, () => approval(request(), MGR1), [
  ['extra', (x) => { x.extra = 1; }], ['request', (x) => { x.request = 'k'; }], ['approver', (x) => { x.approver = 'k'; }], ['role', (x) => { x.role = 'Manager'; }], ['expiry', (x) => { x.expiry = -1; }], ['sig', (x) => { x.sig = 'k'; }], ['null', () => null],
]);
table('validRequest', validRequest, () => request(), [
  ['extra', (x) => { x.extra = 1; }], ['agent', (x) => { x.agent = 'k'; }], ['serial', (x) => { x.serial = -1; }], ['action', (x) => { x.action = 'A b'; }], ['amount float', (x) => { x.amount = 0.5; }],
  ['amount neg', (x) => { x.amount = -1; }], ['counter', (x) => { x.counter = '1'; }], ['memo', (x) => { x.memo = 5; }], ['memo long', (x) => { x.memo = 'x'.repeat(MAX_TEXT + 1); }], ['sig', (x) => { x.sig = 'k'; }], ['null', () => null],
]);

test('hostile objects are simply invalid, never an exception', () => {
  const trap = { get v() { throw new Error('boom'); } };
  for (const f of [validCert, validCreation, validTransfer, validRevoke, validApproval, validRequest]) { assert.equal(f(trap), false); assert.equal(f(undefined), false); assert.equal(f(10n), false); }
});

test('signing materials: a domain tag plus the exact fields, so no two kinds can be confused and no field can change', () => {
  const c = cert(), r = request(), a = approval(r, MGR1), rv = revokeBody(), t = transferBody(), cr = creation(c);
  const mats = [certMaterial(c), ownMaterial(c), acceptMaterial(c), createMaterial(cr), transferMaterial(t, 'from'), transferMaterial(t, 'to'), transferMaterial(t, 'org'), revokeMaterial(rv), approvalMaterial(a), reqMaterial(r)];
  assert.equal(new Set(mats).size, mats.length, 'all different');
  for (const m of mats) assert.ok(m.includes('\u0000'));
  assert.ok(certMaterial(c).startsWith(DOM.cert)); assert.ok(reqMaterial(r).startsWith(DOM.req)); assert.ok(approvalMaterial(a).startsWith(DOM.approval));
  assert.ok(ownMaterial(c).startsWith(DOM.own)); assert.ok(acceptMaterial(c).startsWith(DOM.accept)); assert.ok(createMaterial(cr).startsWith(DOM.create));
  assert.ok(transferMaterial(t, 'from').startsWith(DOM.transfer)); assert.ok(revokeMaterial(rv).startsWith(DOM.revoke));
  assert.equal(certHash(c).length, 64);
  assert.equal(reqDigest(r), reqDigest({ ...r, sig: 'x' }), 'the signature is not part of the digest');
  assert.notEqual(certHash(c), certHash({ ...c, serial: 2 }));
});
const K2 = 'ef'.repeat(32);
test('each field of a request, an approval, a revocation, a creation and a transfer is covered by its signature', () => {
  const r = request(), a = approval(r, MGR1), rv = revokeBody(), t = transferBody(), cr = creation(cert());
  for (const [k, v] of [['agent', K2], ['serial', 2], ['action', 'x.y'], ['amount', 7], ['counter', 9], ['memo', 'other']]) assert.notEqual(reqMaterial({ ...r, [k]: v }), reqMaterial(r), k);
  for (const [k, v] of [['request', K2], ['approver', K2], ['role', 'zz'], ['expiry', 1]]) assert.notEqual(approvalMaterial({ ...a, [k]: v }), approvalMaterial(a), k);
  for (const [k, v] of [['target', K2], ['scope', 'key'], ['mode', 'compromise'], ['effective', 1], ['by', K2], ['reason', 'zz']]) assert.notEqual(revokeMaterial({ ...rv, [k]: v }), revokeMaterial(rv), k);
  for (const [k, v] of [['agent', K2], ['build', K2], ['creator', K2], ['createdAt', 1]]) assert.notEqual(createMaterial({ ...cr, [k]: v }), createMaterial(cr), k);
  for (const [k, v] of [['agent', K2], ['n', 5], ['from', { id: 'z', key: K2 }], ['to', { id: 'z', key: K2 }]]) assert.notEqual(transferMaterial({ ...t, [k]: v }, 'from'), transferMaterial(t, 'from'), k);
  for (const k of ['serial', 'agent', 'name', 'org', 'build', 'manifest', 'notBefore', 'expiry', 'predecessor']) assert.notEqual(certMaterial({ ...cert(), [k]: k === 'name' || k === 'org' ? 'zz' : (typeof cert()[k] === 'number' ? 3 : K2) }), certMaterial(cert()), k);
});

test('an object that throws when read is invalid, never valid (every validator, and exact)', () => {
  const proxy = new Proxy({}, { ownKeys() { throw new Error('x'); }, get() { throw new Error('x'); } });
  assert.equal(exact(proxy, []), false); assert.equal(exact(proxy, ['a']), false); assert.equal(exact({ a: 1 }, undefined), false);
  const bad = (good, key) => { const t = { ...good }; Object.defineProperty(t, key, { get() { throw new Error('x'); }, enumerable: true }); return t; };
  assert.equal(validCert(bad(cert(), 'serial')), false); assert.equal(validCreation(bad(creation(cert()), 'agent')), false); assert.equal(validTransfer(bad(transferBody(), 'n')), false);
  assert.equal(validRevoke(bad(revokeBody(), 'scope')), false); assert.equal(validApproval(bad(approval(request(), MGR1), 'role')), false); assert.equal(validRequest(bad(request(), 'amount')), false);
  assert.equal(isParty(bad({ id: 'x', key: 'ab'.repeat(32) }, 'id')), false);
});
