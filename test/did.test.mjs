import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toHex, fromHex, base58, unbase58, didKey, parseDidKey, PREFIX, HEX64 } from '../src/did.mjs';

const KEY = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';   // RFC 8032 test 1 public key
const b = (h) => fromHex(h);

test('toHex pads every byte to two digits', () => {
  assert.equal(toHex(Uint8Array.of(0, 15, 16, 255)), '000f10ff');
  assert.equal(toHex(new Uint8Array(0)), '');
});

test('fromHex accepts only an even run of lowercase hex', () => {
  assert.deepEqual([...fromHex('000f10ff')], [0, 15, 16, 255]);
  assert.equal(fromHex('').length, 0);
  for (const bad of ['0', 'abc', '0G', 'AB', '0x00', ' 00', 7, null, undefined, {}]) assert.equal(fromHex(bad), null, String(bad));
});

test('base58 matches the published vectors, including leading zeros', () => {
  const v = [['', ''], ['61', '2g'], ['626262', 'a3gV'], ['636363', 'aPEr'], ['516b6fcd0f', 'ABnLTmg'], ['572e4794', '3EFU7m'], ['10c8511e', 'Rt5zm'], ['00000000000000000000', '1111111111'], ['00', '1'], ['0000287fb4cd', '11233QC4']];
  for (const [h, s] of v) { assert.equal(base58(b(h)), s, h); assert.equal(toHex(unbase58(s)), h, s); }
  assert.equal(base58(new TextEncoder().encode('Hello World!')), '2NEpo7TZRRrLZSi2U');
});

test('unbase58 refuses text outside the alphabet and non-text', () => {
  for (const bad of ['0', 'O', 'I', 'l', '2g!', ' ', 'a b', 5, null, undefined]) assert.equal(unbase58(bad), null, String(bad));
  assert.equal(toHex(unbase58('21')), '3a', 'a 1 after the first digit is the digit zero, not a leading zero byte');
  assert.equal(toHex(unbase58('2g')), '61');
});

test('base58 round-trips random bytes of every small length', () => {
  let x = 12345;
  const rnd = () => (x = (x * 1103515245 + 12345) & 0x7fffffff) & 255;
  for (let n = 0; n < 40; n++) for (let t = 0; t < 4; t++) {
    const bytes = Uint8Array.from({ length: n }, () => (t === 0 ? 0 : rnd()));
    assert.deepEqual([...unbase58(base58(bytes))], [...bytes]);
  }
});

test('didKey is the W3C did:key of an Ed25519 key, and parses back', () => {
  assert.equal(didKey(KEY), 'did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw');
  assert.equal(didKey(KEY + '+' + 'ab'.repeat(32)), didKey(KEY), 'a hybrid key is named by its Ed25519 half');
  assert.equal(didKey(KEY + '+' + 'ab'.repeat(31)), null);
  assert.equal(parseDidKey('did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw'), KEY);
  assert.equal(parseDidKey(didKey('00'.repeat(32))), '00'.repeat(32));
  assert.equal(parseDidKey(didKey('ff'.repeat(32))), 'ff'.repeat(32));
  assert.ok(didKey('ab'.repeat(32)).startsWith(PREFIX + '6Mk'));
  assert.match(KEY, HEX64);
});

test('didKey refuses anything that is not a 32-byte lowercase hex key', () => {
  for (const bad of ['', 'ab', 'AB'.repeat(32), 'ab'.repeat(33), 'zz'.repeat(32), null, undefined, 5, {}]) assert.equal(didKey(bad), null, String(bad));
});

test('parseDidKey refuses every deviation, one at a time', () => {
  const good = didKey(KEY), body = good.slice(PREFIX.length);
  assert.equal(parseDidKey(good), KEY);
  assert.equal(parseDidKey('did:web:z' + body), null, 'another method');
  assert.equal(parseDidKey('did:key:' + body), null, 'no multibase z');
  assert.equal(parseDidKey(PREFIX + '0' + body), null, 'a character outside the alphabet');
  assert.equal(parseDidKey(PREFIX + body.slice(1)), null, 'wrong length');
  assert.equal(parseDidKey(PREFIX + body + '2'), null, 'wrong length, longer');
  assert.equal(parseDidKey(PREFIX + base58(Uint8Array.of(0xec, 0x01, ...b(KEY)))), null, 'wrong first multicodec byte');
  assert.equal(parseDidKey(PREFIX + base58(Uint8Array.of(0xed, 0x02, ...b(KEY)))), null, 'wrong second multicodec byte');
  assert.equal(parseDidKey(PREFIX + base58(Uint8Array.of(0xed, 0x01, ...b(KEY)))), KEY);
  for (const bad of [null, undefined, 5, {}, '', 'did:key:z']) assert.equal(parseDidKey(bad), null, String(bad));
});
