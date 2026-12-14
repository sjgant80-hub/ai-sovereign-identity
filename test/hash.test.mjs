import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { sha, canon, utf8 } from '../src/hash.mjs';

test('sha is SHA-256 of the UTF-8 bytes, the same as node:crypto, on every kind of text', () => {
  const cases = ['', 'abc', 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(1000), 'é€😀 mixed', '\u0000domain\u0000'];
  for (const s of cases) assert.equal(sha(s), createHash('sha256').update(s, 'utf8').digest('hex'), JSON.stringify(s).slice(0, 30));
  assert.equal(sha('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('utf8 gives the bytes of the text, and text of anything else', () => {
  assert.deepEqual([...utf8('é')], [0xc3, 0xa9]);
  assert.deepEqual([...utf8(12)], [0x31, 0x32]);
});

test('canon sorts keys, is stable under key order, and never throws', () => {
  assert.equal(canon({ b: 1, a: [2, { d: 1, c: 2 }] }), '{"a":[2,{"c":2,"d":1}],"b":1}');
  assert.equal(canon({ a: 1, b: 2 }), canon({ b: 2, a: 1 }));
  assert.equal(canon(undefined), 'null');
  const cyc = {}; cyc.self = cyc;
  assert.equal(typeof canon(cyc), 'string');
  assert.equal(canon(10n), '"10"');
});
