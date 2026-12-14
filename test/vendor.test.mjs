// vendor.test.mjs — every file copied from another repository is byte for byte what vendor/PROVENANCE.json says, and the one
// thing this repository was told not to vendor (LIGHT's dictionary) is not here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';

const root = new URL('../', import.meta.url);
const sha = (p) => createHash('sha256').update(readFileSync(new URL(p, root))).digest('hex');

test('every vendored file is what its provenance says, and says where it came from', () => {
  const prov = JSON.parse(readFileSync(new URL('vendor/PROVENANCE.json', root), 'utf8'));
  assert.equal(Object.keys(prov.files).length, 9);
  assert.deepEqual(Object.keys(prov.thirdParty), ['vendor/pq/mldsa44.mjs', 'vendor/pq/acvp-mldsa44.json']);
  for (const [f, p] of Object.entries(prov.thirdParty)) { assert.equal(sha(f), p.sha256, f + ' drifted from its pin'); assert.match(p.from, /noble|ACVP/, f); }
  assert.match(readFileSync(new URL('vendor/pq/LICENSE-noble', root), 'utf8'), /MIT License/, 'the licence travels with the code');
  for (const [f, p] of Object.entries(prov.files)) { assert.equal(sha(f), p.sha256, f + ' drifted from its pin'); assert.match(p.from, /^sjgant80-hub\//, f); }
});

test('LIGHT: only the pure SHA-256 is vendored, pinned; no dictionary, no codec', () => {
  const src = JSON.parse(readFileSync(new URL('vendor/light/SOURCE.json', root), 'utf8'));
  assert.deepEqual(Object.keys(src.files), ['sha256.mjs']);
  assert.equal(sha('vendor/light/sha256.mjs'), src.files['sha256.mjs']);
  assert.deepEqual(readdirSync(new URL('vendor/light/', root)).sort(), ['NOTICE', 'SOURCE.json', 'sha256.mjs']);
  assert.equal(existsSync(new URL('vendor/light/dict', root)), false);
  assert.match(readFileSync(new URL('vendor/light/NOTICE', root), 'utf8'), /Thomas Frumkin/);
});

test('the kernel has no network, no clock and no randomness of its own', () => {
  for (const f of ['did', 'wire', 'manifest', 'authority', 'ledger', 'audit', 'exposure', 'hash', 'hybrid', 'pq']) {
    const t = readFileSync(new URL(`src/${f}.mjs`, root), 'utf8').replace(/\/\/.*$/gm, '');
    assert.equal(/\bfetch\(|XMLHttpRequest|WebSocket|node:(fs|http|https|net|child_process|crypto)|process\.env|Date\.now|new Date|Math\.random|performance\.now|setTimeout/.test(t), false, f);
  }
});
