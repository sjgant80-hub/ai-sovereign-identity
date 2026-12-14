// garbage.test.mjs — the never-throw contract. Every exported function that takes outside input is handed hostile values
// in every argument position, and must answer (a no, a null, a deny, a finding) rather than throw.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as did from '../src/did.mjs';
import * as wire from '../src/wire.mjs';
import * as manifest from '../src/manifest.mjs';
import * as authority from '../src/authority.mjs';
import * as ledger from '../src/ledger.mjs';
import * as audit from '../src/audit.mjs';
import * as hash from '../src/hash.mjs';
import { issued, ctx, request, T0 } from './helpers.mjs';

const LEDGER = issued(), STATE = ledger.foldState(LEDGER);
const cyc = {}; cyc.self = cyc; cyc.list = [cyc];
const trap = { get a() { throw new Error('trap'); }, get length() { throw new Error('trap'); } };
const proxy = new Proxy({}, { get() { throw new Error('proxy'); }, ownKeys() { throw new Error('proxy'); }, has() { throw new Error('proxy'); } });
const deep = (n) => { let x = {}; for (let i = 0; i < n; i++) x = { x }; return x; };
const GARBAGE = [undefined, null, 0, -1, 1.5, NaN, Infinity, 2 ** 60, '', 'x', 'ab'.repeat(32), 'z'.repeat(200), [], [[]], {}, { a: 1 }, 10n, true, Symbol('s'), () => 1, cyc, trap, proxy, deep(2000), new Array(5000).fill('x'), new Uint8Array(3), new Date(0), /x/, { __proto__: null }, JSON.parse('{"__proto__":{"x":1}}')];

function hammer(name, fn, arity, prefix = []) {
  test(`${name} never throws`, () => {
    for (const g of GARBAGE) for (const h of [undefined, 'ab'.repeat(32), g]) {
      const args = [...prefix, g, h, g].slice(0, arity);
      try { fn(...args); } catch (e) { assert.fail(`${name}(${[...prefix, g, h, g].slice(0, arity).map((a) => typeof a).join(',')}) threw ${e && e.message}`); }
    }
  });
}
for (const [n, f] of Object.entries({ validCert: wire.validCert, validCreation: wire.validCreation, validTransfer: wire.validTransfer, validRevoke: wire.validRevoke, validApproval: wire.validApproval, validRequest: wire.validRequest,
  isInt: wire.isInt, isKey: wire.isKey, isSig: wire.isSig, isId: wire.isId, isName: wire.isName, isText: wire.isText, isParty: wire.isParty, validManifest: manifest.validManifest })) hammer(n, f, 1);
hammer('exact', wire.exact, 2);
hammer('canon', hash.canon, 1);
hammer('didKey', did.didKey, 1); hammer('parseDidKey', did.parseDidKey, 1); hammer('unbase58', did.unbase58, 1); hammer('fromHex', did.fromHex, 1);
hammer('validEntry', ledger.validEntry, 1);
hammer('validManifest', manifest.validManifest, 1);
hammer('decideAction', authority.decideAction, 5, []);
hammer('decideAction on a real state', (a, b, c) => authority.decideAction(STATE, a, b, c, ctx), 3);
hammer('evaluate', (a, b, c, d) => ledger.evaluate(STATE, a, b, c, d), 4);
hammer('evaluate (garbage state)', (s, k, b, t) => ledger.evaluate(s, k, b, t, ctx), 4);
hammer('prepare', (a, b, c, d) => ledger.prepare(a, b, c, d, ctx), 4);
hammer('prepare (a real ledger, garbage body)', (b, t) => ledger.prepare(LEDGER, 'action', b, t, ctx), 2);
hammer('prepare (each kind, garbage body)', (b, t) => { for (const k of ledger.KINDS) ledger.prepare(LEDGER, k, b, T0 + 1, ctx); }, 2);
hammer('commit', (a, b, c) => ledger.commit(a, b, c, ctx), 3);
hammer('audit', (a, b) => audit.audit(a, ctx, b), 2);
hammer('audit (a real ledger, garbage anchor)', (a) => audit.audit(LEDGER, ctx, a), 1);
hammer('audit (garbage context)', (c) => audit.audit(LEDGER, c), 1);
hammer('whois', (a, b, c) => audit.whois(a, b, c), 3);
hammer('whois on a real ledger', (a, b) => audit.whois(LEDGER, a, b), 2);

test('garbage entries inside an otherwise real ledger are findings, never a throw', () => {
  for (const g of GARBAGE) { const e = [...LEDGER, g]; const a = audit.audit(e, ctx); assert.equal(a.ok, false); }
});
test('garbage requests and approvals are denied', () => {
  const st = STATE;
  for (const g of GARBAGE) { assert.equal(authority.decideAction(st, g, [], T0 + 1, ctx).verdict, 'deny'); assert.notEqual(authority.decideAction(st, request(), [g], T0 + 1, ctx).verdict, 'approve'); }
});
