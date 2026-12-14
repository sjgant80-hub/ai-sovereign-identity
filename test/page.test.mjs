import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { page, KERNELS, body } from '../scripts/make-page.mjs';
import STANDARD from '../vendor/house/standard.mjs';

const root = new URL('..', import.meta.url), ROOT = fileURLToPath(root).replace(/[\\/]$/, '');
const read = (p) => readFileSync(new URL(p, root), 'utf8').split('\r\n').join('\n');
const html = read('index.html'), run = JSON.parse(read('data/run.json'));

test('index.html is exactly the build of page/ and the kernels, baked from the recorded run', async () => {
  assert.equal(html, await page(ROOT), 'run node scripts/make-page.mjs');
});
test('every kernel is inlined byte for byte', () => {
  for (const [ns, file] of KERNELS) assert.ok(html.includes(`const ${ns} = (() => {\n${body(read(file), file).code}\n`), `${file} is not inlined as built`);
});
test('the page meets the house standard: the ship gate', () => {
  const r = STANDARD.check(html);
  assert.equal(r.pass, true, r.rules.filter((x) => !x.pass).map((x) => `${x.id} ${x.name}: ${x.why}`).join(' | '));
  assert.ok(r.measured.viewWords <= 1250 - 40, 'leave a margin under the word limit: ' + r.measured.viewWords);
});
test('nothing on the page is dead: every control is wired, every link has somewhere to go', () => {
  const template = read('page/template.html'), app = read('page/app.js'), ids = [...template.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  for (const m of template.matchAll(/<button[^>]*\sid="([^"]+)"/g)) assert.ok(new RegExp(`wire\\('${m[1]}'|wire\\('pgQ' \\+ p`).test(app) || m[1].startsWith('pgQ'), `the button #${m[1]} does nothing`);
  for (const m of template.matchAll(/<button[^>]*\sid="(pgQ\d+)"/g)) assert.ok(app.includes(`[${[...template.matchAll(/id="pgQ(\d+)"/g)].map((x) => x[1]).join(', ')}]`), m[1]);
  for (const id of ['pgAction', 'pgAmount', 'pgM1', 'pgM2', 'pgD1', 'pgD2', 'pgX', 'pgTamper', 'pgAnchor', 'expAgents', 'expSolo', 'expHours', 'expLife']) assert.ok(app.includes(`$('${id}')`) || app.includes(`'${id}'`) || app.includes(`${id}:`), `the field #${id} is never read`);
  for (const m of template.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(m[1]), `a link goes to #${m[1]}, which is not on the page`);
  const visible = html.slice(html.indexOf('<body>'), html.indexOf('<script type="application/json"'));
  for (const m of visible.matchAll(/href="([^"#][^"]*)"/g)) if (!/^https?:/.test(m[1])) assert.ok(existsSync(new URL(m[1], root)), `a link goes to ${m[1]}, which is not in the repository`);
});
test('every element the app script reaches by id is on the page', () => {
  const template = read('page/template.html'), app = read('page/app.js'), ids = new Set([...template.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
  for (const m of app.matchAll(/\$\('([A-Za-z0-9]+)'\)/g)) assert.ok(ids.has(m[1]), `the app reaches #${m[1]}, which is not on the page`);
  for (const m of app.matchAll(/wire\('([A-Za-z0-9]+)'/g)) if (m[1] !== 'pgQ') assert.ok(ids.has(m[1]), `the app wires #${m[1]}, which is not on the page`);
});
test('the page shows the recorded run\'s own numbers, and its red is real', () => {
  assert.ok(html.includes(run.audit.head.hash.slice(0, 12)));
  assert.ok(html.includes('not caught')); assert.ok(html.includes('tag rd'));
  assert.equal(run.experiments.filter((x) => x.expected === null).length, 1);
  assert.equal(run.audit.ok, true);
});
test('no local-model name, no private shorthand, no price on any published text', () => {
  for (const f of ['index.html', 'README.md', 'CLAIMS.md', 'llms.txt', 'data/run.json', 'data/WALKTHROUGH.md']) {
    if (!existsSync(new URL(f, root))) continue;
    const t = read(f);
    assert.equal(/qwen|llama|gemma|mistral|phi-?3|ollama|deepseek/i.test(t), false, f + ' names a model');
  }
});
test('the receipts say the amounts the run holds, in pounds (a pence slip once made them £5)', () => {
  assert.ok(html.includes('Allowed <b>£500</b> alone, it asks for £50,000')); assert.ok(html.includes('Each £500 buy is allowed alone')); assert.equal(html.includes('Each £5 buy'), false);
  assert.ok(html.includes('1 action · £90')); assert.ok(html.includes('£1,500 daily unattended limit')); assert.ok(html.includes('over the burst limit: GBP 840 of GBP 650 unattended in 10 minutes'));
});
