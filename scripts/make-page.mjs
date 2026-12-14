// make-page.mjs — build index.html in two steps, from files in this repository only.
//   1 build()   page/template.html with every kernel inlined byte for byte in its own scope (its import lines rewritten to read
//               the scopes before it, its "export " keywords dropped), the recorded run and the gate record as JSON, and the page script
//   2 bake()    every region marked <!--B:name--> is filled with what the same render functions produce from the recorded run, so the
//               page reads the same with scripts off, and no number on it is written by hand
// test/page.test.mjs checks index.html is exactly this build.
//   node scripts/make-page.mjs
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// [namespace, file] in dependency order; each module may import only from the ones above it
export const KERNELS = [
  ['CRYSTAL', 'vendor/house/crystal.js'], ['HOUSE', 'vendor/house/house.js'], ['SHA256', 'vendor/light/sha256.mjs'], ['TOKEN', 'src/token.mjs'], ['HASH', 'src/hash.mjs'], ['MLDSA', 'vendor/pq/mldsa44.mjs'], ['HYBRID', 'src/hybrid.mjs'], ['DID', 'src/did.mjs'], ['PQ', 'src/pq.mjs'],
  ['WIRE', 'src/wire.mjs'], ['MANIFEST', 'src/manifest.mjs'], ['AUTHORITY', 'src/authority.mjs'], ['LEDGER', 'src/ledger.mjs'], ['AUDIT', 'src/audit.mjs'], ['EXPOSURE', 'src/exposure.mjs'], ['RENDER', 'page/render.mjs'],
];
const LF = (s) => s.split('\r\n').join('\n');
const nsOf = (spec, from) => {
  const name = spec.split('/').pop(), hit = KERNELS.find(([, f]) => f.split('/').pop() === name);
  if (!hit) throw new Error(`${from}: cannot inline the import of ${spec}`);
  return hit[0];
};
export function rewrite(line, from) {
  let m = line.match(/^import\s+\{([^}]*)\}\s+from\s+'([^']+)';\s*$/);
  if (m) return `const { ${m[1].split(',').map((s) => s.trim()).filter(Boolean).map((s) => s.replace(/^(\w+)\s+as\s+(\w+)$/, '$1: $2')).join(', ')} } = ${nsOf(m[2], from)};`;
  m = line.match(/^import\s+\*\s+as\s+(\w+)\s+from\s+'([^']+)';\s*$/);
  if (m) return `const ${m[1]} = ${nsOf(m[2], from)};`;
  return null;
}
export function body(src, file) {
  const names = [...LF(src).matchAll(/^export (?:async )?(?:function|const|let|class) (\w+)/gm)].map((m) => m[1]);
  const code = LF(src).split('\n').filter((l) => !l.startsWith('export default ')).map((l) => rewrite(l, file) ?? l).join('\n').replace(/^export /gm, '').trim();
  return { code, names };
}
export function build(root = '.') {
  const read = (p) => LF(readFileSync(`${root}/${p}`, 'utf8'));
  const kernels = KERNELS.map(([ns, file]) => {
    const { code, names } = body(read(file), file);
    return `// ${file}, inlined byte for byte (imports read the scopes above; export removed)\nconst ${ns} = (() => {\n${code}\nreturn { ${names.join(', ')} };\n})();`;
  }).join('\n\n');
  const gates = existsSync(`${root}/data/gates.json`) ? read('data/gates.json').trim() : 'null';
  const json = (s) => s.replace(/</g, '\\u003c');
  return read('page/template.html').replace('/*HOUSE_CSS*/', () => read('vendor/house/house.css').trim()).replace('/*KERNELS*/', () => kernels).replace('/*APP*/', () => read('page/app.js').trim())
    .replace('/*RUNJSON*/', () => json(read('data/run.json').trim())).replace('/*GATESJSON*/', () => json(gates));
}
/** the regions, from the same functions the page script calls */
export async function regions(root = '.') {
  const R = await import(new URL('../page/render.mjs', import.meta.url).href);
  const run = JSON.parse(readFileSync(`${root}/data/run.json`, 'utf8')), gates = existsSync(`${root}/data/gates.json`) ? JSON.parse(readFileSync(`${root}/data/gates.json`, 'utf8')) : null;
  return {
    facet: 'Each face of the crystal is one thing this build proved. Hover or tap a face to read it.', receipts: R.receipts(run, gates), amountSvg: R.amountSvg(run), ladderSvg: R.ladderSvg(run), traceTable: R.trace(run), attackTable: R.attacks(run),
    vrFacts: R.vrFacts(run).replace(/&/g, '&amp;').replace(/</g, '&lt;'), whoOut: R.questions(run.whois), organStack: R.organStack(gates), gateTable: R.gateTable(gates), wpFindings: R.findings(run, gates),
  };
}
export function bake(html, regs) {
  let out = html;
  for (const [name, value] of Object.entries(regs)) {
    const re = new RegExp(`(<!--B:${name}-->)[\\s\\S]*?(<!--/B:${name}-->)`);
    if (!re.test(out)) throw new Error(`bake: no region ${name} on the page`);
    out = out.replace(re, (m, a, b) => a + value + b);
  }
  if (/<!--B:[a-zA-Z]+-->x<!--\//.test(out)) throw new Error('bake: a region was left as a placeholder');
  return out;
}
export async function page(root = '.') { return bake(build(root), await regions(root)); }

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  writeFileSync('index.html', await page());
  console.log('index.html built and baked');
}
