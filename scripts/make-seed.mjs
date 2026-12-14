// make-seed.mjs — write seed.json (the estate genome's description of this repository) from the recorded run.
//   node scripts/make-seed.mjs
import { readFileSync, writeFileSync } from 'node:fs';
const run = JSON.parse(readFileSync('data/run.json', 'utf8'));
const good = { entries: run.entries, trust: run.trust, anchor: run.anchor };
const bad = JSON.parse(JSON.stringify(good)); bad.entries[3].body.request.amount = 1;
const seed = {
  genome: '1', name: 'ai-sovereign-identity', kind: 'repo',
  purpose: 'A signed identity for every AI agent and authority that is enforced, not assumed: who made it, who owns it, what it may do alone, what needs a human, what is refused, and a history anyone can re-audit by re-running every decision.',
  lane: { id: 'ai-sovereign-identity-ledger', accepts: 'an identity ledger: its entries, the trust that pins the recorder and the authorising orgs, and optionally an anchor', refuses: 'anything that is not a ledger with a pinned trust' },
  interface: { in: JSON.stringify(good), out: 'verified when the audit of the ledger is clean; unverified when it finds anything; refused when what is given is not a ledger' },
  judge: { what: 'a ledger is verified only when every hash, signature and decision in it re-derives', run: 'node genome/judge.mjs', cases: { good, bad } },
  boundary: { run: 'node genome/lane.mjs', inLane: good, outOfLane: { topping: 'cheese' }, escalate: 'kar' },
  health: { run: 'node genome/health.mjs' },
  tombstone: { apply: 'node genome/tombstone.mjs apply', restore: 'node genome/tombstone.mjs restore' },
  provenance: { repo: 'sjgant80-hub/ai-sovereign-identity', by: 'Kar, for Simon Gant', born: '2026-12-13', grownFrom: 'sjgant80-hub/perimeter-post' },
};
writeFileSync('seed.json', JSON.stringify(seed, null, 1) + '\n');
console.log('seed.json written');
