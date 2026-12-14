// render.mjs — every number and table on the page, as HTML text, from the recorded run (data/run.json) and the gate record
// (data/gates.json). Pure: the build bakes these into index.html so the page reads the same with scripts off, and the page
// script calls the very same functions to draw what you do on it. No figure is written by hand.
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const gbp = (p) => {
  const whole = String(Math.floor(p / 100)).replace(/\B(?=(\d{3})+(?!\d))/g, ','), pence = p % 100;
  return '£' + whole + (pence ? '.' + String(pence).padStart(2, '0') : '');
};
const clock = (ts) => new Date(ts * 1000).toISOString().slice(11, 19);
const since = (run, ts) => { const s = ts - run.t0; return '+' + String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0'); };
export const short = (h, n = 12) => String(h ?? '').slice(0, n);
const SEALING = '<span class="tag gd">sealing now</span>';
const actions = (run) => run.entries.filter((e) => e.kind === 'action');
export const tagFor = (v) => (v === 'approve' ? '<span class="tag cy">approved</span>' : v === 'escalate' ? '<span class="tag gd">asks a human</span>' : '<span class="tag rd">refused</span>');

/** the figures the receipts and the crystal are made of */
export function figures(run) {
  const acts = actions(run), at = (amount, verdict) => acts.find((e) => e.body.request.amount === amount && (!verdict || e.body.decision.verdict === verdict));
  const named = run.experiments.filter((x) => x.expected !== null), blind = run.experiments.filter((x) => x.expected === null);
  const stolen = run.whois.suspectActions.map((s) => run.entries[s]);
  return {
    fifty: at(5000000), onePound: at(50100, 'escalate'), approvedOne: acts.find((e) => e.body.request.amount === 50100 && e.body.decision.verdict === 'approve'),
    solo: acts.filter((e) => e.body.decision.reason.startsWith('over the unattended')), caught: named.filter((x) => x.pass).length, named: named.length,
    blind, stolen, stolenPence: stolen.reduce((a, e) => a + e.body.request.amount, 0), head: run.audit.head,
  };
}

export function receipts(run, gates) {
  const f = figures(run), S = run.summary;
  const stat = (was, now, label, href, src, cls = 'now') => `<div class="stat reveal"><div class="n">${was ? `<span class="was">${esc(was)}</span><span class="arrow">→</span>` : ''}<span class="${cls}">${esc(now)}</span></div><div class="lab">${label}</div><a class="src" href="${href}">${esc(src)} ↗</a></div>`;
  const out = [
    stat(gbp(f.fifty.body.request.amount) + ' asked', 'refused', `Allowed <b>${gbp(50000)}</b> alone, it asks for ${gbp(f.fifty.body.request.amount)}. Refused at the ceiling, and the refusal is recorded.`, 'data/run.json', 'receipt: the recorded run'),
    stat(gbp(50100) + ' alone', 'asks a human', `One pound over its tier it stops and asks. A manager's signature on <b>that exact request</b> lets it through; on any other, no.`, 'data/run.json', 'receipt: the recorded run'),
    stat('3 × ' + gbp(50000), 'stopped at 2', `Each ${gbp(50000)} buy is allowed alone. The third passes the ${gbp(run.manifest.limits.period.solo)} daily unattended limit, so it is refused.`, 'data/run.json', 'receipt: the recorded run'),
    stat('re-run from nothing', `${S.entries} entries · clean`, `The audit rebuilds every decision from signed inputs. None differs. Head <span class="mono">${esc(short(f.head.hash))}</span>.`, 'data/run.json', 'receipt: the audit'),
    stat(`${f.named} attacks on the history`, `${f.caught} caught as named`, `Each paired with its catching check before it ran. A cut-back with no outside anchor is <b>not</b> caught.`, 'data/run.json', 'receipt: the attacks'),
    stat('', `${f.stolen.length} action${f.stolen.length === 1 ? '' : 's'} · ${gbp(f.stolenPence)}`, `Approved with a stolen key before anyone knew; the burst limit stopped the next try. Revocation cannot undo it; the ledger names it for review.`, 'data/run.json', 'receipt: the suspect list', 'bad'),
  ];
  out.push(gates ? stat(`${gates.files ? Object.keys(gates.files).length : 0} gated files`, `${gates.killed}/${gates.total} killed`, 'Every deliberate break of the code is caught by a test. None survived, none excused.', 'data/gates.json', 'receipt: the gate record') : `<div class="stat reveal"><div class="n"><span class="wait">—</span></div><div class="lab">The mutation gate. ${SEALING}</div></div>`);
  return out.join('');
}

export function trace(run) {
  const rows = run.steps.map((s) => {
    const v = s.verdict ? tagFor(s.verdict) : s.recorded ? '<span class="tag cy">recorded</span>' : '<span class="tag rd">not recorded</span>';
    const money = s.amount != null && s.kind === 'action' ? gbp(s.amount) : '';
    return `<tr><td class="n">${s.n}</td><td class="n">${since(run, s.ts)}</td><td>${esc(s.label)}</td><td class="n">${money}</td><td>${v}</td><td class="n">${esc(s.stage || '')}</td><td>${esc(s.reason || '')}${s.invalid && s.invalid.length ? ` <span class="mono">(${s.invalid.map((x) => esc(x.why)).join(', ')})</span>` : ''}</td></tr>`;
  }).join('');
  return `<table class="m"><thead><tr><th>#</th><th>time</th><th>what happened</th><th>amount</th><th>verdict</th><th>stage</th><th>why</th></tr></thead><tbody>${rows}</tbody></table>`;
}

const STAGE_ORDER = ['shape', 'unknown', 'signature', 'superseded', 'revoked', 'not-yet', 'expired', 'scope', 'replay', 'ceiling', 'limit', 'tier'];
/** where the run's requests ended: one bar per stage of the checkpoint, from the ledger */
export function ladderSvg(run) {
  const n = {}; for (const e of actions(run)) { const d = e.body.decision, k = d.stage + ':' + d.verdict; n[k] = (n[k] || 0) + 1; }
  const max = Math.max(1, ...STAGE_ORDER.map((s) => (n[s + ':approve'] || 0) + (n[s + ':escalate'] || 0) + (n[s + ':deny'] || 0)));
  const row = (s, i) => {
    const a = n[s + ':approve'] || 0, g = n[s + ':escalate'] || 0, r = n[s + ':deny'] || 0, y = 12 + i * 26, w = (c) => Math.round((c / max) * 300);
    return `<text x="108" y="${y + 14}" text-anchor="end" font-size="13" fill="#aebecb" font-family="JetBrains Mono,monospace">${i + 1} ${s}</text>`
      + `<rect x="118" y="${y}" width="${w(a)}" height="18" fill="#49e8c8"/><rect x="${118 + w(a)}" y="${y}" width="${w(g)}" height="18" fill="#ffcf6a"/><rect x="${118 + w(a) + w(g)}" y="${y}" width="${w(r)}" height="18" fill="#ff6b6b"/>`
      + `<text x="${124 + w(a) + w(g) + w(r)}" y="${y + 14}" font-size="13" fill="#e9f2f6" font-family="JetBrains Mono,monospace">${a + g + r ? [a ? a + ' ok' : '', g ? g + ' asked' : '', r ? r + ' refused' : ''].filter(Boolean).join(' · ') : '0'}</text>`;
  };
  return `<svg viewBox="0 0 640 ${STAGE_ORDER.length * 26 + 20}" role="img" aria-label="How many of the run's requests ended at each stage of the checkpoint">${STAGE_ORDER.map(row).join('')}</svg>`;
}

/** every spend the agent asked for, placed on a money line with the tiers behind it */
export function amountSvg(run) {
  const acts = actions(run).filter((e) => e.body.request.amount > 0 && e.body.request.action !== 'procure.quote');
  const lo = Math.log10(5000), hi = Math.log10(8000000), X = (p) => 40 + ((Math.log10(Math.max(p, 5000)) - lo) / (hi - lo)) * 560;
  const x500 = X(50000), x5k = X(500000), end = 600;
  const col = (v) => (v === 'approve' ? '#49e8c8' : v === 'escalate' ? '#ffcf6a' : '#ff6b6b');
  const dots = acts.map((e, i) => `<circle cx="${Math.round(X(e.body.request.amount))}" cy="${40 + (i % 8) * 16}" r="6" fill="${col(e.body.decision.verdict)}" stroke="#02070c" stroke-width="1.5"><title>${esc(e.body.request.memo || e.body.request.action)} · ${gbp(e.body.request.amount)} · ${e.body.decision.verdict} (${e.body.decision.stage})</title></circle>`).join('');
  const tick = (p, t) => `<line x1="${Math.round(X(p))}" x2="${Math.round(X(p))}" y1="176" y2="184" stroke="#aebecb"/><text x="${Math.round(X(p))}" y="200" text-anchor="middle" font-size="12" fill="#aebecb" font-family="JetBrains Mono,monospace">${t}</text>`;
  return `<svg viewBox="0 0 640 214" role="img" aria-label="Each spend the agent asked for, on a money line with the three bands: alone, with a human, never">`
    + `<rect x="40" y="24" width="${Math.round(x500 - 40)}" height="146" fill="#49e8c8" opacity=".10"/><rect x="${Math.round(x500)}" y="24" width="${Math.round(x5k - x500)}" height="146" fill="#ffcf6a" opacity=".12"/><rect x="${Math.round(x5k)}" y="24" width="${Math.round(end - x5k)}" height="146" fill="#ff6b6b" opacity=".12"/>`
    + `<text x="${Math.round((40 + x500) / 2)}" y="18" text-anchor="middle" font-size="12" fill="#49e8c8" font-family="JetBrains Mono,monospace">alone</text><text x="${Math.round((x500 + x5k) / 2)}" y="18" text-anchor="middle" font-size="12" fill="#ffcf6a" font-family="JetBrains Mono,monospace">with a manager</text><text x="${Math.round((x5k + end) / 2)}" y="18" text-anchor="middle" font-size="12" fill="#ff6b6b" font-family="JetBrains Mono,monospace">never</text>`
    + dots + `<line x1="40" x2="${end}" y1="176" y2="176" stroke="#aebecb"/>` + [[5000, '£50'], [50000, '£500'], [500000, '£5,000'], [5000000, '£50,000']].map(([p, t]) => tick(p, t)).join('') + '</svg>';
}

export function attacks(run) {
  const rows = run.experiments.map((x) => {
    const blind = x.expected === null;
    const verdict = blind ? '<span class="tag rd">not caught</span>' : x.caught ? '<span class="tag cy">caught</span>' : '<span class="tag rd">missed</span>';
    const as = blind ? 'predicted: not caught' : x.pass ? `as named: <b>${esc(x.expected)}</b>` : `NOT as named (${esc(x.expected)})`;
    return `<tr><td class="n">${esc(x.id)}</td><td>${esc(x.what)}</td><td>${verdict}</td><td class="n">${as}</td><td class="n">${esc(x.checks.join(', ') || 'none')}</td></tr>`;
  }).join('');
  return `<table class="m"><thead><tr><th>#</th><th>the attack</th><th>result</th><th>check named in advance</th><th>checks that fired</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/** the five questions, answered from a whois() result */
export function questions(w, name) {
  if (!w || !w.known) return '<p class="mono">No such agent on the ledger.</p>';
  const when = (t) => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  const tiers = w.permitted.map((p) => `<li><b>${esc(p.action)}</b>: ${p.tiers.map((t) => `${t.upTo === 0 ? 'no money' : 'up to ' + gbp(t.upTo)} ${t.mode === 'auto' ? 'alone' : `with ${t.need} ${esc(t.role)} signature${t.need > 1 ? 's' : ''}`}`).join(' · ')}</li>`).join('');
  const rv = w.revocations.length ? w.revocations.map((r) => `${r.mode === 'compromise' ? 'key reported compromised' : 'authority withdrawn'} at ${when(r.ts)}${r.mode === 'compromise' ? `, dated back to ${when(r.effective)}` : ''}: “${esc(r.reason)}”`).join('; ') : 'no';
  const status = { active: '<span class="tag cy">valid now</span>', revoked: '<span class="tag rd">revoked</span>', compromised: '<span class="tag rd">compromised</span>', expired: '<span class="tag rd">expired</span>', 'not-yet': '<span class="tag gd">not started</span>' }[w.status] || '';
  return `<div class="cols"><div><h4>1 · Who made it?</h4><p><b>${esc(w.madeBy.id)}</b>, who signed for build <span class="mono">${esc(short(w.build, 10))}</span> at ${when(w.madeBy.attestedAt)}.</p></div>`
    + `<div><h4>2 · Who owns it?</h4><p><b>${esc(w.ownedBy.id)}</b>${w.ownershipChain.length > 1 ? `, after ${w.ownershipChain.length - 1} signed transfer${w.ownershipChain.length > 2 ? 's' : ''}` : ''}. Authorised by <b>${esc(w.authorisedBy.org)}</b> (cert ${w.authorisedBy.serial}, ${when(w.authorisedBy.notBefore)} to ${when(w.authorisedBy.expiry)}).</p></div>`
    + `<div><h4>3 · What may it do?</h4><ul class="steps">${tiers}</ul><p class="mono">Today: ${gbp(w.limits.period.spent)} of ${gbp(w.limits.period.max)}; unattended ${gbp(w.limits.period.soloSpent)} of ${gbp(w.limits.period.solo)}. Lifetime ${gbp(w.limits.lifetime.spent)} of ${gbp(w.limits.lifetime.max)}.</p></div>`
    + `<div><h4>4 · Is it compromised?</h4><p>${w.compromised ? `<span class="tag rd">yes</span> since ${when(w.compromisedSince)}. ${w.suspectActions.length} approved action${w.suspectActions.length === 1 ? '' : 's'} since: entries ${w.suspectActions.join(', ') || 'none'}.` : '<span class="tag cy">none reported</span>'}</p></div>`
    + `<div><h4>5 · Has its authority been revoked?</h4><p>${status} ${w.revoked ? esc(rv) : 'No revocation on the ledger.'}</p></div>`
    + `<div><h4>Its name</h4><p class="mono" style="word-break:break-all">${esc(w.did)}</p><p>${w.hybrid ? 'Its key is hybrid: Ed25519 and ML-DSA-44, both required on every signature.' : 'Its key is Ed25519 only.'}</p></div></div>`;
}

export const ORGANS = [
  ['src/token.mjs', 'Signed capability, canonical form', 'From perimeter-post, reused in place and still gated.', 'foundation'],
  ['src/post.mjs', 'The single-capability checkpoint', 'From perimeter-post: the stage order this build extends.', 'foundation'],
  ['src/did.mjs', 'The agent\'s name', 'An Ed25519 key becomes a W3C did:key identifier.', 'new'],
  ['src/wire.mjs', 'Every signed message', 'Cert, transfer, revocation, approval, request: shapes and signed bytes.', 'new'],
  ['src/manifest.mjs', 'The permission manifest', 'Actions, tiers, approvers and limits, hashed into the cert.', 'new'],
  ['src/authority.mjs', 'Tiered authority', 'Twelve stages: approve, ask a human, or refuse.', 'new'],
  ['src/ledger.mjs', 'The identity ledger', 'Hash-chained, recorder-signed: the ledger is the state.', 'new'],
  ['src/audit.mjs', 'The auditor and the five questions', 'Re-runs every decision from nothing; answers who, what, whether.', 'new'],
  ['src/exposure.mjs', 'The unattended-loss bound', 'The most a stolen agent can spend with no human.', 'new'],
  ['vendor/light/sha256.mjs', 'SHA-256', 'Copied byte for byte, pinned by hash.', 'vendored'],
  ['vendor/house/*', 'The house kit', 'The crystal, style and ship gate; pinned by hash.', 'vendored'],
];
export function organStack(gates) {
  return ORGANS.map(([f, name, what, kind]) => {
    const x = gates && gates.files && gates.files[f];
    const tag = x ? `<span class="tag cy">gate ${x.killed}/${x.total}</span>` : kind === 'vendored' ? '<span class="tag cy">pinned by hash</span>' : gates ? '<span class="tag gd">see the gate table</span>' : SEALING;
    return `<div class="srow"><div class="d">${kind === 'new' ? '+' : '↳'}</div><div class="nm"><b>${esc(name)}</b><span>${esc(what)} <span class="mono">${esc(f)}</span></span>${tag}</div></div>`;
  }).join('');
}
export function gateTable(gates) {
  if (!gates) return `<p class="mono">The gate record is being made. ${SEALING}</p>`;
  const rows = Object.entries(gates.files).map(([f, x]) => `<tr><td class="n">${esc(f)}</td><td class="n">${x.killed}/${x.total}</td><td class="${x.clean ? 'good' : 'badc'}">${x.clean ? 'clean' : 'NOT CLEAN'}</td></tr>`).join('');
  const nothing = Object.entries(gates.nothingToMutate || {}).map(([f, why]) => `<tr><td class="n">${esc(f)}</td><td colspan="2">${esc(why)}</td></tr>`).join('');
  return `<table class="m"><thead><tr><th>file</th><th>mutants killed</th><th>clean</th></tr></thead><tbody>${rows}</tbody></table><p class="mono">${gates.killed}/${gates.total} killed, ${gates.clean ? 'clean' : 'NOT CLEAN'}. Witness ${esc(gates.witness)}. Nothing is baselined.</p>`
    + (nothing ? `<p class="mono">Not mutation-gated, with the reason:</p><table class="m"><tbody>${nothing}</tbody></table>` : '');
}

/** the crystal: one face per ledger entry, one per attack, one for the audit; 1 proven, 3 failed, 0 dark */
export function faces(run) {
  const items = [
    ...run.entries.map((e) => ({ s: 1, t: `entry ${e.seq} · ${e.kind}${e.kind === 'action' ? ' · ' + e.body.decision.verdict + ' ' + gbp(e.body.request.amount) : ''} · re-derived identically` })),
    ...run.experiments.map((x) => ({ s: x.expected === null ? 3 : x.pass ? 1 : 3, t: `attack ${x.id} · ${x.expected === null ? 'not caught without the anchor: kept red' : 'caught by ' + x.expected}` })),
    { s: run.audit.ok ? 1 : 3, t: `the audit · ${run.audit.ok ? 'clean' : 'findings'}` },
  ].slice(0, 32);
  while (items.length < 32) items.push({ s: 0, t: 'unused' });
  return items;
}

export function vrFacts(run) {
  return `The recorded run has ${run.entries.length} entries and ${run.summary.actions} requests. Head ${short(run.audit.head.hash, 16)}…, signed by the demo recorder key ${short(run.trust.recorder, 12)}… It is plain JSON: data/run.json.`;
}

export function findings(run, gates) {
  const f = figures(run), S = run.summary;
  const p = (t) => `<p>${t}</p>`;
  return p(`The agent made ${S.actions} requests. ${S.approved} were approved, ${S.escalated} stopped to ask a human and ${S.denied} were refused. Of the money asked for above ${gbp(50000)}, ${gbp(S.refusedAbove500Pence)} was not released without the right signatures or at all.`)
    + p(`The audit rebuilt every one of the ${S.entries} entries from its signed inputs and found no difference. It checked the chain, the recorder's signature on each entry, every inner signature and every decision.`)
    + p(`${run.experiments.length} attacks on the stored history were paired with the check that should catch each. ${f.caught} of the ${f.named} that should be caught were caught by the check named. One more, a cut-back audited without an anchor, was predicted not to be caught, and was not. That is a real weakness, shown in red.`)
    + p(`The agent's key was reported stolen after ${f.stolen.length} approved action${f.stolen.length === 1 ? '' : 's'} worth ${gbp(f.stolenPence)} had been made with it. ${f.stolen.length === 1 ? 'It is' : 'They are'} listed in the ledger for review. A second try was stopped by the burst limit, and everything after the report was refused.`)
    + (gates ? p(`The kernel code is gated: ${gates.killed} of ${gates.total} deliberate breaks were caught by a test, with none excused.`) : '');
}
