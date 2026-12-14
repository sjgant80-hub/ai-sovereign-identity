// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Everything it shows is worked out by those kernels from the recorded run (inlined as JSON, so the page works offline).
// Every key is hybrid: the browser's own Ed25519 (WebCrypto) plus ML-DSA-44 (the vendored FIPS 204 code), and a signature is both. The kernels are synchronous, so each action
// first collects the signatures the kernel asks about, has the browser check them, and then runs the kernel for real.
const $ = (id) => document.getElementById(id);
const esc = RENDER.esc, gbp = RENDER.gbp;
const readJSON = (id) => { try { const t = $(id).textContent.trim(); return t && t !== 'null' ? JSON.parse(t) : null; } catch { return null; } };
const RUN = readJSON('run-data'), GATES = readJSON('gates-data');
const te = new TextEncoder();
const S = { crystal: null, keys: null, entries: [], clock: 0, anchor: null, supported: null };
const TRUST = RUN.trust, T0 = RUN.t0, DAY = 86400;

// ── Ed25519 through WebCrypto ─────────────────────────────────────────────────────────────────────────────────
const b64uBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const PKCS8 = DID.fromHex('302e020100300506032b657004220420');
async function keyFromSeed(n) {
  const raw = new Uint8Array(48); raw.set(PKCS8); raw.fill(n, 16);
  const priv = await crypto.subtle.importKey('pkcs8', raw, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', priv);
  const edPub = DID.toHex(b64uBytes(jwk.x)), pq = PQ.pqKeypair(HASH.sha('ASI demo pq seed ' + n));
  const signEd = async (m) => DID.toHex(new Uint8Array(await crypto.subtle.sign('Ed25519', priv, te.encode(m))));
  return { seed: n, pub: HYBRID.hybridKey(edPub, PQ.pqCommit(pq.pk)), edPub, pq, signEd, sign: async (m) => HYBRID.hybridSig(await signEd(m), pq.pk, PQ.pqSign(m, pq.sk)) };
}
const pubs = new Map();
const pubKey = async (hex) => { if (!pubs.has(hex)) pubs.set(hex, await crypto.subtle.importKey('raw', DID.fromHex(hex), { name: 'Ed25519' }, false, ['verify'])); return pubs.get(hex); };
const webVerify = async (m, s, p) => { try { return await crypto.subtle.verify('Ed25519', await pubKey(p), DID.fromHex(s), te.encode(m)); } catch { return false; } };
const memo = new Map(), pqMemo = new Map();
const mk = (m, s, p) => HASH.sha(m) + s + p;
/** ML-DSA is plain synchronous code, so it is checked on the spot (and remembered); only the Ed25519 half waits for WebCrypto. */
const pqCheck = (m, s, p) => { const k = mk(m, s, p); if (!pqMemo.has(k)) pqMemo.set(k, PQ.pqVerify(m, s, p)); return pqMemo.get(k); };
/** The gated hybrid rule, with the Ed25519 checks it asks about collected in `asked`: refuses every plain Ed25519 key. */
const verifier = (asked) => HYBRID.makeVerify({ ed: (m, s, p) => { const k = mk(m, s, p); if (memo.has(k)) return memo.get(k); asked.set(k, [m, s, p]); return false; }, pq: pqCheck, commit: PQ.pqCommit, requirePq: true });
/** Run a synchronous kernel call whose signature checks are answered by the browser. Repeats until no check is unanswered. */
async function settle(fn) {
  for (let round = 0; round < 60; round++) {
    const asked = new Map();
    const out = fn({ trust: TRUST, verify: verifier(asked) });
    if (asked.size === 0) return out;
    await Promise.all([...asked].map(async ([k, [m, s, p]]) => memo.set(k, await webVerify(m, s, p))));
  }
  return fn({ trust: TRUST, verify: () => false });
}

// ── builders: the same messages world.mjs builds in Node, signed here ─────────────────────────────────────────────
const ROLE = RUN.seeds;
const party = (id, k) => ({ id, key: k.pub });
const manifest = () => JSON.parse(JSON.stringify(RUN.manifest));
async function issueBody() {
  const K = S.keys, m = manifest();
  const c = { v: 1, serial: 1, agent: K.agent.pub, name: 'procurement-agent-1', creator: party(RUN.parties.creator, K.creator), owner: party(RUN.parties.owner, K.owner), org: RUN.parties.org,
    build: 'a1'.repeat(32), manifest: MANIFEST.manifestHash(m), notBefore: T0, expiry: T0 + 30 * DAY, predecessor: null };
  const x = { agent: c.agent, build: c.build, creator: c.creator.key, createdAt: T0 - 3600 };
  return { cert: c, manifest: m, creation: { ...x, sig: await K.creator.sign(WIRE.createMaterial(x)) }, orgSig: await K.org.sign(WIRE.certMaterial(c)), ownerSig: await K.owner.sign(WIRE.ownMaterial(c)), agentSig: await K.agent.sign(WIRE.acceptMaterial(c)) };
}
async function ask(over) {
  const r = { agent: S.keys.agent.pub, serial: 1, action: 'procure.spend', amount: 0, counter: 1, memo: 'from the page', ...over };
  return { ...r, sig: await S.keys.agent.sign(WIRE.reqMaterial(r)) };
}
async function approval(req, who, role) {
  const a = { request: WIRE.reqDigest(req), approver: who.pub, role, expiry: S.clock + DAY };
  return { ...a, sig: await who.sign(WIRE.approvalMaterial(a)) };
}
async function revocation(signer, over) {
  const r = { target: S.keys.agent.pub, scope: 'agent', mode: 'authority', effective: 0, by: signer.pub, reason: '', ...over };
  return { ...r, sig: await signer.sign(WIRE.revokeMaterial(r)) };
}
const agentRec = () => LEDGER.foldState(S.entries).agents[S.keys.agent.pub] || null;
const ownerKey = () => { const rec = agentRec(); return rec && rec.owner.key === S.keys.newOwner.pub ? S.keys.newOwner : S.keys.owner; };

/** prepare → recorder signs → commit, with every signature check answered by the browser */
async function record(kind, body, ts) {
  const p = await settle((c) => LEDGER.prepare(S.entries, kind, body, ts, c));
  if (!p.ok) return p;
  const sig = await S.keys.recorder.sign(LEDGER.ledgerMaterial(p.entry.hash));
  const done = await settle((c) => LEDGER.commit(S.entries, p.entry, sig, c));
  if (!done.ok) return { ok: false, stage: 'commit', reason: done.reason };
  S.entries = done.entries; S.anchor = { seq: p.entry.seq, hash: p.entry.hash };
  return p;
}
const tick = () => (S.clock += 60);

async function pgInit() {
  try {
    S.keys = {};
    for (const [name, seed] of Object.entries(ROLE)) S.keys[name] = await keyFromSeed(seed);
    S.supported = true;
  } catch { S.supported = false; }
  if (!S.supported) { $('pgState').textContent = 'This browser cannot do Ed25519 in WebCrypto, so the buttons below are off. The recorded run above still shows everything; use a current Chrome, Firefox or Safari to try it.'; for (const id of ['vrRun', 'pgAsk', 'pgRevoke', 'pgCompromise', 'pgTransfer', 'pgReset', 'pgAudit', 'pgAttack', 'pgWho']) $(id).disabled = true; return; }
  S.entries = []; S.clock = T0; S.anchor = null; memo.clear(); pqMemo.clear();
  const r = await record('issue', await issueBody(), T0);
  const same = r.ok && S.entries[0].hash === RUN.entries[0].hash;
  $('pgState').innerHTML = r.ok ? `A fresh ledger in your browser: the agent was issued with four signatures made here. Its first entry is <b>${same ? 'byte for byte the same' : 'NOT the same'}</b> as the recorded run's (${esc(RENDER.short(S.entries[0].hash, 14))}…), signed in your browser, not in Node.` : `Could not start: ${esc(r.stage)} — ${esc(r.reason)}`;
}

// ── 0 · verify the recorded run here ──────────────────────────────────────────────────────────────────────────
async function verifyRun() {
  $('vrOut').textContent = 'Checking…';
  const t = performance.now();
  const a = await settle((c) => AUDIT.audit(RUN.entries, c, RUN.anchor));
  const sigs = memo.size, ms = Math.round(performance.now() - t);
  $('vrOut').innerHTML = a.ok
    ? `<span class="tag cy">CLEAN</span> Your browser checked ${sigs} distinct signatures, each one as Ed25519 and as ML-DSA-44, and re-decided ${a.counts.action} requests (${a.counts.approve} approved, ${a.counts.escalate} asked a human, ${a.counts.deny} refused) in ${ms} ms. The head is <span class="mono">${esc(RENDER.short(a.head.hash, 16))}…</span>, the anchor held.`
    : `<span class="tag rd">FINDINGS</span> ${a.findings.map((f) => `entry ${f.seq}: ${esc(f.check)}`).join('; ')}`;
}

// ── 1 · ask as the agent ──────────────────────────────────────────────────────────────────────────────────────
const ROLE_OF = { pgM1: ['manager1', 'manager'], pgM2: ['manager2', 'manager'], pgD1: ['director1', 'director'], pgD2: ['director2', 'director'], pgX: ['stranger', 'manager'] };
const readPounds = () => { const v = parseFloat($('pgAmount').value); return Number.isFinite(v) && v >= 0 ? Math.round(v * 100) : null; };
const verdictLine = (d) => `${RENDER.tagFor(d.verdict)} <b>${esc(d.action)}</b> ${d.action === 'procure.quote' || !d.amount ? '' : gbp(d.amount)} · stage <b>${esc(d.stage)}</b> · ${esc(d.reason)}${d.invalid.length ? ` <span class="mono">(not counted: ${d.invalid.map((x) => esc(x.why)).join(', ')})</span>` : ''}`;
async function standing() {
  const w = AUDIT.whois(S.entries, S.keys.agent.pub, S.clock);
  if (!w.known) return;
  $('pgState').innerHTML = `${w.status === 'active' ? '<span class="tag cy">valid</span>' : `<span class="tag rd">${esc(w.status)}</span>`} today ${gbp(w.limits.period.spent)} of ${gbp(w.limits.period.max)} · unattended ${gbp(w.limits.period.soloSpent)} of ${gbp(w.limits.period.solo)} · owner ${esc(w.ownedBy.id)} · ${S.entries.length} entries`;
}
async function pgAsk() {
  const amount = readPounds();
  if (amount === null) { $('pgOut').textContent = 'Type an amount in pounds, zero or more.'; return; }
  const rec = agentRec();
  const req = await ask({ action: $('pgAction').value, amount, counter: (rec ? rec.counter : 0) + 1 });
  const approvals = [];
  for (const [id, [who, role]] of Object.entries(ROLE_OF)) if ($(id).checked) approvals.push(await approval(req, S.keys[who], role));
  const r = await record('action', { request: req, approvals }, tick());
  if (!r.ok) { $('pgOut').innerHTML = `<span class="tag rd">NOT RECORDED</span> stage <b>${esc(r.stage)}</b>: ${esc(r.reason)}`; return; }
  $('pgOut').innerHTML = `${verdictLine(r.decision)}<br><span class="mono">entry ${r.entry.seq} · hash ${esc(RENDER.short(r.entry.hash, 14))}…</span>`;
  await standing();
}
const quick = (pounds) => () => { $('pgAmount').value = String(pounds); };

// ── 2 · change its standing ───────────────────────────────────────────────────────────────────────────────────
async function standingAct(kind, body, ts, said) {
  const r = await record(kind, body, ts);
  $('pgStanding').innerHTML = r.ok ? said : `<span class="tag rd">REFUSED</span> stage <b>${esc(r.stage)}</b>: ${esc(r.reason)}`;
  await standing();
}
async function pgRevoke() { const ts = tick(); await standingAct('revoke', await revocation(S.keys.org, { mode: 'authority', effective: ts, reason: 'withdrawn from the page' }), ts, '<span class="tag cy">RECORDED</span> Treasury withdrew its authority. Ask for £1 above: refused at stage <b>revoked</b>.'); }
async function pgCompromise() { const ts = tick(), who = ownerKey(); await standingAct('revoke', await revocation(who, { mode: 'compromise', effective: ts - 600, reason: 'key reported stolen from the page' }), ts, '<span class="tag cy">RECORDED</span> The key is reported stolen, dated ten minutes back. Anything approved since is now listed as suspect; ask the five questions.'); }
async function pgTransfer() {
  const rec = agentRec(); if (!rec) return;
  const toNew = rec.owner.key === S.keys.owner.pub, from = toNew ? S.keys.owner : S.keys.newOwner, to = toNew ? S.keys.newOwner : S.keys.owner;
  const t = { agent: S.keys.agent.pub, n: rec.transfers, from: party(toNew ? RUN.parties.owner : RUN.parties.newOwner, from), to: party(toNew ? RUN.parties.newOwner : RUN.parties.owner, to) };
  const body = { ...t, sigFrom: await from.sign(WIRE.transferMaterial(t, 'from')), sigTo: await to.sign(WIRE.transferMaterial(t, 'to')), sigOrg: await S.keys.org.sign(WIRE.transferMaterial(t, 'org')) };
  await standingAct('transfer', body, tick(), `<span class="tag cy">RECORDED</span> Owner, new owner and Treasury all signed. It now belongs to <b>${esc(t.to.id)}</b>.`);
}

// ── 3 · audit it, attack it ───────────────────────────────────────────────────────────────────────────────────
const clone = (x) => JSON.parse(JSON.stringify(x));
async function reseal(entries, edOnly = false) {
  let prev = LEDGER.GENESIS; const out = [];
  for (let i = 0; i < entries.length; i++) { const e = { ...entries[i], seq: i, prev }; e.hash = LEDGER.entryHash(e); e.sig = await (edOnly ? S.keys.recorder.signEd : S.keys.recorder.sign)(LEDGER.ledgerMaterial(e.hash)); prev = e.hash; out.push(e); }
  return out;
}
function auditHtml(a, said) {
  const rows = a.findings.slice(0, 12).map((f) => `<tr><td class="n">${f.seq}</td><td class="n">${esc(f.check)}</td><td>${esc(f.why)}</td></tr>`).join('');
  return `${a.ok ? '<span class="tag cy">CLEAN</span>' : '<span class="tag rd">FINDINGS</span>'} ${esc(said)} ${a.entries} entries · approved ${a.counts.approve}, asked ${a.counts.escalate}, refused ${a.counts.deny}.${a.ok ? '' : `<table class="m"><thead><tr><th>entry</th><th>check</th><th>what</th></tr></thead><tbody>${rows}</tbody></table>${a.findings.length > 12 ? `<p class="mono">and ${a.findings.length - 12} more</p>` : ''}`}`;
}
async function pgAudit() {
  const a = await settle((c) => AUDIT.audit(S.entries, c, S.anchor));
  $('pgAuditOut').innerHTML = auditHtml(a, 'The ledger you made here, re-run from nothing.');
}
async function pgAttack() {
  const kind = $('pgTamper').value, t = clone(S.entries);
  const pick = (f) => { for (let i = t.length - 1; i >= 0; i--) if (f(t[i])) return i; return -1; };
  let said = '';
  if (kind === 'cut') { if (t.length < 3) { $('pgAuditOut').textContent = 'Make a few requests first, so there is something to cut.'; return; } t.splice(-2); said = 'The last two entries were cut off.'; }
  else if (kind === 'flip') {
    const i = pick((e) => e.kind === 'action' && e.body.decision.verdict !== 'approve');
    if (i < 0) { $('pgAuditOut').textContent = 'Ask for something that is refused or escalated first (try £50,000), then attack.'; return; }
    const d = t[i].body.decision; t[i].body.decision = { ...d, verdict: 'approve', stage: 'tier', reason: 'within the agent\'s own tier' };
    said = `A recorder holding the key turned entry ${i}'s ${d.verdict === 'deny' ? 'refusal' : 'question'} into an approval and re-signed everything.`;
    const sealed = await reseal(t); t.length = 0; t.push(...sealed);
  } else {
    const i = pick((e) => e.kind === 'action' && e.body.request.amount > 0);
    if (i < 0) { $('pgAuditOut').textContent = 'Ask for some money first, so there is an amount to change.'; return; }
    t[i].body.request.amount = Math.max(0, t[i].body.request.amount - 100);
    if (kind === 'amount') said = `Entry ${i}'s amount was reduced by £1 and nothing else was touched.`;
    if (kind === 'rehash') { t[i].hash = LEDGER.entryHash(t[i]); said = `Entry ${i}'s amount was reduced by £1 and that one hash recomputed.`; }
    if (kind === 'quantum') { said = `A machine that has broken Ed25519, and so holds every Ed25519 secret, reduced entry ${i}'s amount by £1 and re-signed everything with the Ed25519 half alone.`; const sealed = await reseal(t, true); t.length = 0; t.push(...sealed); }
    if (kind === 'reseal') { said = `A recorder holding the key reduced entry ${i}'s amount by £1 and re-hashed and re-signed everything.`; const sealed = await reseal(t); t.length = 0; t.push(...sealed); }
  }
  const a = await settle((c) => AUDIT.audit(t, c, $('pgAnchor').checked ? S.anchor : null));
  $('pgAuditOut').innerHTML = auditHtml(a, said + ($('pgAnchor').checked ? ' Anchor held.' : ' No anchor held.'));
}

// ── 4 · the five questions ────────────────────────────────────────────────────────────────────────────────────
function pgWho() { $('whoOut').innerHTML = RENDER.questions(AUDIT.whois(S.entries, S.keys.agent.pub, S.clock)); }
function pgWhoRun() { $('whoOut').innerHTML = RENDER.questions(AUDIT.whois(RUN.entries, RUN.keys.agent, RUN.now)); }

// ── what a stolen agent can cost ──────────────────────────────────────────────────────────────────────────────
function runExposure() {
  const n = (id) => Number($(id).value), pence = (id) => Math.round(n(id) * 100), given = (id) => $(id).value.trim() !== '';
  const base = { agents: n('expAgents'), solo: pence('expSolo'), periodSeconds: RUN.manifest.limits.period.seconds, spanSeconds: Math.round(n('expHours') * 3600), lifetime: pence('expLife') };
  const tight = { ...base, ...(given('expBurst') || given('expBurstMin') ? { burstSolo: pence('expBurst'), burstSeconds: Math.round(n('expBurstMin') * 60) } : {}), ...(given('expLease') ? { leaseSeconds: Math.round(n('expLease') * 3600) } : {}) };
  const r = EXPOSURE.exposure(tight), plain = EXPOSURE.exposure(base);
  const why = { period: 'the daily unattended limit', burst: 'the burst limit', lifetime: 'the lifetime cap' };
  $('expOut').innerHTML = r.ok && plain.ok
    ? `Across ${n('expHours')} hour${n('expHours') === 1 ? '' : 's'}, at most <b>${gbp(r.perAgent)}</b> per agent, set by ${why[r.binding]}, and <b>${gbp(r.fleet)}</b> across ${n('expAgents')} agents, with no human involved${r.perAgent < plain.perAgent ? `. With only the daily limit it would be ${gbp(plain.perAgent)} per agent` : ''}. A request that needs a human is not in this figure.`
    : `<span class="tag rd">CHECK THE FIGURES</span> ${esc((r.ok ? plain : r).why)}.`;
}

// ── the crystal, and the baked parts ─────────────────────────────────────────────────────────────────────────
const wire = (id, fn) => $(id).addEventListener('click', fn);
function render() {
  $('receipts').innerHTML = RENDER.receipts(RUN, GATES); $('traceTable').innerHTML = RENDER.trace(RUN); $('attackTable').innerHTML = RENDER.attacks(RUN);
  $('amountFig').firstElementChild.outerHTML = RENDER.amountSvg(RUN); $('ladderFig').firstElementChild.outerHTML = RENDER.ladderSvg(RUN);
  $('organStack').innerHTML = RENDER.organStack(GATES); $('gateTable').innerHTML = RENDER.gateTable(GATES); $('wpFindings').innerHTML = RENDER.findings(RUN, GATES);
  $('vrFacts').textContent = RENDER.vrFacts(RUN); $('whoOut').innerHTML = RENDER.questions(RUN.whois);
  if (S.crystal) S.crystal.setFaces(RENDER.faces(RUN).map((f) => f.s));
}
const ready = (async () => {
  wire('vrRun', verifyRun); wire('pgAsk', pgAsk); wire('pgRevoke', pgRevoke); wire('pgCompromise', pgCompromise); wire('pgTransfer', pgTransfer); wire('pgReset', pgInit);
  wire('pgAudit', pgAudit); wire('pgAttack', pgAttack); wire('pgWho', pgWho); wire('pgWhoRun', pgWhoRun); wire('expRun', runExposure);
  for (const p of [120, 500, 501, 4200, 50000]) wire('pgQ' + p, quick(p));
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) {
    render(); const faces = RENDER.faces(RUN);
    S.crystal.onHover((i) => { const f = faces[i]; if (f) $('facet').textContent = f.t; });
    HOUSE.bindScroll(S.crystal, 0.9);
  }
  HOUSE.reveal(document); HOUSE.light(document);
  await pgInit();
})();
window.__build = { ready, S, RUN, settle, pgAsk, pgAudit, pgAttack, verifyRun };
