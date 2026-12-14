# AI Sovereign Identity: what is claimed, and what is not

Everything here is made-up and deterministic. The world is a procurement agent at an invented treasury (`scripts/world.mjs`);
every key is derived from a public seed byte, so anyone can re-make the run byte for byte. No real customer, account, money or
key is involved. No model is called anywhere in this build: the kernel is pure code and the run is a script.

## What is claimed, and where to check it

**C1 · Enforced tiers.** An agent whose manifest says "£500 alone, £5,000 with one manager's signature, nothing above" is
approved, stopped to ask, or refused accordingly, to the penny: £500 is approved, £500.01 asks for a manager, £5,000 with a
manager's signature is approved, £5,000.01 is refused. The unattended limit holds across requests (three £500 buys: the third
is refused). Check: `test/authority.test.mjs`, the recorded run (`data/run.json`, steps 3 to 15), the glass on the page.

**C2 · An approval is one signature on one request.** A manager's signature on a different request, a stranger's signature in
the manager role, an expired approval, the same director counted twice, and a signature for the wrong role are each not
counted. Check: `test/authority.test.mjs`, `attack-kit/redteam-ledger.mjs` (R10 to R14).

**C3 · Authority can be taken away, and the damage is dated.** The org, the current owner or the agent itself may withdraw an
agent; nobody else may. A compromise report may be dated back, never forward, and lists every action approved since. Check:
`test/ledger.test.mjs`, `test/audit.test.mjs`, `whois` on the recorded run.

**C4 · The history re-derives.** `audit` rebuilds the ledger from nothing: sequence, hash chain, recorder signature, every inner
signature, and every decision re-decided by the same rules. A recorder that re-hashes and re-signs everything is still caught
when it changes a decision or a request. Check: `test/audit.test.mjs`, attacks A1 to A5 in the recorded run.

**C5 · Every file of the kernel is mutation-gated.** `data/gates.json` is the committed record (471 of 471 mutants killed over 12 files); CI re-runs the witness (v0.7)
on each file and fails on any drift or any survivor. Nothing is baselined. Files that are not gated are listed there with the reason.

**C6 · The unattended-loss bound is computed, not guessed.** `src/exposure.mjs` gives the most an agent can spend with no human
across a span of time, from the manifest's own limits. It is a ceiling the checkpoint enforces; it forecasts nothing.

**C7 · Signatures are hybrid: Ed25519 and ML-DSA-44, both required.** A hybrid key is the Ed25519 key plus a SHA-256 commitment to
an ML-DSA-44 public key (FIPS 204); a hybrid signature carries both signatures and the ML-DSA key. `makeVerify` (src/hybrid.mjs)
accepts a hybrid key only with a hybrid signature whose ML-DSA key matches the commitment and only when both verify, so a machine
that has broken Ed25519 and holds every Ed25519 secret still cannot forge a request, an approval, a cert, a revocation or a
ledger entry (attacks A8 and A9; `test/hybrid-world.test.mjs`; the "break Ed25519" attack on the page). With `requirePq` a plain
Ed25519 key is refused outright. The agent's name stays a standard `did:key` of its Ed25519 half; the cert binds the ML-DSA half.
The ML-DSA code is the vendored @noble/post-quantum 0.8.0 build (`vendor/pq/`, pinned by hash). It is checked against NIST's
published ACVP vectors (12 key generations and 15 signature verifications) and against Node's own OpenSSL ML-DSA, an unrelated
implementation: each verifies the other's signatures and both derive the same key from one seed. Check: `test/pq.test.mjs`.

**C8 · A stolen key's head start is capped, and the cap is computed.** A manifest may set a `burst` limit: at most so much
unattended in any short window (the recorded run: £650 in any ten minutes, set just above the agent's own busiest ten minutes,
£620). The thief in the recorded run gets £90 of two tries; the second is refused at the burst limit. `src/exposure.mjs` takes the
burst limit and the cert lifetime into the bound. Check: `test/authority.test.mjs`, `test/exposure.test.mjs`, steps 19 and 20 of the run.

## What is shown in red because it is true

**N1 · A cut-back is invisible without an anchor.** Delete the newest entries and, if nothing outside the file remembers the head
hash, the shorter ledger still audits clean. The recorded run predicts this (A6) and it happens. With the anchor (A7) it is caught.

**N2 · A stolen key still gets a head start, now a capped one.** In the recorded run the key is stolen at 09:16:40 and reported at
09:26:40. One approved action (£90) happened in between; the second try (£250) was stopped by the burst limit. Revocation stops what
comes next; it cannot undo what was approved before anyone knew. It is named in the ledger. The residual is the burst cap per window
until someone notices: a smaller cap and a shorter cert lifetime shrink it, and nothing makes it zero while an agent can spend alone.

## What is not claimed

- No independent review, penetration test or certification of any kind.
- The ML-DSA half is vendored open-source code, not independently audited (its authors describe a self-audit and ACVP testing). The
  hybrid rule means a flaw in it alone cannot forge anything, and a flaw in Ed25519 alone cannot either; a flaw in both at once can.
  The older single-capability checkpoint kept from perimeter-post (`src/token.mjs`, `src/post.mjs`) is still Ed25519 only. Demo
  signing is deterministic so the run reproduces; a real signer should hedge (`pqSign(…, true)`). The quantum gate in CI still lists the
  Ed25519 half as an accepted, written risk (`data/accepted.json`), because the hybrid keeps it.
- The recorder is trusted for the clock and for ordering. It cannot forge a request or an approval, and it cannot decide wrongly
  without the audit finding it. It can lie about time, or withhold entries; the anchor and an outside clock are the answer.
- The checkpoint governs only what is routed through it. A system that can reach the payment API directly is not governed.
- Erasure: chained entries cannot be deleted without breaking the chain. This build has no redaction design. Keep personal data out of memos.
- It is a reference kernel and a demonstration, not a deployed network, and there is no hosted service, dashboard or connector.
- Existing standards (W3C DIDs and VCs, IETF agent-auth drafts, NIST NCCoE work, AP2 mandates, SPIFFE, cloud IAM) are neighbours,
  not rivals; the page says where this fits and where it is weaker (read 13 December 2026).

## How it was built

Grown on `perimeter-post` (operator-signed capabilities, domain-separated signatures, one canonical text, the stage order, the
fail-closed totality discipline and its mutation gate), kept in this repository with its git history. New kernels: `did`, `wire`,
`manifest`, `authority`, `ledger`, `audit`, `exposure`. The page is built from the house standard.
