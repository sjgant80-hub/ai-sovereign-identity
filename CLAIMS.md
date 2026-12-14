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

**C5 · Every file of the kernel is mutation-gated.** `data/gates.json` is the committed record (415 of 415 mutants killed over 10 files); CI re-runs the witness (v0.7)
on each file and fails on any drift or any survivor. Nothing is baselined. Files that are not gated are listed there with the reason.

**C6 · The unattended-loss bound is computed, not guessed.** `src/exposure.mjs` gives the most an agent can spend with no human
across a span of time, from the manifest's own limits. It is a ceiling the checkpoint enforces; it forecasts nothing.

## What is shown in red because it is true

**N1 · A cut-back is invisible without an anchor.** Delete the newest entries and, if nothing outside the file remembers the head
hash, the shorter ledger still audits clean. The recorded run predicts this (A6) and it happens. With the anchor (A7) it is caught.

**N2 · A stolen key gets a head start.** In the recorded run the key is stolen at 09:16:40 and reported at 09:26:40. Two
approved actions (£340) happened in between. Revocation stops what comes next; it cannot undo these. They are named in the ledger.

## What is not claimed

- No independent review, penetration test or certification of any kind.
- Ed25519 is not post-quantum. The quantum gate in CI records this as an accepted, written risk (`data/accepted.json`).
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
