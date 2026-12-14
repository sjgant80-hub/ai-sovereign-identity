# AI SOVEREIGN IDENTITY

### ▶ Live: **https://sjgant80-hub.github.io/ai-sovereign-identity/**

A signed identity for every autonomous AI agent, and **authority that is enforced, not assumed**. Who made it, who owns it,
which organisation authorised it, what it may do alone, what needs a human, what is refused, whether its key is compromised,
whether its authority was revoked, and a history anyone can re-audit by re-running every decision.

> An agent may spend £500 alone, £5,000 with a manager's signature, and nothing above. This checks that, records it, and lets an
> outsider reproduce it.

The page explains itself, traces a real run, lets you ask as the agent and attack the history in your own browser (real hybrid signatures: Ed25519 from WebCrypto plus ML-DSA-44), and carries the full case for a bank, a government body, an enterprise or an agent marketplace.

## What is in it

| | |
|---|---|
| **Identity** | An Ed25519 key is the agent's name (a W3C `did:key`). Four parties sign its cert: the authorising org, the creator, the owner, the agent. |
| **Post-quantum** | Every key and signature is **hybrid**: Ed25519 plus ML-DSA-44 (FIPS 204), both required (`src/hybrid.mjs`, `src/pq.mjs`, vendored code in `vendor/pq/` held to NIST test vectors and to Node's OpenSSL). A machine that breaks Ed25519 still forges nothing; six attacks and a button on the page show it. |
| **Manifest** | Actions, amount tiers (`auto` or `approve` by a role, `need` signatures), roles with approver keys, a period limit, an *unattended* limit, an optional short *burst* limit (what a stolen key can take before anyone looks), a lifetime limit. Hashed into the cert, so it cannot widen. |
| **Authority** | Twelve stages: shape, unknown, signature, superseded, revoked, not-yet/expired, scope, replay, ceiling, limit, tier. Output: approve, ask a human, or refuse. A pure function of the ledger, the request and the clock. |
| **Ledger** | Hash-chained, recorder-signed: issue, transfer, revoke, action. Every decision is recorded, refusals included. |
| **Audit** | Re-runs the whole ledger from nothing, re-deciding every request. A recorder that re-signs everything is still caught if it changes a decision. |
| **Five questions** | `whois`: who made it, who owns it, what may it do, is it compromised, has it been revoked. |

## Run it

```bash
node scripts/run.mjs            # the recorded run: issue, ask, escalate, refuse, transfer, steal, revoke, audit, attack
node scripts/run.mjs --check    # re-make it and compare with data/run.json byte for byte
node attack-kit/redteam-ledger.mjs --check   # 39 attempts to break it (six of them with Ed25519 broken), each stopped where named
node --test test/*.test.mjs     # unit, hostile-input and page tests
node scripts/gates.mjs --witness <witness v0.7>/witness.mjs --check   # the mutation gate, file by file
```

## Proof it holds

- **Mutation gate:** every file of the kernel, witness v0.7, every mutant killed, none baselined, the count committed in
  [`data/gates.json`](data/gates.json) and re-checked in CI.
- **Never throws:** `test/garbage.test.mjs` hands hostile values to every function that takes outside input.
- **Reproducible:** the recorded run is deterministic; CI makes it again and compares it.
- **Honest limits** are in [`CLAIMS.md`](CLAIMS.md), and in red on the page: a cut-back is invisible without an outside anchor; a
  a stolen key still gets a (burst-capped) head start; the ML-DSA half of the hybrid signatures is vendored code with no independent audit; no independent review.

## Where it fits

Not a replacement for W3C DIDs/VCs, the IETF agent-auth drafts, NIST's NCCoE agent-identity work, AP2 mandates, SPIFFE or cloud
IAM: it uses `did:key`, Ed25519 (with ML-DSA beside it) and SHA-256 so it composes with them. What it adds is enforced tiered spending, human co-signature,
revocation and compromise dating, and a history an outsider can re-run. The page has the table, sourced and dated.

## Built on

Grown on **[perimeter-post](https://github.com/sjgant80-hub/perimeter-post)**, the estate's authorization checkpoint (operator-signed
capabilities, domain-separated signatures, one canonical text, the stage order, the fail-closed discipline and its mutation gate).
Its code and git history are this repository's: `src/token.mjs`, `src/post.mjs`, `src/keys.mjs` are still here, still gated.

MIT licence (holder Simon Gant). Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com).
Powered by the Konomi architecture, created by Thomas Frumkin.
