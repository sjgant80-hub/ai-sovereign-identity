# The page, read cold by simulated buyers

Before this page was called finished it was read as buyers would read it, every control on it was pressed, and it was run
through the estate's own interface checks. This is the record: what was found, and what was done. Nothing here is a real buyer's
opinion: the buyers are simulated, and so is the agreement that they would pilot it.

## How it was done

- **Controls.** Every button, field and checkbox on the page was driven in a real browser (the app's built-in browser pane, Chrome
  engine): the five amount presets, the action list, the five signers, ask, the four standing buttons, audit, every attack with and
  without the anchor (now including "break Ed25519"), both "five questions" buttons, the unattended-loss calculator (good and bad
  figures, with and without a burst limit and a cert lifetime), the fresh-ledger reset, and the verify-the-recorded-run button. Each
  answered; bad input gave a plain message, not an error. The in-browser ledger's first entry, signed with hybrid keys (WebCrypto
  Ed25519 plus ML-DSA-44 in the page) was compared with the recorded run's, signed in Node: byte for byte equal.
- **A phone.** The page was set to 375 px wide and measured: nothing overflows. `test/page.test.mjs` also checks that no control is
  dead, no link is broken, and every element the script reaches exists.
- **The estate's interface gate** (ui-gate: alarm values such as `undefined` or `NaN`, dead controls, undefined CSS variables,
  placeholder text, dead links): clean, on the file and on the live page. It reads markup only, so it was followed by a hand
  audit of what it cannot see (below).
- **Five simulated buyers, run on the page text.** A bank's head of operational risk, a government digital lead, an AI-marketplace
  operator, a CFO and procurement lead, and a CISO who is hostile to marketing each read the whole public page text and answered
  the same five questions (what is this and would you meet; what could you not follow or not believe; what is missing before a
  pilot; what looks overclaimed; the first two questions on a call). **5 of 5 returned**, through the estate's inference router on
  a free cloud rung (the page is public, so nothing private went anywhere). Where a first answer came back unusable (a model that
  restated the task instead of answering, or one that ran out of room) it was asked again; the unusable ones are not counted.
- **Three personas read by Kar** (the builder), earlier, before the five above: the bank risk officer, the government lead and the
  marketplace operator.
- **A local model, in five parts.** A model on this machine read the page in five parts. Four parts returned and one (part 4) hit its
  six-minute limit on a machine short of memory and returned nothing. Its notes are kept in `local/`, unpublished; it was a first
  read, not a verdict, and it twice claimed Ed25519 is post-quantum secure, which is wrong.

## What was found, and what was done

| # | Found | Who | Done |
|---|---|---|---|
| 1 | The first receipt said "Allowed £5 alone": a pence/pounds slip in the page's own text. | risk officer | Fixed; a test now holds the text against the run's own numbers. |
| 2 | Refusal reasons showed raw pence ("5000000 is above…"). | risk officer | The kernel now writes money as words ("GBP 50,000 is above…"); tests pin each string. |
| 3 | On a phone the big receipt numbers and two long buttons ran off the screen. | all | Fixed; measured again at 375 px. |
| 4 | "Recorder", "checkpoint", "org", "approver", "relying party" were used and never defined. | government lead | Defined in the words list. |
| 5 | How do approvers sign, who runs the recorder, what if it is down, how fast is it, more than one currency, a bank that is not the issuer? | risk officer, marketplace | Answered plainly under "What is not here". Asked again by four of the five later buyers (rows 18); still not built, and said so. |
| 6 | "Where does the anchor go?" | government lead | Roll-out step 5: a signed daily head to your audit body or a public transparency log. |
| 7 | "What about OPA, Cedar, policy engines?" | government lead | Named in the standards table. |
| 8 | "Is this a blockchain?" | marketplace | Answered in "Risks": no, one hash chain with one signing recorder. |
| 9 | "A stolen key gets a head start." | risk officer, all five later | Kept in red. **Tightened** (row 21): a burst limit caps it, and in the recorded run the thief now gets £90 where it got £340. |
| 10 | "A cut-back is not caught?" | government lead | Kept in red, shown live with the anchor box ticked and unticked. |
| 11 | "The replay refusal reads 'counter 1 is not after 7'." | local model | The reason now says: not above the last approved one: a repeat or an old request. |
| 12 | "Point at a face of the crystal" was unclear. | local model, CFO | Now: "Each face of the crystal is one thing this build proved. Hover or tap a face to read it." |
| 13 | "The recorder cannot decide wrongly without the auditor finding it" read as an overclaim next to the cut-back red. | bank, marketplace, CISO | Rewritten: the recorder is trusted for the clock and the order; it can lie about time and drop the newest entries; only anchors held outside catch that. |
| 14 | "No dependencies beyond SHA-256 and the platform's Ed25519" was not the whole truth. | CISO | Now names the vendored ML-DSA build and says each is pinned by hash. |
| 15 | Opaque vendor words on a commercial page ("konomi-tongue", "estate genome"). | government lead, CFO | Replaced with plain sentences in the gate record. |
| 16 | "The mutants-killed count is a vanity metric." | government lead | A short paragraph now says what a mutation gate shows (tests are not decoration) and what it does not (design, wiring into your systems). |
| 17 | "Ed25519 is not post-quantum… no timeline." | marketplace | **Built, not promised** (row 20). |
| 18 | Approver app, KMS or HSM keys, anchoring service, failover, SOC 2 or ISO mapping, throughput numbers, ERP and payment connectors, multi-currency, erasure. | all five | Real gaps. Each is stated on the page under "What is not here". None is built; this is a reference kernel and a demonstration. |
| 19 | "The simulated buyers read like synthetic role-play." | government lead | They are, and the page says so. Kept. |
| 20 | Post-quantum signatures. | marketplace, and the standing brief | Every key and signature is now hybrid: Ed25519 and ML-DSA-44 (FIPS 204), both required. Six new attacks assume Ed25519 is broken and all are stopped (A8, A9, Q1 to Q6). The "break Ed25519" attack is on the page. |
| 21 | The stolen-key head start. | all | Burst limit added to the manifest and the kernel; the exposure calculator takes it and a cert lifetime. Residual stated on the page and in CLAIMS.md (N2). |

## What a hand audit found that the markup gate cannot see

No `<main>` landmark; the buyer sections jumped from a second-level heading to a fourth; small links in the receipts were 14 px tall;
scrollable tables could not be reached with a keyboard. All four are fixed (one `<main>`, third-level headings, 24 px targets, every
scrollable region focusable and named). Contrast was measured on every piece of text and passed; one `h1`; no duplicate ids; every
control named; a focus style and a reduced-motion rule exist; a print stylesheet was added. The page makes no request to any other
site: its only requests are its own four font files from the same address (measured in the browser). Its code, data and
keys are inside the one file, so it works offline, with system fonts if the font files are not there.

## Still open, said on the page

No price, SLA or data-processing terms (not on the page, by rule). No independent review, including of the vendored ML-DSA code. No
connector to any bank or marketplace. One agent, not a fleet. A stolen key still gets a head start: capped, not zero. A cut-back is
invisible without an outside anchor. These are in the page's limits, in CLAIMS.md and in the brochure's risks.
