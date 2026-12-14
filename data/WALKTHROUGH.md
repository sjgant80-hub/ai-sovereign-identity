# The page, read cold by simulated buyers

Before this page was called finished it was read as three buyers would read it, and every control on it was pressed. This is the
record: what was found, and what was done. Nothing here is a real buyer's opinion: the buyers are simulated, and so is the
agreement that they would pilot it.

## How it was done

- **Controls.** Every button, field and checkbox on the page was driven in a real browser (the app's built-in browser pane,
  Chrome engine): the five amount presets, the action list, the five signers, ask, the four standing buttons, audit, all five
  attacks with and without the anchor, both "five questions" buttons, the unattended-loss calculator (good and bad figures), the
  fresh-ledger reset, and the verify-the-recorded-run button. Each answered; bad input (a letter in the amount, a negative number
  of agents, an attack on an empty ledger) gave a plain message, not an error. The in-browser ledger's first entry was compared with
  the recorded run's: byte for byte equal, though one was signed in Node and the other in WebCrypto.
- **A phone.** The page was set to 375 px wide and measured. The page script's own test (`test/page.test.mjs`) also checks that
  no control is dead, no link is broken, and every element the script reaches exists.
- **Three personas, read by Kar** (the builder, in this session): a bank's head of operational risk, a government digital lead,
  a marketplace operator. Each was asked: what is this, what did you not understand or believe, what is missing before a pilot,
  what looks fake or overclaimed.
- **A local model, first pass.** A local model on this machine was asked to do the same over the page text, in five parts. Its
  result is summarised under "Local first pass" below, whatever it was.

## What was found, and what was done

| # | Found | Who | Done |
|---|---|---|---|
| 1 | The first receipt said "Allowed £5 alone" and "Each £5 buy": a pence/pounds slip in the page's own text, caught only because the page text was read as a buyer would. | risk officer | Fixed; the receipts now read £500. A test now holds the text against the run's own numbers. |
| 2 | Refusal reasons showed raw pence ("5000000 is above the highest tier"). A risk officer cannot read that. | risk officer | The kernel now writes money as words ("GBP 50,000 is above…"); tests pin each string. |
| 3 | On a phone the big receipt numbers ran off the screen, and two long buttons did too. | all | Fixed; measured again at 375 px: nothing overflows. |
| 4 | "Recorder", "checkpoint", "org", "approver", "relying party" were used and never defined. | government lead | Defined in the words list. |
| 5 | "How do approvers actually sign? Who runs the recorder? What if it is down? How fast is it? More than one currency? A bank that is not the issuer?" | risk officer, marketplace | Answered plainly under "What is not here": no signing app beyond the demo, one currency per manifest, one recorder and no failover, the reference ledger refolds state per decision, speed not measured, no cross-company registry (you pin the orgs you trust). Two matching entries in "Risks". |
| 6 | "Where does the anchor go?" | government lead | Roll-out step 5 now says: a signed daily head to your audit body or a public transparency log. |
| 7 | "What about OPA, Cedar, policy engines?" | government lead | Named in the standards table with what they do and do not cover. |
| 8 | "Is this a blockchain?" | marketplace | Answered in "Risks": no, one hash chain with one signing recorder, and what follows from that. |
| 11 | "The replay refusal reads 'counter 1 is not after 7': what is a replay counter?" | local first pass | The reason now says: not above the last approved one: a repeat or an old request. |
| 12 | "Point at a face of the crystal" was unclear. | local first pass | It now says each face is one thing proved. |
| 9 | "A stolen key gets a head start." | risk officer | Already on the page in red, with the amount (two actions, £340); kept. |
| 10 | "A cut-back is not caught?" | government lead | Already on the page in red, and shown live: the attack button with the anchor box ticked and unticked. Kept. |

## Still open, said on the page

No price, SLA or data-processing terms (not on the page, by rule). No independent review. Ed25519 is not post-quantum. No connector
to any bank or marketplace. One agent, not a fleet. These are in the page's limits, in CLAIMS.md and in the brochure's risks.

## Local first pass

A local model was asked to read the page text in five parts and list what a sceptical buyer could not follow or believe. The
machine was short of memory (other jobs held most of it) and the model ran on the processor only, so an earlier whole-page attempt
did not finish in over an hour. The five-part attempt had produced two parts' notes when this was committed, and two of its points
are in the table above (rows 11 and 12). Two others it raised were already answered on the page: it doubted that a cut-back would
go uncaught without an anchor (the page shows exactly that, live, and why), and it claimed Ed25519 is post-quantum secure, which
is wrong (it is not, and the page says so). Its notes stay in `local/`, unpublished. This pass was a first read, not a verdict.
