# Design: XRPL Contractor Milestone Escrow

## Purpose

Home repair and building work is usually paid in one of two bad ways. Either the homeowner pays a large share upfront and hopes the work gets finished, or the contractor does the work and hopes to be paid. This add-on pays a contractor **per finished milestone**, with the money held by the XRP Ledger:

- each milestone's money is locked in its own escrow before work on it starts, so the contractor can see it's really there;
- it's released when the homeowner signs off, or when an independent inspector signs that the work passed;
- in a dispute, an arbiter both sides chose decides together with one side, including a partial payment;
- if nobody releases a milestone by its deadline (plus a grace period), the money goes back to the homeowner (the one exception, a secret holder finishing a milestone early, is in the threat model below);
- neither side can take the money alone.

## Who uses it

- **Homeowner:** funds the milestones, holds the release secrets, signs off finished work.
- **Contractor:** checks every milestone escrow on the ledger before starting, signs the release of each finished milestone.
- **Inspector (optional):** an independent approver, for example a building inspector. Holds copies of the release secrets, and can release a milestone together with the contractor once the work passed. The approver is a plain XRPL account plus a hook for its own checks, so a later permits/inspections add-on can plug in without this one depending on it.
- **Arbiter (optional, chosen by both sides):** a mediator who settles a dispute together with one side. Holds copies of the release secrets.
- **Anyone:** can trigger the refund of an expired milestone, and can read the public trail.

## XRPL primitives and why

| Primitive | Used for | Why this one |
|---|---|---|
| **Escrow** (`EscrowCreate` / `EscrowFinish` / `EscrowCancel`), one per milestone | Holding each milestone's money | The ledger holds the money. `CancelAfter` (deadline + grace) is a refund path nobody can block; the homeowner can't pull money back before it, so the contractor is safe while working. An optional `FinishAfter` stops release before a date. |
| **Crypto-condition** (PREIMAGE-SHA-256), a different one per milestone | Gate on each escrow | Only the release-secret holders (homeowner, inspector, arbiter) can finish an escrow. Releasing one milestone reveals nothing about the others. The contractor never holds a secret. |
| **Project account with a weighted signer list** (`SignerListSet`) and **master key disabled** | Paying out each released milestone | Escrows pay all-or-nothing to one destination. Paying a milestone (or part of it, in a dispute) through a multi-signed account makes "who must agree" a ledger rule. Weights: homeowner 2, contractor 2, inspector 1, arbiter 1, quorum 3. Every payout needs at least one of the two sides; the inspector and arbiter together can't move money alone. |
| **Memos** | The milestone ID on each escrow, the holders' confirmations, an evidence hash on each payout | Cheap, timestamped by the ledger. Memos are evidence only, never authorization. |

Only these core features are used: `Escrow`, `MultiSign` and `fix1571` (any account, such as the inspector or arbiter, can finish a conditional escrow). Like the previous escrow add-on found, Testnet's amendment list in December 2026 doesn't flag these old amendments as enabled, yet the ledger enforces them; `scripts/check-amendments.js` shows what the server reports, and the testnet integration test proves each one by behaviour. Token escrow (XLS-85), atomic batches (XLS-56) and Smart Escrows are left for later.

The crypto-condition helpers write the fixed DER layout of PREIMAGE-SHA-256 (set by the crypto-conditions spec) around SHA-256 from `@noble/hashes`, tested against the spec's own test vector and the live ledger. The usual condition library hasn't been released since 2017 and runs an install script. Secrets are 32 bytes from a cryptographic random source. No primitive is implemented here.

## Who can release a milestone

| Path | Signs the payout | Reveals the secret |
|---|---|---|
| Homeowner signs off | homeowner + contractor (weight 4) | homeowner |
| Inspector passes the work | contractor + inspector (weight 3) | inspector |
| Dispute, arbiter sides with the contractor (fully or partly) | contractor + arbiter (weight 3) | arbiter |
| Dispute, arbiter sides with the homeowner (partly) | homeowner + arbiter (weight 3) | arbiter or homeowner |
| Inspector fails the work, homeowner agrees a partial payment | homeowner + inspector (weight 3) | homeowner or inspector |
| Nobody releases | — | — : after `CancelAfter` anyone refunds the homeowner |

A payout of a milestone only ever goes to the contractor and/or back to the homeowner, adds up to exactly that milestone, and is signed **before** the secret is revealed. So once the escrow is finished into the project account, the payout is already fully signed and goes out straight away: nobody can stop half-way to their own advantage.

## Data flow

```
setup    homeowner funds a fresh PROJECT ACCOUNT P → P sets signer list {homeowner 2, contractor 2, inspector 1, arbiter 1},
         quorum 3 → P disables its master key; everyone checks P on the ledger (projectAccountProblems)
         newProject(n): random project ID + one release secret per milestone (32 random bytes each); the secrets go to
         homeowner, inspector and arbiter only. Each written milestone scope can be committed as a salted hash.
         inspector and arbiter: confirmReleaseSecrets() checks every secret opens its milestone's condition, then notes
         {project ID, digest of all conditions} on-ledger from their own account (never a secret)
fund     homeowner: one EscrowCreate per milestone, homeowner → P, Amount, Condition_i, [FinishAfter_i],
         CancelAfter_i = due_i + grace, memo {project ID, milestone index, [scope hash]}
         contractor: verifyProject() checks every escrow, P and the holders' confirmations before starting work
release  someone proposes {milestone i, to contractor, to homeowner, [evidence hash]} (sums to exactly milestone i)
         → each signer REBUILDS the payout transactions from the proposal and checks them on the ledger, runs its own
           approval checks (the approver hook), and signs
         → a secret holder runs release(): checks every signature, key and weight, THEN reveals secret i
           (EscrowFinish into P), then submits the already fully signed payouts from P
refund   nobody releases milestone i → after CancelAfter_i anyone sends EscrowCancel → milestone i back to the homeowner
held     a payout the payee refused, or one cut short after the finish, leaves money in P. Two sides of weight 3 sign a
         "held" proposal that pays what is in P (payHeld). submitPayouts() finishes a run cut short without paying twice.
```

## On-ledger vs off-ledger

| On-ledger (public) | Off-ledger (private) |
|---|---|
| The account addresses and P's signer list | Names, the property address, the contract |
| Each milestone's amount and deadlines | The milestone descriptions (only an optional salted hash goes on-ledger) |
| A random 32-byte project ID and the milestone index | The release secrets, until one is revealed by its `EscrowFinish` |
| Holders' confirmations (a digest of public conditions) | Sign-off notes, inspection reports, photos (only an optional salted hash goes in the payout memo) |
| Each payout, once paid | Negotiation, who proposed what |

Amounts are visible on any public ledger, as stated in the README.

## Threat model

| Who | What they try | Defense | Where |
|---|---|---|---|
| Contractor | Take money for unfinished work | No release secret; P needs weight 3 and the contractor has 2 | Ledger rules; `createProjectAccount`, `projectAccountProblems` |
| Homeowner | Pull money back mid-work, after the contractor started | `EscrowCancel` only works after `CancelAfter`; P needs weight 3 and the homeowner has 2 | Ledger rule |
| Homeowner | Refuse sign-off on finished work | The inspector (with the contractor) or the arbiter (with the contractor) can release. Without either, a disagreement ends in the refund (stated as a trust choice) | Design; `termsWarnings` |
| Homeowner | Give the inspector or arbiter wrong secrets, quietly removing their release path | They check every secret and confirm on-ledger; the contractor checks the confirmations before starting | `confirmReleaseSecrets`, `verifyProject` |
| Homeowner | Fund an escrow with less money, a shorter deadline, another destination or condition than agreed; or skip a milestone | The contractor checks every escrow and its creating transaction against the terms | `verifyProject` |
| Anyone | Reuse one milestone's release (secret, proposal or escrow) for another milestone | A different condition per milestone; proposals name the milestone and its escrow and are checked against that milestone's terms and memo | `checkTerms`, `checkProposal` |
| Setup party | Keep a back door into P (regular key, other signer list, a pre-made Check or escrow) | Everyone verifies: master disabled, no regular key, exactly the agreed signer list and weights, owns nothing else | `projectAccountProblems` |
| Signer | Get another signer to sign something other than what was discussed | Signers rebuild the payouts from the proposal and compare byte for byte | `normalizeCore`, `checkProposal` |
| Signer | Forged, duplicated or off-list signatures, or too little weight | Each signature verified, each signer once, on the list, key allowed on the ledger, weights add up to the quorum | `combineSignatures`, `keyAllowed` |
| Inspector + arbiter | Move money without either side | Their weights (1 + 1) are below the quorum | Signer list |
| Anyone | Replay a proposal, release twice, race two releases | Payouts carry P's exact next sequence and an expiry ledger; releases are claimed atomically; an escrow finishes once | `checkProposal`, `claimOnce` |
| Anyone | Partial-payment trick | Payouts are plain XRP with no flags; the delivered amount is checked | `submitPayouts` |
| Anyone | Use signed payouts after a refund (paying from other money in P) | Release payouts need a validated finish of that exact milestone's escrow into P | `submitPayouts` |
| Anyone | Flood an account's history to hide a confirmation or finish | Checked by transaction hash; searches are bounded and fail closed | `holderConfirmed`, `submitPayouts` |
| Anyone holding the signed payouts | Submit them before the escrow is finished, or let another payout take their place | A skipped payout counts as paid only if that very payout is on the ledger as a success; otherwise nothing is sent and its money waits in P for a held-money payout. A payout sent early from other money in P makes the release refuse, and the milestone stays refundable | `submitPayouts`, `release`, round 2 |
| Two signers together | Spend P's fee money with a held-money payout, so later releases can't pay their fees | Held-money payouts can pay only milestone money that this project's own finished escrows delivered into P and that P hasn't sent on yet, never the fee money or a top-up (round 9); they also always leave half the fee buffer; anyone can top P up | `proposeHeld`, `checkProposal`, `submitPayouts`, rounds 3 and 9 |
| Anyone | Flood P with thousands of incoming escrows so its safety check gives up and nobody can fund or release | The check goes by P's own owner count, which leaves out what others point at it; it only lists objects when P really owns more than its signer list | `projectAccountProblems`, round 4 |
| A caller with a mixed-up reference | Ask for one milestone's status with another's reference (a finished milestone read as refunded) | A closed milestone's status needs the reference's funding hash, checked against that milestone's terms | `milestoneStatus`, round 4 |
| A caller passing live objects | Terms or a proposal that answer one way when checked and another when used | Terms and proposals are read once into a plain snapshot before any check | `checkTerms`, `normalizeCore`, round 5 |
| A payee account | Make payouts fail (deposit authorization, destination tags) | Checked at funding; at release, a refused share waits in P and the other share is paid | `submitPayouts`, `payHeld` |
| A lying or flaky server | Fake success or a fake time | Validated results only, `LastLedgerSequence`, fee cap, unknown outcomes reported with the hash, ledger close time | `xrpl-safe.js` |
| Logs | A release secret or seed ends up in a log | Redacting logger by key name, by shape and inside free text | `redact` |
| Collusion: contractor + inspector, contractor + arbiter, homeowner + arbiter | Release or split against the other side | Not prevented: that's what choosing an inspector or arbiter means. Stated in the README | Trust assumption |
| A secret holder, or a leaked secret | Finish a milestone into P early, outside a release | The money still can't leave P without weight 3, but that milestone's automatic refund is lost. `milestoneStatus` (with the terms) shows it as finished with the money held in P, and the homeowner plus the arbiter (or the inspector) can send it back with a held-money payout. Terms with an inspector but no arbiter get a warning, since there only the contractor or the inspector could co-sign that | Design, round 1 |
| Supply chain | A hijacked dependency or workflow | Exact versions, lockfile with integrity, no install scripts, read-only CI, `npm audit` | `test/setup.test.js`, CI |

## Not in scope (yet)

Judging the quality of the work (that's the inspector's and arbiter's job), change orders that add milestones after funding (make a new project), lien and licensing rules. This is a reference building block, not legal advice.
