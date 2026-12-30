# Changelog

Every fix here was found by a round of deliberate attacks against the code, run after the previous round's fixes. Problems are described only after they're fixed, in general terms, and each fix comes with a test that proves it (`test/attacksN.test.js`). The rounds themselves are summarised in [`SECURITY-LOG.md`](SECURITY-LOG.md).

## Shared helpers brought up to date (December 30, 2026)

Five AIs reviewed other add-ons that use the same helper files. What they found there is fixed here too, before this add-on gets a review of its own. The attacks are in the tests of the add-on each was found in; this add-on's own tests all pass with the new files.

- **The several-servers guard** now says when a history is too long to read, and can give just the start of a list, so a reader with another way in can take it (`ledger-quorum.js`).
- **"Refused" is one server's word.** A server could pass a payment on and then answer that it was malformed. That was read as "never sent", so it could be sent again. And when the look-up afterwards failed, that counted as "not there". Now the ledger itself is waited for (about a minute) until the transaction is found or can no longer land.

## Round 10: a fresh round on the new code (December 25, 2026)

`test/attacks10.test.js`: 12 attacks, 2 honest checks, aimed at the count of a project's waiting milestone money that the outside review's fixes added. They move the waiting money out as an ordinary payment and then ask for it again, pay a milestone the ordinary way and then again as held, top the account up and ask for the top-up, and feed the count bad limits. Nothing got through; no code changed.

## Round 9: outside review (December 2026)

A second AI was given this repo cold and asked to break it (Dec 24-25). 16 new attacks; all 16 got through before these fixes.

- **Held money wasn't tied to a project.** A held proposal names no milestone and was capped only at the project account's balance. If the same parties used one project account for two projects, a held proposal under project B's terms could pay out project A's money, with a memo naming the wrong project. It needed the usual signatures, so nobody gained power they didn't have, but the record was wrong. Now a held proposal can pay only what this project's own finished milestones delivered into the account, less everything the account has sent since. It is checked when the proposal is made, when it is signed and when it is paid.
- **What changes for honest use:** money sent to the project account any other way (a top-up) pays fees and can no longer be paid out with a held proposal. Before, a held proposal could also pay out half the fee buffer.
- **One project account per project.** Always the design; now stated in the README. With a shared account each project's count includes the other's payouts, so an honest payout may be refused, but none can be overpaid.
- The count reads the project account's history, which anyone can lengthen by sending it dust. The read then stops with `TOO_MUCH_HISTORY` (it never guesses), and `historyPages` lets the caller read further.
- **Dates that don't exist.** A due date written as Feb 31 was moved to March 3 without a word. Refused now.
- **Broken characters in a document.** A scope or evidence text holding half of a surrogate pair had the same commitment as a different text. Such text is refused.

## Lying-server guard (December 2026, second note)

Lying-server guard replaced with the stronger version the home, recall, stolen-item and vehicle add-ons already carry (Dec 23, `blocks/ledger-quorum.js`). Found by comparing the two versions: the one here compared a paged list page by page and followed the first server's paging cursor, so a lying first server could end an account's history or its list of escrows early, and the answer still came back as agreed by both servers (measured: 1 of 2 entries returned, no error). Each server is now paged to the end on its own and the complete lists must match. The stronger version also refuses servers on different networks, servers whose latest ledgers are far apart or far from this computer's clock, and an unsigned submit. `test/ledger-quorum.test.js` now runs 40 attacks, 6 of them on paged lists.

## Garbage-in check, second pass (December 2026)

Garbage-in check, second pass (Dec 23): a transaction whose metadata a server left out or mangled is now refused as `BAD_SERVER` wherever the money that moved is read from it. Before, it crashed inside a library call. Found by comparing the shared helper across the add-ons that carry it: two already had this refusal, five didn't.

## Lying-server tests (December 2026)

Lying-server tests (Dec 23, `test/ledger-quorum.test.js`): 7 more attacks, for checks that could be switched off without any test failing (a server that reports no validated ledger, a transaction that isn't validated on any server, a payment the second server never shows). All blocked; no hole found.

## Round 8: the checks no test was watching (December 2026)

Round 8 (Dec 23, `test/attacks8.test.js`): the checks no test was watching. Every fail-closed check in the code was switched off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack of its own. No hole was found. 13 attacks, all blocked; 1 honest check. Each new attack was run with its check off (it got through) and on (blocked).

## Garbage-in check (December 2026)

`sameSecret` no longer says two missing values, two empty strings or two non-strings are the same secret (`test/garbage.test.js`). No caller passed it such values; this closes it at the helper.

## Outside attack round 7 (December 22, 2026)

- `milestoneStatus` said "refunded" for a milestone released into the project account whenever its finish didn't turn up in the first 50 pages of the homeowner's history. Anyone can make that history that long for a few drops a transaction (checked on Testnet). "Refunded" now needs the refund's own transaction; a history too long to search fails with `HISTORY_TOO_LONG`, and `endHash` (the hash of the transaction that finished or refunded the milestone) answers without searching.
- 4 attacks (all 4 got through before), 4 honest checks, in `test/attacks7.test.js`.

## Lying-server guard (December 2026)

Added `blocks/ledger-quorum.js`: read through two or more independent servers that must agree, with every read pinned to the same validated ledger and every submitted transaction's result confirmed on the other servers. `test/ledger-quorum.test.js` runs 20 lying-server attacks against it, all blocked, plus 6 honest checks.

## 0.1.0 — first release (December 2026)

The core building block: a locked-down project account with a weighted signer list (homeowner 2, contractor 2, inspector 1, arbiter 1, quorum 3), one escrow per milestone with its own release secret, an optional start date and an automatic refund deadline, salted commitments for scope documents and evidence, the inspector's and arbiter's on-ledger confirmation of their secrets, the contractor's check before starting work, payout proposals that every signer rebuilds before signing, an approver hook for an inspector's own rules, releasing, held-money payouts, the default refund, validated-only submitting and redacting logs. Six attack rounds; the fifth found only a minor problem and the sixth found nothing.

### Round 6: checking the latest changes

7 attacks; none got through (`test/attacks6.test.js`).

- **Terms with amounts given as big integers** were refused after round 5's change. They work again; this was an honest-use regression, not a security problem.

### Round 5: the refund race, errors, input, payees, the demo

7 attacks; 1 minor problem before the fix (`test/attacks5.test.js`).

- **Terms passed as a live object** could answer one way when checked and another way when used. Terms and proposals are now read once into a plain snapshot before any check.

### Round 4: blocking a project from outside, status answers

10 attacks; 2 problems before the fix (`test/attacks4.test.js`).

- **Anyone could block a project** by opening thousands of escrows to the project account, so its safety check gave up. The check now goes by the account's own owner count, which leaves out what others point at it, and only lists objects when the account really owns more than its signer list.
- **A closed milestone's status could be asked for with another milestone's reference**, so a finished milestone could read as refunded. The status now needs the reference's funding hash and checks it against that milestone's terms.

### Round 3: setup, funding, timing, fee money, the repository

21 attacks; 2 problems before the fix (`test/attacks3.test.js`).

- **A held-money payout could spend the project account's fee money**, so later releases couldn't pay their fees. Held-money payouts now always leave half the fee buffer, enough for many later payouts.
- **A test contained text shaped like a wallet seed** (it funded nothing). Tests now generate any seed they need at runtime.

### Round 2: retries, input, lying servers, keys, privacy

31 attacks; 1 problem before the fix, shown by 2 attacks (`test/attacks2.test.js`).

- **A payout whose place in the project account's sequence was used by something else** (another payout, or its own failed early attempt) was skipped as if it had been paid. A skipped payout now counts as paid only if that very payout is on the ledger as a success; otherwise nothing is sent and the caller is told the money waits in the project account.

### Round 1: the money paths

44 attacks; 1 problem before the fix (`test/attacks1.test.js`).

- **A milestone finished into the project account outside a release** (by a secret holder) only showed as "closed", so nobody would notice its automatic refund was gone. The status now says "finished" or "refunded" and how much waits in the project account, and terms with an inspector but no arbiter get a warning about it.
