# Security log

One entry per attack round, in general terms. Each round was run against the code as it stood after the previous round's fixes, and every attack in it is a test that runs on every push (`npm test`). "Blocked" means the attack was refused for the expected reason. What was fixed in each round is in [`CHANGELOG.md`](CHANGELOG.md).

| Round | Areas | Attacks | Got through before the fix | Serious |
|---|---|---|---|---|
| Setup | Repository and dependency setup (same checks as the other add-ons) | 7 | 0 | — |
| 1 | Replay and double release, one milestone's release used on another, tampered proposals, forged, duplicated and under-weight signatures, back doors in the project account, milestones funded differently from the terms, the holders' copies of the secrets, griefing, timing, wrong network | 44 | 1 | Yes |
| 2 | Retrying payouts after the project account moved on, payouts sent before the finish, the approver hook, malformed and oversized input, a lying or flaky server, keys changing mid-project, secrets in errors, logs and memos | 31 | 2 | Yes |
| 3 | Setting up the project account, funding and the holders' confirmations, the timing edges of each milestone, the project account's fee money, the repository itself | 21 | 2 | Yes |
| 4 | Blocking a project from outside, status answers for the wrong milestone, overlapping proposals, what anyone can read on-ledger | 10 | 3 | Yes |
| 5 | A release racing the refund deadline, secrets in errors when the ledger refuses a finish, input that reads differently each time, payees whose accounts disappear, the demo's output | 7 | 1 | No (minor) |
| 6 | A check on rounds 4 and 5's changes, two secret holders releasing at once from different machines, a server lying about what the project account owns, the edges of the fee money | 7 | 0 | No |
| 7 (outside, Dec 22) | A stranger burying how a milestone ended under junk in the homeowner's history, and the wrong transaction given as the end of a milestone | 4 | 4 | Yes: a released milestone read as "refunded" once the homeowner's history was too long to search (it can be flooded for a few drops a transaction). "Refunded" now needs proof of the refund, and a history too long to search gives HISTORY_TOO_LONG with a way to give the ending transaction's hash |

After round 6 every attack is blocked and every honest-use check works. Round 5 found only a minor problem; round 6 was run to check round 4's and round 5's changes, found no way through, and caught one honest-use regression from round 5, fixed before release.

## Testnet

The Testnet checks send the main failure paths straight to the ledger, without the library's own checks in the way, to show that the ledger itself refuses them: releasing a milestone before its start date, the homeowner taking a milestone back before its deadline, a made-up release secret, one milestone's secret used on another, paying out of the project account with one party's own key, and multi-signing with too little weight (the contractor alone, and the inspector and arbiter together). They also run a three-milestone project end to end (homeowner sign-off, inspector pass, an arbiter's partial payment in a dispute), the default refund after a deadline, and check the project account's owner count and the finished and refunded status answers.

## Known limits

These are design choices, stated in the README, not open problems: an inspector or arbiter together with one side can release against the other (that's what choosing them means); a secret holder can finish a milestone into the project account early, which keeps the money there under the signer list but ends that milestone's automatic refund (it shows in the status and can be sent back with a held-money payout); proposals made at the same time go stale once one of them is paid, so the next one is proposed again; reads trust one server; and the example one-time ID store is in memory.

## Round 8 (Dec 23): the checks no test was watching

Round 8 (Dec 23, `test/attacks8.test.js`): the checks no test was watching. Every fail-closed check in the code was switched off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack of its own. No hole was found. 13 attacks, all blocked; 1 honest check. Each new attack was run with its check off (it got through) and on (blocked).

## Attack round 9 (Dec 25): outside review

Attack round 9 (Dec 25, `test/attacks9.test.js`): a second AI was given the repo cold. 16 attacks, all 16 got through before the fixes: held-money payouts that weren't tied to the project whose milestone delivered the money (one project account used for two projects), held payouts reaching into the fee money, and a broken character in a committed document. In this file a crash counts as "got through", and a refusal counts only with the right error code. The fixes are in the changelog.

## Round 10: a fresh round on the new code (December 25, 2026)

`test/attacks10.test.js`: 12 attacks, 2 honest checks, aimed at the count of a project's waiting milestone money that the outside review's fixes added. They move the waiting money out as an ordinary payment and then ask for it again, pay a milestone the ordinary way and then again as held, top the account up and ask for the top-up, and feed the count bad limits. Nothing got through; no code changed.
