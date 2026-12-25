# xrpl-contractor-milestone-escrow

Paying a contractor per finished milestone on the XRP Ledger: the homeowner's money is locked up front, each milestone is released when the homeowner signs off or an inspector passes the work, an arbiter settles disputes, and an unreleased milestone goes back to the homeowner after its deadline.

**Status:** core building block, tested on XRPL Testnet, not yet audited by an outside party. Testnet and Devnet only.

## Why

On a renovation the two sides take turns trusting each other. A contractor who starts without money in sight risks not being paid; a homeowner who pays up front risks paying for work that never comes. Here the ledger holds each milestone's money and enforces four rules:

- **The money is really there.** Every milestone is locked before work starts, and the contractor checks each lock against the agreed terms.
- **Nobody takes it alone.** A payout needs one whole side plus one more signer: homeowner and contractor agreeing, the contractor and an inspector who passed the work, or an arbiter both chose plus one side, including a partial payment.
- **It can't be stuck.** If nobody releases a milestone, anyone can return it to the homeowner once its deadline and grace period are over.
- **Documents stay private.** The scope of each milestone and the sign-off or inspection report go on-ledger only as salted fingerprints.

## How it works

1. The homeowner funds a fresh **project account** that only a weighted signer list can use (its own key is switched off): homeowner 2, contractor 2, inspector 1, arbiter 1, and 3 needed.
2. Each milestone gets its own random **release secret**. The secrets go to the homeowner, the inspector and the arbiter, never to the contractor. The inspector and arbiter check them and confirm on-ledger, without revealing them.
3. The homeowner locks each milestone in its own **escrow** to the project account: it can only be released with its secret, optionally not before a start date, and after `due date + grace` anyone can cancel it back to the homeowner. The contractor checks every escrow, the project account and the confirmations before starting (`verifyProject`).
4. When a milestone is done, someone proposes the payout. Each signer rebuilds the payout transactions from the proposal and signs them. An inspector's tool can add its own rule through the **approver hook** (for example "an inspection passed for this milestone"); nothing here depends on one.
5. A secret holder runs `release()`, which checks every signature and key, releases the escrow into the project account and sends the already signed payouts.

If a payee's account refuses incoming payments, the other share is still paid and theirs waits in the project account until it's paid out with a held-money proposal (`payHeld`). If the connection drops half-way, `submitPayouts` finishes the job without paying anyone twice.

More detail, including the threat model, is in [`DESIGN.md`](DESIGN.md).

## What's in it

| File | What it does |
|---|---|
| `blocks/milestone-escrow.js` | Project account, release secrets (crypto-conditions), terms and commitments, the holders' confirmations, funding, the contractor's check, status, proposals, signing with the approver hook, releasing, held-money payouts and the default refund. |
| `blocks/xrpl-safe.js` | Input checks, network guard, validated-only submitting, one-time action IDs and redacting logs. |
| `demo/testnet-demo.js` | Two stories on Testnet: a three-milestone project (sign-off, inspector pass, arbiter's partial payment) and the default refund. |
| `scripts/check-amendments.js` | Shows what the network reports for the amendments relied on. |

It's a building block: a contractor app, a home-improvement marketplace or a wallet can put its own screens and storage around it. See [Future tech](#future-tech) for where it can grow.

## Quick start

Needs Node 22 or later.

```
npm ci --ignore-scripts
npm test
```

`npm test` runs the honest-use checks and every attack round on an in-memory ledger. No network needed.

## Run the Testnet demo

```
cp .env.example .env      # optional: leave values blank to use fresh faucet wallets
node --env-file=.env demo/testnet-demo.js project     # or: refund
```

With the seeds blank, the demo gets fresh Testnet faucet wallets for homeowner, contractor, inspector and arbiter. Never put a real or mainnet seed in `.env`. Each story takes a few minutes because it waits for real ledger time (short, demo-sized deadlines). `npm run test:testnet` runs the Testnet checks: both stories plus the main failure paths sent straight to the ledger. Both run in GitHub Actions on every push to `main` (the **testnet** workflow).

## Which XRPL features it uses

Only core features: `Escrow` with PREIMAGE-SHA-256 crypto-conditions, `MultiSign` (`SignerListSet` with weights), `fix1571` (any account, such as the inspector or arbiter, can finish a conditional escrow), and `AccountSet` to switch off the master key and to carry memos. No newer amendments.

On Testnet in December 2026, the server's amendment list doesn't flag these old amendments as enabled, yet the ledger enforces every one of them. So the check here is behaviour: the Testnet checks show a wrong secret refused with `tecCRYPTOCONDITION_ERROR`, too little signing weight refused with `tefBAD_QUORUM`, and the inspector and arbiter finishing milestones. `npm run amendments` shows what the server reports.

## What is public

The ledger shows the account addresses and the signer list, each milestone's amount and dates, a random project ID linking one project's transactions, the inspector's and arbiter's confirmations, the scope and evidence fingerprints, and each payout once it's made. It never holds names, the property address, the contract, the scope or reports themselves, their salts, or the reason for a dispute. Accounts that pay each other can be linked by anyone, as on any public ledger.

## Trust assumptions

- **The inspector and arbiter are trusted roles.** The contractor plus the inspector can release a milestone, and the arbiter plus either side can release or split one. Choose people both sides trust.
- **The release secrets matter.** The homeowner, inspector and arbiter hold them. A holder can't pay anyone with them, but could release a milestone into the project account early. The money then still needs the usual signatures to leave, but that milestone's automatic refund no longer applies. The status shows it, and the homeowner plus the arbiter (or the inspector) can send it back.
- **Without an inspector or arbiter**, a milestone the homeowner won't sign off goes back to the homeowner at its deadline. With an inspector but no arbiter, the terms come with a warning.
- **One server is trusted** for reads, and only validated results count. A real deployment should read from more than one. `blocks/ledger-quorum.js` reads from several servers at once and stops if they disagree.
- **One-time action IDs** are kept in memory in the examples. A real deployment passes a store with an atomic `claim(id)` backed by a database.

## How it's been tested

- 34 honest-use checks and 8 setup checks.
- Eight rounds of deliberate attacks (137 attacks), each run after the last round's fixes. 8 problems were found and fixed; the fifth round found one minor problem, the sixth found none, the seventh (an outside round) found one, and the eighth (an attack for every check no test was watching) found none. A ninth round (16 more attacks, from an outside review by a second AI) found 3 more problems; all 16 got through before the fixes. A tenth round (12 attacks) went after the code those fixes added and found nothing. Use one project account per project: sharing one between projects is not supported. The rounds are in [`SECURITY-LOG.md`](SECURITY-LOG.md), the fixes in [`CHANGELOG.md`](CHANGELOG.md).
- Testnet checks of both stories and the main failure paths, on every push.
- CI runs lint, all tests and `npm audit` on every push and pull request, with read-only permissions. Dependencies are pinned and locked; install scripts don't run.

## Reading from more than one server

By default every read trusts the one server you connect to. `blocks/ledger-quorum.js` takes that trust away: give it two or more independent servers and use the result anywhere a `client` is expected.

```js
import xrpl from "xrpl";
import { quorumClient } from "./blocks/ledger-quorum.js";

const client = quorumClient([
  new xrpl.Client("wss://s.altnet.rippletest.net:51233"),
  new xrpl.Client("wss://testnet.xrpl-labs.com"),
]);
await client.connect();
```

Every read is pinned to the same validated ledger on all the servers, and the answers must match or the read stops with an error. A submitted transaction's final result is confirmed on the other servers too. The same server given twice is refused. `test/ledger-quorum.test.js` runs 40 lying-server attacks against it (hidden records, invented records, a wrong balance, a server that is behind, a different network), all blocked.

## Future tech

- **Token Escrow (XLS-85):** hold milestones in a stablecoin instead of XRP.
- **Batch transactions (XLS-56):** release a milestone and pay it out in one all-or-nothing step, so money never waits in the project account.
- **Smart Escrows:** let each escrow check the agreed payout itself, without a project account.
- **XRPL Credentials:** show that an inspector is licensed, or that an arbiter is a recognised mediator, and let a permits add-on plug its inspection results into the approver hook.
- **Sealed delivery of the release secrets** to the inspector and arbiter, encrypted to them alone.

## Security

Please report problems privately, as described in [`SECURITY.md`](SECURITY.md).

## How this was built

Built with AI assistance, then tested with the attack rounds above. Review it as you would any code before relying on it. It's a reference building block, not legal advice: local rules on contractor payments, retainage, liens and licensing still apply.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
