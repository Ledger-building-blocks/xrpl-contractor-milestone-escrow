// SPDX-License-Identifier: Apache-2.0
/* Testnet integration: the real ledger, faucet wallets, no secrets. Runs in GitHub Actions (job "testnet").
     node test/testnet.integration.js
   1. Shows what the network reports for the amendments relied on, then proves by behaviour that each is enforced.
   2. Happy paths: homeowner sign-off, inspector pass, arbiter dispute with a partial payment, default refund.
   3. Failure paths, sent straight to the ledger (bypassing the library's own checks) to prove the LEDGER refuses them:
      paying out of the project account with one key, one side alone, inspector + arbiter without either side, a
      made-up secret, one milestone's secret on another, release before the start date, refund before the deadline. */
import * as xrpl from "xrpl";
import { attack, control, finish } from "./harness.js";
import { checkAmendments, NEEDED } from "../scripts/check-amendments.js";
import { ENDPOINT, wallets, setupProject, runProject, runRefund, waitForLedgerTime } from "../demo/testnet-demo.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit, submitBlob, requireTestNetwork, createLogger } from "../blocks/xrpl-safe.js";

const client = new xrpl.Client(ENDPOINT, { timeout: 60000 });
await client.connect();
await requireTestNetwork(client);
const log = process.env.VERBOSE ? createLogger() : () => {};
const balance = async a => BigInt((await client.request({ command: "account_info", account: a, ledger_index: "validated" })).result.account_data.Balance);
/* True when the ledger refused the transaction in one of the expected ways. Anything else is printed, so a failed run
   says what the ledger answered: a transaction that was applied, or a refusal of another kind (an unknown outcome is
   not a refusal). The library reports a transaction that expired without ever being applied as REJECTED. */
const refusedByLedger = (codes, fn) => fn().then(
  r => { console.log("   NOT refused: the ledger applied it" + (r && r.hash ? " (" + r.hash + ")" : "")); return false; },
  e => { const said = [e.code, e.result, e.cause, e.message].filter(x => typeof x === "string").join(" | ");
    if (codes.some(c => said.includes(c))) return true;
    console.log("   refused, but not as expected: " + said); return false; });
/** The shared account's balance and sequence number on the validated ledger. */
const snap = async account => { const d = (await client.request({ command: "account_info", account, ledger_index: "validated" })).result.account_data; return `balance ${d.Balance}, sequence ${d.Sequence}`; };
/** A refusal that is also checked on the ledger itself: the shared account must be exactly as it was. */
const refusedAndUntouched = async (account, codes, fn) => { const before = await snap(account), refused = await refusedByLedger(codes, fn), after = await snap(account);
  if (after !== before) { console.log(`   the shared account changed: ${before} -> ${after}`); return false; }
  return refused; };

const am = await checkAmendments(client);
console.log("amendments:", JSON.stringify(am));
await control(`The server supports every amendment relied on (${NEEDED.join(", ")})`, () => !Object.values(am).includes("not supported"));

const w = await wallets(client);
const w2 = await wallets(client);   // a second set, so flows don't share sequence numbers

/* ---- failure paths, straight to the ledger ---- */
const F = await setupProject(client, w, [
  { amountDrops: "3000000", dueSeconds: 900, graceSeconds: 60, notBeforeSeconds: 150 },
  { amountDrops: "3000000", dueSeconds: 900, graceSeconds: 60 },
], log);
const P = F.terms.projectAccount;
await control("The project account's own owner count is 1 (its signer list), so the safety check needs no object scan", async () =>
  (await client.request({ command: "account_info", account: P, ledger_index: "validated" })).result.account_data.OwnerCount === 1);
const finishTx = (who, i, secret) => ({ TransactionType: "EscrowFinish", Account: w[who].address, Owner: F.refs[i].owner, OfferSequence: F.refs[i].sequence, Condition: F.terms.milestones[i].condition, Fulfillment: secret });
// time-sensitive probes first (before milestone 0's start date and milestone 1's deadline)
await attack("ledger", "Releasing milestone 0 with its right secret before its start date", () =>
  refusedByLedger(["tecNO_PERMISSION"], () => submit(client, w.homeowner, finishTx("homeowner", 0, F.secrets[0]))).then(r => !r));
await attack("ledger", "The homeowner takes milestone 1 back before its deadline", () =>
  refusedByLedger(["tecNO_PERMISSION"], () => submit(client, w.homeowner, { TransactionType: "EscrowCancel", Account: w.homeowner.address, Owner: F.refs[1].owner, OfferSequence: F.refs[1].sequence })).then(r => !r));
await attack("ledger", "Finishing milestone 1 with a made-up secret", () =>
  refusedByLedger(["tecCRYPTOCONDITION_ERROR"], () => submit(client, w.contractor, finishTx("contractor", 1, me.newProject(1).milestones[0].releaseSecret))).then(r => !r));
await attack("ledger", "Finishing milestone 1 with milestone 0's secret", () =>
  refusedByLedger(["tecCRYPTOCONDITION_ERROR"], () => submit(client, w.contractor, { ...finishTx("contractor", 1, F.secrets[0]) })).then(r => !r));
// a ledger rejection (tef) is only final once the transaction's expiry ledger passes, so these take a minute each
await attack("ledger", "The contractor sends a payment out of the project account with only their own key", () =>
  refusedAndUntouched(P, ["tefBAD_AUTH", "tefMASTER_DISABLED", "REJECTED"], () => submit(client, w.contractor, { TransactionType: "Payment", Account: P, Destination: w.contractor.address, Amount: "1000000" })).then(r => !r));
const multi = async signers => { const tx = await client.autofill({ TransactionType: "Payment", Account: P, Destination: w.contractor.address, Amount: "1000000" }, signers.length);
  return submitBlob(client, xrpl.multisign(signers.map(s => w[s].sign(tx, true).tx_blob))); };
await attack("ledger", "The contractor multi-signs a payout alone (weight 2 of the 3 needed)", () =>
  refusedAndUntouched(P, ["tefBAD_QUORUM", "REJECTED"], () => multi(["contractor"])).then(r => !r));
await attack("ledger", "The inspector and arbiter multi-sign a payout without either side (weight 1 + 1)", () =>
  refusedAndUntouched(P, ["tefBAD_QUORUM", "REJECTED"], () => multi(["inspector", "arbiter"])).then(r => !r));
await control("After all that, both milestones are still locked and intact", async () => {
  const a = await me.readMilestone(client, F.refs[0]), b = await me.readMilestone(client, F.refs[1]);
  return a?.Amount === "3000000" && b?.Amount === "3000000";
});

/* the failure-path milestone 0: released for real once its start date passes */
await waitForLedgerTime(client, F.terms.milestones[0].finishAfter);
await control("The failure-path milestone 0 is released after its start date (inspector pass)", async () => {
  const p = await me.proposeRelease(client, { terms: F.terms, ref: F.refs[0], index: 0, toContractorDrops: "3000000" });
  const sigs = [await me.signRelease(client, p, w.contractor, F.terms), await me.signRelease(client, p, w.inspector, F.terms)];
  return (await me.release(client, w.inspector, { proposal: p, signatures: sigs, releaseSecret: F.secrets[0], terms: F.terms })).payouts.length === 1;
});
await control("Its status reads finished, with nothing left waiting in the project account but the fee money", async () => {
  const s = await me.milestoneStatus(client, F.refs[0], { terms: F.terms }); return s.state === "finished" && BigInt(s.heldDrops) <= me.PROJECT_FEE_BUFFER;
});

/* ---- happy paths ---- */
await control("A project on testnet: homeowner sign-off, inspector pass, and an arbiter's partial payment in a dispute", async () => {
  const k0 = await balance(w2.contractor.address);
  const r = await runProject(client, w2, log);
  const gain = (await balance(w2.contractor.address)) - k0;
  const ok = r.results.map(x => x.payouts.every(p => !p.held)).every(Boolean) && r.results[2].payouts.length === 2;
  return ok && gain === 15000000n && !(await me.readMilestone(client, r.refs[2]));
});
await control("Default refund on testnet: nobody releases, and after the deadline the contractor refunds the homeowner", async () => {
  const r = await runRefund(client, w2, log); return r.results[0].refundedDrops === "4000000" && !(await me.readMilestone(client, r.refs[0]));
});
/* the failure-path milestone 1: nobody released it, so it is refunded after its deadline */
await waitForLedgerTime(client, F.terms.milestones[1].cancelAfter);
await control("The failure-path milestone 1 is refunded in full after its deadline", async () => (await me.refund(client, w.arbiter, F.refs[1])).refundedDrops === "3000000");
await control("Its status reads refunded", async () => (await me.milestoneStatus(client, F.refs[1], { terms: F.terms })).state === "refunded");

await client.disconnect();
finish("testnet integration");
