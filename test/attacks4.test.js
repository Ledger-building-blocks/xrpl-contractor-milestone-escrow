// SPDX-License-Identifier: Apache-2.0
/* Round 4: blocking a project from outside (flooding the project account), status answers for the wrong milestone,
   proposals that overlap, the order of honest steps, and what a third party can do with what's public on-ledger.
   "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit } from "../blocks/xrpl-safe.js";

/* ---- blocking a project from outside ---- */
await attack("flood", "A stranger opens 20,001 small escrows to the project account so its check gives up and nobody can fund or release", async () => {
  const c = await project({ fund: false }); const x = wallet(c.L, 10n ** 15n);
  for (let i = 0; i < 20001; i++) c.L.escrows.set(`${x.address}:${100000 + i}`, { Account: x.address, Destination: c.terms.projectAccount, Amount: "1", FinishAfter: c.L.closeTime + 99999 });
  try { await me.fundMilestone(c.L, c.homeowner, c.terms, 0); } catch (_) { return true; }
  return false;
});
await attack("flood", "Objects the project account really owns still found when it also has thousands of incoming escrows", async () => {
  const c = await project({ fund: false }); const x = wallet(c.L, 10n ** 15n);
  for (let i = 0; i < 5000; i++) c.L.escrows.set(`${x.address}:${100000 + i}`, { Account: x.address, Destination: c.terms.projectAccount, Amount: "1", FinishAfter: c.L.closeTime + 99999 });
  c.L.accounts.get(c.terms.projectAccount).extraObjects = [{ LedgerEntryType: "Check", Account: c.terms.projectAccount, Destination: c.homeowner.address }];
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("flood", "A server that leaves out the owner count, to skip the object check", async () => {
  const c = await project({ fund: false }); const orig = c.L.request.bind(c.L);
  c.L.accounts.get(c.terms.projectAccount).extraObjects = [{ LedgerEntryType: "Check", Account: c.terms.projectAccount, Destination: c.homeowner.address }];
  c.L.request = async r => { const x = await orig(r); if (r.command === "account_info") delete x.result.account_data.OwnerCount; return x; };
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});

/* ---- status answers for the wrong milestone ---- */
await attack("status", "Asking for milestone 1's status with milestone 0's escrow reference (a finished milestone reported as refunded)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  let s; try { s = await me.milestoneStatus(c.L, { ...c.refs[0], index: 1 }, { terms: c.terms }); } catch (_) { return false; }
  return s.state === "refunded";
});
await attack("status", "A reference without its funding hash (the status can't tell which milestone it is)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return !(await refusedWith("BAD_INPUT", () => me.milestoneStatus(c.L, { owner: c.refs[0].owner, sequence: c.refs[0].sequence, index: 0 }, { terms: c.terms })));
});
await control("A released milestone shows as finished, with its reference", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return (await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms })).state === "finished";
});

/* ---- overlapping proposals ---- */
await attack("overlap", "Two milestones' proposals made at the same time: releasing the second after the first pays out of order", async () => {
  const c = await project(); const a = await signed(c, 0), b = await signed(c, 1);
  await me.release(c.L, c.homeowner, args(c, 0, a.p, a.sigs));
  return !(await refusedWith("STALE_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 1, b.p, b.sigs))));
});
await control("The second milestone releases after a fresh proposal", async () => {
  const c = await project(); const a = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, a.p, a.sigs));
  const b = await signed(c, 1); return (await me.release(c.L, c.homeowner, args(c, 1, b.p, b.sigs))).payouts.length === 1;
});
await attack("overlap", "A held-money proposal signed while a release is pending, used to pay out that release's money a second time", async () => {
  const c = await project(); const a = await signed(c, 0);
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[2].owner, OfferSequence: c.refs[2].sequence, Condition: c.terms.milestones[2].condition, Fulfillment: c.secrets[2] });
  const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: c.terms.milestones[2].amountDrops, toHomeownerDrops: "0" });
  const hs = [await me.signRelease(c.L, h, c.contractor, c.terms), await me.signRelease(c.L, h, c.inspector, c.terms)];
  await me.release(c.L, c.homeowner, args(c, 0, a.p, a.sigs));
  const k0 = BigInt(c.L.accounts.get(c.contractor.address).Balance);
  try { await me.payHeld(c.L, c.contractor, { proposal: h, signatures: hs, terms: c.terms }); } catch (_) {}
  return BigInt(c.L.accounts.get(c.contractor.address).Balance) > k0;
});

/* ---- what anyone can read on-ledger ---- */
await attack("public", "A finished milestone's revealed secret opens another milestone", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  const fin = [...c.L.txs.values()].find(t => t.tx.TransactionType === "EscrowFinish").tx.Fulfillment;
  try { await submit(c.L, wallet(c.L), { TransactionType: "EscrowFinish", Account: c.L.accounts.keys().next().value, Owner: c.refs[1].owner, OfferSequence: c.refs[1].sequence, Condition: c.terms.milestones[1].condition, Fulfillment: fin }); return true; } catch (_) {}
  return me.releaseSecretMatches(fin, c.terms.milestones[1].condition);
});
await attack("public", "Guessing the release secrets of a project from its project ID and conditions", async () => {
  const n = me.newProject(3); const ids = new Set([n.projectId, ...n.milestones.map(m => m.releaseSecret.slice(8))]);
  return ids.size !== 4 || n.milestones.some(m => m.releaseSecret.slice(8).includes(n.projectId.slice(0, 16)));
});
await attack("public", "The scope document read back from its on-ledger commitment without the salt", async () => {
  const doc = "Kitchen: cabinets, counters, sink"; const { hash } = me.commitDocument(doc);
  return me.documentMatches(doc, "00".repeat(32), hash);
});

finish("round 4");
