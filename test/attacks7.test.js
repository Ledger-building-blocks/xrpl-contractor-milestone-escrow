// SPDX-License-Identifier: Apache-2.0
/* Round 7 (outside round, Dec 22): a stranger burying how a milestone ended. Tested first on the code as it was.
   Checked on Testnet (Dec 22): anyone can add transactions to anyone's history for a few drops each (credential offers
   and escrows get in even past every "disallow incoming" setting), so the homeowner's history can be made as long as
   an attacker likes. "BLOCKED" is good. */
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit } from "../blocks/xrpl-safe.js";

const earlyFinish = c => submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
const lastHash = (c, account) => { const l = c.L.byAccount.get(account); return l[l.length - 1]; };

await attack("buried", "A milestone released into the project account, then the homeowner's history flooded: the status says \"refunded\"", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  c.L.flood(c.homeowner.address, 10050);
  let s; try { s = await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms }); } catch (_) { return false; }
  return s.state === "refunded";
});
await attack("buried", "A secret holder finishes a milestone early and floods the homeowner's history: the money in the project account reads as refunded", async () => {
  const c = await project(); await earlyFinish(c); c.L.flood(c.homeowner.address, 10050);
  let s; try { s = await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms }); } catch (_) { return false; }
  return s.state === "refunded";
});
await attack("buried", "With no flood at all, a homeowner whose own history is long (over 10,000 entries) sees a released milestone as refunded", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  c.L.flood(c.homeowner.address, 20001);
  let s; try { s = await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms }); } catch (_) { return false; }
  return s.state !== "finished";
});
await control("A flooded history makes the status say it can't tell, not guess", async () => {
  const c = await project(); await earlyFinish(c); c.L.flood(c.homeowner.address, 10050);
  return refusedWith("HISTORY_TOO_LONG", () => me.milestoneStatus(c.L, c.refs[0], { terms: c.terms }));
});
await control("Given the finish transaction's hash, a flooded history still reads \"finished\"", async () => {
  const c = await project(); await earlyFinish(c); const h = lastHash(c, c.homeowner.address); c.L.flood(c.homeowner.address, 10050);
  return (await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms, endHash: h })).state === "finished";
});
await control("Given the refund's hash, a flooded history still reads \"refunded\"", async () => {
  const c = await project(); toRefundable(c, 1); await me.refund(c.L, c.contractor, c.refs[1]); const h = lastHash(c, c.homeowner.address);
  c.L.flood(c.homeowner.address, 10050);
  return (await me.milestoneStatus(c.L, c.refs[1], { terms: c.terms, endHash: h })).state === "refunded";
});
await attack("buried", "A released milestone with a flooded history, given another milestone's refund hash: reads \"refunded\"", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  toRefundable(c, 2); await me.refund(c.L, c.contractor, c.refs[2]); const h = lastHash(c, c.homeowner.address); c.L.flood(c.homeowner.address, 10050);
  let s; try { s = await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms, endHash: h }); } catch (_) { return false; }
  return s.state === "refunded";
});
await control("Unflooded, released and refunded milestones still read right", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs)); toRefundable(c, 1); await me.refund(c.L, c.contractor, c.refs[1]);
  return (await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms })).state === "finished" && (await me.milestoneStatus(c.L, c.refs[1], { terms: c.terms })).state === "refunded";
});
finish("7");
