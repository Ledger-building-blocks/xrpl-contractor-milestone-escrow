// SPDX-License-Identifier: Apache-2.0
/* Round 6: a check on rounds 4 and 5's changes (the owner-count shortcut, the read-once snapshots) and what's left:
   two secret holders releasing at once from different machines, a server lying about the owner count, the edges of
   the fee money, and amounts given as big integers. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { ProcessedIds, submit } from "../blocks/xrpl-safe.js";

const bal = (c, w) => BigInt(c.L.accounts.get(w.address ?? w).Balance);

/* ---- two holders at once ---- */
await attack("race", "The homeowner and the inspector release the same milestone at the same moment, each with their own ID store", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const k0 = bal(c, c.contractor);
  await Promise.allSettled([me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed: new ProcessedIds() }), me.release(c.L, c.inspector, args(c, 0, p, sigs), { processed: new ProcessedIds() })]);
  return bal(c, c.contractor) - k0 !== BigInt(c.terms.milestones[0].amountDrops);
});
await attack("race", "Two holders release two different milestones at the same moment with proposals made together (one pays from the other's money)", async () => {
  const c = await project({ amounts: ["1000000000", "1000000000"] }); const a = await signed(c, 0), b = await signed(c, 1); const k0 = bal(c, c.contractor);
  await Promise.allSettled([me.release(c.L, c.homeowner, args(c, 0, a.p, a.sigs)), me.release(c.L, c.inspector, args(c, 1, b.p, b.sigs))]);
  const paid = bal(c, c.contractor) - k0, finished = [0, 1].filter(i => !c.L.escrows.has(`${c.refs[i].owner}:${c.refs[i].sequence}`)).length;
  return paid !== BigInt(finished) * 1000000000n && paid > 1000000000n * BigInt(Math.max(0, finished - 1));
});

/* ---- the owner-count shortcut ---- */
await attack("server", "A server reporting owner count 1 for a project account with no signer list", async () => {
  const c = await project({ fund: false }); const orig = c.L.request.bind(c.L);
  c.L.request = async r => { const x = await orig(r); if (r.command === "account_info") x.result.signer_lists = []; return x; };
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("server", "A project account owning a Check, with the owner count left as text", async () => {
  const c = await project({ fund: false }); const orig = c.L.request.bind(c.L);
  c.L.accounts.get(c.terms.projectAccount).extraObjects = [{ LedgerEntryType: "Check", Account: c.terms.projectAccount, Destination: c.homeowner.address }];
  c.L.request = async r => { const x = await orig(r); if (r.command === "account_info") x.result.account_data.OwnerCount = "1"; return x; };
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});

/* ---- the fee money's edges ---- */
await attack("fees", "A held payout one drop past the fee money", async () => {
  const c = await project();
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  const { base, inc } = { base: 1000000n, inc: 200000n }; const spare = bal(c, c.terms.projectAccount) - base - inc;
  const fee = 50n, amt = spare - me.FEE_FLOOR - fee + 1n;
  return !(await refusedWith("NOT_FUNDED", () => me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "0", toHomeownerDrops: amt.toString() })));
});
// Since round 9 a held payout can pay only the milestone money waiting in the account, never the fee money itself,
// so the edge is the milestone's amount (one drop more is refused in attacks9).
await control("A held payout of everything a finished milestone delivered works", async () => {
  const c = await project();
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  const amt = BigInt(c.terms.milestones[0].amountDrops);
  const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "0", toHomeownerDrops: amt.toString() });
  const sigs = [await me.signRelease(c.L, h, c.homeowner, c.terms), await me.signRelease(c.L, h, c.arbiter, c.terms)];
  return (await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms: c.terms })).payouts.length === 1;
});

/* ---- the snapshots ---- */
await control("Terms built with big-integer amounts and dates still work", async () => {
  const ids = Array.from({ length: 5 }, () => xrpl.Wallet.generate().address); const n = me.newProject(1);
  const t = me.makeTerms({ projectId: n.projectId, homeowner: ids[0], contractor: ids[1], projectAccount: ids[2], conditions: [n.milestones[0].condition],
    milestones: [{ amountDrops: 5000000n, due: 2_000_000_000, graceDays: 14 }] });
  return me.checkTerms(t).milestones[0].amountDrops === "5000000";
});
await attack("input", "Terms that can't be turned into plain data (a loop inside) crash with a stack overflow instead of a clear refusal", async () => {
  const c = await project({ fund: false }); const t = structuredClone(c.terms); t.self = t;
  return !(await refusedWith("BAD_INPUT", async () => me.checkTerms(t)));
});
await attack("input", "A proposal holding a big integer (can't be snapshotted) slips past as \"too large\" or crashes", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, { ...p, fee: 50n }, c.inspector, c.terms)));
});

finish("round 6");
