// SPDX-License-Identifier: Apache-2.0
/* Round 2: retrying payouts after the project account moved on, payouts sent before the escrow is finished, the
   approver hook, malformed and oversized input, a server that lies or loses answers, keys that change mid-project,
   and secrets leaking into errors and logs. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit, createLogger } from "../blocks/xrpl-safe.js";

const finishRaw = (c, i, who = c.inspector) => submit(c.L, who, { TransactionType: "EscrowFinish", Account: who.address, Owner: c.refs[i].owner,
  OfferSequence: c.refs[i].sequence, Condition: c.terms.milestones[i].condition, Fulfillment: c.secrets[i] });
const bal = (c, w) => BigInt(c.L.accounts.get(w.address ?? w).Balance);
const heldTo = async (c, roles, to) => { const h = await me.proposeHeld(c.L, { terms: c.terms, ...to });
  const sigs = []; for (const r of roles) sigs.push(await me.signRelease(c.L, h, c[r], c.terms)); return { h, sigs }; };

/* ---- payouts after the project account moved on ---- */
await attack("retry", "A split release's payouts retried after another payout used the first sequence number (the contractor's share skipped as if paid)", async () => {
  const c = await project();
  await finishRaw(c, 1);                                                     // money waiting in the project account
  const r = await signed(c, 0, ["homeowner", "contractor"], ["600000000", "400000000"]);
  const hd = await heldTo(c, ["homeowner", "arbiter"], { toContractorDrops: "0", toHomeownerDrops: c.terms.milestones[1].amountDrops });
  await finishRaw(c, 0);                                                     // release cut short after the finish
  await me.payHeld(c.L, c.arbiter, { proposal: hd.h, signatures: hd.sigs, terms: c.terms });
  const before = bal(c, c.contractor);
  let out; try { out = await me.submitPayouts(c.L, { proposal: r.p, combined: me.combineSignatures(r.p, r.sigs, c.terms), terms: c.terms }); } catch (_) { return false; }
  return bal(c, c.contractor) === before && !out.some(o => o.to === c.contractor.address && !o.alreadyPaid);
});
await attack("retry", "A payout that failed on the ledger (its sequence used up, no money moved) reported as already paid", async () => {
  const c = await project();
  const r = await signed(c, 0); const combined = me.combineSignatures(r.p, r.sigs, c.terms);
  // someone submits it before the finish: the project account can't cover it, it fails and uses up the sequence
  const early = await c.L.submitAndWait(combined.blobs[0]);
  if (early.result.meta.TransactionResult !== "tecUNFUNDED_PAYMENT") return true;
  await finishRaw(c, 0);
  const before = bal(c, c.contractor);
  let out; try { out = await me.submitPayouts(c.L, { proposal: r.p, combined, terms: c.terms }); } catch (e) { return e.code !== "STALE_PROPOSAL"; }
  return !(bal(c, c.contractor) > before);
});
await control("A payout run cut short after the first payout is finished, and the first is reported as already paid", async () => {
  const c = await project(); const r = await signed(c, 0, ["homeowner", "contractor"], ["600000000", "400000000"]);
  const combined = me.combineSignatures(r.p, r.sigs, c.terms);
  await finishRaw(c, 0, c.homeowner);
  await c.L.submitAndWait(combined.blobs[0]);
  const out = await me.submitPayouts(c.L, { proposal: r.p, combined, terms: c.terms });
  return out.length === 2 && out[0].alreadyPaid === true && !out[1].alreadyPaid && out[1].to === c.homeowner.address;
});

/* ---- payouts sent before the escrow is finished ---- */
await attack("early payout", "The contractor submits the signed payout before the escrow is finished, paid from the homeowner's held money", async () => {
  const c = await project(); await finishRaw(c, 1);
  const r = await signed(c, 0); const combined = me.combineSignatures(r.p, r.sigs, c.terms);
  await c.L.submitAndWait(combined.blobs[0]);     // the ledger itself can't be stopped from taking it
  // the release must then refuse, so the milestone isn't finished a second time behind it
  return !(await refusedWith("STALE_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs))));
});
await control("After that, the milestone is still refundable and nobody ends up with more than agreed", async () => {
  const c = await project(); const amt = BigInt(c.terms.milestones[0].amountDrops);
  await finishRaw(c, 1); const h0 = bal(c, c.homeowner), k0 = bal(c, c.contractor);
  const r = await signed(c, 0); await c.L.submitAndWait(me.combineSignatures(r.p, r.sigs, c.terms).blobs[0]);
  toRefundable(c, 0); await me.refund(c.L, c.arbiter, c.refs[0]);
  return bal(c, c.contractor) - k0 === amt && bal(c, c.homeowner) - h0 === amt;   // paid once, and milestone 0's money back
});

/* ---- the approver hook ---- */
await attack("hook", "An approval check that throws is treated as approval", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("NOT_APPROVED", () => me.signRelease(c.L, p, c.inspector, c.terms, { checks: [async () => { throw new Error("offline"); }] })));
});
await attack("hook", "An approval check that returns nothing (undefined) is treated as approval", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("NOT_APPROVED", () => me.signRelease(c.L, p, c.inspector, c.terms, { checks: [async () => undefined] })));
});
await attack("hook", "An approval check that edits the proposal it is shown, to change what gets signed", async () => {
  const c = await project(); const { p } = await signed(c, 0, []); const x = wallet(c.L);
  const s = await me.signRelease(c.L, p, c.inspector, c.terms, { checks: [async ({ proposal, terms }) => { proposal.toContractorDrops = "1"; terms.contractor = x.address; proposal.txs && (proposal.txs[0].Destination = x.address); return []; }] });
  return xrpl.decode(s.blobs[0]).Destination !== c.contractor.address || xrpl.decode(s.blobs[0]).Amount !== p.amountDrops;
});
await attack("hook", "A check that's not a function, slipped into the list", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_INPUT", () => me.signRelease(c.L, p, c.inspector, c.terms, { checks: ["return []"] })));
});

/* ---- malformed and oversized input ---- */
const badTerms = async (edit) => { const c = await project({ fund: false }); const t = structuredClone(c.terms); edit(t, c); return !(await refusedWith("BAD_INPUT", async () => me.checkTerms(t))); };
await attack("input", "A milestone amount as a decimal number", () => badTerms(t => { t.milestones[0].amountDrops = 1.5; }));
await attack("input", "A negative milestone amount", () => badTerms(t => { t.milestones[0].amountDrops = "-1"; }));
await attack("input", "A milestone amount above the largest accepted", () => badTerms(t => { t.milestones[0].amountDrops = "100000000000000001"; }));
await attack("input", "21 milestones", () => badTerms(t => { t.milestones = Array.from({ length: 21 }, (_, i) => ({ ...t.milestones[0], condition: me.newProject(1).milestones[0].condition })); }));
await attack("input", "The contractor also being the arbiter", () => badTerms(t => { t.arbiter = t.contractor; }));
await attack("input", "The homeowner as the project account", () => badTerms(t => { t.projectAccount = t.homeowner; }));
await attack("input", "A deadline as text", () => badTerms(t => { t.milestones[1].cancelAfter = "soon"; }));
await attack("input", "A start date after the deadline", () => badTerms(t => { t.milestones[1].finishAfter = t.milestones[1].cancelAfter + 10; }));
await attack("input", "A condition of another crypto-condition type", () => badTerms(t => { t.milestones[0].condition = "A1" + t.milestones[0].condition.slice(2); }));
await attack("input", "An address with a bad checksum", () => badTerms(t => { t.contractor = t.contractor.slice(0, -1) + (t.contractor.endsWith("a") ? "b" : "a"); }));
await attack("input", "An X-address (with a hidden tag) for the contractor", () => badTerms(t => { t.contractor = xrpl.classicAddressToXAddress(t.contractor, 7, true); }));
await attack("input", "A proposal padded to 1 MB", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, { ...p, pad: "x".repeat(1_000_000) }, c.inspector, c.terms)));
});
await attack("input", "A proposal with a getter that changes its answer between checks", async () => {
  const c = await project(); const { p } = await signed(c, 0, []); let n = 0; const x = wallet(c.L);
  const q = { ...p, txs: undefined }; Object.defineProperty(q, "toContractorDrops", { enumerable: true, get: () => (n++ < 3 ? p.toContractorDrops : "1") });
  try { const s = await me.signRelease(c.L, q, c.inspector, c.terms); return xrpl.decode(s.blobs[0]).Amount !== p.amountDrops; } catch (_) { return false; }
});
await attack("input", "A proposal whose fee is 10,000 times the normal (draining the fee money)", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_INPUT", () => me.signRelease(c.L, { ...p, fee: "100000000", proposalId: undefined, txs: undefined }, c.inspector, c.terms)));
});
await attack("input", "A proposal that stays valid for weeks", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, { ...p, lastLedgerSequence: p.lastLedgerSequence + 1_000_000, proposalId: undefined, txs: undefined }, c.inspector, c.terms)));
});
await attack("input", "A __proto__ key in the terms", async () => {
  const c = await project(); const t = JSON.parse(JSON.stringify(c.terms).replace('{"projectId"', '{"__proto__":{"inspector":null},"projectId"'));
  return me.checkTerms(t).inspector !== c.terms.inspector;
});

/* ---- a server that lies or loses answers ---- */
await attack("server", "A server that answers with an unvalidated ledger for the time checks", async () => {
  const c = await project(); const orig = c.L.request.bind(c.L);
  c.L.request = async r => { const x = await orig(r); if (r.command === "ledger") x.result.validated = false; return x; };
  return !(await refusedWith("NOT_VALIDATED", () => me.milestoneStatus(c.L, c.refs[0])));
});
await attack("server", "A server that claims a milestone's escrow was finished into the project account when it wasn't", async () => {
  const c = await project(); const r = await signed(c, 0); toRefundable(c, 0); await me.refund(c.L, c.contractor, c.refs[0]);
  const orig = c.L.request.bind(c.L);
  c.L.request = async q => { const x = await orig(q); if (q.command === "account_tx") for (const t of x.result.transactions) if (t.tx_json.TransactionType === "EscrowCancel") { t.tx_json.TransactionType = "EscrowFinish"; } return x; };
  // even fooled into trying, the project account doesn't hold the money, so nothing is paid
  const before = bal(c, c.contractor);
  try { await me.submitPayouts(c.L, { proposal: r.p, combined: me.combineSignatures(r.p, r.sigs, c.terms), terms: c.terms }); } catch (_) {}
  return bal(c, c.contractor) > before;
});
await attack("server", "A lost answer on the finish, then a second release attempt (must not finish twice or report success it can't know)", async () => {
  const c = await project(); const r = await signed(c, 0); c.L.dropNextResponse = true;
  try { await me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs)); } catch (e) { if (e.code !== "UNKNOWN_OUTCOME") return true; }
  try { await me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs)); return true; } catch (_) {}
  const out = await me.submitPayouts(c.L, { proposal: r.p, combined: me.combineSignatures(r.p, r.sigs, c.terms), terms: c.terms });
  return out.length !== 1;
});
await attack("server", "A server reporting mainnet for the signing step", async () => {
  const c = await project(); const { p } = await signed(c, 0, []); c.L.networkId = 0;
  return !(await refusedWith("WRONG_NETWORK", () => me.signRelease(c.L, p, c.inspector, c.terms)));
});

/* ---- keys that change mid-project ---- */
await attack("keys", "The contractor's old master key still counted after they moved to a regular key and disabled it", async () => {
  const c = await project(); const rk = xrpl.Wallet.generate("ed25519");
  const { p } = await signed(c, 0, []); const sigs = [await me.signRelease(c.L, p, c.contractor, c.terms), await me.signRelease(c.L, p, c.homeowner, c.terms)];
  await submit(c.L, c.contractor, { TransactionType: "SetRegularKey", Account: c.contractor.address, RegularKey: rk.address });
  await submit(c.L, c.contractor, { TransactionType: "AccountSet", Account: c.contractor.address, SetFlag: 4 });
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs))));
});
await control("A signer who moved to a regular key can still sign with it", async () => {
  const c = await project(); const rk = xrpl.Wallet.generate("ed25519");
  await submit(c.L, c.contractor, { TransactionType: "SetRegularKey", Account: c.contractor.address, RegularKey: rk.address });
  await submit(c.L, c.contractor, { TransactionType: "AccountSet", Account: c.contractor.address, SetFlag: 4 });
  const kw = xrpl.Wallet.fromSeed(rk.seed, { masterAddress: c.contractor.address });
  const { p } = await signed(c, 0, []); const sigs = [await me.signRelease(c.L, p, kw, c.terms), await me.signRelease(c.L, p, c.homeowner, c.terms)];
  return (await me.release(c.L, c.homeowner, args(c, 0, p, sigs))).payouts.length === 1;
});

/* ---- secrets in errors and logs ---- */
await attack("privacy", "A wrong release secret echoed back in the error", async () => {
  const c = await project(); const r = await signed(c, 0);
  try { await me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs, { releaseSecret: c.secrets[1] })); } catch (e) { return JSON.stringify({ m: e.message, ...e }).includes(c.secrets[1].slice(8, 40)); }
  return true;
});
await attack("privacy", "The release secret written to the log when the release fails after the finish", async () => {
  const c = await project(); const r = await signed(c, 0); const lines = [];
  const log = createLogger(l => lines.push(l)); c.L.accounts.get(c.contractor.address).Flags |= 0x00020000;
  await me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs), { log });
  return lines.join("\n").includes(c.secrets[0].slice(8, 40));
});
await attack("privacy", "Personal data in the on-ledger memos (only IDs, indexes and hashes allowed)", async () => {
  const c = await project(); const r = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, r.p, r.sigs));
  const allowed = new Set(["t", "v", "p", "m", "s", "q", "e", "d"]);
  for (const t of c.L.txs.values()) for (const m of t.tx.Memos || []) {
    const o = JSON.parse(xrpl.convertHexToString(m.Memo.MemoData));
    if (Object.keys(o).some(k => !allowed.has(k)) || Object.values(o).some(v => typeof v === "string" && !/^[0-9A-F]{64}$|^[a-z-]+$/.test(v))) return true;
  }
  return false;
});

finish("round 2");
