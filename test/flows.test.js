// SPDX-License-Identifier: Apache-2.0
/* Honest use, offline: every normal path works end to end on the fake ledger, and the building pieces give the
   right answers (crypto-condition encoding against the spec's test vector, salted commitments). */
import * as xrpl from "xrpl";
import { control, finish } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { redact, createLogger, ProcessedIds } from "../blocks/xrpl-safe.js";

const bal = (L, w) => L.accounts.get(w.address ?? w).Balance;

await control("Condition encoding matches the crypto-conditions spec's empty-preimage test vector", () =>
  me.encodeCondition("") === "A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100" && me.encodeFulfillment("") === "A0028000");
await control("Each milestone's release secret opens its own condition and no other", () => {
  const a = me.newProject(3);
  return a.milestones.every((m, i) => a.milestones.every((n, j) => me.releaseSecretMatches(m.releaseSecret, n.condition) === (i === j)));
});
await control("Salted document commitments: the right document and salt match, a guess without the salt doesn't", () => {
  const c = me.commitDocument("Milestone 2: install kitchen cabinets");
  return me.documentMatches("Milestone 2: install kitchen cabinets", c.salt, c.hash) && !me.documentMatches("Milestone 2: install kitchen cabinets", me.commitDocument("x").salt, c.hash)
    && me.commitDocument("Milestone 2: install kitchen cabinets").hash !== c.hash;
});

await control("The contractor's check passes on an honest project (all milestones, the account, both confirmations)", async () => {
  const c = await project(); const r = await me.verifyProject(c.L, c.refs, c.terms, { confirmations: c.confirmations });
  return Array.isArray(r.warnings) && r.warnings.length === 0;
});
await control("Homeowner sign-off: homeowner + contractor sign, the homeowner releases, the contractor gets milestone 0", async () => {
  const c = await project(); const k0 = bal(c.L, c.contractor);
  const { p, sigs } = await signed(c, 0);
  const r = await me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed: new ProcessedIds() });
  return r.payouts.length === 1 && bal(c.L, c.contractor) - k0 === 1000000000n && !(await me.readMilestone(c.L, c.refs[0])) && !!(await me.readMilestone(c.L, c.refs[1]));
});
await control("Inspector pass: contractor + inspector sign, the inspector releases, without the homeowner", async () => {
  const c = await project(); const k0 = bal(c.L, c.contractor);
  const { p, sigs } = await signed(c, 1, ["contractor", "inspector"]);
  const r = await me.release(c.L, c.inspector, args(c, 1, p, sigs));
  return r.payouts.length === 1 && bal(c.L, c.contractor) - k0 === 2000000000n;
});
await control("Dispute: the arbiter and the homeowner agree a partial payment; the contractor gets 60%, the homeowner 40% back", async () => {
  const c = await project(); const k0 = bal(c.L, c.contractor), h0 = bal(c.L, c.homeowner);
  const { p, sigs } = await signed(c, 2, ["arbiter", "homeowner"], ["1800000000", "1200000000"]);
  const r = await me.release(c.L, c.arbiter, args(c, 2, p, sigs));
  return r.payouts.length === 2 && bal(c.L, c.contractor) - k0 === 1800000000n && bal(c.L, c.homeowner) - h0 === 1200000000n;
});
await control("Dispute the other way: arbiter + contractor release in full over the homeowner's silence", async () => {
  const c = await project(); const k0 = bal(c.L, c.contractor);
  const { p, sigs } = await signed(c, 0, ["contractor", "arbiter"]);
  await me.release(c.L, c.arbiter, args(c, 0, p, sigs));
  return bal(c.L, c.contractor) - k0 === 1000000000n;
});
await control("Approver hook: an inspector's own check (e.g. from a permits tool) decides whether it signs", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  let passed = false; const check = async ({ proposal }) => passed && proposal.milestone === 0 ? [] : ["no passed inspection on record for this milestone"];
  try { await me.signRelease(c.L, p, c.inspector, c.terms, { checks: [check] }); return false; } catch (e) { if (e.code !== "NOT_APPROVED") return false; }
  passed = true; const s = await me.signRelease(c.L, p, c.inspector, c.terms, { checks: [check] });
  return s.signer === c.inspector.address;
});
await control("Default path: nobody releases milestone 0; after its deadline anyone refunds the homeowner, the others stay locked", async () => {
  const c = await project(); const h0 = bal(c.L, c.homeowner);
  if ((await me.milestoneStatus(c.L, c.refs[0])).state !== "releasable") return false;
  toRefundable(c, 0);
  if ((await me.milestoneStatus(c.L, c.refs[0])).state !== "refundable") return false;
  const r = await me.refund(c.L, wallet(c.L), c.refs[0]);
  return r.refundedDrops === "1000000000" && bal(c.L, c.homeowner) - h0 === 1000000000n && (await me.refund(c.L, wallet(c.L), c.refs[0])).alreadyClosed
    && (await me.milestoneStatus(c.L, c.refs[1])).state === "releasable";
});
await control("A start date: a milestone can't be released before it, and can after", async () => {
  const c = await project({ notBefore: 3600 }); const { p, sigs } = await signed(c, 0);
  if ((await me.milestoneStatus(c.L, c.refs[0])).state !== "not-yet") return false;
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs)); return false; } catch (e) { if (e.code !== "TOO_EARLY") return false; }
  c.L.advance(3700); const s2 = await signed(c, 0);
  return (await me.release(c.L, c.homeowner, args(c, 0, s2.p, s2.sigs))).payouts.length === 1;
});
await control("All three milestones released one after another (the project account's sequence moves on cleanly)", async () => {
  const c = await project(); const k0 = bal(c.L, c.contractor);
  for (let i = 0; i < 3; i++) { const { p, sigs } = await signed(c, i); await me.release(c.L, c.homeowner, args(c, i, p, sigs)); }
  return bal(c.L, c.contractor) - k0 === 6000000000n;
});
await control("A payee who refuses payments only holds back their own share; two sides pay it out later as held money", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 2, ["arbiter", "homeowner"], ["1800000000", "1200000000"]);
  c.L.accounts.get(c.homeowner.address).Flags |= 0x01000000;   // the homeowner switches on deposit authorization
  const r = await me.release(c.L, c.arbiter, args(c, 2, p, sigs));
  if (!r.payouts.find(x => x.held && x.to === c.homeowner.address)) return false;
  c.L.accounts.get(c.homeowner.address).Flags &= ~0x01000000;
  const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "0", toHomeownerDrops: "1200000000" });
  const hs = [await me.signRelease(c.L, h, c.homeowner, c.terms), await me.signRelease(c.L, h, c.arbiter, c.terms)];
  const h0 = bal(c.L, c.homeowner); await me.payHeld(c.L, c.contractor, { proposal: h, signatures: hs, terms: c.terms });
  return bal(c.L, c.homeowner) - h0 === 1200000000n;
});
await control("A release cut short after the finish is completed with submitPayouts, paying once", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const k0 = bal(c.L, c.contractor);
  const combined = me.combineSignatures(p, sigs, c.terms);
  const fin = await (await import("../blocks/xrpl-safe.js")).submit(c.L, c.homeowner, { TransactionType: "EscrowFinish", Account: c.homeowner.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  await me.submitPayouts(c.L, { proposal: p, combined, terms: c.terms, finishHash: fin.hash });
  let again = false; try { await me.submitPayouts(c.L, { proposal: p, combined, terms: c.terms, finishHash: fin.hash }); again = true; } catch (_) {}
  return !again && bal(c.L, c.contractor) - k0 === 1000000000n;
});
await control("Without an inspector or arbiter the terms warn that a refusal ends in a refund; homeowner + contractor still release", async () => {
  const c = await project({ inspector: false, arbiter: false });
  const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return me.termsWarnings(c.terms).length === 1;
});
await control("Logs: release secrets, seeds and secret-looking text are redacted; project IDs and conditions stay", () => {
  const n = me.newProject(1), lines = [], seed = xrpl.Wallet.generate("ed25519").seed; const log = createLogger(l => lines.push(l));
  log("x", { releaseSecret: n.milestones[0].releaseSecret, note: "secret " + n.milestones[0].releaseSecret, seed, note2: "my seed is " + seed, project: n.projectId, condition: n.milestones[0].condition });
  const out = lines.join("\n");
  return !out.includes(n.milestones[0].releaseSecret.slice(8)) && !out.includes(seed) && out.includes(n.projectId) && out.includes(n.milestones[0].condition) && JSON.stringify(redact({ fulfillment: "x" })).includes("redacted");
});
finish("flows");
