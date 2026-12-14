// SPDX-License-Identifier: Apache-2.0
/* Round 5: a release racing the refund deadline, secrets in errors when the ledger refuses a finish, terms built from
   objects that answer differently each time they're read, payees whose accounts disappear, and the demo's output.
   "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { readFileSync } from "node:fs";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { ProcessedIds, createLogger } from "../blocks/xrpl-safe.js";

const bal = (c, w) => BigInt(c.L.accounts.get(w.address ?? w).Balance);
/** Make the next submitted transaction land after `t` (a slow ledger, or a deliberately late submit). */
const landAfter = (c, t) => { const orig = c.L.submitAndWait.bind(c.L); c.L.submitAndWait = async b => { c.L.submitAndWait = orig; c.L.advance(t - c.L.closeTime + 5); return orig(b); }; };

/* ---- release racing the refund ---- */
await attack("race", "A release whose finish lands after the deadline still pays out (from other money in the project account)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const processed = new ProcessedIds();
  c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime - 200);
  const k0 = bal(c, c.contractor); landAfter(c, c.terms.milestones[0].cancelAfter);
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed }); } catch (_) {}
  return bal(c, c.contractor) > k0;
});
await control("After that late finish, the refund still returns the milestone to the homeowner, and the release can't be retried", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const processed = new ProcessedIds();
  c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime - 200); landAfter(c, c.terms.milestones[0].cancelAfter);
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed }); } catch (_) {}
  const h0 = bal(c, c.homeowner); await me.refund(c.L, c.arbiter, c.refs[0]);
  const late = await (async () => { try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed }); return false; } catch (_) { return true; } })();
  return bal(c, c.homeowner) - h0 === BigInt(c.terms.milestones[0].amountDrops) && late;
});

/* ---- secrets in errors ---- */
await attack("privacy", "The release secret inside the error (or its details) when the ledger refuses the finish", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0);
  c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime - 200); landAfter(c, c.terms.milestones[0].cancelAfter);
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs)); return true; }
  catch (e) { const all = JSON.stringify({ m: e.message, s: String(e.stack), ...e }); return all.includes(c.secrets[0].slice(8, 40)); }
});
await attack("privacy", "The release secret in the log when the ledger refuses the finish and the caller logs the error", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const lines = []; const log = createLogger(l => lines.push(l));
  c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime - 200); landAfter(c, c.terms.milestones[0].cancelAfter);
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs), { log }); } catch (e) { log("release.failed", { error: e, args: args(c, 0, p, sigs) }); }
  return lines.join("\n").includes(c.secrets[0].slice(8, 40));
});

/* ---- terms that answer differently each time ---- */
await attack("input", "Terms whose condition passes the check, then reads as another value", async () => {
  const c = await project({ fund: false }); const t = structuredClone(c.terms); const real = t.milestones[0].condition; let n = 0;
  Object.defineProperty(t.milestones[0], "condition", { enumerable: true, get: () => (n++ < 2 ? real : "not-a-condition") });
  try { return me.checkTerms(t).milestones[0].condition !== real; } catch (_) { return false; }
});
await attack("input", "Terms whose contractor reads as the homeowner the second time (passing the different-accounts check)", async () => {
  const c = await project({ fund: false }); const t = structuredClone(c.terms); let n = 0;
  Object.defineProperty(t, "contractor", { enumerable: true, get: () => (n++ < 1 ? c.terms.contractor : c.terms.homeowner) });
  try { const o = me.checkTerms(t); return o.contractor === o.homeowner; } catch (_) { return false; }
});

/* ---- payees whose accounts change ---- */
await control("A contractor whose account was deleted before release: the release warns, and the payout recreates the same account (same keys)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); c.L.accounts.delete(c.contractor.address);
  const r = await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return r.payouts.length === 1 && !r.payouts[0].held && r.warnings.some(w => w.includes("contractor")) && bal(c, c.contractor) === BigInt(c.terms.milestones[0].amountDrops);
});
await control("A contractor deleted before a payout too small to recreate the account: their share waits in the project account", async () => {
  const c = await project({ amounts: ["500000", "1000000000"] }); const { p, sigs } = await signed(c, 0); c.L.accounts.delete(c.contractor.address);
  const r = await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return r.payouts.length === 1 && r.payouts[0].held === true;
});
await attack("payee", "A held share later paid to a different account than the contractor or homeowner", async () => {
  const c = await project(); const x = wallet(c.L);
  const h = await (async () => { try { return await me.proposeHeld(c.L, { terms: { ...c.terms, contractor: x.address }, toContractorDrops: "1", toHomeownerDrops: "0" }); } catch (_) { return null; } })();
  if (!h) return false;
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, h, c.homeowner, c.terms)));
});

/* ---- the demo ---- */
await attack("demo", "The demo prints seeds or release secrets (anything not through the redacting logger)", async () => {
  const s = readFileSync(new URL("../demo/testnet-demo.js", import.meta.url), "utf8");
  const printed = s.split("\n").filter(l => /console\.|log\(/.test(l));
  return printed.some(l => /console\.(?!log\("usage)/.test(l) || /\bseed\b|\.seed|releaseSecret|secrets\[|P\.secrets|np\.milestones/.test(l));
});

finish("round 5");
