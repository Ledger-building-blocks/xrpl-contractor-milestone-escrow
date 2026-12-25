// SPDX-License-Identifier: Apache-2.0
/* Round 10 (Dec 25, 2026): a fresh round aimed at the code the outside review's fixes added (the count of this
   project's milestone money waiting in the project account). Each attack tries to make that count come out too high:
   by moving the waiting money out another way first, by paying a milestone the ordinary way and then again as "held",
   by topping the account up, or by feeding the count bad limits.
   A crash is NOT counted as a block: each refusal must carry the right code. */
import * as xrpl from "xrpl";
import { project } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit, submitBlob } from "../blocks/xrpl-safe.js";
const results = [], controls = [];
async function attack(a, n, fn) { let v; try { v = (await fn()) ? "GOT THROUGH" : "BLOCKED"; } catch (e) { v = "GOT THROUGH"; console.log("   crashed: " + (e.code || "") + " " + e.message); } results.push(v); console.log(`${v === "BLOCKED" ? "✓ BLOCKED    " : "✗ GOT THROUGH"}  [${a}] ${n}`); }
async function control(n, fn) { let ok = false; try { ok = !!(await fn()); } catch (e) { console.log("   why: " + (e.code || "") + " " + e.message); } controls.push(ok); console.log(`${ok ? "✓ WORKS      " : "✗ BROKEN     "}  [honest] ${n}`); }
const refusedWith = async (code, fn) => { try { await fn(); return false; } catch (e) { if (e.code !== code) console.log(`   (refused with ${e.code}: ${e.message})`); return e.code === code; } };
const bal = (c, a) => c.L.accounts.get(a.address ?? a).Balance;
const finishEarly = (c, i) => submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[i].owner, OfferSequence: c.refs[i].sequence, Condition: c.terms.milestones[i].condition, Fulfillment: c.secrets[i] });
async function held(c, terms, drops, opts = {}) {
  const b0 = bal(c, c.contractor);
  const h = await me.proposeHeld(c.L, { terms, toContractorDrops: drops, toHomeownerDrops: "0", ...opts });
  const sigs = [await me.signRelease(c.L, h, c.homeowner, terms, opts), await me.signRelease(c.L, h, c.contractor, terms, opts)];
  await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms, ...opts });
  return bal(c, c.contractor) - b0;
}
/** Two signers send an ordinary payment out of the project account: no proposal, no project memo. */
async function plainPaymentOut(c, to, drops) {
  const tx = await c.L.autofill({ TransactionType: "Payment", Account: c.terms.projectAccount, Destination: to, Amount: drops, SigningPubKey: "" });
  tx.Fee = "60"; tx.SigningPubKey = "";
  const r = await submitBlob(c.L, xrpl.multisign([c.homeowner.sign(tx, true).tx_blob, c.contractor.sign(tx, true).tx_blob]));
  return r;
}

await attack("moved", "A milestone's money waits in the project account. Two signers send it out as an ordinary payment, and a held proposal then pays the same amount again from the fee money", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  const friend = wallet(c.L), f0 = bal(c, friend); await plainPaymentOut(c, friend.address, "300000");
  if (bal(c, friend) - f0 !== 300000n) throw new Error("setup: the ordinary payment didn't go out");
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "300000")));
});
await attack("moved", "Half of it leaves as an ordinary payment; a held proposal then pays the whole amount", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  await plainPaymentOut(c, wallet(c.L).address, "150000");
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "300000")));
});
await control("After half left that way, the other half can still be paid, and not a drop more", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  await plainPaymentOut(c, wallet(c.L).address, "150000");
  return (await held(c, c.terms, "150000")) === 150000n && await refusedWith("NOT_FUNDED", () => held(c, c.terms, "1"));
});
await attack("topped up", "Everything waiting was paid out. Someone tops the project account up, and a held proposal pays the top-up to the contractor", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  if ((await held(c, c.terms, "300000")) !== 300000n) return true;
  await submit(c.L, c.homeowner, { TransactionType: "Payment", Account: c.homeowner.address, Destination: c.terms.projectAccount, Amount: "900000" });
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "400000")));
});
await attack("topped up", "Nothing was ever finished into the account; a top-up alone is paid out as held money", async () => {
  const c = await project({ amounts: ["300000"] });
  await submit(c.L, c.homeowner, { TransactionType: "Payment", Account: c.homeowner.address, Destination: c.terms.projectAccount, Amount: "900000" });
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "400000")));
});
await attack("twice", "Milestone 1 is released and paid the ordinary way; a held proposal then pays its amount again (milestone 2's money is waiting in the account)", async () => {
  const c = await project({ amounts: ["300000", "500000"] });
  const p = await me.proposeRelease(c.L, { terms: c.terms, ref: c.refs[0], index: 0, toContractorDrops: "300000" });
  const sigs = [await me.signRelease(c.L, p, c.homeowner, c.terms), await me.signRelease(c.L, p, c.contractor, c.terms)];
  await me.release(c.L, c.homeowner, { proposal: p, signatures: sigs, releaseSecret: c.secrets[0], terms: c.terms });
  await finishEarly(c, 1);                                   // 500,000 waits
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "800000")));
});
await control("In that state, exactly milestone 2's money can be paid as held", async () => {
  const c = await project({ amounts: ["300000", "500000"] });
  const p = await me.proposeRelease(c.L, { terms: c.terms, ref: c.refs[0], index: 0, toContractorDrops: "300000" });
  const sigs = [await me.signRelease(c.L, p, c.homeowner, c.terms), await me.signRelease(c.L, p, c.contractor, c.terms)];
  await me.release(c.L, c.homeowner, { proposal: p, signatures: sigs, releaseSecret: c.secrets[0], terms: c.terms });
  await finishEarly(c, 1);
  return (await held(c, c.terms, "500000")) === 500000n && await refusedWith("NOT_FUNDED", () => held(c, c.terms, "1"));
});
for (const bad of [0, -1, 1.5, "3", NaN, Infinity, 1e9]) await attack("limits", `historyPages: ${typeof bad === "string" ? JSON.stringify(bad) : String(bad)}`, async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  return !(await refusedWith("BAD_INPUT", () => held(c, c.terms, "300000", { historyPages: bad })));
});
const t = results.filter(v => v !== "BLOCKED").length, b = controls.filter(x => !x).length;
console.log(`\n${results.length} attacks: ${results.length - t} blocked, ${t} got through · ${controls.length} honest checks: ${controls.length - b} work`);
process.exit(t || b ? 1 : 0);
