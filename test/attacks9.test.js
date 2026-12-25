// SPDX-License-Identifier: Apache-2.0
/* Round 9 (outside review by a second AI, Dec 24-25, 2026). It was given this repo cold and asked to break it.
   What got through:
   - A held proposal names no milestone and was capped only at the project account's balance. With one project account
     used for two projects (same parties), a held proposal under project B's terms paid out project A's money.
   - A scope or evidence text with half of a surrogate pair in it had the same commitment as a different text.
   Here a crash is NOT counted as a block, and a refusal counts only with the right error code. */
import { project } from "./setup-helpers.js";
import { wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit, memo } from "../blocks/xrpl-safe.js";
const results = [], controls = [];
async function attack(a, n, fn) { let v; try { v = (await fn()) ? "GOT THROUGH" : "BLOCKED"; } catch (e) { v = "GOT THROUGH"; console.log("   crashed: " + (e.code || "") + " " + e.message); } results.push(v); console.log(`${v === "BLOCKED" ? "✓ BLOCKED    " : "✗ GOT THROUGH"}  [${a}] ${n}`); }
async function control(n, fn) { let ok = false; try { ok = !!(await fn()); } catch (e) { console.log("   why: " + (e.code || "") + " " + e.message); } controls.push(ok); console.log(`${ok ? "✓ WORKS      " : "✗ BROKEN     "}  [honest] ${n}`); }
const refusedWith = async (code, fn) => { try { await fn(); return false; } catch (e) { if (e.code !== code) console.log(`   (refused with ${e.code}: ${e.message})`); return e.code === code; } };
const bal = (c, a) => c.L.accounts.get(a.address ?? a).Balance;
const EPOCH = 946684800;
/** A secret holder finishes milestone i early: its money now waits in the project account. */
const finishEarly = (c, i) => submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[i].owner, OfferSequence: c.refs[i].sequence, Condition: c.terms.milestones[i].condition, Fulfillment: c.secrets[i] });
/** A second project (B) of the same four parties on the SAME project account. */
function secondProject(c, amounts = ["50000000"]) {
  const np = me.newProject(amounts.length), now = c.L.closeTime + EPOCH;
  const terms = me.makeTerms({ projectId: np.projectId, homeowner: c.homeowner.address, contractor: c.contractor.address, inspector: c.inspector.address, arbiter: c.arbiter.address,
    projectAccount: c.terms.projectAccount, conditions: np.milestones.map(m => m.condition), milestones: amounts.map((a, i) => ({ amountDrops: a, due: now + 86400 * 30 * (i + 1), graceDays: 14 })) });
  return { np, terms, secrets: np.milestones.map(m => m.releaseSecret) };
}
/** Propose, sign (homeowner + contractor) and pay a held proposal to the contractor. Returns what the contractor gained. */
async function held(c, terms, drops, opts = {}, client = c.L) {
  const b0 = bal(c, c.contractor);
  const h = await me.proposeHeld(client, { terms, toContractorDrops: drops, toHomeownerDrops: "0", ...opts });
  const sigs = [await me.signRelease(client, h, c.homeowner, terms, opts), await me.signRelease(client, h, c.contractor, terms, opts)];
  await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms, ...opts });
  return bal(c, c.contractor) - b0;
}
const lying = (L, lie) => { const t = Object.create(L); t.request = async q => { const r = structuredClone(await L.request(q)); return lie(q, r) ?? r; }; return t; };

/* ---------- held money belongs to the project whose milestone delivered it ---------- */
await attack("held", "Project A's milestone waits in the project account. Project B (same parties, same account, never funded) pays it out under B's terms", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0); const B = secondProject(c), b0 = bal(c, c.contractor);
  if (!(await refusedWith("NOT_FUNDED", () => held(c, B.terms, "100000000")))) return true;
  return bal(c, c.contractor) !== b0;
});
await attack("held", "The same, for a single drop", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0); const B = secondProject(c);
  return !(await refusedWith("NOT_FUNDED", () => held(c, B.terms, "1")));
});
await attack("held", "Project B funds and finishes a small milestone of its own (50 XRP), then pays out 150 XRP: its own 50 and A's 100", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0); const B = secondProject(c);
  const refs = await me.fundAll(c.L, c.homeowner, B.terms);
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: refs[0].owner, OfferSequence: refs[0].sequence, Condition: B.terms.milestones[0].condition, Fulfillment: B.secrets[0] });
  return !(await refusedWith("NOT_FUNDED", () => held(c, B.terms, "150000000")));
});
await attack("held", "A held proposal pays one drop more than the project's milestones delivered (the extra drop is the account's fee money)", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0);
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "100000001")));
});
await attack("held", "The milestone's money is paid out with a held proposal, then a second held proposal pays it again from the fee money", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  if ((await held(c, c.terms, "300000")) !== 300000n) return true;
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "300000")));
});
await attack("held", "A milestone that was refunded to the homeowner (never finished) is counted as money waiting", async () => {
  const c = await project({ amounts: ["100000000"] });
  c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime + 10); await me.refund(c.L, c.arbiter, c.refs[0]);
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "400000")));
});
await attack("held", "An escrow from a stranger, finished into the project account with this project's ID in its memo, counts as project money", async () => {
  const c = await project({ amounts: ["100000000"], fund: false }), x = wallet(c.L, 5_000_000_000n), pre = me.newProject(1);
  const r = await submit(c.L, x, { TransactionType: "EscrowCreate", Account: x.address, Destination: c.terms.projectAccount, Amount: "300000", Condition: pre.milestones[0].condition, CancelAfter: c.L.closeTime + 99999,
    Memos: memo({ t: "milestone", v: 1, p: c.terms.projectId, m: 0 }) });
  const b0 = bal(c, c.terms.projectAccount);
  await submit(c.L, x, { TransactionType: "EscrowFinish", Account: x.address, Owner: x.address, OfferSequence: r.sequence, Condition: pre.milestones[0].condition, Fulfillment: pre.milestones[0].releaseSecret });
  if (bal(c, c.terms.projectAccount) - b0 !== 300000n) throw new Error("test setup: the stranger's escrow didn't arrive");
  return !(await refusedWith("NOT_FUNDED", () => held(c, c.terms, "300000")));
});
await attack("held", "A signer is handed a held proposal for more than is waiting (made against a lying server) and signs it", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0); await held(c, c.terms, "300000");
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx" && q.account === c.terms.projectAccount) r.result.transactions = r.result.transactions.filter(e => (e.tx_json || e.tx).Account !== c.terms.projectAccount); });
  const h = await me.proposeHeld(liar, { terms: c.terms, toContractorDrops: "300000", toHomeownerDrops: "0" });
  return !(await refusedWith("NOT_FUNDED", () => me.signRelease(c.L, h, c.homeowner, c.terms)));
});
await attack("held", "The signers' server hides what the account already paid out; the submitter's honest server pays the second release anyway", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0);
  if ((await held(c, c.terms, "300000")) !== 300000n) return true;
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx" && q.account === c.terms.projectAccount) r.result.transactions = r.result.transactions.filter(e => (e.tx_json || e.tx).Account !== c.terms.projectAccount); });
  const h = await me.proposeHeld(liar, { terms: c.terms, toContractorDrops: "300000", toHomeownerDrops: "0" });
  const sigs = [await me.signRelease(liar, h, c.homeowner, c.terms), await me.signRelease(liar, h, c.contractor, c.terms)];
  return !(await refusedWith("NOT_FUNDED", () => me.submitPayouts(c.L, { proposal: h, combined: me.combineSignatures(h, sigs, c.terms), terms: c.terms })));
});
await attack("held", "A server that leaves the project account's history out is taken to mean 'nothing was paid yet' (or 'nothing arrived')", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0);
  const liar = lying(c.L, (q, r) => { if (q.command === "account_tx" && q.account === c.terms.projectAccount) delete r.result.transactions; });
  return !(await refusedWith("BAD_SERVER", () => me.proposeHeld(liar, { terms: c.terms, toContractorDrops: "1000", toHomeownerDrops: "0" })));
});
const dust = c => ({ tx_json: { TransactionType: "Payment", Account: wallet(c.L).address, Destination: c.terms.projectAccount, Amount: "1", Fee: "10", Sequence: 5 }, meta: { TransactionResult: "tesSUCCESS", AffectedNodes: [] }, validated: true, ledger_index: c.L.index });
const flood = (c, pages) => { const real = c.L.request.bind(c.L), d = dust(c); c.L.request = async q => {
  if (q.command !== "account_tx" || q.account !== c.terms.projectAccount) return real(q);
  const n = q.marker?.dust ?? 0; if (n < pages) return { result: { transactions: Array(200).fill(d), marker: { dust: n + 1 } } };
  return real({ ...q, marker: undefined }); }; };
await attack("held", "A stranger floods the project account with dust until its history can't be read, and the check gives up and allows the payout", async () => {
  const c = await project({ amounts: ["300000"] }); await finishEarly(c, 0); await held(c, c.terms, "300000"); flood(c, 60);
  return !(await refusedWith("TOO_MUCH_HISTORY", () => me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "300000", toHomeownerDrops: "0" })));
});
await control("The same flood, with honest money waiting: reading further (historyPages) gets past the dust and it is paid", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0); flood(c, 60);
  return (await held(c, c.terms, "100000000", { historyPages: 100 })) === 100000000n;
});
await control("A finished milestone's money is paid out with held proposals in two parts, in full", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0);
  return (await held(c, c.terms, "40000000")) === 40000000n && (await held(c, c.terms, "60000000")) === 60000000n;
});
await control("Two finished milestones of one project: their money is paid out together", async () => {
  const c = await project({ amounts: ["100000000", "50000000"] }); await finishEarly(c, 0); await finishEarly(c, 1);
  return (await held(c, c.terms, "150000000")) === 150000000n;
});
await control("A held proposal to both sides, cut short after the first payment, is finished later without paying anyone twice", async () => {
  const c = await project({ amounts: ["100000000"] }); await finishEarly(c, 0); const b0 = bal(c, c.contractor), h0 = bal(c, c.homeowner);
  const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "70000000", toHomeownerDrops: "30000000" });
  const sigs = [await me.signRelease(c.L, h, c.inspector, c.terms), await me.signRelease(c.L, h, c.contractor, c.terms)];
  const orig = c.L.submitAndWait.bind(c.L); let n = 0;
  c.L.submitAndWait = async blob => { if (++n === 2) throw new Error("Transaction failed, telINSUF_FEE_P"); return orig(blob); };
  try { await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms: c.terms }); return false; } catch (_) { /* cut short */ }
  c.L.submitAndWait = orig;
  await me.submitPayouts(c.L, { proposal: h, combined: me.combineSignatures(h, sigs, c.terms), terms: c.terms });
  return bal(c, c.contractor) - b0 === 70000000n && bal(c, c.homeowner) - h0 === 30000000n;
});

/* ---------- commitments ---------- */
await attack("commitments", "A scope with half of a surrogate pair in it is committed, and a different text matches the commitment", async () => {
  let m; try { m = me.commitDocument("Framing scope \uD800 done"); } catch (e) { return e.code !== "BAD_INPUT"; }
  return me.documentMatches("Framing scope \uFFFD done", m.salt, m.hash);
});
await attack("commitments", "A text with a lone low surrogate is checked against a commitment and matches", async () => {
  const m = me.commitDocument("Framing scope \uFFFD done"); return me.documentMatches("Framing scope \uDC00 done", m.salt, m.hash);
});
await control("Ordinary text with emoji, and raw bytes, still commit and match", async () => {
  const a = me.commitDocument("Tile 😀 done"), b = me.commitDocument(new Uint8Array([0xed, 0xa0, 0x80]));
  return me.documentMatches("Tile 😀 done", a.salt, a.hash) && !me.documentMatches("Tile 😁 done", a.salt, a.hash) && me.documentMatches(new Uint8Array([0xed, 0xa0, 0x80]), b.salt, b.hash);
});

/* ---------- dates ---------- */
{ const c = await project({ amounts: ["100000000"], fund: false }), np = me.newProject(1);
  const mk = due => me.makeTerms({ projectId: np.projectId, homeowner: c.homeowner.address, contractor: c.contractor.address, inspector: c.inspector.address, arbiter: c.arbiter.address,
    projectAccount: c.terms.projectAccount, conditions: np.milestones.map(m => m.condition), milestones: [{ amountDrops: "1000000", due, graceDays: 14 }] });
  for (const bad of ["2031-02-31T00:00:00Z", "2031-04-31T12:00:00Z", "2031-06-10T24:30:00Z"])
    await attack("dates", `A milestone due date written as ${bad} is accepted (and moved to another day)`, async () => !(await refusedWith("BAD_INPUT", async () => mk(bad))));
  await control("A real due date is accepted", async () => !!mk("2031-03-03T00:00:00Z").milestones[0]); }

const t = results.filter(v => v !== "BLOCKED").length, b = controls.filter(x => !x).length;
console.log(`\nRound 9: ${results.length} attacks: ${results.length - t} blocked, ${t} got through · ${controls.length} honest checks: ${controls.length - b} work`);
process.exit(t || b ? 1 : 0);
