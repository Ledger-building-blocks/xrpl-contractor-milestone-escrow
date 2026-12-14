// SPDX-License-Identifier: Apache-2.0
/* Round 3: setting up the project account, funding and the holders' confirmations, the timing edges of each
   milestone, the project account's fee money, and the repository itself (no secrets, nothing that reaches mainnet).
   "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { submit } from "../blocks/xrpl-safe.js";

const ROOT = new URL("..", import.meta.url).pathname;
const held = async (c, roles, to) => { const h = await me.proposeHeld(c.L, { terms: c.terms, ...to });
  const sigs = []; for (const r of roles) sigs.push(await me.signRelease(c.L, h, c[r], c.terms)); return { h, sigs }; };

/* ---- setting up the project account ---- */
await attack("setup", "Whoever set up the project account pre-signs a payment out of it before disabling its key", async () => {
  const L = new FakeLedger(); const h = wallet(L, 5_000_000_000n), k = wallet(L), i = wallet(L), a = wallet(L);
  const parties = { homeowner: h.address, contractor: k.address, inspector: i.address, arbiter: a.address };
  const s = xrpl.Wallet.generate("ed25519"); L.fund(s.address, 3_000_000_000n);
  const later = s.sign({ TransactionType: "Payment", Account: s.address, Destination: h.address, Amount: "2000000000", Fee: "12", Sequence: 3, LastLedgerSequence: L.index + 5000, Flags: 0 }).tx_blob;
  await submit(L, s, { TransactionType: "SignerListSet", Account: s.address, SignerQuorum: 3, SignerEntries: me.signersOf(parties).map(x => ({ SignerEntry: { Account: x.account, SignerWeight: x.weight } })) });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 });
  if ((await me.projectAccountProblems(L, s.address, parties)).length) return false;
  try { await L.submitAndWait(later); return true; } catch (_) { return false; }
});
await attack("setup", "A project account holding a Ticket (a pre-booked transaction slot)", async () => {
  const c = await project({ fund: false }); c.L.accounts.get(c.terms.projectAccount).extraObjects = [{ LedgerEntryType: "Ticket", Account: c.terms.projectAccount, TicketSequence: 99 }];
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("setup", "A project account holding a payment channel", async () => {
  const c = await project({ fund: false }); c.L.accounts.get(c.terms.projectAccount).extraObjects = [{ LedgerEntryType: "PayChannel", Account: c.terms.projectAccount, Destination: c.homeowner.address }];
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("setup", "Two signers replace the signer list mid-project, and the homeowner funds the next milestone anyway", async () => {
  const c = await project({ fund: false }); await me.fundMilestone(c.L, c.homeowner, c.terms, 0);
  c.L.accounts.get(c.terms.projectAccount).signerList = { quorum: 3, entries: [{ Account: c.contractor.address, SignerWeight: 3 }] };
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 1)));
});
await attack("setup", "Signing a release after the signer list was changed", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  c.L.accounts.get(c.terms.projectAccount).signerList.quorum = 2;
  return !(await refusedWith("UNSAFE_PROJECT_ACCOUNT", () => me.signRelease(c.L, p, c.contractor, c.terms)));
});

/* ---- funding and confirmations ---- */
await attack("funding", "Funding a milestone whose refund deadline has already passed (refundable at once)", async () => {
  const c = await project({ fund: false }); c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime + 5);
  return !(await refusedWith("BAD_INPUT", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("funding", "Funding from an account that isn't the homeowner's", async () => {
  const c = await project({ fund: false }); const x = wallet(c.L, 9_000_000_000n);
  return !(await refusedWith("WRONG_SIGNER", () => me.fundMilestone(c.L, x, c.terms, 0)));
});
await attack("funding", "A contractor account that requires destination tags (an exchange account): the payout would fail later", async () => {
  const c = await project({ fund: false }); c.L.accounts.get(c.contractor.address).Flags |= 0x00020000;
  return !(await refusedWith("BAD_PAYEE", () => me.fundMilestone(c.L, c.homeowner, c.terms, 0)));
});
await attack("confirmations", "The inspector's confirmation from another project reused for this one", async () => {
  const c = await project({ confirm: false }); const d = await project({ confirm: false });
  // same inspector account? use this project's inspector posting a confirmation for another project's terms
  const other = { ...d.terms, inspector: c.inspector.address, arbiter: d.terms.arbiter };
  const r = await submit(c.L, c.inspector, { TransactionType: "AccountSet", Account: c.inspector.address, Memos: [{ Memo: { MemoType: xrpl.convertStringToHex("xrpl-cme"), MemoData: xrpl.convertStringToHex(JSON.stringify({ t: "secrets-ok", v: 1, p: d.terms.projectId, d: me.conditionsDigest(other) })) } }] });
  return me.holderConfirmed(c.L, c.terms, c.inspector.address, { hash: r.hash });
});
await attack("confirmations", "A confirmation for this project but an earlier set of conditions (the homeowner swapped secrets afterwards)", async () => {
  const c = await project({ confirm: false });
  const old = { ...c.terms, milestones: c.terms.milestones.map((m, i) => i === 1 ? { ...m, condition: me.newProject(1).milestones[0].condition } : m) };
  const r = await submit(c.L, c.inspector, { TransactionType: "AccountSet", Account: c.inspector.address, Memos: [{ Memo: { MemoType: xrpl.convertStringToHex("xrpl-cme"), MemoData: xrpl.convertStringToHex(JSON.stringify({ t: "secrets-ok", v: 1, p: c.terms.projectId, d: me.conditionsDigest(old) })) } }] });
  return me.holderConfirmed(c.L, c.terms, c.inspector.address, { hash: r.hash });
});
await attack("confirmations", "A stranger's account confirming as if it were the arbiter", async () => {
  const c = await project({ confirm: false }); const x = wallet(c.L);
  return !(await refusedWith("WRONG_SIGNER", () => me.confirmReleaseSecrets(c.L, x, { terms: c.terms, releaseSecrets: c.secrets })));
});

/* ---- timing edges ---- */
await attack("timing", "Release at exactly the start date (the ledger only allows it after)", async () => {
  const c = await project({ notBefore: 3600 }); const { p, sigs } = await signed(c, 0);
  c.L.advance(c.terms.milestones[0].finishAfter - c.L.closeTime);
  return !(await refusedWith("TOO_EARLY", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs))));
});
await control("Release one second after the start date works", async () => {
  const c = await project({ notBefore: 3600 });
  c.L.advance(c.terms.milestones[0].finishAfter - c.L.closeTime + 1); const { p, sigs } = await signed(c, 0);
  return (await me.release(c.L, c.homeowner, args(c, 0, p, sigs))).payouts.length === 1;
});
await attack("timing", "A signed proposal kept until after it expired and then used", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); c.L.index = p.lastLedgerSequence + 1;
  return !(await refusedWith("STALE_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs))));
});
await attack("timing", "Refund at exactly the deadline (the ledger only allows it after)", async () => {
  const c = await project(); c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime);
  return !(await refusedWith("TOO_EARLY", () => me.refund(c.L, c.contractor, c.refs[0])));
});
await attack("timing", "A due date in the past in the terms", async () => {
  return !(await refusedWith("BAD_INPUT", async () => me.makeTerms({ projectId: me.newProject(1).projectId, homeowner: xrpl.Wallet.generate().address, contractor: xrpl.Wallet.generate().address,
    projectAccount: xrpl.Wallet.generate().address, conditions: [me.newProject(1).milestones[0].condition], milestones: [{ amountDrops: "1000000", due: 0, graceDays: 0 }] })));
});

/* ---- the project account's fee money ---- */
await attack("fees", "A held-money payout that takes the project account's fee money, so later releases can't pay their fees", async () => {
  const c = await project();
  return !(await refusedWith("NOT_FUNDED", () => held(c, ["contractor", "inspector"], { toContractorDrops: "900000", toHomeownerDrops: "0" })));
});
await control("Held money above the fee money can still be paid out in full", async () => {
  const c = await project(); const amt = c.terms.milestones[0].amountDrops;
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  const { h, sigs } = await held(c, ["homeowner", "arbiter"], { toContractorDrops: "0", toHomeownerDrops: amt });
  return (await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms: c.terms })).payouts.length === 1;
});
await attack("fees", "Twenty releases in a row run the project account out of fee money (it must still be able to pay)", async () => {
  const c = await project({ amounts: Array(20).fill("10000000") });
  for (let i = 0; i < 20; i++) { const { p, sigs } = await signed(c, i, ["homeowner", "contractor"], ["6000000", "4000000"]); await me.release(c.L, c.homeowner, args(c, i, p, sigs)); }
  return false;
});

/* ---- the repository itself ---- */
const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" }).trim().split("\n");
await attack("repo", "A wallet seed or secret committed to the repository", async () =>
  tracked.some(f => !f.endsWith("package-lock.json") && /\bs[1-9A-HJ-NP-Za-km-z]{28}\b|sEd[1-9A-HJ-NP-Za-km-z]{28}|BEGIN [A-Z ]*PRIVATE KEY/.test(readFileSync(ROOT + f, "utf8"))));
await attack("repo", "A .env file committed, or .env.example holding values", async () =>
  tracked.includes(".env") || readFileSync(ROOT + ".env.example", "utf8").split("\n").some(l => /^[A-Z_]+=\S/.test(l)));
await attack("repo", "A mainnet server address anywhere in the code", async () =>
  tracked.filter(f => /\.(js|yml|json)$/.test(f) && !f.endsWith("package-lock.json")).some(f => /xrplcluster\.com|s[12]\.ripple\.com|xrpl\.ws\b/.test(readFileSync(ROOT + f, "utf8"))));
await attack("repo", "A workflow that uses repository secrets or write permissions", async () =>
  tracked.filter(f => f.startsWith(".github/workflows/")).some(f => { const s = readFileSync(ROOT + f, "utf8"); return /secrets\./.test(s) || /:\s*write/.test(s) || !/permissions:\s*\n\s*contents:\s*read/.test(s); }));

finish("round 3");
