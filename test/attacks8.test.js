// SPDX-License-Identifier: Apache-2.0
/* Round 8 (go-public sweep, Dec 23): the checks no test was watching. Every fail-closed check in blocks/ was switched
   off, one at a time, and the whole suite run. A check that could be switched off without a test failing got an attack
   of its own here; each was run with its check off (it got through) and on (blocked). "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args } from "./setup-helpers.js";
import * as me from "../blocks/milestone-escrow.js";

// --- a proposal or signatures from somewhere else
await attack("proposal", "A release proposal made for another project (same parties, same amounts) is signed for this one", async () => {
  const a = await project(), b = await project(); const p = await me.proposeRelease(b.L, { terms: b.terms, ref: b.refs[0], index: 0, toContractorDrops: b.terms.milestones[0].amountDrops });
  return !(await refusedWith("BAD_PROPOSAL", () => me.checkProposal(a.L, { ...p, projectAccount: a.terms.projectAccount }, a.terms)));
});
await attack("proposal", "A proposal that releases a milestone is pushed through the path for money already held", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0);
  return !(await refusedWith("BAD_PROPOSAL", () => me.payHeld(c.L, c.homeowner, { proposal: p, signatures: sigs, terms: c.terms })));
});
await attack("signatures", "A signed transaction is handed in carrying two signatures at once (one of them a stranger's)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const checked = await me.checkProposal(c.L, p, c.terms);
  const d = xrpl.decode(sigs[0].blobs[0]), other = xrpl.decode(sigs[1].blobs[0]);
  const both = xrpl.encode({ ...d, Signers: [...d.Signers, ...other.Signers].sort((x, y) => x.Signer.Account < y.Signer.Account ? -1 : 1) });
  try { me.combineSignatures(checked, [{ ...sigs[0], blobs: [both, ...sigs[0].blobs.slice(1)] }, sigs[1]], c.terms); return true; } catch (e) { return e.code !== "BAD_SIGNATURES"; }
});
await attack("signatures", "Payouts are submitted with the combined signatures of a different proposal", async () => {
  const c = await project(); const one = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, one.p, one.sigs));
  const held = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "5", toHomeownerDrops: "0" }).catch(() => null);
  const two = await signed(c, 1), checkedTwo = await me.checkProposal(c.L, two.p, c.terms), combinedTwo = me.combineSignatures(checkedTwo, two.sigs, c.terms); void held;
  return !(await refusedWith("BAD_SIGNATURES", () => me.submitPayouts(c.L, { proposal: one.p, combined: combinedTwo, terms: c.terms })));
});
// --- terms and setup
await attack("terms", "Two milestones are locked with the same release secret (releasing one reveals the other's)", async () => {
  const c = await project({ fund: false }); const ms = c.terms.milestones.map(m => ({ ...m })); ms[1].condition = ms[0].condition;
  try { me.checkTerms({ ...c.terms, milestones: ms }); return true; } catch (e) { return !/condition is repeated/.test(e.message); }
});
for (const n of [0, 1.5, 1000, "3"]) await attack("terms", `A project is started with ${JSON.stringify(n)} milestones`, async () => { try { me.newProject(n); return true; } catch (e) { return e.code !== "BAD_INPUT"; } });
await attack("confirm", "A stranger's account is checked as if it were the inspector confirming the release secrets", async () => {
  const c = await project(); return !(await refusedWith("BAD_INPUT", () => me.holderConfirmed(c.L, c.terms, c.contractor.address)));
});
await attack("setup", "The project account has deposit authorization switched on (milestones could never arrive), and passes its check", async () => {
  const c = await project({ fund: false }); c.L.acct(c.terms.projectAccount).Flags |= 0x01000000;
  return !(await me.projectAccountProblems(c.L, c.terms.projectAccount, c.terms)).some(x => /deposit authorization/.test(x));
});
await attack("setup", "The project account quietly owns something besides its signer list, and passes its check", async () => {
  const c = await project({ fund: false }); c.L.acct(c.terms.projectAccount).owner += 1;
  return !(await me.projectAccountProblems(c.L, c.terms.projectAccount, c.terms)).some(x => /more ledger objects/.test(x));
});
// --- an escrow that isn't the agreed one
await attack("escrow", "A milestone's escrow carries a start date nobody agreed to (it can't be released until then), and passes its check", async () => {
  const c = await project(); const e = c.L.escrows.get(`${c.refs[0].owner}:${c.refs[0].sequence}`);
  e.FinishAfter = c.L.closeTime + 300 * 86400;
  return !(await me.milestoneProblems(c.L, c.refs[0], c.terms, 0)).some(x => /start date isn't the agreed one/.test(x));
});
await control("An honest project still passes every check and releases its first milestone", async () => {
  const c = await project(); const v = await me.verifyProject(c.L, c.refs, c.terms, { confirmations: c.confirmations });
  const { p, sigs } = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return (Array.isArray(v) ? v.length === 0 : (v.ok ?? (v.problems ?? []).length === 0)) && (await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms })).state === "finished";
});
finish("Round 8");
