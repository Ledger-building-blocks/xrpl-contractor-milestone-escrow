// SPDX-License-Identifier: Apache-2.0
/* Round 1: the money paths. Replay and double release, tampered proposals, one milestone's release used on another,
   forged, duplicated and under-weight signatures, back doors in the project account, milestones funded differently
   from the terms, wrong release secrets handed to the inspector or arbiter, griefing, and mainnet use. "BLOCKED" is good. */
import * as xrpl from "xrpl";
import { attack, control, finish, refusedWith } from "./harness.js";
import { project, signed, args, toRefundable } from "./setup-helpers.js";
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";
import { ProcessedIds, submit } from "../blocks/xrpl-safe.js";

const SAME = ["1000000000", "1000000000", "1000000000"];   // equal amounts, so only the condition and memo tell milestones apart

/* ---- replay and double release ---- */
await attack("replay", "Two release calls for the same milestone at the same moment (only one may go ahead)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); const processed = new ProcessedIds();
  const r = await Promise.allSettled([me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed }), me.release(c.L, c.homeowner, args(c, 0, p, sigs), { processed })]);
  return r.filter(x => x.status === "fulfilled").length !== 1 || r.find(x => x.status === "rejected").reason.code !== "DUPLICATE";
});
await attack("replay", "Releasing the same milestone twice without an ID store (the ledger state must stop it)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0);
  await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  try { await me.release(c.L, c.homeowner, args(c, 0, p, sigs)); return true; } catch (_) { return false; }
});
await attack("replay", "Re-submitting the signed payout blobs after a release", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0);
  await me.release(c.L, c.homeowner, args(c, 0, p, sigs));
  return !(await refusedWith("DUPLICATE", () => me.submitPayouts(c.L, { proposal: p, combined: me.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});
await attack("replay", "Paying out a signed release without finishing its escrow (spending the project account's fee buffer)", async () => {
  const c = await project({ amounts: ["300000", "1000000000"] }); const { p, sigs } = await signed(c, 0);
  return !(await refusedWith("NOT_FINISHED", () => me.submitPayouts(c.L, { proposal: p, combined: me.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});
await attack("replay", "Funding the same milestone twice (a second escrow with the same secret)", async () => {
  const c = await project(); return !(await refusedWith("CONDITION_REUSED", () => me.fundMilestone(c.L, c.homeowner, c.terms, 1)));
});
await attack("replay", "Signed payouts for milestone 0 used after milestone 0 was refunded, paid from milestone 1's money", async () => {
  const c = await project({ amounts: SAME }); const { p, sigs } = await signed(c, 0);
  // milestone 1 is finished into the project account by a secret holder (its money now sits there), milestone 0 refunded
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[1].owner, OfferSequence: c.refs[1].sequence, Condition: c.terms.milestones[1].condition, Fulfillment: c.secrets[1] });
  toRefundable(c, 0); await me.refund(c.L, c.contractor, c.refs[0]);
  return !(await refusedWith("NOT_FINISHED", () => me.submitPayouts(c.L, { proposal: p, combined: me.combineSignatures(p, sigs, c.terms), terms: c.terms })));
});

/* ---- one milestone's release used on another ---- */
await attack("cross-milestone", "A proposal for milestone 1 that points at milestone 0's escrow (same amount)", async () => {
  const c = await project({ amounts: SAME });
  return !(await refusedWith("MILESTONE_MISMATCH", () => me.proposeRelease(c.L, { terms: c.terms, ref: c.refs[0], index: 1, toContractorDrops: SAME[1] })));
});
await attack("cross-milestone", "Releasing milestone 0 with milestone 1's release secret", async () => {
  const c = await project({ amounts: SAME }); const { p, sigs } = await signed(c, 0);
  return !(await refusedWith("BAD_SECRET", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs, { releaseSecret: c.secrets[1] }))));
});
await attack("cross-milestone", "A proposal edited from milestone 0 to milestone 1 after signing", async () => {
  const c = await project({ amounts: SAME }); const { p, sigs } = await signed(c, 0);
  return !(await refusedWith("BAD_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 1, { ...p, milestone: 1 }, sigs))));
});
await attack("cross-project", "A proposal from another project of the same homeowner and contractor", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  const d = await project();
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(d.L, p, d.homeowner, d.terms)));
});

/* ---- tampered proposals ---- */
await attack("tamper", "A payout transaction sending the contractor's money to a third account", async () => {
  const c = await project(); const { p } = await signed(c, 0, []); p.txs[0].Destination = wallet(c.L).address;
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, p, c.contractor, c.terms)));
});
await attack("tamper", "The partial-payment flag on a payout", async () => {
  const c = await project(); const { p } = await signed(c, 0, []); p.txs[0].Flags = 0x00020000;
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, p, c.contractor, c.terms)));
});
await attack("tamper", "A split that adds up to more than the milestone", async () => {
  const c = await project();
  return !(await refusedWith("BAD_PROPOSAL", () => me.proposeRelease(c.L, { terms: c.terms, ref: c.refs[0], index: 0, toContractorDrops: "1000000000", toHomeownerDrops: "1" })));
});
await attack("tamper", "Changing the amount after signing (the proposal ID no longer matches)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 2, ["homeowner", "contractor"], ["2000000000", "1000000000"]);
  return !(await refusedWith("BAD_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 2, { ...p, toContractorDrops: "3000000000", toHomeownerDrops: "0" }, sigs))));
});
await attack("tamper", "A proposal paying from another account than the project account", async () => {
  const c = await project(); const { p } = await signed(c, 0, []);
  return !(await refusedWith("BAD_PROPOSAL", () => me.signRelease(c.L, { ...p, projectAccount: c.contractor.address, proposalId: undefined, txs: undefined }, c.contractor, c.terms)));
});

/* ---- signatures and weights ---- */
await attack("weight", "The contractor alone, counting their own signature twice", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["contractor"]);
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.homeowner, args(c, 0, p, [sigs[0], sigs[0]]))));
});
await attack("weight", "The inspector and arbiter together, without either side (weight 2 of 3)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["inspector", "arbiter"]);
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.inspector, args(c, 0, p, sigs))));
});
await attack("weight", "A signature from an account not on the signer list", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["contractor"]); const x = wallet(c.L);
  const fake = { proposalId: p.proposalId, signer: x.address, blobs: p.txs.map(tx => x.sign(tx, true).tx_blob) };
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.homeowner, args(c, 0, p, [sigs[0], fake]))));
});
await attack("forgery", "A signature set claiming to be the homeowner's but made with another key", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["contractor"]); const x = wallet(c.L);
  const blobs = p.txs.map(tx => { const d = xrpl.decode(x.sign(tx, true).tx_blob); d.Signers[0].Signer.Account = c.homeowner.address; return xrpl.encode(d); });
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.homeowner, args(c, 0, p, [sigs[0], { proposalId: p.proposalId, signer: c.homeowner.address, blobs }]))));
});
await attack("forgery", "The homeowner signs with their master key after handing control to a regular key and disabling the master", async () => {
  const c = await project(); const rk = xrpl.Wallet.generate("ed25519");
  await submit(c.L, c.homeowner, { TransactionType: "SetRegularKey", Account: c.homeowner.address, RegularKey: rk.address });
  await submit(c.L, c.homeowner, { TransactionType: "AccountSet", Account: c.homeowner.address, SetFlag: 4 });
  const { p } = await signed(c, 0, []); const sigs = [await me.signRelease(c.L, p, c.contractor, c.terms), await me.signRelease(c.L, p, c.homeowner, c.terms)];
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.inspector, args(c, 0, p, sigs))));
});
await attack("forgery", "A malformed signed blob", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["contractor"]);
  return !(await refusedWith("BAD_SIGNATURES", () => me.release(c.L, c.homeowner, args(c, 0, p, [sigs[0], { proposalId: p.proposalId, signer: c.homeowner.address, blobs: ["12ZZ"] }]))));
});

/* ---- project account back doors ---- */
const backdoor = async (change) => {
  const L = new FakeLedger(); const h = wallet(L, 5_000_000_000n), k = wallet(L), i = wallet(L), a = wallet(L);
  const parties = { homeowner: h.address, contractor: k.address, inspector: i.address, arbiter: a.address };
  const s = xrpl.Wallet.generate("ed25519"); L.fund(s.address, 10_000_000n);
  await change(L, s, parties);
  return (await me.projectAccountProblems(L, s.address, parties)).length > 0 ? false : true;
};
const list = (entries, q = 3) => ({ TransactionType: "SignerListSet", SignerQuorum: q, SignerEntries: entries.map(([a, w]) => ({ SignerEntry: { Account: a, SignerWeight: w } })) });
await attack("back door", "A project account whose master key is still on", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 2], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1]]), Account: s.address }); }));
await attack("back door", "A project account with a regular key kept by the setup party", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 2], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1]]), Account: s.address });
  await submit(L, s, { TransactionType: "SetRegularKey", Account: s.address, RegularKey: xrpl.Wallet.generate().address });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 }); }));
await attack("back door", "The homeowner gives themselves weight 3 (enough to pay out alone)", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 3], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1]]), Account: s.address });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 }); }));
await attack("back door", "A quorum of 2 instead of 3 (inspector + arbiter could pay out)", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 2], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1]], 2), Account: s.address });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 }); }));
await attack("back door", "An extra signer slipped into the list", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 2], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1], [xrpl.Wallet.generate().address, 1]]), Account: s.address });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 }); }));
await attack("back door", "A project account that owns a pre-made Check (money out without the signer list)", () => backdoor(async (L, s, p) => {
  await submit(L, s, { ...list([[p.homeowner, 2], [p.contractor, 2], [p.inspector, 1], [p.arbiter, 1]]), Account: s.address });
  await submit(L, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: 4 });
  L.accounts.get(s.address).extraObjects = [{ LedgerEntryType: "Check", Account: s.address, Destination: p.homeowner }]; }));
await control("A stranger opening an escrow TO the project account doesn't make it unsafe (no griefing)", async () => {
  const c = await project(); const x = wallet(c.L, 1_000_000_000n);
  await submit(c.L, x, { TransactionType: "EscrowCreate", Account: x.address, Destination: c.terms.projectAccount, Amount: "1000000", FinishAfter: c.L.closeTime + 999, CancelAfter: c.L.closeTime + 999999 });
  return (await me.projectAccountProblems(c.L, c.terms.projectAccount, c.terms)).length === 0;
});

/* ---- funding that doesn't match the terms ---- */
const verifyFails = async (mutate, code = "PROJECT_MISMATCH") => { const c = await project({ fund: false });
  const refs = await mutate(c); return !(await refusedWith(code, () => me.verifyProject(c.L, refs, c.terms, { confirmations: c.confirmations }))); };
const create = (c, i, over = {}) => submit(c.L, c.homeowner, { TransactionType: "EscrowCreate", Account: c.homeowner.address, Destination: c.terms.projectAccount,
  Amount: c.terms.milestones[i].amountDrops, Condition: c.terms.milestones[i].condition, CancelAfter: c.terms.milestones[i].cancelAfter,
  Memos: [{ Memo: { MemoType: xrpl.convertStringToHex("xrpl-cme"), MemoData: xrpl.convertStringToHex(JSON.stringify({ t: "milestone", v: 1, p: c.terms.projectId, m: i })) } }], ...over })
  .then(r => ({ index: i, owner: c.homeowner.address, sequence: r.sequence, hash: r.hash }));
await attack("funding", "Milestone 1 funded with less than agreed", () => verifyFails(async c => [await create(c, 0), await create(c, 1, { Amount: "1000" }), await create(c, 2)]));
await attack("funding", "Milestone 2 with an earlier refund deadline than agreed", () => verifyFails(async c => [await create(c, 0), await create(c, 1), await create(c, 2, { CancelAfter: c.terms.milestones[2].cancelAfter - 86400 })]));
await attack("funding", "Milestone 0 sent straight to the homeowner's other account instead of the project account", () => verifyFails(async c => [await create(c, 0, { Destination: wallet(c.L).address }), await create(c, 1), await create(c, 2)]));
await attack("funding", "Milestone 0 locked with a condition only the homeowner knows", () => verifyFails(async c => [await create(c, 0, { Condition: me.newProject(1).milestones[0].condition }), await create(c, 1), await create(c, 2)]));
await attack("funding", "A milestone left unfunded (two references given for three milestones)", () => verifyFails(async c => [await create(c, 0), await create(c, 1)], "BAD_INPUT"));
await attack("funding", "Milestones 0 and 1 swapped in the references", () => verifyFails(async c => { const a = await create(c, 0), b = await create(c, 1), d = await create(c, 2); return [b, a, d]; }));

/* ---- the holders' copies of the secrets ---- */
await attack("holders", "The homeowner hands the inspector a wrong secret for milestone 2", async () => {
  const c = await project({ confirm: false }); const s = [...c.secrets]; s[2] = me.newProject(1).milestones[0].releaseSecret;
  return !(await refusedWith("BAD_SECRET", () => me.confirmReleaseSecrets(c.L, c.inspector, { terms: c.terms, releaseSecrets: s })));
});
await attack("holders", "Starting work without the arbiter's confirmation", async () => {
  const c = await project({ confirm: false }); await me.confirmReleaseSecrets(c.L, c.inspector, { terms: c.terms, releaseSecrets: c.secrets });
  return !(await refusedWith("PROJECT_MISMATCH", () => me.verifyProject(c.L, c.refs, c.terms)));
});
await attack("holders", "A confirmation memo posted from a stranger's account in the inspector's name", async () => {
  const c = await project({ confirm: false }); const x = wallet(c.L);
  const r = await submit(c.L, x, { TransactionType: "AccountSet", Account: x.address, Memos: [{ Memo: { MemoType: xrpl.convertStringToHex("xrpl-cme"), MemoData: xrpl.convertStringToHex(JSON.stringify({ t: "secrets-ok", v: 1, p: c.terms.projectId, d: me.conditionsDigest(c.terms) })) } }] });
  return me.holderConfirmed(c.L, c.terms, c.inspector.address, { hash: r.hash });
});

/* ---- griefing and timing ---- */
await attack("griefing", "The homeowner switches on deposit authorization to block a release the arbiter decided", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0, ["arbiter", "contractor"]);
  c.L.accounts.get(c.homeowner.address).Flags |= 0x01000000;
  const r = await me.release(c.L, c.arbiter, args(c, 0, p, sigs)); return !(r.payouts.length === 1 && !r.payouts[0].held);
});
await attack("timing", "Releasing in the last minute before the refund opens (could race the refund)", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); c.L.advance(c.terms.milestones[0].cancelAfter - c.L.closeTime - 30);
  return !(await refusedWith("STALE_PROPOSAL", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs)))) && !(await refusedWith("TOO_LATE", () => me.release(c.L, c.homeowner, args(c, 0, p, sigs))));
});
await attack("timing", "Refunding a milestone before its deadline", async () => {
  const c = await project(); return !(await refusedWith("TOO_EARLY", () => me.refund(c.L, c.homeowner, c.refs[0])));
});
await attack("held money", "Paying out more than the project account holds", async () => {
  const c = await project(); return !(await refusedWith("NOT_FUNDED", () => me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "5000000000", toHomeownerDrops: "0" })));
});
await attack("held money", "A held-money payout that takes the fee money later releases need (blocking the remaining milestones)", async () => {
  const c = await project(); const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "900000", toHomeownerDrops: "0" });
  const sigs = [await me.signRelease(c.L, h, c.contractor, c.terms), await me.signRelease(c.L, h, c.inspector, c.terms)];
  await me.payHeld(c.L, c.contractor, { proposal: h, signatures: sigs, terms: c.terms });
  const s = await signed(c, 0); await me.release(c.L, c.homeowner, args(c, 0, s.p, s.sigs)); return false;
});
await attack("network", "Running against mainnet (network id 0)", async () => {
  const L = new FakeLedger({ networkId: 0 }); const h = wallet(L), k = wallet(L);
  return !(await refusedWith("WRONG_NETWORK", () => me.createProjectAccount(L, h, { homeowner: h.address, contractor: k.address })));
});
await attack("library", "The contractor (who holds no secret) submitting a release with a leaked secret", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0);
  return !(await refusedWith("WRONG_SIGNER", () => me.release(c.L, c.contractor, args(c, 0, p, sigs))));
});

/* ---- a secret holder finishing a milestone outside a release ---- */
await attack("early finish", "The inspector finishes a milestone early, and the status still says just \"closed\" (nobody would notice)", async () => {
  const c = await project();
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  const s = await me.milestoneStatus(c.L, c.refs[0], { terms: c.terms });
  return !(s.state === "finished" && BigInt(s.heldDrops) >= BigInt(c.terms.milestones[0].amountDrops));
});
await control("A refunded milestone shows as refunded, not finished", async () => {
  const c = await project(); toRefundable(c, 1); await me.refund(c.L, c.contractor, c.refs[1]);
  return (await me.milestoneStatus(c.L, c.refs[1], { terms: c.terms })).state === "refunded";
});
await control("Money a secret holder finished early goes back to the homeowner with the homeowner and arbiter signing", async () => {
  const c = await project(); const amt = BigInt(c.terms.milestones[0].amountDrops);
  await submit(c.L, c.inspector, { TransactionType: "EscrowFinish", Account: c.inspector.address, Owner: c.refs[0].owner, OfferSequence: c.refs[0].sequence, Condition: c.terms.milestones[0].condition, Fulfillment: c.secrets[0] });
  const before = BigInt(c.L.accounts.get(c.homeowner.address).Balance);
  const h = await me.proposeHeld(c.L, { terms: c.terms, toContractorDrops: "0", toHomeownerDrops: amt.toString() });
  const sigs = [await me.signRelease(c.L, h, c.homeowner, c.terms), await me.signRelease(c.L, h, c.arbiter, c.terms)];
  await me.payHeld(c.L, c.arbiter, { proposal: h, signatures: sigs, terms: c.terms });
  return BigInt(c.L.accounts.get(c.homeowner.address).Balance) - before === amt;
});
await control("Terms with an inspector but no arbiter get a warning", async () => {
  const c = await project({ arbiter: false }); return me.termsWarnings(c.terms).some(w => w.includes("no arbiter"));
});

await control("An honest release still works after all the checks", async () => {
  const c = await project(); const { p, sigs } = await signed(c, 0); return (await me.release(c.L, c.homeowner, args(c, 0, p, sigs))).payouts.length === 1;
});
finish("round 1");
