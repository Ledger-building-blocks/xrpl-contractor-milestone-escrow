// SPDX-License-Identifier: Apache-2.0
/* Shared setup for offline tests: homeowner, contractor, inspector and arbiter, a project account and funded milestones
   on the fake ledger. */
import { FakeLedger, wallet } from "./fake-ledger.js";
import * as me from "../blocks/milestone-escrow.js";

const EPOCH = 946684800;
/** A project with `amounts` milestones (drops), each due `dueIn` seconds apart, `graceDays` grace. */
export async function project({ amounts = ["1000000000", "2000000000", "3000000000"], inspector = true, arbiter = true, confirm = true, fund = true,
  graceDays = 14, dueIn = 30 * 86400, notBefore = null } = {}) {
  const L = new FakeLedger();
  const homeowner = wallet(L, 20_000_000_000n), contractor = wallet(L), insp = inspector ? wallet(L) : null, arb = arbiter ? wallet(L) : null;
  const parties = { homeowner: homeowner.address, contractor: contractor.address, inspector: insp?.address ?? null, arbiter: arb?.address ?? null };
  const pa = await me.createProjectAccount(L, homeowner, parties);
  const np = me.newProject(amounts.length);
  const now = L.closeTime + EPOCH;
  const terms = me.makeTerms({ projectId: np.projectId, ...parties, projectAccount: pa.address, conditions: np.milestones.map(m => m.condition),
    milestones: amounts.map((a, i) => ({ amountDrops: a, due: now + dueIn * (i + 1), graceDays, ...(notBefore ? { notBefore: now + notBefore } : {}) })) });
  const secrets = np.milestones.map(m => m.releaseSecret);
  const confirmations = {};
  if (confirm) for (const [role, w] of [["inspector", insp], ["arbiter", arb]]) if (w) confirmations[role] = (await me.confirmReleaseSecrets(L, w, { terms, releaseSecrets: secrets })).hash;
  const refs = fund ? await me.fundAll(L, homeowner, terms) : [];
  return { L, homeowner, contractor, inspector: insp, arbiter: arb, pa, np, secrets, terms, refs, confirmations };
}
/** Sign milestone i's release (all to the contractor unless a split is given) by the given roles. */
export async function signed(c, i, roles = ["homeowner", "contractor"], split = null) {
  const amt = c.terms.milestones[i].amountDrops;
  const p = await me.proposeRelease(c.L, { terms: c.terms, ref: c.refs[i], index: i, toContractorDrops: split ? split[0] : amt, toHomeownerDrops: split ? split[1] : "0" });
  const sigs = []; for (const r of roles) sigs.push(await me.signRelease(c.L, p, c[r], c.terms));
  return { p, sigs };
}
export const args = (c, i, p, sigs, extra = {}) => ({ proposal: p, signatures: sigs, releaseSecret: c.secrets[i], terms: c.terms, ...extra });
/** Move ledger time past milestone i's refund deadline. */
export const toRefundable = (c, i) => c.L.advance(c.terms.milestones[i].cancelAfter - c.L.closeTime + 10);
