// SPDX-License-Identifier: Apache-2.0
/* Testnet demo: the whole flow with faucet wallets and short, demo-sized deadlines (minutes instead of weeks).
     node demo/testnet-demo.js project   # 3 milestones: homeowner sign-off, inspector pass, arbiter dispute (partial)
     node demo/testnet-demo.js refund    # nobody releases: the milestone goes back to the homeowner after its deadline
   Optional: HOMEOWNER_SEED, CONTRACTOR_SEED, INSPECTOR_SEED, ARBITER_SEED (testnet only) and XRPL_ENDPOINT, e.g. from a
   .env file:   node --env-file=.env demo/testnet-demo.js project
   Without seeds, fresh faucet wallets are used. Seeds and release secrets are never printed. */
import * as xrpl from "xrpl";
import * as me from "../blocks/milestone-escrow.js";
import { createLogger, ledgerNow, requireTestNetwork, ProcessedIds, RIPPLE_EPOCH, fail } from "../blocks/xrpl-safe.js";

export const ENDPOINT = process.env.XRPL_ENDPOINT || "wss://s.altnet.rippletest.net:51233";
const sleep = ms => new Promise(r => setTimeout(r, ms));
const ROLES = ["homeowner", "contractor", "inspector", "arbiter"];

/** The four wallets: from env seeds if given, otherwise new faucet wallets. Testnet/Devnet only. */
export async function wallets(client) {
  await requireTestNetwork(client);
  const out = {};
  for (const role of ROLES) {
    const seed = process.env[`${role.toUpperCase()}_SEED`];
    out[role] = seed ? xrpl.Wallet.fromSeed(seed) : (await client.fundWallet()).wallet;
  }
  return out;
}
/** Wait until the latest validated ledger closed after the given ripple time (ledger time, not this computer's clock). */
export async function waitForLedgerTime(client, rippleTime, maxSeconds = 900) {
  for (let i = 0; i < maxSeconds / 3; i++) { if ((await ledgerNow(client)).closeTime > rippleTime) return; await sleep(3000); }
  fail("TIMEOUT", "the ledger didn't reach the expected time");
}

/** Set up a project: project account, terms, the holders' confirmations, funded milestones and the contractor's check.
    milestones: [{ amountDrops, dueSeconds, graceSeconds, notBeforeSeconds? }] relative to now (ledger time). */
export async function setupProject(client, w, milestones, log = () => {}) {
  const parties = { homeowner: w.homeowner.address, contractor: w.contractor.address, inspector: w.inspector.address, arbiter: w.arbiter.address };
  const pa = await me.createProjectAccount(client, w.homeowner, parties, { log });
  const np = me.newProject(milestones.length);             // the release secrets go to homeowner, inspector and arbiter only
  const now = (await ledgerNow(client)).closeTime + RIPPLE_EPOCH;
  const scopes = milestones.map((_, i) => me.commitDocument(`Demo milestone ${i + 1} scope`));   // keep each salt with its document
  const terms = me.makeTerms({ projectId: np.projectId, ...parties, projectAccount: pa.address, conditions: np.milestones.map(m => m.condition),
    milestones: milestones.map((m, i) => ({ amountDrops: m.amountDrops, due: now + m.dueSeconds, graceDays: m.graceSeconds / 86400, scopeHash: scopes[i].hash,
      ...(m.notBeforeSeconds ? { notBefore: now + m.notBeforeSeconds } : {}) })) });
  const secrets = np.milestones.map(m => m.releaseSecret);
  const confirmations = {};
  for (const role of ["inspector", "arbiter"]) {          // each checks their copies before accepting the role
    confirmations[role] = (await me.confirmReleaseSecrets(client, w[role], { terms, releaseSecrets: secrets })).hash;
    log("secrets.confirmed", { role, project: terms.projectId, hash: confirmations[role] });
  }
  const refs = await me.fundAll(client, w.homeowner, terms, { processed: new ProcessedIds(), log });
  const { warnings } = await me.verifyProject(client, refs, terms, { confirmations });   // the contractor's check before starting
  log("project.verified_by_contractor", { project: terms.projectId, milestones: refs.length, warnings });
  return { pa, np, secrets, terms, refs, confirmations };
}
async function releaseBy(client, w, P, i, signers, submitter, split, log, evidence) {
  const amt = P.terms.milestones[i].amountDrops;
  const p = await me.proposeRelease(client, { terms: P.terms, ref: P.refs[i], index: i, toContractorDrops: split ? split[0] : amt, toHomeownerDrops: split ? split[1] : "0",
    evidenceHash: me.commitDocument(evidence).hash });
  const sigs = []; for (const r of signers) sigs.push(await me.signRelease(client, p, w[r], P.terms));
  const r = await me.release(client, w[submitter], { proposal: p, signatures: sigs, releaseSecret: P.secrets[i], terms: P.terms }, { processed: new ProcessedIds(), log });
  log("milestone.released", { milestone: i, by: signers.join("+"), payouts: r.payouts });
  return r;
}

/** Three milestones, three ways to release: homeowner sign-off, inspector pass, arbiter dispute with a partial payment. */
export async function runProject(client, w, log) {
  const P = await setupProject(client, w, [
    { amountDrops: "5000000", dueSeconds: 900, graceSeconds: 120 },
    { amountDrops: "6000000", dueSeconds: 900, graceSeconds: 120 },
    { amountDrops: "7000000", dueSeconds: 900, graceSeconds: 120 },
  ], log);
  const results = [
    await releaseBy(client, w, P, 0, ["homeowner", "contractor"], "homeowner", null, log, "Sign-off note for milestone 1"),
    await releaseBy(client, w, P, 1, ["contractor", "inspector"], "inspector", null, log, "Inspection report for milestone 2: passed"),
    await releaseBy(client, w, P, 2, ["arbiter", "homeowner"], "arbiter", ["4000000", "3000000"], log, "Arbiter's ruling for milestone 3"),
  ];
  return { ...P, results };
}
/** Nobody releases: after the deadline, the contractor (anyone) refunds the homeowner. */
export async function runRefund(client, w, log) {
  const P = await setupProject(client, w, [{ amountDrops: "4000000", dueSeconds: 150, graceSeconds: 30 }], log);
  await waitForLedgerTime(client, P.terms.milestones[0].cancelAfter);
  const r = await me.refund(client, w.contractor, P.refs[0], { log });
  return { ...P, results: [r] };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const mode = process.argv[2] || "project", run = { project: runProject, refund: runRefund }[mode];
  if (!run) { console.log("usage: node demo/testnet-demo.js project|refund"); process.exit(2); }
  const log = createLogger(), client = new xrpl.Client(ENDPOINT);
  await client.connect();
  try { const w = await wallets(client); log("demo.start", { mode, ...Object.fromEntries(ROLES.map(r => [r, w[r].address])) });
    const r = await run(client, w, log); log("demo.done", { mode, project: r.terms.projectId, results: r.results }); }
  catch (e) { log("demo.failed", { code: e.code, message: e.message }); process.exitCode = 1; }
  finally { await client.disconnect(); }
}
