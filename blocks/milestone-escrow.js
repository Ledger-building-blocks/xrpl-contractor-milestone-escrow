// SPDX-License-Identifier: Apache-2.0
// XRPL Contractor Milestone Escrow: pay a contractor per finished milestone, with the money held by the ledger.
// Needs: npm install xrpl@5.4.0 @noble/hashes@2.5.0. Node 22+. Testnet/Devnet only for now.
/* How it works (core XRPL features only: Escrow, crypto-conditions, multi-signing, memos)

   1. PROJECT ACCOUNT. A fresh account is made for the project. Its signer list is homeowner (weight 2), contractor (2),
      and optionally an inspector (1) and an arbiter (1); quorum 3. Its master key is disabled. So every payout needs at
      least one of the two sides, and the inspector and arbiter together can't move money alone. Everyone checks this
      on the ledger (projectAccountProblems).
   2. MILESTONES. The homeowner locks each milestone in its own Escrow, homeowner -> project account:
        - Condition: a crypto-condition of its own, whose release secret only the homeowner, the inspector and the
          arbiter hold (never the contractor);
        - FinishAfter (optional): no release before this date;
        - CancelAfter: the milestone's due date + a grace period. After that, ANYONE can cancel and the milestone's money
          goes back to the homeowner. Before it, the homeowner can't take it back.
      The contractor checks every escrow against the agreed terms before starting work (verifyProject).
   3. RELEASE. When a milestone is done, someone proposes the payout (all to the contractor, or a split with a refund to
      the homeowner in a dispute). Every signer rebuilds the payout transactions from the proposal and signs them:
        homeowner sign-off = homeowner + contractor;  inspector pass = contractor + inspector;
        dispute = arbiter + one side.
      Only once the payouts are fully signed does a secret holder reveal that milestone's secret: release() finishes the
      escrow into the project account and the signed payouts go out straight away.
   4. NO RELEASE: do nothing. After the deadline, refund() returns the milestone's money to the homeowner.

   The approver hook: signRelease() takes `checks`, async functions that return a list of problems. An inspector's tool
   (for example a permits/inspections add-on) puts its own rule there, such as "an inspection passed for this milestone";
   this add-on doesn't depend on any of them. */
import * as xrpl from "xrpl";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes, concatBytes } from "@noble/hashes/utils.js";
import {
  checkAddress, checkDrops, checkHex, toRippleTime, sameSecret, fail, CmeError, requireTestNetwork, ledgerNow, reserves,
  submit, submitBlob, xrpChange, memo, readMemo, claimOnce, MAX_LEDGER_WINDOW, MAX_PAGES, MAX_AMOUNT_DROPS,
} from "./xrpl-safe.js";

export const LSF_DISABLE_MASTER = 0x00100000, LSF_REQUIRE_DEST_TAG = 0x00020000, LSF_DEPOSIT_AUTH = 0x01000000;
const ASF_DISABLE_MASTER = 4;
/** Signer weights and quorum of the project account. */
export const WEIGHTS = Object.freeze({ homeowner: 2, contractor: 2, inspector: 1, arbiter: 1 });
export const QUORUM = 3;
/** Extra XRP (drops) put in the project account on top of its reserves, to pay its own payout fees. */
export const PROJECT_FEE_BUFFER = 1000000n;
/** Held-money payouts always leave this much fee money in the project account, so later releases can pay their fees
    (about 10,000 multi-signed payouts). Anyone can top the project account up with a plain payment. */
export const FEE_FLOOR = PROJECT_FEE_BUFFER / 2n;
export const DAY = 86400;
export const MAX_MILESTONES = 20;
// release() stops 60 s before the refund opens; the shortest release window is 2 minutes (for testnet demos: real
// projects should use days, see termsWarnings)
const MIN_WINDOW = 120, MAX_GRACE = 365 * DAY, RELEASE_MARGIN = 60, MAX_PROPOSAL_BYTES = 20000;
const ROLES = ["homeowner", "contractor", "inspector", "arbiter"];

/* ---------- release secrets (PREIMAGE-SHA-256 crypto-conditions) ----------
   The DER layout is fixed by the crypto-conditions spec for this type; SHA-256 comes from @noble/hashes. */
const derLen = n => { if (n > 127) fail("BAD_INPUT", "preimage too long"); return n.toString(16).padStart(2, "0").toUpperCase(); };
/** The condition for a preimage of up to 127 bytes (hex in, hex out). */
export function encodeCondition(preimageHex) {
  const p = hexToBytes(preimageHex), fp = bytesToHex(sha256(p)).toUpperCase();
  return "A0258020" + fp + "8101" + derLen(p.length);
}
export function encodeFulfillment(preimageHex) {
  const n = hexToBytes(preimageHex).length;
  return "A0" + derLen(n + 2) + "80" + derLen(n) + preimageHex.toUpperCase();
}
const CONDITION_RE = /^A0258020[0-9A-Fa-f]{64}810120$/, FULFILLMENT_RE = /^A0228020[0-9A-Fa-f]{64}$/;
/** Does this release secret (fulfillment) open this condition? Only 32-byte secrets are accepted. */
export function releaseSecretMatches(fulfillment, condition) {
  if (typeof fulfillment !== "string" || !FULFILLMENT_RE.test(fulfillment)) return false;
  if (typeof condition !== "string" || !CONDITION_RE.test(condition)) return false;
  return sameSecret(encodeCondition(fulfillment.slice(8)), condition);
}
/** A new project: a random project ID (the only project reference that goes on-ledger) and one new release secret per
    milestone. Give the release secrets only to the homeowner, the inspector and the arbiter, over a private channel.
    Never log, commit or give them to the contractor. */
export function newProject(milestoneCount) {
  if (!Number.isSafeInteger(milestoneCount) || milestoneCount < 1 || milestoneCount > MAX_MILESTONES) fail("BAD_INPUT", `a project has 1 to ${MAX_MILESTONES} milestones`);
  const milestones = Array.from({ length: milestoneCount }, () => {
    const preimage = bytesToHex(randomBytes(32)).toUpperCase();
    return { condition: encodeCondition(preimage), releaseSecret: encodeFulfillment(preimage) };
  });
  return { projectId: bytesToHex(randomBytes(32)).toUpperCase(), milestones };
}

/* ---------- salted commitments for milestone scopes and evidence ---------- */
const SCOPE_TAG = utf8ToBytes("xrpl-cme/commit/v1");
/** A salted commitment to a document (a milestone's written scope, a sign-off note, an inspection report). Only the
    hash goes on-ledger; keep the salt with the document. Without the salt nobody can guess a short text from the hash. */
export function commitDocument(doc, salt = bytesToHex(randomBytes(32))) {
  // Outside review (Dec 24-25): text with half of a surrogate pair in it is turned into U+FFFD when encoded, so two
  // different texts had the same commitment. Such text is refused; pass the document's bytes if that is what it holds.
  if (typeof doc === "string" && !doc.isWellFormed()) fail("BAD_INPUT", "document text holds a broken character (half of a surrogate pair): fix the text, or commit to the document's bytes");
  const bytes = typeof doc === "string" ? utf8ToBytes(doc) : doc instanceof Uint8Array ? doc : fail("BAD_INPUT", "document must be text or bytes");
  if (bytes.length > 50_000_000) fail("BAD_INPUT", "document is too large");
  const s = hexToBytes(checkHex(salt, 32, "salt"));
  return { hash: bytesToHex(sha256(concatBytes(SCOPE_TAG, s, sha256(bytes)))).toUpperCase(), salt: salt.toUpperCase() };
}
/** Does this document and salt match the commitment? */
export function documentMatches(doc, salt, hash) {
  try { return sameSecret(commitDocument(doc, salt).hash, checkHex(hash, 32, "hash")); } catch (_) { return false; }
}

/* ---------- the agreed terms ---------- */
/** Build the terms everyone agrees on off-ledger. Each milestone: { amountDrops, due, graceDays = 14, notBefore?, scopeHash? };
    due / notBefore are ISO dates with a zone, or unix seconds. `conditions` come from newProject(). */
export function makeTerms({ projectId, homeowner, contractor, inspector = null, arbiter = null, projectAccount, milestones, conditions }) {
  if (!Array.isArray(milestones) || !Array.isArray(conditions) || milestones.length !== conditions.length) fail("BAD_INPUT", "give one condition per milestone");
  const ms = milestones.map((m, i) => {
    if (!m || typeof m !== "object") fail("BAD_INPUT", `milestone ${i} is missing`);
    const graceDays = m.graceDays ?? 14;
    if (typeof graceDays !== "number" || !Number.isFinite(graceDays) || graceDays <= 0) fail("BAD_INPUT", `milestone ${i}: graceDays must be a positive number`);
    const due = toRippleTime(m.due, `milestone ${i} due date`);
    return { amountDrops: m.amountDrops, condition: conditions[i], finishAfter: m.notBefore === undefined || m.notBefore === null ? null : toRippleTime(m.notBefore, `milestone ${i} start date`),
      cancelAfter: due + Math.round(graceDays * DAY), scopeHash: m.scopeHash ?? null };
  });
  return checkTerms({ projectId, homeowner, contractor, inspector, arbiter, projectAccount, milestones: ms });
}
/** Check and normalize terms. Throws on anything malformed. */
export function checkTerms(input) {
  if (!input || typeof input !== "object") fail("BAD_INPUT", "terms are missing");
  // read every field exactly once (a getter or proxy can't pass a check with one value and be used with another)
  let t; try { t = JSON.parse(JSON.stringify(input, (_, x) => typeof x === "bigint" ? x.toString() : x)); } catch (_) { fail("BAD_INPUT", "terms can't be read"); }
  if (!t || typeof t !== "object") fail("BAD_INPUT", "terms are missing");
  const out = {
    projectId: checkHex(t.projectId, 32, "project ID"),
    homeowner: checkAddress(t.homeowner, "homeowner"), contractor: checkAddress(t.contractor, "contractor"),
    inspector: t.inspector == null ? null : checkAddress(t.inspector, "inspector"),
    arbiter: t.arbiter == null ? null : checkAddress(t.arbiter, "arbiter"),
    projectAccount: checkAddress(t.projectAccount, "project account"),
  };
  if (!Array.isArray(t.milestones) || t.milestones.length < 1 || t.milestones.length > MAX_MILESTONES) fail("BAD_INPUT", `a project has 1 to ${MAX_MILESTONES} milestones`);
  let total = 0n;
  out.milestones = t.milestones.map((m, i) => {
    if (!m || typeof m !== "object") fail("BAD_INPUT", `milestone ${i} is missing`);
    const o = {
      amountDrops: checkDrops(m.amountDrops, `milestone ${i} amount`, { min: 1n, max: MAX_AMOUNT_DROPS }),
      condition: typeof m.condition === "string" && CONDITION_RE.test(m.condition) ? m.condition.toUpperCase() : fail("BAD_INPUT", `milestone ${i}: condition must be a 32-byte PREIMAGE-SHA-256 condition`),
      finishAfter: m.finishAfter ?? null, cancelAfter: m.cancelAfter,
      scopeHash: m.scopeHash == null ? null : checkHex(m.scopeHash, 32, `milestone ${i} scope hash`),
    };
    for (const k of ["finishAfter", "cancelAfter"]) if (o[k] !== null && (!Number.isSafeInteger(o[k]) || o[k] <= 0 || o[k] > 0xFFFFFFFF)) fail("BAD_INPUT", `milestone ${i}: ${k} must be a ripple time`);
    if (o.cancelAfter === null) fail("BAD_INPUT", `milestone ${i} needs a refund deadline`);
    if (o.finishAfter !== null && o.cancelAfter - o.finishAfter < MIN_WINDOW) fail("BAD_INPUT", `milestone ${i}: the release window must be at least ${MIN_WINDOW} seconds`);
    total += BigInt(o.amountDrops);
    return o;
  });
  if (total > MAX_AMOUNT_DROPS) fail("BAD_INPUT", "the milestones add up to more than the largest amount accepted");
  if (new Set(out.milestones.map(m => m.condition)).size !== out.milestones.length) fail("BAD_INPUT", "every milestone needs its own release secret (a condition is repeated)");
  const ids = [out.homeowner, out.contractor, out.projectAccount, out.inspector, out.arbiter].filter(Boolean);
  if (new Set(ids).size !== ids.length) fail("BAD_INPUT", "homeowner, contractor, inspector, arbiter and project account must all be different accounts");
  return out;
}
/** The project account's signer list: { account, weight, role }. */
export const signersOf = t => ROLES.filter(r => t[r]).map(r => ({ account: t[r], weight: WEIGHTS[r], role: r }));
const holdersOf = t => [t.homeowner, t.inspector, t.arbiter].filter(Boolean);
const milestoneAt = (t, i) => (Number.isSafeInteger(i) && i >= 0 && i < t.milestones.length) ? t.milestones[i] : fail("BAD_INPUT", "no such milestone");

/* ---------- the project account ---------- */
async function accountInfo(client, account) {
  try { return await client.request({ command: "account_info", account, ledger_index: "validated", signer_lists: true }); }
  catch (e) { if (e?.data?.error === "actNotFound" || /actNotFound|Account not found/.test(String(e.message))) return null; throw e; }
}
async function allObjects(client, account) {
  const out = []; let marker;
  for (let i = 0; i < MAX_PAGES; i++) {
    const r = await client.request({ command: "account_objects", account, ledger_index: "validated", limit: 400, marker });
    out.push(...(r.result.account_objects || [])); marker = r.result.marker; if (!marker) return out;
  }
  fail("TOO_MANY_OBJECTS", `${account} owns too many ledger objects to check`);
}
function partiesOf(p) {
  const o = { homeowner: checkAddress(p?.homeowner, "homeowner"), contractor: checkAddress(p?.contractor, "contractor"),
    inspector: p?.inspector == null ? null : checkAddress(p.inspector, "inspector"), arbiter: p?.arbiter == null ? null : checkAddress(p.arbiter, "arbiter") };
  const ids = ROLES.map(r => o[r]).filter(Boolean);
  if (new Set(ids).size !== ids.length) fail("BAD_INPUT", "homeowner, contractor, inspector and arbiter must be different accounts");
  return o;
}
/** Every reason this account is NOT a safe project account for these parties (empty list = safe). */
export async function projectAccountProblems(client, address, parties) {
  checkAddress(address, "project account");
  const want = signersOf(partiesOf(parties));
  if (want.some(s => s.account === address)) return ["the project account can't be one of the parties"];
  const p = [], info = await accountInfo(client, address);
  if (!info) return ["the project account doesn't exist"];
  const d = info.result.account_data, lists = info.result.signer_lists ?? d.signer_lists ?? [];
  if (!(d.Flags & LSF_DISABLE_MASTER)) p.push("its master key is not disabled");
  if (d.RegularKey) p.push("it has a regular key, which could move money alone");
  if (d.Flags & LSF_DEPOSIT_AUTH) p.push("it has deposit authorization on, which would block the milestones");
  if (d.Flags & LSF_REQUIRE_DEST_TAG) p.push("it requires destination tags");
  if (lists.length !== 1) p.push("it doesn't have exactly one signer list");
  else {
    const l = lists[0], es = (l.SignerEntries || []).map(x => x.SignerEntry);
    if (l.SignerQuorum !== QUORUM) p.push(`its signer list needs weight ${l.SignerQuorum} instead of ${QUORUM}`);
    if (es.length !== want.length || !want.every(w => es.some(e => e.Account === w.account && e.SignerWeight === w.weight)))
      p.push("its signer list isn't exactly the agreed parties with the agreed weights");
  }
  // Only objects the project account itself created could move its money (a Check, a payment channel, an escrow, an
  // offer, a ticket...). Things others point AT it (the milestone escrows, a trust line) can't, and mustn't let a
  // stranger block the project by sending one.
  // The ledger's own count of what the account owns leaves out what others point at it, so when it says "just the
  // signer list" there is nothing to scan, and a stranger flooding it with incoming escrows can't block the project.
  if (d.OwnerCount === 1 && lists.length === 1) return p;
  for (const o of await allObjects(client, address)) {
    if (o.LedgerEntryType === "SignerList" || o.LedgerEntryType === "RippleState") continue;
    if (o.Account === address || o.Owner === address) p.push(`it owns a ${o.LedgerEntryType}, which could move money without the signer list (it must own nothing but its signer list)`);
  }
  if (!p.length && Number.isSafeInteger(d.OwnerCount) && d.OwnerCount > 1) p.push("it owns more ledger objects than its signer list");
  return p;
}
async function requireProjectAccount(client, address, parties) {
  const p = await projectAccountProblems(client, address, parties);
  if (p.length) fail("UNSAFE_PROJECT_ACCOUNT", "the project account is not safe: " + p.join("; "), { problems: p });
}
/** Problems that would make a payout to this account fail (it must exist and accept plain XRP payments). */
async function payeeProblems(client, account, role) {
  const info = await accountInfo(client, account);
  if (!info) return [`the ${role}'s account doesn't exist on this network`];
  const f = info.result.account_data.Flags, p = [];
  if (f & LSF_REQUIRE_DEST_TAG) p.push(`the ${role}'s account requires a destination tag (use a personal wallet, not an exchange account)`);
  if (f & LSF_DEPOSIT_AUTH) p.push(`the ${role}'s account only accepts pre-authorized payments`);
  return p;
}

/** Make and lock down the project account. funderWallet pays its reserves (usually the homeowner).
    The new account's key exists only in memory here and is useless once the master key is disabled. */
export async function createProjectAccount(client, funderWallet, { homeowner, contractor, inspector = null, arbiter = null, fundDrops } = {}, { log } = {}) {
  await requireTestNetwork(client);
  const parties = partiesOf({ homeowner, contractor, inspector, arbiter });
  const { base, inc } = await reserves(client), min = base + inc + PROJECT_FEE_BUFFER;
  const fund = fundDrops === undefined ? min.toString() : checkDrops(fundDrops, "fundDrops");
  if (BigInt(fund) < min) fail("BAD_INPUT", `the project account needs at least ${min} drops (reserves plus fees)`);
  const s = xrpl.Wallet.generate("ed25519");
  const pay = await submit(client, funderWallet, { TransactionType: "Payment", Account: funderWallet.address, Destination: s.address, Amount: fund });
  if (String(pay.meta.delivered_amount) !== fund) fail("SHORT_DELIVERY", "the project account didn't receive the full amount");
  log?.("project.funded", { account: s.address, drops: fund });
  try {
    await submit(client, s, { TransactionType: "SignerListSet", Account: s.address, SignerQuorum: QUORUM,
      SignerEntries: signersOf(parties).map(x => ({ SignerEntry: { Account: x.account, SignerWeight: x.weight } })) });
    await submit(client, s, { TransactionType: "AccountSet", Account: s.address, SetFlag: ASF_DISABLE_MASTER });
  } catch (e) {
    // fail closed: if locking down failed, hand back what we can while the key still works, and never use this account
    try { const i = await accountInfo(client, s.address); const spare = BigInt(i.result.account_data.Balance) - base - inc - 100000n;
      if (spare > 0n && !(i.result.account_data.Flags & LSF_DISABLE_MASTER)) await submit(client, s, { TransactionType: "Payment", Account: s.address, Destination: funderWallet.address, Amount: spare.toString() }); } catch (_) {}
    throw new CmeError("SETUP_FAILED", `the project account ${s.address} could not be locked down; don't use it`, { account: s.address, cause: e.message });
  }
  await requireProjectAccount(client, s.address, parties);
  log?.("project.locked", { account: s.address, signers: signersOf(parties).length, quorum: QUORUM });
  return { address: s.address };
}

/* ---------- the inspector's and arbiter's copies of the release secrets ---------- */
/** One digest of all milestone conditions, in order. Public: the conditions are on-ledger anyway. */
export function conditionsDigest(terms) {
  const t = checkTerms(terms);
  return bytesToHex(sha256(utf8ToBytes(JSON.stringify(["xrpl-cme/conditions/v1", t.projectId, t.milestones.map(m => m.condition)])))).toUpperCase();
}
/** The inspector or arbiter checks every release secret the homeowner gave them and records on-ledger, from their own
    account, that they hold the right ones. Without this, a homeowner could hand over wrong secrets and quietly keep a
    veto. Only the project ID and the conditions' digest go on-ledger. */
export async function confirmReleaseSecrets(client, wallet, { terms, releaseSecrets }) {
  await requireTestNetwork(client);
  const t = checkTerms(terms);
  if (wallet.address !== t.inspector && wallet.address !== t.arbiter) fail("WRONG_SIGNER", "only the agreed inspector or arbiter confirms the release secrets");
  if (!Array.isArray(releaseSecrets) || releaseSecrets.length !== t.milestones.length) fail("BAD_SECRET", "give one release secret per milestone");
  t.milestones.forEach((m, i) => { if (!releaseSecretMatches(releaseSecrets[i], m.condition)) fail("BAD_SECRET", `the release secret for milestone ${i} does NOT open its condition: don't accept the role until the homeowner gives the right ones`); });
  const r = await submit(client, wallet, { TransactionType: "AccountSet", Account: wallet.address, Memos: memo({ t: "secrets-ok", v: 1, p: t.projectId, d: conditionsDigest(t) }) });
  return { hash: r.hash };
}
/** Has this holder (the inspector's or arbiter's account) confirmed, in a validated transaction from its own account,
    holding the right release secrets? Checked by the confirmation's transaction hash (a flooded history can't hide it);
    without a hash, searches a bounded part of the history. */
export async function holderConfirmed(client, terms, account, { hash = null, maxPages = MAX_PAGES } = {}) {
  const t = checkTerms(terms);
  if (account !== t.inspector && account !== t.arbiter) fail("BAD_INPUT", "only the inspector and arbiter confirm");
  const d = conditionsDigest(t);
  const ok = (tx, meta, validated) => { const m = tx && readMemo(tx);
    return validated === true && tx.Account === account && tx.TransactionType === "AccountSet" && meta?.TransactionResult === "tesSUCCESS"
      && m && m.t === "secrets-ok" && m.v === 1 && m.p === t.projectId && m.d === d; };
  if (hash != null) {
    checkHex(hash, 32, "confirmation hash");
    let r; try { r = await client.request({ command: "tx", transaction: hash }); } catch (_) { return false; }
    return ok(r.result.tx_json || r.result, r.result.meta, r.result.validated);
  }
  let marker;
  for (let page = 0; page < Math.min(maxPages, MAX_PAGES); page++) {
    const r = await client.request({ command: "account_tx", account, ledger_index_min: -1, ledger_index_max: -1, limit: 200, marker });
    for (const e of r.result.transactions || []) if (ok(e.tx_json || e.tx, e.meta, e.validated)) return true;
    marker = r.result.marker; if (!marker) break;
  }
  return false;
}

/* ---------- funding the milestones ---------- */
/** Lock one milestone (homeowner signs). Checks the project account and both payees first. Returns its reference. */
export async function fundMilestone(client, homeownerWallet, terms, index, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), m = milestoneAt(t, index);
  if (homeownerWallet.address !== t.homeowner) fail("WRONG_SIGNER", "only the homeowner's own account funds the milestones");
  const now = await ledgerNow(client);
  if (m.cancelAfter <= now.closeTime + MIN_WINDOW) fail("BAD_INPUT", `milestone ${index}'s refund deadline must be in the future (by ledger time)`);
  if (m.finishAfter !== null && m.finishAfter <= now.closeTime + 10) fail("BAD_INPUT", `milestone ${index}'s start date has passed: leave it out instead`);
  if (m.cancelAfter - now.closeTime > 10 * 365 * DAY) fail("BAD_INPUT", "the refund deadline is more than 10 years away");
  await requireProjectAccount(client, t.projectAccount, t);
  const pp = [...await payeeProblems(client, t.homeowner, "homeowner"), ...await payeeProblems(client, t.contractor, "contractor")];
  if (pp.length) fail("BAD_PAYEE", pp.join("; "));
  // one release secret per escrow: a reused condition would let one secret open two milestones (and stops funding twice)
  for (const o of await allObjects(client, t.homeowner)) if (o.LedgerEntryType === "Escrow" && String(o.Condition).toUpperCase() === m.condition)
    fail("CONDITION_REUSED", `milestone ${index}'s release secret already guards an escrow: it is funded already, or make a new project`);
  const id = `fund:${t.projectId}:${index}`;
  await claimOnce(processed, id);
  let r;
  try {
    r = await submit(client, homeownerWallet, {
      TransactionType: "EscrowCreate", Account: t.homeowner, Destination: t.projectAccount, Amount: m.amountDrops, Condition: m.condition,
      ...(m.finishAfter !== null ? { FinishAfter: m.finishAfter } : {}), CancelAfter: m.cancelAfter,
      Memos: memo({ t: "milestone", v: 1, p: t.projectId, m: index, ...(m.scopeHash ? { s: m.scopeHash } : {}) }) });
  } catch (err) { if (err.code === "TX_FAILED" || err.code === "REJECTED") await processed?.delete?.(id); throw err; }
  log?.("milestone.funded", { project: t.projectId, milestone: index, hash: r.hash, drops: m.amountDrops, cancelAfter: m.cancelAfter });
  return { index, owner: t.homeowner, sequence: r.sequence, hash: r.hash };
}
/** Fund every milestone in order. On a failure the error carries `refs` (the ones funded so far). */
export async function fundAll(client, homeownerWallet, terms, opts = {}) {
  const t = checkTerms(terms), refs = [];
  for (let i = 0; i < t.milestones.length; i++) {
    try { refs.push(await fundMilestone(client, homeownerWallet, t, i, opts)); }
    catch (e) { if (e && typeof e === "object") e.refs = refs; throw e; }
  }
  return refs;
}

/** A milestone escrow as it stands on the latest validated ledger, or null if it's gone (released or refunded). */
export async function readMilestone(client, { owner, sequence }) {
  checkAddress(owner, "milestone owner"); if (!Number.isSafeInteger(sequence) || sequence < 1) fail("BAD_INPUT", "milestone sequence must be a positive whole number");
  try { const r = await client.request({ command: "ledger_entry", escrow: { owner, seq: sequence }, ledger_index: "validated" }); return r.result.node; }
  catch (e) { if (e?.data?.error === "entryNotFound" || /entryNotFound/.test(String(e.message))) return null; throw e; }
}
function checkRef(ref, what = "milestone reference") {
  if (!ref || typeof ref !== "object") fail("BAD_INPUT", `${what} is missing`);
  checkAddress(ref.owner, "milestone owner");
  if (!Number.isSafeInteger(ref.sequence) || ref.sequence < 1) fail("BAD_INPUT", "milestone sequence must be a positive whole number");
  checkHex(ref.hash, 32, "milestone transaction hash");
  return { index: ref.index, owner: ref.owner, sequence: ref.sequence, hash: ref.hash.toUpperCase() };
}
/** Everything wrong with one open milestone escrow compared with the agreed terms (empty list = it matches). */
export async function milestoneProblems(client, ref, terms, index) {
  const t = checkTerms(terms), m = milestoneAt(t, index), p = [], r = checkRef(ref);
  const e = await readMilestone(client, r);
  if (!e) return [`milestone ${index}: no open escrow at that reference`];
  if (e.Account !== t.homeowner || r.owner !== t.homeowner) p.push(`milestone ${index}: the escrow isn't from the homeowner's account`);
  if (e.Destination !== t.projectAccount) p.push(`milestone ${index}: the escrow doesn't go to the project account`);
  if (typeof e.Amount !== "string") p.push(`milestone ${index}: the escrow isn't plain XRP`);
  else if (e.Amount !== m.amountDrops) p.push(`milestone ${index}: the escrow holds ${e.Amount} drops, not the agreed ${m.amountDrops}`);
  if (String(e.Condition || "").toUpperCase() !== m.condition) p.push(`milestone ${index}: the escrow isn't locked with its agreed condition`);
  if ((e.FinishAfter ?? null) !== m.finishAfter) p.push(`milestone ${index}: the start date isn't the agreed one`);
  if (e.CancelAfter !== m.cancelAfter) p.push(`milestone ${index}: the refund deadline isn't the agreed one`);
  p.push(...await fundingTxProblems(client, r, t, index));
  return p;
}
/** The reference's hash is the validated EscrowCreate that funded this milestone of this project, as agreed. */
async function fundingTxProblems(client, r, t, index) {
  const m = t.milestones[index];
  let tx;
  try { tx = await client.request({ command: "tx", transaction: r.hash }); } catch (_) {}
  const j = tx?.result?.tx_json || tx?.result, mm = j && readMemo(j);
  if (!j || tx.result.validated !== true || tx.result.meta?.TransactionResult !== "tesSUCCESS" || j.TransactionType !== "EscrowCreate" || j.Account !== r.owner
    || (j.Sequence || j.TicketSequence) !== r.sequence)
    return [`milestone ${index}: the transaction hash isn't this escrow's validated EscrowCreate`];
  if (!mm || mm.t !== "milestone" || mm.p !== t.projectId || mm.m !== index) return [`milestone ${index}: the escrow isn't marked with this project and milestone`];
  if (j.Destination !== t.projectAccount || j.Amount !== m.amountDrops || String(j.Condition || "").toUpperCase() !== m.condition) return [`milestone ${index}: the escrow wasn't funded as agreed`];
  return [];
}
/** The contractor's check before starting work: every milestone is funded as agreed, the project account is safe,
    and the inspector and arbiter confirmed holding the right release secrets (pass their confirmation hashes).
    refs: one reference per milestone, in order. Returns { warnings }. */
export async function verifyProject(client, refs, terms, { confirmations = {} } = {}) {
  const t = checkTerms(terms), p = [];
  if (!Array.isArray(refs) || refs.length !== t.milestones.length) fail("BAD_INPUT", "give one reference per milestone");
  for (let i = 0; i < refs.length; i++) p.push(...await milestoneProblems(client, refs[i], t, i));
  p.push(...await projectAccountProblems(client, t.projectAccount, t));
  for (const role of ["inspector", "arbiter"]) if (t[role] && !(await holderConfirmed(client, t, t[role], { hash: confirmations[role] ?? null })))
    p.push(`the ${role} hasn't confirmed on-ledger holding the right release secrets (confirmReleaseSecrets)`);
  if (p.length) fail("PROJECT_MISMATCH", "the project doesn't match the terms: " + p.join("; "), { problems: p });
  return { warnings: termsWarnings(t) };
}
/** Allowed, but worth a second look before agreeing. */
export function termsWarnings(terms) {
  const t = checkTerms(terms), w = [];
  if (!t.inspector && !t.arbiter) w.push("there is no inspector or arbiter: if the homeowner won't sign off, each milestone goes back to the homeowner at its deadline");
  if (t.inspector && !t.arbiter) w.push("there is an inspector but no arbiter: if the inspector finishes a milestone early (outside a release), getting that money back needs the contractor's or the inspector's signature");
  t.milestones.forEach((m, i) => { if (m.finishAfter !== null && m.cancelAfter - m.finishAfter < DAY) w.push(`milestone ${i} has less than a day to be released`); });
  return w;
}

/** Where one milestone stands, by ledger time. Give the terms to learn how a closed milestone ended (and, if the
    homeowner's history is too long to search, endHash: the hash of the transaction that finished or refunded it): "finished" means
    its money went into the project account (paid out, or still there waiting for signed payouts: heldDrops is the project account's spare balance, its fee money included),
    "refunded" means it went back to the homeowner. A finished milestone is outside the deadline refund: money left in
    the project account needs a held-money payout signed by the usual weight to move. */
export async function milestoneStatus(client, ref, { terms, endHash = null } = {}) {
  const r = { owner: ref?.owner, sequence: ref?.sequence };
  const [e, now] = [await readMilestone(client, r), await ledgerNow(client)];
  if (!e) {
    if (!terms) return { state: "closed", now: now.closeTime };
    const t = checkTerms(terms), rr = checkRef(ref), m = milestoneAt(t, rr.index);
    // the reference must really be this milestone's funding, or a finished milestone could read as refunded
    const fp = await fundingTxProblems(client, rr, t, rr.index);
    if (fp.length) fail("BAD_INPUT", "the reference doesn't match the milestone: " + fp.join("; "));
    // outside round (Dec 22): "refunded" needs proof of the refund, as "finished" needs proof of the finish. Before, a
    // finish the search didn't find (anyone can bury it under junk in the homeowner's history) read as "refunded"
    const end = await escrowEnd(client, r, m.amountDrops, t, endHash);
    if (end === "refunded") return { state: "refunded", now: now.closeTime };
    return { state: "finished", now: now.closeTime, heldDrops: (await spareDrops(client, t)).toString() };
  }
  const state = e.FinishAfter !== undefined && now.closeTime <= e.FinishAfter ? "not-yet" : now.closeTime <= e.CancelAfter ? "releasable" : "refundable";
  return { state, now: now.closeTime, finishAfter: e.FinishAfter ?? null, cancelAfter: e.CancelAfter, amountDrops: e.Amount };
}

/* ---------- release: propose, check, sign, combine, release ---------- */
const KINDS = ["release", "held"];
/** Was this milestone's escrow finished (not cancelled) into the project account, by a validated, successful EscrowFinish? */
async function finishedInto(client, ref, amountDrops, t, finishHash = null) {
  const isFinish = (tx, meta, validated) => validated === true && tx?.TransactionType === "EscrowFinish" && tx.Owner === ref.owner && tx.OfferSequence === ref.sequence
    && meta?.TransactionResult === "tesSUCCESS" && xrpChange(meta, t.projectAccount) === BigInt(amountDrops);
  if (finishHash != null) {
    checkHex(finishHash, 32, "finish transaction hash");
    let r; try { r = await client.request({ command: "tx", transaction: finishHash }); } catch (_) { return false; }
    return isFinish(r.result.tx_json || r.result, r.result.meta, r.result.validated);
  }
  let marker;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await client.request({ command: "account_tx", account: ref.owner, ledger_index_min: -1, ledger_index_max: -1, limit: 200, marker });
    for (const e of r.result.transactions || []) if (isFinish(e.tx_json || e.tx, e.meta, e.validated)) return true;
    marker = r.result.marker; if (!marker) break;
  }
  return false;
}
/** How a closed milestone's escrow ended: "finished" (a validated, successful EscrowFinish into the project account) or
    "refunded" (a validated, successful EscrowCancel), each proven by its own transaction, found by endHash or by
    searching the owner's history, where every finish or cancel of their escrow appears. Fails with HISTORY_TOO_LONG
    rather than guess when the search can't reach the end of that history. */
async function escrowEnd(client, ref, amountDrops, t, endHash = null) {
  const isFinish = (tx, meta, validated) => validated === true && tx?.TransactionType === "EscrowFinish" && tx.Owner === ref.owner && tx.OfferSequence === ref.sequence
    && meta?.TransactionResult === "tesSUCCESS" && xrpChange(meta, t.projectAccount) === BigInt(amountDrops);
  const isCancel = (tx, meta, validated) => validated === true && tx?.TransactionType === "EscrowCancel" && tx.Owner === ref.owner && tx.OfferSequence === ref.sequence
    && meta?.TransactionResult === "tesSUCCESS";
  const which = (tx, meta, validated) => isFinish(tx, meta, validated) ? "finished" : isCancel(tx, meta, validated) ? "refunded" : null;
  if (endHash != null) {
    checkHex(endHash, 32, "end transaction hash");
    let r; try { r = await client.request({ command: "tx", transaction: endHash }); } catch (_) { fail("BAD_INPUT", "that transaction isn't on this server"); }
    const w = which(r.result.tx_json || r.result, r.result.meta, r.result.validated);
    if (!w) fail("BAD_INPUT", "that transaction didn't finish or refund this milestone");
    return w;
  }
  let marker;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await client.request({ command: "account_tx", account: ref.owner, ledger_index_min: -1, ledger_index_max: -1, limit: 200, marker });
    for (const e of r.result.transactions || []) { const w = which(e.tx_json || e.tx, e.meta, e.validated); if (w) return w; }
    marker = r.result.marker; if (!marker) break;
  }
  if (marker) fail("HISTORY_TOO_LONG", "the homeowner's history is too long to search (it may have been flooded): give endHash, the hash of the transaction that finished or refunded this milestone");
  fail("NOT_VALIDATED", "the milestone's escrow is gone, but this server shows neither its finish nor its refund: try another server");
}
/** Money in the project account beyond its reserves (what a "held" proposal may pay out). */
async function spareDrops(client, t) {
  const { base, inc } = await reserves(client), s = await accountInfo(client, t.projectAccount);
  if (!s) fail("UNSAFE_PROJECT_ACCOUNT", "the project account doesn't exist");
  return BigInt(s.result.account_data.Balance) - base - inc;
}

const MAX_HISTORY_PAGES = 5000;
/** How much of THIS project's milestone money is waiting in the project account.
    Outside review (Dec 24-25): a held proposal names no milestone, and was capped only at the account's balance. If the
    same parties used one project account for two projects, a held proposal under project B's terms could pay out
    project A's money (and the payout's memo then named the wrong project).
    Now a held proposal can pay only what this project's own milestones delivered into the account (escrows funded with
    this project's ID and finished), less everything the account has sent since. Payouts of the proposal being checked
    (sequence `ownFrom` and up) aren't counted against itself, so a run cut short can be finished.
    Money sent to the project account any other way (a top-up) pays fees; it can't be paid out with a held proposal.
    One project account shared by several projects is NOT supported: every project's count includes the others'
    payouts, which can refuse an honest release but never overpay one.
    The read never guesses: a history too long to read (anyone can lengthen it with dust) stops with TOO_MUCH_HISTORY,
    and a bigger historyPages reads further. */
async function projectHeldLeft(client, t, ownFrom = null, historyPages = MAX_PAGES) {
  if (!Number.isSafeInteger(historyPages) || historyPages < 1 || historyPages > MAX_HISTORY_PAGES) fail("BAD_INPUT", `historyPages must be 1 to ${MAX_HISTORY_PAGES}`);
  const mine = new Set(), finishes = [];
  let sent = 0n, marker;
  for (let page = 0; ; page++) {
    if (page >= historyPages) fail("TOO_MUCH_HISTORY", `the project account's history is longer than ${historyPages} pages (it may have been flooded): pass a bigger historyPages`);
    const r = await client.request({ command: "account_tx", account: t.projectAccount, ledger_index_min: -1, ledger_index_max: -1, forward: true, limit: 200, marker });
    if (!Array.isArray(r.result.transactions)) fail("BAD_SERVER", "the project account's history is missing or malformed");
    for (const e of r.result.transactions) {
      const tx = e.tx_json || e.tx;
      if (!tx || e.validated !== true) fail("BAD_SERVER", "the project account's history holds an unvalidated or malformed entry");
      if (e.meta?.TransactionResult !== "tesSUCCESS") continue;                 // a failed transaction only cost its sender the fee
      if (tx.TransactionType === "EscrowCreate" && tx.Account === t.homeowner && tx.Destination === t.projectAccount) {
        const m = readMemo(tx);
        if (m && m.t === "milestone" && m.v === 1 && m.p === t.projectId) mine.add(`${tx.Account}:${tx.Sequence || tx.TicketSequence}`);
      } else if (tx.TransactionType === "EscrowFinish") {
        finishes.push({ seq: `${tx.Owner}:${tx.OfferSequence}`, drops: xrpChange(e.meta, t.projectAccount) + (tx.Account === t.projectAccount ? BigInt(tx.Fee ?? 0) : 0n) });
      }
      if (tx.Account === t.projectAccount && !(Number.isSafeInteger(ownFrom) && Number.isSafeInteger(tx.Sequence) && tx.Sequence >= ownFrom)) {
        const out = -xrpChange(e.meta, t.projectAccount) - BigInt(tx.Fee ?? 0);
        if (out > 0n) sent += out;
      }
    }
    marker = r.result.marker; if (!marker) break;
  }
  const arrived = finishes.reduce((n, f) => mine.has(f.seq) && f.drops > 0n ? n + f.drops : n, 0n);
  return arrived > sent ? arrived - sent : 0n;
}
async function heldCoveredOrFail(client, t, payDrops, ownFrom, historyPages) {
  const left = await projectHeldLeft(client, t, ownFrom, historyPages);
  if (payDrops > left) fail("NOT_FUNDED", `only ${left} drops of this project's milestone money are waiting in the project account: a held proposal can't pay more than that`);
}

const coreKeys = ["v", "kind", "projectId", "milestone", "owner", "sequence", "escrowHash", "amountDrops", "projectAccount", "toContractorDrops", "toHomeownerDrops", "evidenceHash", "startSequence", "lastLedgerSequence", "fee", "nonce"];
function proposalIdOf(core) { return bytesToHex(sha256(utf8ToBytes(JSON.stringify(["xrpl-cme/proposal/v1", ...coreKeys.map(k => core[k])])))).toUpperCase(); }
/** Rebuild the payout transactions from the proposal's core fields alone. Every signer does this, so nobody signs a
    transaction they didn't check. Payouts only ever go to the contractor and back to the homeowner. */
function buildPayouts(core, t) {
  const pays = [[t.contractor, core.toContractorDrops], [t.homeowner, core.toHomeownerDrops]].filter(([, a]) => a !== "0");
  return pays.map(([Destination, Amount], i) => ({
    TransactionType: "Payment", Account: core.projectAccount, Destination, Amount, Flags: 0,
    Fee: core.fee, Sequence: core.startSequence + i, LastLedgerSequence: core.lastLedgerSequence, SigningPubKey: "",
    Memos: memo({ t: "pay", v: 1, p: core.projectId, m: core.milestone, q: core.proposalId, ...(core.evidenceHash ? { e: core.evidenceHash } : {}) }),
  }));
}
function normalizeCore(input, t) {
  if (!input || typeof input !== "object") fail("BAD_PROPOSAL", "proposal is missing");
  // one snapshot, read once: no getter can answer differently between the checks and the payouts built from them
  let text; try { text = JSON.stringify(input); } catch (_) { fail("BAD_PROPOSAL", "proposal can't be read"); }
  if (typeof text !== "string" || text.length > MAX_PROPOSAL_BYTES) fail("BAD_PROPOSAL", "proposal is too large");
  const p = JSON.parse(text);
  if (!p || typeof p !== "object") fail("BAD_PROPOSAL", "proposal is missing");
  const kind = KINDS.includes(p.kind) ? p.kind : fail("BAD_PROPOSAL", `kind must be one of ${KINDS.join(", ")}`);
  const c = {
    v: p.v === 1 ? 1 : fail("BAD_PROPOSAL", "unknown proposal version"), kind,
    projectId: checkHex(p.projectId, 32, "project ID"),
    milestone: null, owner: null, sequence: null, escrowHash: null, amountDrops: null,
    projectAccount: checkAddress(p.projectAccount, "project account"),
    toContractorDrops: checkDrops(p.toContractorDrops, "amount to contractor", { min: 0n }), toHomeownerDrops: checkDrops(p.toHomeownerDrops, "amount to homeowner", { min: 0n }),
    evidenceHash: p.evidenceHash == null ? null : checkHex(p.evidenceHash, 32, "evidence hash"),
    startSequence: Number.isSafeInteger(p.startSequence) && p.startSequence > 0 ? p.startSequence : fail("BAD_PROPOSAL", "bad start sequence"),
    lastLedgerSequence: Number.isSafeInteger(p.lastLedgerSequence) && p.lastLedgerSequence > 0 ? p.lastLedgerSequence : fail("BAD_PROPOSAL", "bad expiry ledger"),
    fee: checkDrops(p.fee, "fee", { min: 1n, max: 10000n }),
    nonce: checkHex(p.nonce, 16, "nonce"),
  };
  if (c.projectId !== t.projectId) fail("BAD_PROPOSAL", "the proposal is for another project");
  if (c.projectAccount !== t.projectAccount) fail("BAD_PROPOSAL", "the proposal pays from another account");
  const total = BigInt(c.toContractorDrops) + BigInt(c.toHomeownerDrops);
  if (kind === "release") {
    c.milestone = Number.isSafeInteger(p.milestone) && p.milestone >= 0 && p.milestone < t.milestones.length ? p.milestone : fail("BAD_PROPOSAL", "no such milestone");
    c.owner = checkAddress(p.owner, "milestone owner");
    c.sequence = Number.isSafeInteger(p.sequence) && p.sequence > 0 ? p.sequence : fail("BAD_PROPOSAL", "bad milestone sequence");
    c.escrowHash = checkHex(p.escrowHash, 32, "milestone transaction hash");
    c.amountDrops = checkDrops(p.amountDrops, "milestone amount");
    if (c.owner !== t.homeowner) fail("BAD_PROPOSAL", "the proposal names another escrow owner");
    if (c.amountDrops !== t.milestones[c.milestone].amountDrops) fail("BAD_PROPOSAL", "the proposal's amount isn't that milestone's agreed amount");
    if (total !== BigInt(c.amountDrops)) fail("BAD_PROPOSAL", "the payout doesn't add up to exactly the milestone");
  } else {
    for (const k of ["milestone", "owner", "sequence", "escrowHash", "amountDrops"]) if (p[k] != null) fail("BAD_PROPOSAL", "a release of held money names no milestone");
    if (total < 1n) fail("BAD_PROPOSAL", "a release of held money must pay something");
  }
  c.proposalId = proposalIdOf(c);
  if (p.proposalId !== undefined && p.proposalId !== c.proposalId) fail("BAD_PROPOSAL", "the proposal ID doesn't match its contents");
  const txs = buildPayouts(c, t);
  if (p.txs !== undefined && (!Array.isArray(p.txs) || p.txs.length !== txs.length || p.txs.some((x, i) => { try { return xrpl.encode(x) !== xrpl.encode(txs[i]); } catch (_) { return true; } })))
    fail("BAD_PROPOSAL", "the proposal's transactions aren't the ones its terms produce");
  return { ...c, txs };
}
/** The milestone escrow named by a release proposal is open on the ledger and matches that milestone's terms. */
async function escrowOnLedgerOrFail(client, c, t) {
  const p = await milestoneProblems(client, { owner: c.owner, sequence: c.sequence, hash: c.escrowHash }, t, c.milestone);
  if (p.length) fail("MILESTONE_MISMATCH", "the milestone doesn't match the terms: " + p.join("; "), { problems: p });
  await requireProjectAccount(client, t.projectAccount, t);
}

async function makeProposal(client, t, fields, windowLedgers) {
  if (!Number.isSafeInteger(windowLedgers) || windowLedgers < 100 || windowLedgers > MAX_LEDGER_WINDOW) fail("BAD_INPUT", `windowLedgers must be 100 to ${MAX_LEDGER_WINDOW}`);
  const [info, now, { baseFee }] = [await accountInfo(client, t.projectAccount), await ledgerNow(client), await reserves(client)];
  if (!info) fail("UNSAFE_PROJECT_ACCOUNT", "the project account doesn't exist");
  const core = { v: 1, projectId: t.projectId, projectAccount: t.projectAccount, ...fields,
    startSequence: info.result.account_data.Sequence, lastLedgerSequence: now.index + windowLedgers,
    fee: (baseFee * BigInt(1 + ROLES.length)).toString(),   // multi-signed: base fee x (1 + signers); room for all 4
    nonce: bytesToHex(randomBytes(16)).toUpperCase() };
  const { txs, ...rest } = normalizeCore(core, t);
  return { ...rest, txs };
}
/** Propose paying out milestone `index` (normally all to the contractor; in a dispute, a split with a refund to the
    homeowner). Amounts are whole drops and add up to exactly the milestone. evidenceHash: an optional commitment to
    the sign-off note or inspection report (commitDocument). windowLedgers: how long signers have (default ~2 hours). */
export async function proposeRelease(client, { terms, ref, index, toContractorDrops, toHomeownerDrops = "0", evidenceHash = null, windowLedgers = 1800 }) {
  const t = checkTerms(terms), m = milestoneAt(t, index), r = checkRef(ref);
  const p = await makeProposal(client, t, { kind: "release", milestone: index, owner: r.owner, sequence: r.sequence, escrowHash: r.hash, amountDrops: m.amountDrops,
    toContractorDrops: checkDrops(toContractorDrops, "amount to contractor", { min: 0n }), toHomeownerDrops: checkDrops(toHomeownerDrops, "amount to homeowner", { min: 0n }), evidenceHash }, windowLedgers);
  await escrowOnLedgerOrFail(client, p, t);
  return p;
}
/** Propose paying out money already waiting in the project account (a payee refused a payout, or a payout run was cut
    short after the escrow was finished). Paid with payHeld(). */
export async function proposeHeld(client, { terms, toContractorDrops, toHomeownerDrops, evidenceHash = null, windowLedgers = 1800, historyPages }) {
  const t = checkTerms(terms);
  await requireProjectAccount(client, t.projectAccount, t);
  const p = await makeProposal(client, t, { kind: "held", toContractorDrops: checkDrops(toContractorDrops, "amount to contractor", { min: 0n }),
    toHomeownerDrops: checkDrops(toHomeownerDrops, "amount to homeowner", { min: 0n }), evidenceHash }, windowLedgers);
  const need = BigInt(p.toContractorDrops) + BigInt(p.toHomeownerDrops) + BigInt(p.fee) * BigInt(p.txs.length) + FEE_FLOOR;
  if (await spareDrops(client, t) < need) fail("NOT_FUNDED", "the project account doesn't hold that much on top of the fee money later releases need");
  await heldCoveredOrFail(client, t, BigInt(p.toContractorDrops) + BigInt(p.toHomeownerDrops), p.startSequence, historyPages);
  return p;
}

/** Everything a signer (or the submitter) checks: the proposal rebuilds exactly, matches the terms and the ledger, and
    can still be applied. Returns the normalized proposal. */
export async function checkProposal(client, proposal, terms, { historyPages } = {}) {
  const t = checkTerms(terms), c = normalizeCore(proposal, t);
  if (c.kind === "release") await escrowOnLedgerOrFail(client, c, t);
  else {
    await requireProjectAccount(client, t.projectAccount, t);
    const need = BigInt(c.toContractorDrops) + BigInt(c.toHomeownerDrops) + BigInt(c.fee) * BigInt(c.txs.length) + FEE_FLOOR;
    if (await spareDrops(client, t) < need) fail("NOT_FUNDED", "the project account doesn't hold that much on top of the fee money later releases need");
    await heldCoveredOrFail(client, t, BigInt(c.toContractorDrops) + BigInt(c.toHomeownerDrops), c.startSequence, historyPages);
  }
  const [info, now, { baseFee }] = [await accountInfo(client, t.projectAccount), await ledgerNow(client), await reserves(client)];
  if (info.result.account_data.Sequence !== c.startSequence) fail("STALE_PROPOSAL", "the project account has moved on since this proposal was made: make a new one");
  if (c.lastLedgerSequence < now.index + 20) fail("STALE_PROPOSAL", "this proposal is about to expire: make a new one");
  if (c.lastLedgerSequence > now.index + MAX_LEDGER_WINDOW) fail("BAD_PROPOSAL", "this proposal's expiry is too far ahead");
  if (BigInt(c.fee) < baseFee * BigInt(1 + ROLES.length)) fail("BAD_PROPOSAL", "the fee is too low for a multi-signed transaction");
  return c;
}

/** Sign a proposal (any signer-list member). Re-checks everything on the ledger, then runs the signer's own approval
    checks (the approver hook): each is `async ({ terms, proposal, signer }) => string[]` and any problem refuses the
    signature. A permits/inspections tool plugs in here; nothing in this add-on depends on one. */
export async function signRelease(client, proposal, wallet, terms, { checks = [], historyPages } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), c = await checkProposal(client, proposal, t, { historyPages });
  if (!signersOf(t).some(s => s.account === wallet.address)) fail("WRONG_SIGNER", "this account isn't on the project account's signer list");
  if (!Array.isArray(checks) || checks.some(f => typeof f !== "function")) fail("BAD_INPUT", "checks must be a list of functions");
  const { txs, ...view } = c;
  for (const f of checks) {
    let problems;
    try { problems = await f({ terms: t, proposal: structuredClone(view), signer: wallet.address }); }
    catch (e) { fail("NOT_APPROVED", "an approval check failed to run, so nothing was signed", { cause: e?.message }); }
    if (!Array.isArray(problems)) fail("NOT_APPROVED", "an approval check didn't return a list of problems, so nothing was signed");
    if (problems.length) fail("NOT_APPROVED", "not approved: " + problems.map(String).join("; "), { problems: problems.map(String) });
  }
  return { proposalId: c.proposalId, signer: wallet.address, blobs: c.txs.map(tx => wallet.sign(tx, true).tx_blob) };
}

/** Put signatures together (offline). Each blob must be exactly the proposal's transaction, signed by a different
    signer-list member with a valid signature, and the signers' weights must reach the quorum. */
export function combineSignatures(checkedProposal, signatureSets, terms) {
  const t = checkTerms(terms), c = normalizeCore(checkedProposal, t), members = signersOf(t);
  if (!Array.isArray(signatureSets) || signatureSets.length < 2 || signatureSets.length > members.length) fail("BAD_SIGNATURES", `need signatures from 2 to ${members.length} signers`);
  const seen = new Set(); let weight = 0;
  for (const s of signatureSets) {
    if (!s || s.proposalId !== c.proposalId) fail("BAD_SIGNATURES", "a signature is for a different proposal");
    checkAddress(s.signer, "signer");
    const member = members.find(m => m.account === s.signer);
    if (!member) fail("BAD_SIGNATURES", "a signer isn't on the signer list");
    if (seen.has(s.signer)) fail("BAD_SIGNATURES", "the same signer is counted twice");
    seen.add(s.signer); weight += member.weight;
    if (!Array.isArray(s.blobs) || s.blobs.length !== c.txs.length) fail("BAD_SIGNATURES", "a signature set has the wrong number of transactions");
    s.blobs.forEach((b, i) => {
      if (typeof b !== "string" || b.length > 4000 || !/^[0-9A-Fa-f]+$/.test(b)) fail("BAD_SIGNATURES", "a signed transaction is malformed");
      let d; try { d = xrpl.decode(b); } catch (_) { fail("BAD_SIGNATURES", "a signed transaction is malformed"); }
      const { Signers, ...bare } = d;
      if (!Array.isArray(Signers) || Signers.length !== 1) fail("BAD_SIGNATURES", "each signed transaction must carry exactly one signature");
      if (xrpl.encode(bare) !== xrpl.encode(c.txs[i])) fail("BAD_SIGNATURES", "a signed transaction isn't the proposed one");
      const sg = Signers[0].Signer;
      if (sg.Account !== s.signer) fail("BAD_SIGNATURES", "a signature is from a different account than claimed");
      let ok = false; try { ok = xrpl.verifyKeypairSignature(xrpl.encodeForMultiSigning(c.txs[i], sg.Account), sg.TxnSignature, sg.SigningPubKey); } catch (_) {}
      if (!ok) fail("BAD_SIGNATURES", "a signature doesn't verify");
    });
  }
  if (weight < QUORUM) fail("BAD_SIGNATURES", `the signers' weight is ${weight}, the quorum is ${QUORUM}: one of the two sides must sign`);
  return { proposalId: c.proposalId, signers: [...seen], weight, keys: signatureSets.map(s => ({ account: s.signer, key: xrpl.decode(s.blobs[0]).Signers[0].Signer.SigningPubKey })),
    blobs: c.txs.map((_, i) => xrpl.multisign(signatureSets.map(s => s.blobs[i]))) };
}
/** Is this signing key really allowed to sign for this account right now (master key not disabled, or its regular key)? */
async function keyAllowed(client, account, publicKey) {
  let derived; try { derived = xrpl.deriveAddress(publicKey); } catch (_) { return false; }
  const info = await accountInfo(client, account);
  if (!info) return derived === account;
  const d = info.result.account_data;
  return derived === account ? !(d.Flags & LSF_DISABLE_MASTER) : d.RegularKey === derived;
}

/** Release a milestone: check everything, reveal its release secret to finish the escrow into the project account,
    then submit the fully signed payouts. Run by a secret holder (homeowner, inspector or arbiter). */
export async function release(client, submitter, { proposal, signatures, releaseSecret, terms }, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms);
  if (!holdersOf(t).includes(submitter.address)) fail("WRONG_SIGNER", "only the homeowner, inspector or arbiter holds release secrets");
  const c0 = normalizeCore(proposal, t);
  if (c0.kind !== "release") fail("BAD_PROPOSAL", "this proposal releases held money: use payHeld()");
  const id = `release:${t.projectId}:${c0.milestone}`;
  // claim the milestone first, so two release calls racing each other can't both get through the checks
  await claimOnce(processed, id);
  let fin;
  try {
    const c = await checkProposal(client, proposal, t), m = t.milestones[c.milestone];
    const combined = combineSignatures(c, signatures, t);
    for (const k of combined.keys) if (!await keyAllowed(client, k.account, k.key)) fail("BAD_SIGNATURES", `${k.account} signed with a key that can't sign for it`);
    if (!releaseSecretMatches(releaseSecret, m.condition)) fail("BAD_SECRET", "the release secret doesn't open this milestone");
    const [e, now] = [await readMilestone(client, { owner: c.owner, sequence: c.sequence }), await ledgerNow(client)];
    if (e.FinishAfter !== undefined && now.closeTime <= e.FinishAfter) fail("TOO_EARLY", "this milestone can't be released yet (by ledger time)");
    if (now.closeTime >= e.CancelAfter - RELEASE_MARGIN) fail("TOO_LATE", "the milestone's deadline has passed: it can only be refunded to the homeowner now");
    const { base, inc } = await reserves(client), s = await accountInfo(client, t.projectAccount);
    if (BigInt(s.result.account_data.Balance) < base + inc + BigInt(c.fee) * BigInt(c.txs.length)) fail("LOW_BALANCE", "the project account can't cover its own fees");
    // A payee who blocks incoming payments doesn't stop the release: the other share is still paid, and the blocked
    // share waits in the project account for a "held" proposal.
    const warnings = [...await payeeProblems(client, t.contractor, "contractor"), ...await payeeProblems(client, t.homeowner, "homeowner")];
    fin = await submit(client, submitter, { TransactionType: "EscrowFinish", Account: submitter.address, Owner: c.owner, OfferSequence: c.sequence, Condition: m.condition, Fulfillment: releaseSecret.toUpperCase() });
    if (xrpChange(fin.meta, t.projectAccount) !== BigInt(c.amountDrops)) fail("SHORT_DELIVERY", "the project account didn't receive the full milestone");
    log?.("milestone.finished", { project: c.projectId, milestone: c.milestone, hash: fin.hash });
    const payouts = await submitPayouts(client, { proposal: c, combined, terms: t, finishHash: fin.hash }, { log });
    return { finishHash: fin.hash, payouts, warnings };
  } catch (err) {
    // The finish definitely didn't happen (refused before sending, or by the ledger): free the claim for a retry.
    // Only an unknown outcome keeps it, because the finish may have gone through.
    if (!fin && err?.code !== "UNKNOWN_OUTCOME") await processed?.delete?.(id);
    if (fin && err && typeof err === "object") err.finishHash = fin.hash;   // keep it to finish the payouts later
    throw err;
  }
}

/** Payee refusals that leave a share waiting in the project account instead of failing the whole release. */
const PAYEE_REFUSED = ["tecDST_TAG_NEEDED", "tecNO_PERMISSION", "tecNO_DST", "tecNO_DST_INSUF_XRP"];
/** Submit the fully signed payouts. Also finishes a release whose EscrowFinish went through but whose payouts didn't
    (for example after a dropped connection). A release's payouts refuse unless that milestone's escrow is already in
    the project account, so they can never be paid out of other money. */
export async function submitPayouts(client, { proposal, combined, terms, finishHash = null, historyPages }, { log } = {}) {
  const t = checkTerms(terms), c = normalizeCore(proposal, t);
  if (c.kind === "held") await heldCoveredOrFail(client, t, BigInt(c.toContractorDrops) + BigInt(c.toHomeownerDrops), c.startSequence, historyPages);
  if (c.kind === "release") {
    if (await readMilestone(client, { owner: c.owner, sequence: c.sequence })) fail("NOT_FINISHED", "the milestone is still in escrow: use release()");
    if (!(await finishedInto(client, { owner: c.owner, sequence: c.sequence }, c.amountDrops, t, finishHash))) fail("NOT_FINISHED", "the milestone was never released into the project account (it was refunded, or not found: pass the finish transaction's hash)");
  }
  if (!combined || combined.proposalId !== c.proposalId || !Array.isArray(combined.blobs) || combined.blobs.length !== c.txs.length) fail("BAD_SIGNATURES", "these signatures are for a different proposal");
  // A payout whose sequence number is used up is skipped only if that very payout went through (looked up on the ledger
  // by its own hash), so a payout run cut short can be finished safely. If another transaction took its place, or it
  // failed on the ledger, it was never paid: nothing is sent and its money waits in the project account for a held
  // proposal.
  const { base, inc } = await reserves(client), s = await accountInfo(client, t.projectAccount);
  const seq = s.result.account_data.Sequence, pairs = c.txs.map((tx, i) => [tx, combined.blobs[i]]);
  const done = [];
  for (const [tx, blob] of pairs.filter(([tx]) => tx.Sequence < seq)) {
    let hash; try { hash = xrpl.hashes.hashSignedTx(blob); } catch (_) { fail("BAD_SIGNATURES", "a payout is malformed"); }
    let r = null; try { r = (await client.request({ command: "tx", transaction: hash })).result; } catch (_) {}
    const paid = r && r.validated === true && r.meta?.TransactionResult === "tesSUCCESS" && String(r.meta.delivered_amount) === tx.Amount;
    if (!paid) fail("STALE_PROPOSAL", `the payout to the ${tx.Destination === t.contractor ? "contractor" : "homeowner"} was never made: the project account used its place for another transaction. Its money waits in the project account: pay it with a held proposal`);
    done.push({ to: tx.Destination, amountDrops: tx.Amount, hash, alreadyPaid: true });
  }
  const todo = pairs.filter(([tx]) => tx.Sequence >= seq);
  if (!todo.length) fail("DUPLICATE", "these payouts were already made", { payouts: done });
  if (todo[0][0].Sequence !== seq) fail("STALE_PROPOSAL", "the project account has moved on since this proposal was made");
  const need = base + inc + todo.reduce((n, [tx]) => n + BigInt(tx.Amount) + BigInt(tx.Fee), 0n);
  if (BigInt(s.result.account_data.Balance) < need) fail("NOT_FUNDED", "the project account doesn't hold the money to pay these out");
  const out = [...done];
  for (const [tx, blob] of todo) {
    let d; try { d = xrpl.decode(blob); } catch (_) { fail("BAD_SIGNATURES", "a payout is malformed"); }
    const { Signers, ...bare } = d;
    if (xrpl.encode(bare) !== xrpl.encode(tx)) fail("BAD_SIGNATURES", "a payout isn't part of the proposal");
    let r;
    try { r = await submitBlob(client, blob); }
    catch (e) {
      if (e.code === "TX_FAILED" && PAYEE_REFUSED.includes(e.result)) {
        log?.("payout.held", { to: d.Destination, drops: d.Amount, result: e.result });
        out.push({ to: d.Destination, amountDrops: d.Amount, held: true, result: e.result, hash: e.hash }); continue;
      }
      throw e;
    }
    if (String(r.meta.delivered_amount) !== d.Amount) fail("SHORT_DELIVERY", `payout ${r.hash} delivered ${r.meta.delivered_amount} instead of ${d.Amount}`);
    log?.("payout.sent", { to: d.Destination, drops: d.Amount, hash: r.hash });
    out.push({ to: d.Destination, amountDrops: d.Amount, hash: r.hash });
  }
  return out;
}

/** Pay out a "held" proposal (money already in the project account), signed to the quorum. Anyone can submit it. */
export async function payHeld(client, submitter, { proposal, signatures, terms, historyPages }, { processed, log } = {}) {
  await requireTestNetwork(client);
  const t = checkTerms(terms), c = await checkProposal(client, proposal, t, { historyPages });
  if (c.kind !== "held") fail("BAD_PROPOSAL", "this proposal releases a milestone: use release()");
  const combined = combineSignatures(c, signatures, t);
  for (const k of combined.keys) if (!await keyAllowed(client, k.account, k.key)) fail("BAD_SIGNATURES", `${k.account} signed with a key that can't sign for it`);
  const id = "held:" + c.proposalId;
  await claimOnce(processed, id);
  try { return { payouts: await submitPayouts(client, { proposal: c, combined, terms: t, historyPages }, { log }) }; }
  catch (err) { if (err.code !== "UNKNOWN_OUTCOME") await processed?.delete?.(id); throw err; }
}

/** The default: after a milestone's deadline, anyone can return its money to the homeowner. Safe to call twice. */
export async function refund(client, anyWallet, ref, { log } = {}) {
  await requireTestNetwork(client);
  const r0 = { owner: checkAddress(ref?.owner, "milestone owner"), sequence: ref?.sequence };
  const e = await readMilestone(client, r0);
  // gone already: it was either released or refunded. Don't claim which: callers look at its history.
  if (!e) return { alreadyClosed: true, refundedDrops: null };
  const now = await ledgerNow(client);
  if (now.closeTime <= e.CancelAfter) fail("TOO_EARLY", "the milestone's deadline isn't over yet (by ledger time)", { cancelAfter: e.CancelAfter, now: now.closeTime });
  const r = await submit(client, anyWallet, { TransactionType: "EscrowCancel", Account: anyWallet.address, Owner: r0.owner, OfferSequence: r0.sequence });
  const expected = BigInt(e.Amount) - (anyWallet.address === r0.owner ? BigInt(r.tx_json?.Fee ?? 0) : 0n);
  if (xrpChange(r.meta, r0.owner) !== expected) fail("SHORT_DELIVERY", "the homeowner didn't get the full milestone back");
  log?.("milestone.refunded", { owner: r0.owner, hash: r.hash, drops: e.Amount });
  return { hash: r.hash, refundedDrops: e.Amount };
}
