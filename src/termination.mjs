// ONE authority for lifecycle finality facts, shared by every
// entry path: q1 Host start (systemd AND Supervisor fallback),
// ExecCondition precondition, recovery coordinator evaluate(),
// and deployment eligibility. Same fact, same interpretation;
// no entry may open a window another entry would refuse.
//
// Facts: config deadline, stop-requested persistent pause,
// termination record (main + write-ahead intent log).
// Rules:
// - corrupt/invalid termination (main OR intent) = blocked,
//   fail-closed, never "unknown/running".
// - a blocking fact (fatal/consumed/corrupt) is NEVER cleared by
//   a newer ordinary termination fact: fact time != clearance
//   authorization. Only the explicit clear-fatal act removes
//   blocking facts (archived to history by the caller).
// - absent termination = unknown (SIGKILL/VM replacement);
//   clears nothing, bounded by deadline/pause facts.
// - systemd unit state is observation, never an input here.
import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync,
  unlinkSync, openSync, closeSync, fsyncSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { withFileLock } from './file-lock.mjs';
import { evaluateDeadline, DEADLINE_STATES } from './time-semantics.mjs';
import { clockAt } from './clock.mjs';

export const TERMINATION_CATEGORIES = ['paused', 'fatal', 'deadline', 'consumed', 'signal-stop'];
export const BLOCKING = ['fatal', 'consumed', 'corrupt'];
const BLOCKING_FACTS = ['fatal', 'consumed'];

// Termination facts with stable identities. A clearance commit
// (below) binds exact fact identities; it can never clear a
// later fact whose identity differs. Readable corrupt content
// is identified by content hash; unreadable content (e.g. a
// directory where the file belongs) has identity null and can
// never be clearance-bound — fail-closed until repaired.
// Normalized fixed-length identity: reason may be arbitrarily
// long or contain newlines; the bound identity is a digest of
// the canonical fact fields, so write-side generation always
// satisfies the read-side identity format (read/write contract).
// Identity binds authorization_id + deadline_wall_ms: changing
// the bound tenure/deadline changes identity, so a deadline
// terminal fact cannot be spliced onto another tenure.
const factIdentity = (f) => `${f.source}|${f.category}|${createHash('sha256')
  .update(JSON.stringify([f.epoch ?? null, f.reason ?? null,
    f.wall ?? null, f.pid ?? null, f.authorization_id ?? null,
    f.deadline_wall_ms ?? null])).digest('hex')}`;
const factFields = (t, source) => ({ category: t.category,
  epoch: t.epoch ?? null, reason: t.reason || null,
  wall: t.wall || null, pid: t.pid ?? null, source,
  authorization_id: typeof t.authorization_id === 'string'
    ? t.authorization_id : null,
  deadline_wall_ms: Number.isFinite(t.deadline_wall_ms)
    ? t.deadline_wall_ms : null });
// Corrupt facts have no trustworthy occurrence identity of their
// own. Content hash alone would equate a cleaned-up corrupt
// record with a later same-bytes corruption (different fault,
// same bytes). File-instance facts (inode/mtime/size) are only
// AUXILIARY evidence: they distinguish the common recreate case
// but cannot unconditionally prove occurrence identity (inode
// reuse + crafted mtime is indistinguishable). The hard boundary
// is clearance retirement: once residue cleanup verifies the
// bound files are gone, the clearance is retired, so any later
// reappearance — identical bytes or not — blocks again. A
// same-instance crafted reappearance BEFORE verified cleanup is
// indistinguishable from residue and is a documented manual-
// disposition boundary, not silently claimed safe.
const instanceTag = (path) => {
  try { const st = statSync(path);
    return `${st.ino}:${Math.round(st.mtimeMs)}:${st.size}`; }
  catch { return 'nostat'; }
};
export function readTerminationFacts(ex) {
  const facts = [];
  const p = join(ex, 'mrb.termination.json');
  if (existsSync(p)) {
    let raw = null;
    try { raw = readFileSync(p, 'utf8'); } catch { /* unreadable */ }
    if (raw === null) {
      facts.push({ category: 'corrupt', epoch: null, reason: 'unreadable-or-invalid-termination', wall: null, source: 'main', identity: null });
    } else {
      try {
        const t = JSON.parse(raw);
        if (!t || !TERMINATION_CATEGORIES.includes(t.category)) throw new Error('bad category');
        const f = factFields(t, 'main');
        facts.push({ ...f, identity: factIdentity(f) });
      } catch {
        facts.push({ category: 'corrupt', epoch: null, reason: 'unreadable-or-invalid-termination', wall: null, source: 'main',
          identity: `main|corrupt|${createHash('sha256').update(raw).update('|').update(instanceTag(p)).digest('hex')}` });
      }
    }
  }
  const ip = join(ex, 'mrb.termination-intent.jsonl');
  if (existsSync(ip)) {
    let raw = null;
    try { raw = readFileSync(ip, 'utf8'); } catch { /* unreadable */ }
    if (raw === null) {
      facts.push({ category: 'corrupt', epoch: null, reason: 'unreadable-termination-intent', wall: null, source: 'intent', identity: null });
    } else {
      let lineIdx = 0;
      for (const line of raw.split('\n').filter(Boolean)) {
        lineIdx++;
        try {
          const t = JSON.parse(line);
          if (!t || !TERMINATION_CATEGORIES.includes(t.category)) throw new Error('bad category');
          const f = factFields(t, 'intent');
          facts.push({ ...f, identity: factIdentity(f) });
        } catch {
          facts.push({ category: 'corrupt', epoch: null, reason: 'damaged-termination-intent', wall: null, source: 'intent',
            identity: `intent|corrupt|${createHash('sha256').update(line).update('|').update(`${instanceTag(ip)}:${lineIdx}`).digest('hex')}` });
        }
      }
    }
  }
  // Clearance NEVER clears a deadline terminal fact, even if a
  // clearance record lists its identity: expiry disposition is
  // explicit new authorization only.
  const cleared = new Set(readClearance(ex)?.cleared || []);
  for (const f of facts)
    f.cleared = f.category !== 'deadline'
      && !!(f.identity && cleared.has(f.identity));
  return facts;
}

// Clearance commit record: THE single commit point of the
// clear-fatal transaction. Written atomically (tmp+fsync+rename
// +dir fsync) AFTER the authorization epoch advance. Before the
// commit, blocking facts block; after it, exactly the bound
// fact identities are cleared and file deletion is mere
// retryable residue cleanup. A corrupt clearance record clears
// nothing (fail-closed: facts block again).
const CLEARANCE_FIELDS = new Set(['version', 'epoch', 'wall', 'by', 'cleared', 'commit_id']);
const COMMIT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const IDENTITY_RE = /^(main|intent)\|(paused|fatal|deadline|consumed|signal-stop|corrupt)\|[0-9a-f]{64}$/;
// Strict semantic validation of the authoritative commit record:
// unknown version, missing/illegal metadata, malformed bound
// identities, or an epoch that has not occurred (future tenure)
// give the record NO clearing effect — blocking facts block and
// old claims stay dead. A legitimate historical commit
// (1 <= epoch <= current epoch) remains interpretable after
// later authorization changes; requiring epoch == current would
// resurrect legitimately cleared residue after pause/resume.
export function validateClearanceRecord(t, curEpoch) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return false;
  for (const k of Object.keys(t)) if (!CLEARANCE_FIELDS.has(k)) return false;
  return t.version === 1
    && Number.isInteger(t.epoch) && t.epoch >= 1
    && curEpoch !== null && t.epoch <= curEpoch
    && Number.isFinite(t.wall) && t.wall > 0
    && typeof t.commit_id === 'string' && COMMIT_ID_RE.test(t.commit_id)
    && typeof t.by === 'string' && !!t.by && t.by.length <= 64
    && !/[\u0000-\u001f\u007f]/.test(t.by)
    && Array.isArray(t.cleared) && !!t.cleared.length
    && t.cleared.every((x) => typeof x === 'string' && IDENTITY_RE.test(x))
    && new Set(t.cleared).size === t.cleared.length;
}
// Bounded normalization for the committer label: any by value
// (overlong, newlines, control chars) maps to a record the
// reader accepts, so a committed transaction is always readable.
export function normalizeClearanceBy(by) {
  const clean = String(by ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return (clean || 'manage').slice(0, 64);
}
// Commit-authenticity anchor: epoch having occurred is NOT
// proof a clearance transaction committed. A pre-planted
// future-epoch clearance would otherwise gain effect when
// ordinary tenure advances reach its epoch. Effectiveness
// therefore also requires the termination-history archive to
// contain, for every bound identity, the commit entry written
// by the same transaction (identity + commit_epoch + unique
// commit_id of that submission instance). Archive
// alone clears nothing (no clearance record = still blocked);
// clearance alone clears nothing (no anchor = no effect, at
// any later epoch, until explicit disposition). A legitimate
// historical commit keeps its anchor entries, so residue stays
// interpretable across later epochs. Forging both persistent
// facts consistently is outside the inconsistent-state
// fail-closed contract and remains a manual-disposition boundary.
// Cross-instance splicing is rejected: an archive entry from a
// DIFFERENT submission attempt (different commit_id) never
// anchors a pre-existing anomalous clearance, and there is no
// legacy identity+epoch fallback. Old-format records without a
// commit_id have no clearing effect and are never auto-upgraded
// with a fabricated anchor; explicit clear-fatal disposition
// (a fresh committed instance) or manual repair is required.
export function clearanceAnchorPresent(ex, t) {
  try {
    const anchored = new Set(readFileSync(
      join(ex, 'mrb.termination-history.jsonl'), 'utf8')
      .split('\n').filter(Boolean)
      .map((line) => { try { const h = JSON.parse(line);
        return h && typeof h.identity === 'string'
          && Number.isInteger(h.commit_epoch)
          && typeof h.commit_id === 'string' && COMMIT_ID_RE.test(h.commit_id)
          ? `${h.identity}@${h.commit_epoch}@${h.commit_id}` : null;
      } catch { return null; } })
      .filter(Boolean));
    return t.cleared.every((id) => anchored.has(`${id}@${t.epoch}@${t.commit_id}`));
  } catch { return false; }
}
export function readClearance(ex) {
  const p = join(ex, 'mrb.termination-clearance.json');
  if (!existsSync(p)) return null;
  try {
    const t = JSON.parse(readFileSync(p, 'utf8'));
    if (!validateClearanceRecord(t, readAuthorizationEpoch(ex))) return null;
    if (!clearanceAnchorPresent(ex, t)) return null;
    return t;
  } catch { return null; }
}
// Returns true when the directory entry was synced. A refusal
// is an observable degradation (callers record/report it), never
// silently equated with a durability guarantee.
export function fsyncDir(dir) {
  try { const fd = openSync(dir, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
    return true; }
  catch { return false; }
}
export function atomicWriteJsonFsync(path, obj) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(obj));
  const fd = openSync(tmp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
  return fsyncDir(dirname(path));
}

export function readTermination(ex) {
  const facts = readTerminationFacts(ex).filter((f) => !f.cleared);
  if (!facts.length) return { category: 'unknown', epoch: null, reason: null, source: null };
  // Blocking facts win regardless of time order: a later
  // signal-stop/paused fact records an ordinary termination, it
  // is not a clearance authorization for an earlier fatal.
  const blocking = facts.filter((f) => BLOCKING_FACTS.includes(f.category) || f.category === 'corrupt');
  if (blocking.length) return blocking.sort((a, b) => (b.wall || 0) - (a.wall || 0))[0];
  return facts.sort((a, b) => (b.wall || 0) - (a.wall || 0))[0];
}

// Residue cleanup: delete ONLY facts whose identity is bound in
// the clearance commit (plus, when asked, non-blocking facts at
// window opening). A newer termination fact is never deleted
// here. Intent file is rewritten keeping unbound lines.
// Caller must hold the termination lock (see withTerminationLock)
// or use cleanupTerminationResidue which takes it.
export function cleanupResidueLocked(ex, { nonBlocking = false } = {}) {
  const cleared = new Set(readClearance(ex)?.cleared || []);
  const facts = readTerminationFacts(ex);
  // Deadline terminal facts are never residue: neither clearance
  // cleanup nor non-blocking window-opening cleanup removes them.
  const removable = (f) => f.category !== 'deadline' && (
    (f.identity && cleared.has(f.identity))
    || (nonBlocking && !BLOCKING.includes(f.category)));
  const errors = [];
  const main = facts.find((f) => f.source === 'main');
  if (main && removable(main)) {
    try { unlinkSync(join(ex, 'mrb.termination.json')); }
    catch (e) { if (e?.code !== 'ENOENT') errors.push(`mrb.termination.json:${e?.code || e}`); }
  }
  const intents = facts.filter((f) => f.source === 'intent');
  if (intents.some(removable)) {
    const ip = join(ex, 'mrb.termination-intent.jsonl');
    try {
      const lines = readFileSync(ip, 'utf8').split('\n').filter(Boolean);
      // Re-derive per-line identity in file order; keep unbound.
      const kept = [];
      let idx = 0;
      for (const line of lines) {
        const f = intents[idx++];
        if (!(f && removable(f))) kept.push(line);
      }
      if (!kept.length) unlinkSync(ip);
      else {
        const tmp = `${ip}.tmp-${process.pid}`;
        writeFileSync(tmp, kept.join('\n') + '\n');
        const fd = openSync(tmp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
        renameSync(tmp, ip); fsyncDir(ex);
      }
    } catch (e) { if (e?.code !== 'ENOENT') errors.push(`mrb.termination-intent.jsonl:${e?.code || e}`); }
  }
  // Clearance retirement: once cleanup verifies no bound fact
  // remains on disk, the commit has no residue left to govern
  // and is retired. Any later reappearance of identical bytes
  // is a NEW occurrence and blocks again (D1). While bound
  // residue remains (cleanup failing), the clearance stays.
  if (!errors.length && cleared.size) {
    const remaining = readTerminationFacts(ex)
      .some((f) => f.identity && cleared.has(f.identity));
    if (!remaining) {
      try { unlinkSync(join(ex, 'mrb.termination-clearance.json')); fsyncDir(ex); }
      catch (e) { if (e?.code !== 'ENOENT') errors.push(`mrb.termination-clearance.json:${e?.code || e}`); }
    }
  }
  return errors;
}
export function withTerminationLock(ex, fn) {
  mkdirSync(ex, { recursive: true });
  return withFileLock(join(ex, 'mrb.termination.lock'), fn);
}
export function cleanupTerminationResidue(ex, opts = {}) {
  return withTerminationLock(ex, () => cleanupResidueLocked(ex, opts));
}

// Authorization epoch: every formal authorization-changing act
// (pause, resume, clear-fatal, materialize-resume) increments a
// persistent monotonic epoch. Execution claims bind the epoch
// they were granted under; restoring authorization (resume /
// clear) therefore never resurrects an old task's eligibility —
// a pause+resume cycle is a different authorization tenure even
// though desired returns to running. Absent file = epoch 0
// (no formal act yet); present-but-corrupt = null, fail-closed.
export function readAuthorizationEpoch(ex) {
  const p = join(ex, 'mrb.authorization-epoch.json');
  if (!existsSync(p)) return 0;
  try {
    const t = JSON.parse(readFileSync(p, 'utf8'));
    if (!t || !Number.isInteger(t.epoch) || t.epoch < 0) return null;
    return t.epoch;
  } catch { return null; }
}
// Persist a deadline terminal fact through the termination WAL:
// intent append (fsync + dir fsync) first, then main atomic
// publish unless main already holds a blocking fact (intent
// alone is a recognized terminal fact; never overwrite fatal).
// Idempotent by (authorization_id, deadline_wall_ms).
export function persistDeadlineTerminal(ex, { authorization_id,
  deadline_wall_ms, observed_wall_ms, epoch = null }) {
  mkdirSync(ex, { recursive: true });
  return withTerminationLock(ex, () => {
    const existing = readTerminationFacts(ex).find((f) =>
      f.category === 'deadline'
      && f.authorization_id === authorization_id
      && f.deadline_wall_ms === deadline_wall_ms);
    if (existing) return { persisted: true, alreadyTerminal: true };
    const fact = { category: 'deadline', reason: 'deadline-expired',
      epoch, wall: observed_wall_ms, pid: process.pid,
      authorization_id, deadline_wall_ms };
    try {
      const ip = join(ex, 'mrb.termination-intent.jsonl');
      const fd = openSync(ip, 'a');
      try { writeFileSync(fd, JSON.stringify(fact) + '\n'); fsyncSync(fd); }
      finally { closeSync(fd); }
      if (!fsyncDir(ex)) return { persisted: false, stage: 'intent-dir' };
      const main = readTerminationFacts(ex).find((f) => f.source === 'main');
      if (!main || !BLOCKING.includes(main.category)) {
        if (!atomicWriteJsonFsync(join(ex, 'mrb.termination.json'), fact))
          return { persisted: true, stage: 'main-dir-unproven',
            note: 'intent durable; terminal recognized' };
      }
      return { persisted: true };
    } catch (e) {
      return { persisted: false, stage: 'wal', error: String(e?.message || e) };
    }
  });
}
export function bumpAuthorizationEpoch(ex, reason = 'authorization-change') {
  // pause/resume/genesis semantics must go through authority.mjs
  // guarded paths (epoch->state locks, HOLD refusal); this raw
  // bump is only for clear-fatal/authorization-change inside
  // transactions that already hold the termination lock.
  if (!['clear-fatal', 'authorization-change', 'materialize-resume']
    .includes(reason))
    throw new Error(`MRB-E-AUTH-EPOCH-REASON: ${reason} must go through authority pause/resume`);
  mkdirSync(ex, { recursive: true });
  return withFileLock(join(ex, 'mrb.authorization-epoch.lock'), () => {
    const cur = readAuthorizationEpoch(ex);
    if (cur === null) throw new Error('MRB-E-AUTH-EPOCH-CORRUPT: cannot advance corrupt authorization epoch');
    const epoch = cur + 1;
    atomicWriteJsonFsync(join(ex, 'mrb.authorization-epoch.json'),
      { epoch, wall: Date.now(), reason });
    return epoch;
  });
}

// The single eligibility judgment. Callers must re-run it at the
// execution boundary (window opening / side effect), not only at
// process start: a shared function does not by itself close the
// check-to-act race.
export function authorizationGate(config, now = Date.now(), opts = {}) {
  const ex = join(config.runDir, 'exchange');
  const stopRequested = existsSync(join(ex, 'mrb.stop-requested'));
  const termination = readTermination(ex);
  const epoch = readAuthorizationEpoch(ex);
  // Tenure identity from the persistent authorization record
  // (authority.mjs writes it). INT-F01-01: config id is NOT a
  // fallback here -- an absent record never admits through this
  // sub-judgment (authority.authorizationGate owns the legacy-
  // migration config-identity read; operated record loss HOLDs).
  let authId = null;
  let authDeadline = config.deadlineWall;
  let authHold = null;
  try {
    const rec = JSON.parse(readFileSync(
      join(ex, 'mrb.authorization.json'), 'utf8'));
    if (!rec || rec.version !== 1
      || typeof rec.authorization_id !== 'string' || !rec.authorization_id
      || !Number.isFinite(rec.deadline_wall_ms)) authHold = 'authorization-record-corrupt';
    else {
      if (config.authorizationId
        && config.authorizationId !== rec.authorization_id)
        authHold = 'authorization-id-conflict';
      if (Number.isFinite(config.deadlineWall)
        && rec.deadline_wall_ms !== config.deadlineWall)
        authHold = 'authorization-deadline-conflict';
      authId = rec.authorization_id; authDeadline = rec.deadline_wall_ms;
    }
  } catch (e) {
    if (e?.code !== 'ENOENT') authHold = 'authorization-record-corrupt';
    else authHold = 'authorization-unproven';
  }
  let deadline = null;
  if (!authHold) {
    const facts = readTerminationFacts(ex)
      .filter((f) => f.category === 'deadline' && !f.cleared);
    const mine = facts.find((f) => f.authorization_id === authId);
    if (!mine && facts.some((f) => !f.authorization_id
      || !Number.isFinite(f.deadline_wall_ms) || !Number.isFinite(f.wall)))
      authHold = 'legacy-deadline-fact-unbound';
    else deadline = evaluateDeadline({ authorizationId: authId,
      deadlineWallMs: config.deadlineWall,
      terminationFact: mine ? { kind: 'deadline-expired',
        authorization_id: mine.authorization_id,
        deadline_wall_ms: mine.deadline_wall_ms,
        observed_wall_ms: mine.wall } : null,
      clock: opts.clock || config.clock || clockAt(now) });
  }
  const blocking = BLOCKING.includes(termination.category) || epoch === null;
  const desired = blocking ? 'blocked'
    : deadline?.state === DEADLINE_STATES.EXPIRED_TERMINAL ? 'expired'
    : authHold || deadline?.state === DEADLINE_STATES.UNKNOWN ? 'hold'
    : deadline?.state === DEADLINE_STATES.EXPIRED_OBSERVED ? 'expired'
    : stopRequested ? 'paused'
    : deadline?.admissible ? 'running' : 'hold';
  return { desired, allowed: desired === 'running',
    expired: desired === 'expired',
    deadline_state: deadline?.state || null,
    assurance: deadline?.assurance || 'none',
    unobserved_rollback: deadline?.unobserved_rollback || null,
    authorization_id: authId,
    holds: authHold ? [authHold] : [],
    stop_requested: stopRequested, termination,
    deadline_wall: config.deadlineWall, epoch };
}
