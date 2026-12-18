#!/usr/bin/env node
// MRB recovery coordinator (candidate v3, 2026-12-12) — CONTRACTED.
// Supervision/finality/backoff/start-limits: systemd + Host exit
// contract (0 signal-stop restartable / 3 fatal|paused /
// 4 deadline|consumed final; Restart=always +
// RestartPreventExitStatus=3 4 + ExecCondition precondition).
// Coordinator ONLY: (a) bootstrap a MISSING unit under all
// persistent constraints; (b) wake Worker session when Watcher
// gone. running+loaded-inactive is systemd/owner/finality
// domain, never a divergence. Symmetric: blocked/expired/
// paused + active = host-stop divergence.
// Termination: history fact vs clearance (explicit authorization
// act only, archived) vs recovery success (convergence) are
// distinct; corrupt = blocked fail-closed; absent = unknown
// (SIGKILL/VM replace), clears nothing. Wake budget HARD cap,
// structural change never bypasses. Recovery claim = lease with
// expiry; claim != completion; dead claimant cannot lock forever.
import { readFileSync, writeFileSync, existsSync, readdirSync, renameSync, mkdirSync, openSync, closeSync, unlinkSync, appendFileSync, fsyncSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readTermination, readTerminationFacts, readClearance, cleanupResidueLocked,
  withTerminationLock, atomicWriteJsonFsync, fsyncDir, validateClearanceRecord,
  normalizeClearanceBy, readAuthorizationEpoch,
  BLOCKING, TERMINATION_CATEGORIES, bumpAuthorizationEpoch } from '../src/termination.mjs';
import { withFileLock } from '../src/file-lock.mjs';
import * as authority from '../src/authority.mjs';
import { verifyLease } from '../src/time-semantics.mjs';
import { clockAt } from '../src/clock.mjs';
export { withFileLock };
import { parseSystemdObservation } from '../src/systemd-observation.mjs';
import { firstInstallState, writeFirstInstallComplete }
  from '../src/first-install.mjs';
import { validateCarrierForConfig } from '../src/carrier.mjs';
import { relationId } from '../src/relation.mjs';
export { readTermination, BLOCKING, TERMINATION_CATEGORIES };
// Single eligibility judgment = authority gate (classify HOLD +
// sticky deadline); termination.authorizationGate is its
// termination-only sub-judgment, not a second entry judgment.
export const authorizationGate = authority.authorizationGate;

const args = process.argv.slice(2);
const mode = args[0];
const opt = {};
for (let i = 1; i < args.length; i++) {
  if (!args[i].startsWith('--')) continue;
  const k = args[i].slice(2);
  if (k in opt) {
    console.error(`duplicate option refused: --${k}`);
    process.exit(2);
  }
  opt[k] = (args[i + 1] && !args[i + 1].startsWith('--'))
    ? args[++i] : true;
}
const configPath = opt.config || process.env.MRB_CONFIG;
// Unit identity is anchored in the relation config (systemdUnit,
// materialized from the relation record). --unit/MRB_UNIT may
// only confirm it, never drift it; conflict fails closed.
let unit = opt.unit || process.env.MRB_UNIT || 'mrb-host.service';
function resolveUnit(config) {
  const anchored = config.systemdUnit || null;
  if (anchored && unit !== anchored && (opt.unit || process.env.MRB_UNIT)) {
    console.error(`MRB-E-UNIT-IDENTITY: requested unit ${unit} != anchored ${anchored}`);
    process.exit(2);
  }
  if (anchored) unit = anchored;
  return unit;
}
const systemctl = process.env.MRB_SYSTEMCTL || 'systemctl';
const num = (name, dflt) => {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v >= 0 ? v : dflt;
};
function readJson(path, dflt = null) {
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return dflt; }
}
export function sysShow(u = unit) {
  const r = spawnSync(systemctl, ['show', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'ExecMainStatus', '-p', 'Result', '-p', 'NRestarts', u], { encoding: 'utf8' });
  const out = {};
  for (const line of (r.stdout || '').split('\n')) {
    const i = line.indexOf('='); if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
  }
  return { ...parseSystemdObservation(out, r.status),
    exec_status: out.ExecMainStatus ?? null, result: out.Result || null,
    n_restarts: Number(out.NRestarts || 0) };
}
function pidAlive(pid) {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e?.code === 'EPERM'; }
}

// Bootstrap recovery responsibility: a persistent record that an
// authorized bootstrap transaction installed (or is installing)
// the unit but has not yet observed it running. It binds the
// authorization epoch and unit identity it was created under:
// pause/resume/clear/switch (epoch advance) or a different unit
// makes it stale and it must never execute across that boundary.
// Bounded: after MAX attempts the state is an explicit HOLD
// divergence, not silent abandonment and not unbounded retry.
export const BOOTSTRAP_MAX_ATTEMPTS = 3;
const responsibilityPath = (ex) => join(ex, 'mrb.bootstrap-responsibility.json');
export function readBootstrapResponsibility(ex) {
  const r = readJson(responsibilityPath(ex), null);
  if (!r || typeof r !== 'object' || !Number.isInteger(r.auth_epoch)
    || typeof r.unit !== 'string' || !Number.isInteger(r.attempts)) return null;
  return r;
}
function writeBootstrapResponsibility(ex, rec) {
  atomicWriteJsonFsync(responsibilityPath(ex), { ...rec, updated_wall: Date.now() });
}
function clearBootstrapResponsibility(ex) {
  try { unlinkSync(responsibilityPath(ex)); fsyncDir(ex); } catch { /* absent */ }
}

export function evaluate({ config, unitState, now = Date.now() }) {
  const ex = join(config.runDir, 'exchange');
  authority.observeAndPersistExpiry(config, now);
  const gate = authority.authorizationGate(config, now);
  const { desired, expired, stop_requested: stopRequested, termination } = gate;
  const hb = readJson(join(ex, 'mrb.watcher-heartbeat.json'), {});
  const hbAgeMs = Number.isFinite(hb.wall) ? now - hb.wall : null;
  const watcherAlive = pidAlive(hb.pid) && hbAgeMs !== null && hbAgeMs <= 3000;
  const pres = readJson(join(ex, 'mrb.presentation.json'), {});
  const active = pres.active || null;
  let specPending = 0;
  try { specPending = readdirSync(join(ex, 'spec')).filter((f) => f.endsWith('.json')).length; } catch { /* none */ }
  const divergences = [];
  const hostRunning = unitState.running === true || unitState.active === 'active' || (unitState.main_pid > 0 && unitState.active !== 'inactive' && unitState.active !== 'failed');
  const hostRecovering = unitState.sub === 'auto-restart' || unitState.active === 'activating' || unitState.active === 'reloading';
  const obsUnknown = unitState.unknown === true || unitState.observation_complete === false;
  if (desired !== 'running') {
    if (hostRunning || hostRecovering) divergences.push({ kind: 'host-stop', detail: `desired-${desired}-but-active` });
    else if (obsUnknown) divergences.push({ kind: 'host-stop', detail: `desired-${desired}-observation-unknown` });
  } else if (obsUnknown) {
    divergences.push({ kind: 'host-observation-unknown', detail: 'partial-systemd-observation' });
  } else if (!hostRunning && !hostRecovering) {
    // An unfinished bootstrap responsibility from the CURRENT
    // authorization tenure is the one exception to "loaded
    // inactive is systemd/owner domain". An EXHAUSTED
    // responsibility (HOLD) takes precedence over every unit
    // observation — including unit-missing: the same
    // responsibility never regains install eligibility merely
    // because the unit disappeared. Re-authorization is an
    // explicit authorization act (epoch advance: pause/resume,
    // clear-fatal, relation switch), which makes the old
    // responsibility stale and mints a fresh bounded one.
    const firstInstall = firstInstallState(ex,
      { unit: config.systemdUnit || null });
    const resp = readBootstrapResponsibility(ex);
    const respCurrent = resp && resp.auth_epoch === gate.epoch
      && (!config.systemdUnit || resp.unit === config.systemdUnit);
    if (!firstInstall.complete && unitState.load === 'not-found') {
      divergences.push({ kind: 'first-install-pending',
        detail: 'unit-missing-before-first-install' });
    } else if (respCurrent && resp.attempts >= BOOTSTRAP_MAX_ATTEMPTS
      && unitState.active !== 'active') {
      divergences.push({ kind: 'host-bootstrap', detail: 'bootstrap-hold',
        attempts: resp.attempts });
    } else if (unitState.load === 'not-found' && !firstInstall.complete) {
      // First-install gate: before the owner-approved first
      // explicit start, a missing unit is report-only, never
      // a recoverable bootstrap divergence.
      divergences.push({ kind: 'first-install-pending',
        detail: 'unit-missing-before-first-install' });
    } else if (unitState.load === 'not-found') {
      divergences.push({ kind: 'host-bootstrap', detail: 'unit-missing' });
    } else if (unitState.active === 'inactive' || unitState.active === 'failed') {
      if (respCurrent) {
        divergences.push({ kind: 'host-bootstrap',
          detail: 'bootstrap-start-pending', attempts: resp.attempts });
      }
    }
  }
  if (desired === 'running' && !obsUnknown && hostRunning) {
    const presentedStaleMs = num('MRB_PRESENTED_STALE_MS', 30000);
    const claimedStaleMs = num('MRB_CLAIMED_STALE_MS', 120000);
    const watcherGraceMs = num('MRB_WATCHER_GRACE_MS', 25000);
    if (active?.state === 'presented' && (active.presented_age_ms ?? 0) > presentedStaleMs && !watcherAlive) {
      divergences.push({ kind: 'watcher-rearm', detail: 'presented-unclaimed', turn_id: active.turn_id });
    } else if (active?.state === 'claimed' && (active.claimed_age_ms ?? 0) > claimedStaleMs) {
      divergences.push({ kind: 'claimed-stale', detail: 'claimed-undispatched', turn_id: active.turn_id, claimed_age_ms: active.claimed_age_ms });
    } else if (!active && !watcherAlive && (hbAgeMs === null || hbAgeMs > watcherGraceMs)) {
      divergences.push({ kind: 'watcher-rearm', detail: 'watcher-absent' });
    }
  }
  const structural = { desired, termination: termination.category, load: unitState.load,
    active: unitState.active, sub: unitState.sub, main_pid: unitState.main_pid,
    hb_pid: hb.pid || 0, turn: active ? `${active.turn_id}:${active.state}` : null,
    queue_len: pres.queue_len ?? null, spec_pending: specPending };
  const firstInstallNow = firstInstallState(ex,
    { unit: config.systemdUnit || null });
  return { desired, expired, stop_requested: stopRequested, deadline_wall: config.deadlineWall,
    first_install: { complete: firstInstallNow.complete,
      source: firstInstallNow.source },
    auth_epoch: gate.epoch,
    termination, unit: unitState,
    watcher: { alive: watcherAlive, pid: hb.pid || null, hb_age_ms: hbAgeMs },
    presentation: { active, queue_len: pres.queue_len ?? null, spec_pending: specPending },
    divergences, converged: divergences.length === 0,
    structural_hash: createHash('sha256').update(JSON.stringify(structural)).digest('hex').slice(0, 16),
    key: divergences.map((d) => d.kind).sort().join('+') || 'converged' };
}

// ONE persistent monotonic generation domain shared by detector
// wakes and bootstrap claims. Locking: kernel flock only
// (src/file-lock.mjs, independently verified; no owner files,
// no timeout reclaim of a live holder).
const stateLock = (stateFile) => `${stateFile}.alloc-lock`;

// Authoritative generation state: absent file = initial state;
// present file must be a COMPLETE, semantically coherent state.
// Partial shapes ({}), cross-field contradictions (allocated
// generation above the global counter, duplicate allocation
// values, generation 0 with allocations), unknown fields and
// invalid optional fields are corruption: fail CLOSED, never
// reinterpreted as empty/reset (that would re-mint generation 1
// and resurrect fenced generations) and never a source of
// eligibility.
// Integration state reader is authority.parseGenerationState:
// claimed_by_key/lease/allocated_authorization fields are
// authority facts, not unknown-field corruption. (A frozen
// reader rejecting them is the fact-preserving rollback HOLD.)
export function readGenerationState(stateFile) {
  if (!stateFile) return {};
  const { state, absent } = authority.parseGenerationState(stateFile);
  return absent ? {} : state;
}
function readClaimState(claimFile) {
  return authority.readClaimState(claimFile);
}
// Formal paths delegate to authority.mjs (F01+F02 wired):
// lock order epoch->state->claim, registry/marker/claim,
// monotonic lease, authorization_id, sticky deadline terminal.
// No-config legacy call shapes fail closed (authorization
// unproven) rather than minting/claiming without tenure.
export function allocateGeneration(stateFile, now = Date.now(), key = null, config = null) {
  if (!config) throw new Error('MRB-E-AUTHORIZATION: allocate without config (tenure unproven)');
  return authority.allocateGeneration(config, now, key);
}
export function activeClaim(claimFile, now = Date.now(), clock = null) {
  const cur = claimFile ? readJson(claimFile, null) : null;
  if (!cur || cur.released) return null;
  if (authority.validLeaseShape(cur.lease))
    return verifyLease(cur.lease, clock || clockAt(now)).valid ? cur : null;
  return cur.expires_wall > now ? cur : null; // legacy drain only
}
export function generationGate(ev, stateFile, now = Date.now(), claimFile = null, config = null) {
  if (!config) return { wake: false, generation: null, wakes: 0,
    suppress_reason: 'authorization-unproven' };
  return authority.generationGate(ev, config, now, {
    cooldownMs: num('MRB_COOLDOWN_MS', 60000),
    maxWakes: num('MRB_MAX_WAKES', 3),
    windowMs: num('MRB_WAKE_WINDOW_MS', 3600000) });
}
export function claimRecovery(claimFile, { key, generation, leaseMs = 180000, now = Date.now(), stateFile = null, config = null, clock = null } = {}) {
  if (!config) return { claimed: false, reclaimed: false,
    reason: 'authorization-unproven' };
  return authority.claimRecovery(config,
    { key, generation, leaseMs, now, clock });
}
export function verifyRecovery(claimFile, token, now = Date.now(), opts = {}) {
  if (now && typeof now === 'object') { opts = now; now = Date.now(); }
  if (!opts.config) return false;
  return authority.verifyRecovery(opts.config, token, now,
    opts.clock ? { clock: opts.clock } : {});
}
export function releaseRecovery(claimFile, token = null, opts = {}) {
  if (!opts.config || !token) return false;
  const r = authority.releaseRecovery(opts.config, token,
    { now: opts.now ?? Date.now(), clock: opts.clock || null });
  return r.released === true;
}
export function clearTermination(config, { by = 'manage', now = Date.now() } = {}) {
  // Single-commit-point authorization transaction:
  //   1. epoch advance (old eligibility revoked first);
  //   2. history archive (idempotent per fact identity);
  //   3. clearance commit record (atomic+fsync) binding the
  //      exact blocking fact identities — THE commit point;
  //   4. residue cleanup (identity-matched only, retryable).
  // Crash/failure before (3): still blocked, old claims dead.
  // After (3): bound facts cleared even if files remain; a
  // later new fatal (different identity) blocks again and is
  // never deleted by residue cleanup. Whole transaction under
  // the termination lock, shared with termination writers.
  const ex = join(config.runDir, 'exchange');
  mkdirSync(ex, { recursive: true });
  return withTerminationLock(ex, () => {
    const facts = readTerminationFacts(ex);
    const prevClearance = readClearance(ex);
    const clearedSet = new Set(prevClearance?.cleared || []);
    const blocking = facts.filter((f) => BLOCKING.includes(f.category)
      && !(f.identity && clearedSet.has(f.identity)));
    if (!blocking.length) {
      const cleanup_errors = cleanupResidueLocked(ex);
      // D4: persistent residue-cleanup failure is NOT a noop.
      // The committed clearance stands and epoch is not
      // re-advanced, but the unfinished cleanup responsibility
      // is reported partial so automation can distinguish it.
      return { cleared: false,
        outcome: cleanup_errors.length ? 'partial' : 'noop',
        reason: `termination=${readTermination(ex).category} not blocking`,
        by, desired: authority.authorizationGate(config, now).desired,
        ...(cleanup_errors.length
          ? { stage: 'residue-cleanup', cleanup_errors } : {}) };
    }
    if (blocking.some((f) => !f.identity)) {
      // Unreadable fact cannot be identity-bound; clearing it by
      // placeholder would also clear a future unreadable fact.
      return { cleared: false, outcome: 'failed',
        reason: 'termination-fact-unidentifiable (unreadable); repair the record first',
        was: blocking.map((f) => f.category), by, desired: 'blocked' };
    }
    const epoch = bumpAuthorizationEpoch(ex, 'clear-fatal');
    const byNorm = normalizeClearanceBy(by);
    // Prune clearance identities no longer present as facts;
    // retain bound residue identities still on disk.
    const present = new Set(facts.map((f) => f.identity).filter(Boolean));
    const deadlineIds = new Set(facts
      .filter((f) => f.category === 'deadline').map((f) => f.identity));
    const cleared = [...new Set([...[...clearedSet]
      .filter((id) => present.has(id) && !deadlineIds.has(id)),
      ...blocking.map((f) => f.identity)])];
    // Unique submission-instance identity: every formal commit
    // attempt mints a fresh commit_id (system random UUID).
    // Clearance and its archive anchor entries share it, so an
    // archive written by THIS attempt can never anchor a
    // pre-existing anomalous clearance from another instance.
    const commit_id = randomUUID();
    const record = { version: 1, epoch, wall: now, by: byNorm, cleared, commit_id };
    // Read/write contract: the record about to be committed must
    // pass the reader's own validation; never report a commit
    // the reader would refuse.
    if (!validateClearanceRecord(record, readAuthorizationEpoch(ex))) {
      return { cleared: false, outcome: 'failed',
        reason: 'clearance-record-invalid (write-side validation)',
        was: blocking.map((f) => f.category), by, epoch, desired: 'blocked' };
    }
    // History archive = commit-authenticity anchor, NOT the
    // commit itself: entries bind identity+commit_epoch for
    // every identity this clearance will govern (new blocking
    // facts and retained residue re-anchored at this epoch).
    // Archive written but clearance not yet committed: still
    // blocked; retry appends only missing identity@epoch pairs
    // (no duplicate archive, no false success). Clearance
    // without matching anchor entries has no effect at any
    // later epoch (pre-planted future clearance stays inert).
    const histPath = join(ex, 'mrb.termination-history.jsonl');
    let anchored = new Set();
    try {
      anchored = new Set(readFileSync(histPath, 'utf8').split('\n').filter(Boolean)
        .map((line) => { try { const h = JSON.parse(line);
          return h && typeof h.identity === 'string'
            && Number.isInteger(h.commit_epoch)
            && typeof h.commit_id === 'string'
            ? `${h.identity}@${h.commit_epoch}@${h.commit_id}` : null;
        } catch { return null; } }).filter(Boolean));
    } catch (e) { if (e?.code !== 'ENOENT') throw e; }
    const factById = new Map(facts.filter((f) => f.identity)
      .map((f) => [f.identity, f]));
    for (const id of cleared) {
      if (anchored.has(`${id}@${epoch}@${commit_id}`)) continue;
      const f = factById.get(id) || { identity: id };
      appendFileSync(histPath, JSON.stringify(
        { ...f, cleared_by: byNorm, cleared_wall: now, commit_epoch: epoch, commit_id }) + '\n');
    }
    const hfd = openSync(histPath, 'a'); try { fsyncSync(hfd); } finally { closeSync(hfd); }
    fsyncDir(ex);
    atomicWriteJsonFsync(join(ex, 'mrb.termination-clearance.json'), record);
    // Post-commit verification through the reader: the actual
    // authoritative record must be THIS submission instance
    // (commit_id match) and bound facts actually cleared, else
    // report failure honestly. Atomic replacement above is the
    // sole release point; archive success alone clears nothing.
    const stillBlocking = readTerminationFacts(ex).filter((f) =>
      BLOCKING.includes(f.category) && f.identity && cleared.includes(f.identity)
      && readTermination(ex).category === f.category
      && !(readClearance(ex)?.cleared || []).includes(f.identity));
    if (readClearance(ex)?.commit_id !== commit_id || stillBlocking.length) {
      return { cleared: false, outcome: 'failed',
        reason: 'clearance-commit-unverifiable (anchor/reader mismatch)',
        was: blocking.map((f) => f.category), by, epoch,
        desired: authority.authorizationGate(config, now).desired };
    }
    const cleanup_errors = cleanupResidueLocked(ex);
    const desired = authority.authorizationGate(config, now).desired;
    return { cleared: true,
      outcome: cleanup_errors.length ? 'partial' : 'cleared',
      was: [...new Set(blocking.map((f) => f.category))], by, epoch, commit_id, desired,
      ...(cleanup_errors.length ? { stage: 'residue-cleanup', cleanup_errors } : {}) };
  });
}

function loadConfig() {
  if (!configPath) { console.error('MRB-E-RECONCILE: --config required'); process.exit(2); }
  return JSON.parse(readFileSync(configPath, 'utf8'));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = loadConfig();
  resolveUnit(config);
  const stateFile = process.env.MRB_STATE_FILE || join(config.runDir, 'exchange', 'mrb.reconcile-state.json');
  const ev = evaluate({ config, unitState: sysShow() });
  if (mode === 'evaluate') {
    console.log(JSON.stringify(ev, null, 2));
  } else if (mode === 'detector') {
    if (ev.divergences.length
        && ev.divergences.every((d) => d.kind === 'first-install-pending')) {
      // Unapproved first install: silent, no wake budget spent.
      console.log(JSON.stringify({
        decision: 'silent',
        reason: 'first-install-pending: explicit systemd-start required before automatic recovery',
        payload: { kind: ev.key, desired: ev.desired,
          first_install: ev.first_install, unit: ev.unit,
          detected_wall: Date.now() },
      }));
      process.exit(0);
    }
    const gate = generationGate(ev, stateFile, Date.now(), join(config.runDir, 'exchange', 'mrb.recovery-claim.json'), config);
    console.log(JSON.stringify({
      decision: gate.wake ? 'wake' : 'silent',
      reason: ev.converged
        ? `converged desired=${ev.desired} host=${ev.unit.active} watcher_alive=${ev.watcher.alive}`
        : gate.wake ? `mrb reconcile ${ev.key} gen=${gate.generation}`
        : `divergence ${ev.key} suppressed=${gate.suppress_reason} gen=${gate.generation} wakes=${gate.wakes}`,
      payload: { kind: ev.key, desired: ev.desired, termination: ev.termination,
        divergences: ev.divergences, generation: gate.generation, wakes: gate.wakes,
        unit: ev.unit, watcher: ev.watcher, presentation: ev.presentation, detected_wall: Date.now() },
    }));
  } else if (mode === 'bootstrap') {
    const log = (m) => console.log(`${new Date().toISOString()} bootstrap ${m}`);
    const ex = join(config.runDir, 'exchange');
    log(`unit=${unit} desired=${ev.desired} termination=${ev.termination.category} load=${ev.unit.load} active=${ev.unit.active}`);
    if (ev.desired !== 'running') {
      log(`desired=${ev.desired}; unit absence clears nothing; not installing/starting`);
      process.exit(ev.desired === 'blocked' ? 4 : 0);
    }
    if (typeof opt.carrier === 'string') {
      const carrier = validateCarrierForConfig(config, opt.carrier);
      if (!carrier.ok) {
        log(`carrier ${carrier.reason}: ${carrier.detail}; not installing/starting`);
        process.exit(4);
      }
    }
    if (!ev.first_install.complete && opt['explicit-first-install'] !== true) {
      log('first-install-pending: bootstrap refused before explicit systemd-start approval');
      process.exit(4);
    }
    const bootDiv = ev.divergences.find((d) => d.kind === 'host-bootstrap')
      || (opt['explicit-first-install'] === true
        ? ev.divergences.find((d) => d.kind === 'first-install-pending')
        : null);
    if (!bootDiv) {
      log('no bootstrap divergence (unit loaded/running or responsibility stale); systemd owns restart/finality; standing down');
      process.exit(0);
    }
    if (bootDiv.detail === 'bootstrap-hold') {
      log(`bootstrap responsibility exhausted attempts=${bootDiv.attempts}; HOLD for owner, not retrying`);
      process.exit(4);
    }
    const canonical = opt.canonical;
    if (ev.unit.load === 'not-found' && !canonical) { log('canonical unit file required'); process.exit(4); }
    const installCmd = process.env.MRB_INSTALL || 'install';
    // Management transaction lock: bootstrap serializes with
    // credential/config transactions; eligibility is re-judged
    // inside the lock, never from the pre-lock snapshot.
    withFileLock(join(ex, 'mrb.management.lock'), () => {
    const ev2 = evaluate({ config, unitState: sysShow() });
    const div2 = ev2.divergences.find((d) => d.kind === 'host-bootstrap')
      || (opt['explicit-first-install'] === true
        ? ev2.divergences.find((d) => d.kind === 'first-install-pending')
        : null);
    if (ev2.desired !== 'running' || !div2 || div2.detail === 'bootstrap-hold') {
      log(`inside management lock: desired=${ev2.desired} divergence=${div2?.detail || 'none'}; standing down`);
      process.exit(ev2.desired === 'blocked' || div2?.detail === 'bootstrap-hold' ? 4 : 0);
    }
    const claimFile = join(ex, 'mrb.recovery-claim.json');
    const claim = claimRecovery(claimFile, { key: 'host-bootstrap', generation: allocateGeneration(stateFile, Date.now(), 'host-bootstrap', config), stateFile, config });
    if (!claim.claimed) { log(`recovery already claimed by pid=${claim.held_by}; standing down`); process.exit(0); }
    const done = (code) => {
      const rel = releaseRecovery(claimFile, claim.token, { stateFile, config });
      if (!rel) log('recovery lease release FAILED (lease expiry still bounds it)');
      process.exit(code);
    };
    // Eligibility re-verified before EVERY side effect: a pause/
    // fatal/epoch change landing mid-install stops the sequence
    // before reload/enable/start, not only before start.
    const eligible = (stage) => {
      const okv = verifyRecovery(claimFile, claim.token, Date.now(), { stateFile, config });
      if (!okv) log(`fencing/eligibility stale before ${stage}; aborting`);
      return okv;
    };
    try {
      // Persist responsibility and RESERVE one attempt BEFORE
      // the first side effect, bound to current epoch+unit.
      // The budget covers every stage (install/reload/enable/
      // start) and execution interruption: a process death
      // mid-stage has already consumed its attempt, so bounded
      // recovery cannot be defeated by crashing before the
      // failure-return counter runs.
      const prevResp = readBootstrapResponsibility(ex);
      const baseResp = (prevResp && prevResp.auth_epoch === ev2.auth_epoch && prevResp.unit === unit)
        ? prevResp
        : { unit, auth_epoch: ev2.auth_epoch, attempts: 0, created_wall: Date.now() };
      if (baseResp.attempts >= BOOTSTRAP_MAX_ATTEMPTS) {
        log(`bootstrap responsibility exhausted attempts=${baseResp.attempts}; HOLD`);
        done(4);
      }
      const resp = { ...baseResp, attempts: baseResp.attempts + 1 };
      writeBootstrapResponsibility(ex, { ...resp, stage: 'executing' });
      if (ev2.unit.load === 'not-found') {
        if (!eligible('install')) done(0);
        const r = spawnSync(installCmd, ['-m', '644', canonical, `/etc/systemd/system/${unit}`], { stdio: 'inherit' });
        if (r.status !== 0) { log('unit install failed; responsibility retained'); done(4); }
      }
      if (!eligible('daemon-reload')) done(0);
      const rl = spawnSync(systemctl, ['daemon-reload'], { stdio: 'inherit' });
      if (rl.status !== 0) { log('daemon-reload failed; responsibility retained'); done(4); }
      if (!eligible('enable')) done(0);
      const en = spawnSync(systemctl, ['enable', '--quiet', unit], { stdio: 'inherit' });
      if (en.status !== 0) { log('enable failed; responsibility retained'); done(4); }
      const cur = sysShow();
      if (cur.active === 'failed') {
        if (cur.result === 'start-limit-hit') {
          writeBootstrapResponsibility(ex, { ...resp, stage: 'start-pending', attempts: BOOTSTRAP_MAX_ATTEMPTS, last_error: 'start-limit-hit' });
          log('start-limit-hit; systemd fault protection not bypassed; HOLD');
          done(4);
        }
        if (!eligible('reset-failed')) done(0);
        spawnSync(systemctl, ['reset-failed', unit], { stdio: 'inherit' });
      }
      if (!eligible('start')) done(0);
      const st = spawnSync(systemctl, ['start', unit], { stdio: 'inherit' });
      const after = sysShow();
      log(`done start_status=${st.status} active=${after.active} pid=${after.main_pid} converged=${after.active === 'active'}`);
      if (after.active === 'active' || after.active === 'activating') {
        clearBootstrapResponsibility(ex);
        if (opt['explicit-first-install'] === true) {
          writeFirstInstallComplete(ex,
            { unit, source: 'bootstrap-explicit' });
        }
        done(0);
      }
      writeBootstrapResponsibility(ex, { ...resp, stage: 'start-pending',
        last_error: `start_status=${st.status} active=${after.active}` });
      done(4);
    } catch (e) {
      const rel = releaseRecovery(claimFile, claim.token, { stateFile, config });
      if (!rel) log('recovery lease release FAILED on exception path');
      throw e;
    }
    });
  } else if (mode === 'claim' || mode === 'verify' || mode === 'release') {
    const claimFile = join(config.runDir, 'exchange', 'mrb.recovery-claim.json');
    if (mode === 'claim') console.log(JSON.stringify(claimRecovery(claimFile,
      { key: opt.key || 'watcher-rearm', generation: Number(opt.generation || 0), stateFile, config })));
    else if (mode === 'verify') console.log(JSON.stringify({ valid: verifyRecovery(claimFile, opt.token, Date.now(), { stateFile, config }) }));
    else {
      const released = releaseRecovery(claimFile, opt.token || null,
        { stateFile, config });
      console.log(JSON.stringify({ released }));
      if (!released) process.exitCode = 1;
    }
  } else if (mode === 'carrier-check') {
    const carrier = validateCarrierForConfig(config,
      typeof opt.carrier === 'string' ? opt.carrier : null);
    console.log(JSON.stringify(carrier));
    if (!carrier.ok) process.exitCode = 1;
  } else if (mode === 'first-install-check') {
    const st = firstInstallState(join(config.runDir, 'exchange'),
      { unit });
    console.log(JSON.stringify({ complete: st.complete,
      source: st.source, reason: st.complete ? null
        : (st.reason || 'first-install-pending') }));
    if (!st.complete) process.exitCode = 1;
  } else if (mode === 'first-install-migration-confirm') {
    // Explicit operator act for instances predating the
    // marker: name the full relation_id; refused unless the
    // relation is currently desired=running.
    const want = (config.appId && config.ownerOpenId)
      ? relationId(String(config.appId), config.ownerOpenId) : null;
    if (!want || opt['confirm-relation'] !== want) {
      console.log(JSON.stringify({ written: false,
        reason: 'confirm-relation must name the full relation_id' }));
      process.exit(1);
    }
    if (ev.desired !== 'running') {
      console.log(JSON.stringify({ written: false,
        reason: `desired=${ev.desired}; migration confirmation refused` }));
      process.exit(1);
    }
    const r = writeFirstInstallComplete(
      join(config.runDir, 'exchange'),
      { unit, source: 'explicit-systemd-start' });
    console.log(JSON.stringify({ ...r, complete: true,
      source: 'migration-confirmation' }));
  } else if (mode === 'permissions-check') {
    // Root-only deployment: no cross-UID permission contract.
    console.log(JSON.stringify({ ok: true, scheme: 'root-only' }));
  } else {
    console.error('usage: reconcile.mjs evaluate|bootstrap|detector|claim|verify|release|carrier-check|first-install-check --config <cfg> [--unit <u>] [--canonical <file>]');
    process.exit(2);
  }
}
