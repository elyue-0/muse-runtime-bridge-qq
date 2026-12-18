#!/usr/bin/env node
// MRB rollback admission checker (independent candidate,
// marker rule: marker presence alone HOLDs, and
// ADMIT requires provably pure-legacy, structurally complete facts
// under the candidate fact-validity contracts in final/src
// authority.mjs parseGenerationState/readClaimState and
// termination.mjs readTerminationFacts; anything unproven HOLDs).
//
// Purpose: decide, BEFORE any frozen-baseline (pre-integration) code
// is started or any old management act mutates facts, whether the
// persistent facts in a relation runDir are provably interpretable
// by the frozen reader with the same eligibility judgement as the
// integration candidate. If compatibility cannot be proven, the
// decision is HOLD: do not roll back, do not start old code, keep
// the relation stopped/paused and forward-fix (redeploy the
// integration candidate or newer). This checker NEVER writes,
// deletes, strips, restores or repairs any fact; it is read-only
// and creates no lock files (lock files are witnesses elsewhere).
//
// Why fact scan AND version marker: unmodified frozen code does not
// read a version marker, so a marker alone cannot refuse an old
// entry. The marker (exchange/mrb.format-version.json, written by
// a future candidate build before its first candidate-only fact;
// see patches/candidate-format-marker.patch) is an explicit
// min-reader floor for this checker and future readers. Absence of
// the marker proves nothing: candidate builds without the marker
// patch may already have written candidate-only facts, so the
// checker independently scans for every candidate-only fact shape.
//
// Failure contract (CLI):
//   exit 0  ADMIT   facts provably frozen-compatible at check time
//   exit 3  HOLD    incompatible facts present (candidate-only
//                   facts the frozen reader ignores, misjudges or
//                   would destroy)
//   exit 4  HOLD    compatibility unproven (corrupt/missing facts,
//                   unreadable input, not quiesced when required)
//   exit 2  usage error (also never an admission)
// Every non-zero exit means: do not start old code, do not run old
// resume/start/restart/clear-fatal/claim/release acts. Restrictive
// acts (pause/stop/status) remain allowed.
// --exec-condition maps every non-ADMIT to exit 1 so the checker
// can serve as a systemd ExecCondition (condition unmet = unit
// skipped, no failed loop), replacing the frozen precondition
// during a rollback window. The checker must live OUTSIDE the code
// tree being rolled back, at a pinned absolute path, or rolling
// back the tree would roll back the guard with it.
//
// Admission scope: ADMIT proves fact-shape/judgement compatibility
// at check time only. It does not prove that facts the OLD code
// later writes (legacy unbound deadline fact, lease-less claim)
// will be admissible to the candidate afterwards; returning to the
// candidate after old-code operation goes through the candidate's
// legacy migration/HOLD paths, never through fact editing.
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

export const FORMAT_MARKER_FILE = 'mrb.format-version.json';
export const FROZEN_READER = 'frozen-1';
export const INTEGRATION_READER = 'integration-1';

const LEGACY_STATE_FIELDS = new Set(['generation', 'allocated_by_key',
  'allocated_epoch_by_key', 'wake_walls', 'key', 'desired', 'hash',
  'allocated_wall', 'last_wake_wall', 'converged_wall']);
const CANDIDATE_STATE_FIELDS = ['claimed_by_key',
  'allocated_authorization_by_key', 'wake_walls_by_key'];
const CANDIDATE_EPOCH_REASONS = ['genesis', 'adopted-genesis'];

function readJson(path) {
  if (!existsSync(path)) return { status: 'absent' };
  try { return { status: 'present', value: JSON.parse(readFileSync(path, 'utf8')) }; }
  catch (e) { return { status: 'corrupt', error: String(e?.message || e) }; }
}
function readLines(path) {
  if (!existsSync(path)) return { status: 'absent', lines: [] };
  try {
    return { status: 'present',
      lines: readFileSync(path, 'utf8').split('\n').filter(Boolean) };
  } catch (e) { return { status: 'corrupt', lines: [], error: String(e?.message || e) }; }
}
const nonempty = (p) => { try { return statSync(p).size > 0; } catch { return false; } };
const pidAlive = (pid) => {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (e) { return e?.code === 'EPERM'; }
};

const CLAIM_FIELDS = new Set(['generation', 'key', 'token',
  'claimed_wall', 'expires_wall', 'released', 'released_wall',
  'tombstones', 'auth_epoch', 'deadline_wall', 'pid',
  'lease', 'authorization_id']);
const TERMINATION_CATEGORIES = ['paused', 'fatal', 'deadline',
  'consumed', 'signal-stop'];
const TERMINATION_FIELDS = new Set(['category', 'reason', 'epoch',
  'pid', 'wall', 'authorization_id', 'deadline_wall_ms']);
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

// Mirror of final/src authority.mjs parseGenerationState, legacy
// subset (candidate fields are judged incompatible by the caller,
// so their inner shape is not re-validated here).
function validateLegacyState(prev) {
  const bad = [];
  if (!isObj(prev)) return ['not an object'];
  if (!Number.isInteger(prev.generation) || prev.generation < 0
    || prev.generation >= Number.MAX_SAFE_INTEGER)
    bad.push('missing/invalid/overflow generation');
  const alloc = prev.allocated_by_key;
  if (!isObj(alloc)) { bad.push('missing/invalid allocated_by_key'); return bad; }
  const values = Object.values(alloc);
  for (const [k, v] of Object.entries(alloc)) {
    if (!k) bad.push('empty allocation key');
    if (!Number.isInteger(v) || v < 1 || v >= Number.MAX_SAFE_INTEGER)
      bad.push(`invalid allocated generation for ${k}`);
    else if (Number.isInteger(prev.generation) && v > prev.generation)
      bad.push(`allocated ${k}=${v} above generation=${prev.generation}`);
  }
  if (new Set(values).size !== values.length)
    bad.push('duplicate allocated generation');
  if (prev.generation === 0 && values.length)
    bad.push('generation 0 with allocations');
  const epochs = prev.allocated_epoch_by_key;
  if (values.length || epochs !== undefined) {
    if (!isObj(epochs)) bad.push('missing/invalid allocated_epoch_by_key');
    else {
      if (Object.keys(epochs).sort().join('\0')
        !== Object.keys(alloc).sort().join('\0'))
        bad.push('allocated_epoch_by_key keys != allocated_by_key keys');
      for (const [k, v] of Object.entries(epochs))
        if (!(v === null || (Number.isInteger(v) && v >= 0)))
          bad.push(`invalid allocated epoch for ${k}`);
    }
  }
  if (prev.wake_walls !== undefined
    && (!Array.isArray(prev.wake_walls)
      || prev.wake_walls.some((v) => !Number.isFinite(v) || v < 0)))
    bad.push('invalid wake_walls');
  for (const f of ['allocated_wall', 'last_wake_wall', 'converged_wall'])
    if (prev[f] !== undefined && (!Number.isFinite(prev[f]) || prev[f] < 0))
      bad.push(`invalid ${f}`);
  if (prev.last_wake_wall !== undefined && Array.isArray(prev.wake_walls)
    && prev.wake_walls.length
    && prev.last_wake_wall !== Math.max(...prev.wake_walls))
    bad.push('last_wake_wall inconsistent with wake_walls');
  for (const f of ['key', 'desired', 'hash'])
    if (prev[f] !== undefined && typeof prev[f] !== 'string')
      bad.push(`invalid ${f}`);
  return bad;
}
// Mirror of final/src authority.mjs readClaimState corrupt shape
// (lease/authorization_id presence is judged incompatible by the
// caller; their inner validity does not rescue admission).
function validateClaim(cur) {
  const bad = [];
  if (!Number.isInteger(cur.generation) || cur.generation < 1)
    bad.push('missing/invalid generation');
  if (typeof cur.key !== 'string' || !cur.key) bad.push('missing/invalid key');
  if (cur.tombstones !== undefined
    && (!isObj(cur.tombstones)
      || Object.values(cur.tombstones)
        .some((v) => !Number.isInteger(v) || v < 1)))
    bad.push('invalid tombstones');
  if (cur.authorization_id !== undefined && cur.authorization_id !== null
    && (typeof cur.authorization_id !== 'string' || !cur.authorization_id))
    bad.push('invalid authorization_id');
  if (cur.released !== undefined && typeof cur.released !== 'boolean')
    bad.push('invalid released');
  if (cur.auth_epoch !== undefined && cur.auth_epoch !== null
    && (!Number.isInteger(cur.auth_epoch) || cur.auth_epoch < 0))
    bad.push('invalid auth_epoch');
  for (const f of ['claimed_wall', 'released_wall', 'deadline_wall'])
    if (cur[f] !== undefined && cur[f] !== null && !Number.isFinite(cur[f]))
      bad.push(`invalid ${f}`);
  if (!cur.released && (typeof cur.token !== 'string' || !cur.token
    || !Number.isFinite(cur.expires_wall)))
    bad.push('unreleased claim missing token/expires_wall');
  return bad;
}
// final/src termination.mjs readTerminationFacts treats a fact
// without a known category as corrupt/blocking; ADMIT additionally
// requires the writer-complete shape (finite wall; typed optional
// fields; no unknown fields) so pure legacy is provable.
function validateTerminationFact(t) {
  const bad = [];
  if (!isObj(t)) return ['not an object'];
  if (!TERMINATION_CATEGORIES.includes(t.category))
    bad.push('missing/unknown category');
  if (!Number.isFinite(t.wall) || t.wall <= 0)
    bad.push('missing/invalid wall');
  if (t.epoch !== undefined && t.epoch !== null
    && (!Number.isInteger(t.epoch) || t.epoch < 0)) bad.push('invalid epoch');
  if (t.pid !== undefined && t.pid !== null
    && (!Number.isInteger(t.pid) || t.pid <= 0)) bad.push('invalid pid');
  if (t.reason !== undefined && t.reason !== null
    && typeof t.reason !== 'string') bad.push('invalid reason');
  for (const k of Object.keys(t))
    if (!TERMINATION_FIELDS.has(k)) bad.push(`unknown field ${k}`);
  return bad;
}

export function checkRollbackAdmission({ runDir, config = null,
  now = Date.now(), requireQuiesced = false, target = 'frozen' } = {}) {
  if (!runDir || typeof runDir !== 'string')
    throw Object.assign(new Error('runDir required'), { code: 'usage' });
  if (target !== 'frozen')
    throw Object.assign(new Error(`unsupported target ${target}`), { code: 'usage' });
  const ex = join(runDir, 'exchange');
  const reasons = [];
  const notes = [];
  const incompatible = (code, detail) =>
    reasons.push({ code, class: 'incompatible', detail });
  const unproven = (code, detail) =>
    reasons.push({ code, class: 'unproven', detail });
  const facts = {};

  // --- config the old code would actually run with ---
  const deadlineWall = config?.deadlineWall;
  if (!Number.isFinite(deadlineWall))
    unproven('config-deadline-unproven',
      'config.deadlineWall missing/non-finite; old gate judgement cannot be reproduced');
  if (config?.authorizationId !== undefined && config?.authorizationId !== null)
    incompatible('config-authorization-id',
      'config carries candidate authorizationId the frozen reader ignores; use the legacy config (same deadline) for old code');

  // --- version marker (explicit min-reader floor) ---
  const marker = readJson(join(ex, FORMAT_MARKER_FILE));
  facts.format_marker = marker.status;
  if (marker.status === 'corrupt')
    unproven('format-marker-corrupt', marker.error);
  else if (marker.status === 'present') {
    const m = marker.value;
    if (!m || typeof m !== 'object' || Array.isArray(m)
      || m.version !== 1 || typeof m.min_reader !== 'string')
      unproven('format-marker-invalid', 'marker shape not recognized');
    else
      // a real relation that entered candidate migration
      // (marker durable) must never restart frozen code, whatever
      // min_reader claims; ADMIT is only for provably pure legacy.
      incompatible('format-marker-present',
        `min_reader=${m.min_reader} format=${m.format || '?'}; relation entered candidate migration, frozen reader must not start`);
  } else notes.push('format marker absent: proves nothing; fact scan decides');

  // --- candidate-only authority files the frozen reader ignores ---
  const registry = readJson(join(runDir, 'mrb.genesis-registry.json'));
  facts.genesis_registry = registry.status;
  if (registry.status !== 'absent')
    incompatible('genesis-registry-present',
      `status=${registry.value?.status || registry.status}; frozen reader ignores genesis fact (epoch/state loss would be misjudged)`);
  const authorization = readJson(join(ex, 'mrb.authorization.json'));
  facts.authorization_record = authorization.status;
  if (authorization.status !== 'absent')
    incompatible('authorization-record-present',
      'candidate tenure record (authorization_id+deadline) is ignored by frozen gate; config deadline edits/clock rollback would resurrect the tenure');

  // --- generation state ---
  const state = readJson(join(ex, 'mrb.reconcile-state.json'));
  facts.generation_state = state.status;
  let stateValue = null;
  if (state.status === 'corrupt')
    unproven('generation-state-corrupt', state.error);
  else if (state.status === 'present') {
    stateValue = state.value;
    const stateProblems = validateLegacyState(stateValue);
    if (stateProblems.length)
      unproven('generation-state-invalid',
        `state fails candidate fact-validity contract: ${stateProblems.join('; ')}`);
    else {
      for (const f of CANDIDATE_STATE_FIELDS)
        if (stateValue[f] !== undefined)
          incompatible(`state-candidate-field-${f}`,
            'frozen state reader rejects unknown field (recovery paths throw/state-corrupt) while gate/management paths ignore state and judge running');
      for (const k of Object.keys(stateValue))
        if (!LEGACY_STATE_FIELDS.has(k) && !CANDIDATE_STATE_FIELDS.includes(k))
          unproven(`state-unknown-field-${k}`, 'unknown state field; frozen reader would throw');
      if (Array.isArray(stateValue.wake_walls)
        && stateValue.wake_walls.some((w) => Number.isFinite(w) && w > now))
        notes.push('wake_walls in future relative to now (wall rollback?): frozen filter retains them, budget not released');
    }
  }

  // --- recovery claim ---
  const claim = readJson(join(ex, 'mrb.recovery-claim.json'));
  facts.recovery_claim = claim.status;
  let claimValue = null;
  if (claim.status === 'corrupt')
    unproven('recovery-claim-corrupt', claim.error);
  else if (claim.status === 'present') {
    claimValue = claim.value;
    if (!claimValue || typeof claimValue !== 'object' || Array.isArray(claimValue))
      unproven('recovery-claim-invalid', 'claim is not an object');
    else {
      const claimProblems = validateClaim(claimValue);
      if (claimProblems.length)
        unproven('recovery-claim-invalid',
          `claim fails candidate fact-validity contract: ${claimProblems.join('; ')}`);
      for (const k of Object.keys(claimValue))
        if (!CLAIM_FIELDS.has(k))
          unproven(`recovery-claim-unknown-field-${k}`,
            'unknown claim field; pure-legacy shape unproven');
      if (claimValue.lease !== undefined)
        incompatible('claim-lease-present',
          'monotonic lease ignored by frozen reader; wall expiry alone would judge claim liveness/release');
      if (claimValue.authorization_id !== undefined)
        incompatible('claim-authorization-id-present',
          'claim tenure binding ignored by frozen reader');
    }
  }

  // --- authorization epoch ---
  const epoch = readJson(join(ex, 'mrb.authorization-epoch.json'));
  facts.authorization_epoch = epoch.status;
  if (epoch.status === 'corrupt')
    unproven('authorization-epoch-corrupt', epoch.error);
  else if (epoch.status === 'present') {
    if (!epoch.value || !Number.isInteger(epoch.value.epoch) || epoch.value.epoch < 0)
      unproven('authorization-epoch-invalid', 'epoch shape invalid');
    else if (CANDIDATE_EPOCH_REASONS.includes(epoch.value.reason))
      incompatible('epoch-candidate-reason',
        `epoch reason=${epoch.value.reason} was written by candidate genesis/adopt`);
  }

  // --- termination facts / clearance / history ---
  const termFacts = [];
  const termMain = readJson(join(ex, 'mrb.termination.json'));
  facts.termination_main = termMain.status;
  if (termMain.status === 'corrupt')
    unproven('termination-main-corrupt', termMain.error);
  else if (termMain.status === 'present') {
    const problems = validateTerminationFact(termMain.value);
    if (problems.length)
      unproven('termination-invalid',
        `main termination fact incomplete/illegal: ${problems.join('; ')}`);
    else termFacts.push({ source: 'main', ...termMain.value });
  }
  const termIntent = readLines(join(ex, 'mrb.termination-intent.jsonl'));
  facts.termination_intent = termIntent.status;
  if (termIntent.status === 'corrupt')
    unproven('termination-intent-corrupt', termIntent.error);
  for (const line of termIntent.lines) {
    try {
      const v = JSON.parse(line);
      const problems = validateTerminationFact(v);
      if (problems.length)
        unproven('termination-invalid',
          `intent termination fact incomplete/illegal: ${problems.join('; ')}`);
      else termFacts.push({ source: 'intent', ...v });
    } catch { unproven('termination-intent-line-corrupt', 'unparseable intent line'); }
  }
  for (const f of termFacts) {
    if (f.category === 'deadline')
      incompatible('deadline-terminal-fact',
        `${f.source} deadline fact (${f.authorization_id ? 'bound authorization_id=' + f.authorization_id : 'legacy unbound'}): frozen gate ignores it when wall<=config deadline (resurrection) and frozen q1 opening cleanup deletes it (witness destruction)`);
    else if (f.authorization_id !== undefined || f.deadline_wall_ms !== undefined)
      incompatible('termination-candidate-fields',
        `${f.source} ${f.category} fact carries authorization binding frozen identity does not cover`);
  }
  const clearance = readJson(join(ex, 'mrb.termination-clearance.json'));
  facts.termination_clearance = clearance.status;
  if (clearance.status !== 'absent')
    incompatible('termination-clearance-present',
      'clearance identity hash differs between candidate (binds authorization fields) and frozen readers; a clearance committed by one reader has no effect / wrong effect under the other');
  const history = readLines(join(ex, 'mrb.termination-history.jsonl'));
  facts.termination_history = history.status;
  for (const line of history.lines) {
    try {
      const h = JSON.parse(line);
      if (!h || typeof h !== 'object' || Array.isArray(h))
        unproven('termination-history-invalid', 'history line is not an object');
      else if (h.authorization_id !== undefined || h.deadline_wall_ms !== undefined)
        incompatible('termination-history-candidate-fields',
          'history archive carries candidate-bound fact identity');
    } catch { unproven('termination-history-line-corrupt', 'unparseable history line'); }
  }

  // --- ledger / anchor ---
  const ledgerPath = join(runDir, 'mrb.ledger.jsonl');
  const anchorPath = join(runDir, 'mrb.anchor.json');
  const ledgerPresent = nonempty(ledgerPath);
  const anchorPresent = existsSync(anchorPath);
  facts.ledger = ledgerPresent ? 'present' : 'absent';
  facts.anchor = anchorPresent ? 'present' : 'absent';
  if (ledgerPresent !== anchorPresent)
    unproven('ledger-anchor-single-absent',
      'single ledger/anchor loss: candidate HOLDs, frozen store judgement differs');
  if (ledgerPresent) {
    const ledger = readLines(ledgerPath);
    if (ledger.status === 'corrupt')
      unproven('ledger-corrupt', ledger.error);
    for (const line of ledger.lines) {
      let r;
      try { r = JSON.parse(line); }
      catch { unproven('ledger-line-corrupt', 'unparseable ledger line'); continue; }
      if (r?.kind === 'mrb.genesis') {
        incompatible('ledger-genesis-record',
          'candidate genesis ledger record present; relation was materialized by candidate');
        break; // already HOLD; no need to scan the rest of the ledger
      }
    }
  }

  // --- missing-authority witnesses (old code would reset) ---
  const stopPresent = existsSync(join(ex, 'mrb.stop-requested'));
  facts.stop_requested = stopPresent;
  const bootstrap = readJson(join(ex, 'mrb.bootstrap-responsibility.json'));
  facts.bootstrap_responsibility = bootstrap.status;
  const operatedWitness = ledgerPresent || anchorPresent
    || claim.status !== 'absent' || termFacts.length > 0
    || bootstrap.status !== 'absent'
    || registry.status !== 'absent' || authorization.status !== 'absent';
  if (state.status === 'absent' && operatedWitness)
    unproven('generation-state-absent-with-witness',
      'operated relation without generation state: frozen allocate would re-mint generation 1');
  const epochReferenced = (stateValue && (stateValue.generation > 0
      || Object.values(stateValue.allocated_epoch_by_key || {})
        .some((v) => Number.isInteger(v) && v > 0)))
    || (claimValue && Number.isInteger(claimValue.auth_epoch)
      && claimValue.auth_epoch > 0);
  if (epoch.status === 'absent' && epochReferenced)
    unproven('authorization-epoch-absent-with-reference',
      'surviving facts reference an advanced epoch but epoch file is absent: frozen gate reads epoch 0 and judges running, candidate HOLDs');

  // --- quiesce (pre-rollback phase only; see REPORT) ---
  let quiesce = null;
  if (requireQuiesced) {
    const blockers = [];
    if (!stopPresent) blockers.push('stop-requested absent (not paused)');
    if (claimValue && !claimValue.released
      && Number.isFinite(claimValue.expires_wall)
      && claimValue.expires_wall > now)
      blockers.push('unreleased claim with future wall expiry');
    for (const pidFile of ['host.pid', 'supervisor.pid']) {
      try {
        const pid = Number(readFileSync(join(runDir, pidFile), 'utf8'));
        if (pidAlive(pid)) blockers.push(`${pidFile} pid ${pid} alive`);
      } catch { /* absent */ }
    }
    const hb = readJson(join(ex, 'mrb.watcher-heartbeat.json'));
    if (hb.status === 'present' && pidAlive(hb.value?.pid)
      && Number.isFinite(hb.value?.wall) && now - hb.value.wall <= 10000)
      blockers.push(`watcher heartbeat fresh, pid ${hb.value.pid} alive`);
    quiesce = { required: true, quiesced: blockers.length === 0, blockers,
      caveat: 'pid liveness is observation (pid reuse possible), not proof' };
    if (blockers.length)
      unproven('not-quiesced', blockers.join('; '));
  }

  const decision = reasons.length ? 'hold' : 'admit';
  return {
    decision,
    target,
    run_dir: runDir,
    checked_wall: now,
    deadline_wall: Number.isFinite(deadlineWall) ? deadlineWall : null,
    reasons,
    notes,
    facts,
    ...(quiesce ? { quiesce } : {}),
    disposition: decision === 'admit'
      ? 'frozen code may be started/managed; re-run this check at every old start (ExecCondition) because facts may change'
      : 'HOLD: do not start or manage with frozen code (pause/stop/status only); keep facts untouched (no snapshot restore, no field stripping, no witness deletion); forward-fix by redeploying integration candidate or newer, then explicit new authorization if tenure expired',
  };
}

function main(argv) {
  const opt = {};
  const flags = new Set();
  for (let i = 0; i < argv.length; i++) {
    if (['--exec-condition', '--require-quiesced', '--human'].includes(argv[i])) {
      if (flags.has(argv[i])) {
        console.error(`duplicate argument ${argv[i]} refused`); process.exit(2);
      }
      flags.add(argv[i]);
    } else if (argv[i].startsWith('--')) {
      const k = argv[i].slice(2);
      if (k in opt) { // duplicate never last-wins
        console.error(`duplicate argument --${k} refused`); process.exit(2);
      }
      if (argv[i + 1] === undefined) {
        console.error(`argument --${k} requires a value`); process.exit(2);
      }
      opt[k] = argv[++i];
    }
    else { console.error(`unexpected argument ${argv[i]}`); process.exit(2); }
  }
  if (!opt['run-dir']) {
    console.error('usage: rollback-admission.mjs --run-dir <dir> [--config <config.json>] [--deadline-wall <ms>] [--require-quiesced] [--exec-condition] [--human] [--now-ms <ms>]');
    process.exit(2);
  }
  let config = {};
  if (opt.config) {
    try { config = JSON.parse(readFileSync(opt.config, 'utf8')); }
    catch (e) {
      console.log(JSON.stringify({ decision: 'hold', target: 'frozen',
        run_dir: opt['run-dir'],
        reasons: [{ code: 'config-unreadable', class: 'unproven',
          detail: String(e?.message || e) }] }, null, 2));
      process.exit(flags.has('--exec-condition') ? 1 : 4);
    }
  }
  if (opt['deadline-wall'] !== undefined)
    config = { ...config, deadlineWall: Number(opt['deadline-wall']) };
  if (opt['authorization-id'] !== undefined)
    config = { ...config, authorizationId: opt['authorization-id'] };
  if (config.runDir && config.runDir !== opt['run-dir']) {
    console.log(JSON.stringify({ decision: 'hold', target: 'frozen',
      run_dir: opt['run-dir'],
      reasons: [{ code: 'config-run-dir-mismatch', class: 'unproven',
        detail: `config runDir=${config.runDir} != --run-dir ${opt['run-dir']}` }] }, null, 2));
    process.exit(flags.has('--exec-condition') ? 1 : 4);
  }
  const result = checkRollbackAdmission({
    runDir: opt['run-dir'], config,
    now: opt['now-ms'] !== undefined ? Number(opt['now-ms']) : Date.now(),
    requireQuiesced: flags.has('--require-quiesced'),
  });
  if (flags.has('--human')) {
    console.log(`rollback admission: ${result.decision.toUpperCase()} target=frozen run_dir=${result.run_dir}`);
    for (const r of result.reasons) console.log(`  HOLD [${r.class}] ${r.code}: ${r.detail}`);
    for (const n of result.notes) console.log(`  note: ${n}`);
    console.log(`  disposition: ${result.disposition}`);
  } else console.log(JSON.stringify(result, null, 2));
  if (result.decision === 'admit') process.exit(0);
  if (flags.has('--exec-condition')) process.exit(1);
  process.exit(result.reasons.some((r) => r.class === 'incompatible') ? 3 : 4);
}

if (import.meta.url === `file://${process.argv[1]}`) main(process.argv.slice(2));
