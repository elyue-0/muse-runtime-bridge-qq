#!/usr/bin/env node
// MRB-X first-batch integration candidate: F01 authority facts +
// F02 time semantics wired (2026-12-13). Independent candidate,
// NOT deployed. Production NO-GO. Unified lock order:
// termination (clearance/persist only, outermost) -> epoch ->
// state -> claim. F02 wiring-design old lock order is superseded.
// Rollback is fact-preserving (see MIGRATION-ROLLBACK.md): code
// rollback never revokes generation/budget/claim/tombstone/
// authorization facts; an old reader that rejects new fields
// HOLDs fail-closed. No field stripping, no snapshot restore.
// Mint budget consumption and claim generation are separate:
// a lease-issuance failure at claim time neither refunds the
// durable wake budget nor burns/unmints the allocated generation.
// Based on F01 candidate (isolated, 2026-12-13).
// Independent implementation informed by formal-v1/candidate-recovery
// (read-only reference). NOT integrated, NOT deployed. Production NO-GO.
//
// Mechanisms (third-batch accepted set, engineered here):
//  A. Genesis pre-materialization: state gen0 + epoch0 durable at
//     relation creation; thereafter absence is loss, not initial.
//  B. Authority-missing guard at the single eligibility point:
//     witnesses are pre-existing facts only (no redundant storage).
//  C. Epoch reason='pause' witnesses stop-requested loss (reader only;
//     pause writes stop first then bumps, resume bumps then unlinks).
//  D. Release clears the completed allocation in state; that durable
//     state write is the release commit point, claim tombstone second.
//  E. state.claimed_by_key[key]={generation,expires_wall} is a
//     necessary authority field. Claim publish order is marker FIRST
//     (durable: tmp+fsync+rename+dir-fsync), claim file SECOND
//     (durable), token returned only after both. Same-generation
//     re-execution after claim-file loss is refused, never a default
//     residual; recovery is a new generation via the gate.
// Lock order: epoch -> state(alloc) -> claim. EVERY authority write
// path (genesis/adopt/gate/allocate/claim/release/bump/pause/resume)
// takes the epoch lock outermost, so pause/resume are serialized
// against mint/claim/release: a claim either completes under the old
// tenure (then verify fences it after the bump) or starts after the
// pause and is refused. No token is issued after a completed pause.
// Verify is lockless read-only (check-to-act remains the caller's
// re-verification duty, as in the frozen design).
//
// F01-R01 fix (2026-12-13): epoch absence is NEVER silently treated
// as epoch 0 by a write path. bump/pause/resume classify authority
// inside the locks before any write and refuse (zero mutation) when
// the epoch file is missing but a trusted persistent genesis fact
// (registry, below) or surviving epoch references prove it existed.
// genesisKnown is derived ONLY from the durable genesis registry
// file written at genesis commit (or explicit adopt / observed
// operated pair registration); a caller-supplied genesisKnown
// option is accepted for API compatibility and IGNORED.
//
// INT-F01-01 fix (2026-12-13): the authorization record
// (exchange/mrb.authorization.json) is an F01 authority file.
// Its absence is classified from surviving persistent facts
// (classifyAuthorizationAbsence): initial / genesis-pristine /
// legacy-migration / absent-with-witness. Only legit first
// initialization (materializeGenesis), genesis-pristine
// completion via explicit materialize/adopt, provably-legacy
// stock migration, and explicit newAuthorization may create it.
// Operated single-file loss HOLDs on every read / management /
// initialization / recovery write path; no path auto-synthesizes
// a tenure identity to clear the HOLD (a synthesized identity
// would orphan the deadline terminal fact bound to the lost id
// and revive expiry after wall rollback).
import { readFileSync, writeFileSync, existsSync, readdirSync, renameSync,
  mkdirSync, openSync, closeSync, unlinkSync, fsyncSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { issueLease, verifyLease, evaluateDeadline, observeExpiry,
  evaluateWakeAdmission, DEADLINE_STATES } from './time-semantics.mjs';
import { realClock, clockAt } from './clock.mjs';
import { Store } from './store.mjs';
import { readTerminationFacts as readTermFactsShared,
  persistDeadlineTerminal } from './termination.mjs';

// ---- fault-injection hook (tests only; null in normal operation) ----
// Points: '<label>:tmp-written' | '<label>:renamed' | '<label>:dir-synced'
// plus semantic points. Hook may kill the process, throw, or return
// { failDirSync: true } to simulate a directory-fsync refusal.
let faultHook = null;
export function __setFaultHook(fn) { faultHook = fn; }
function point(name) { return faultHook ? faultHook(name) : null; }

// ---- flock (same primitive/shape as frozen src/file-lock.mjs) ----
export function acquireFileLock(lock, waitSec = 10) {
  const lockPath = `${lock}.flock`;
  mkdirSync(dirname(lockPath), { recursive: true });
  const fd = openSync(lockPath, 'a+');
  const r = spawnSync('flock', ['-w', String(waitSec), '3'],
    { stdio: ['ignore', 'ignore', 'pipe', fd], encoding: 'utf8' });
  if (r.status !== 0) {
    try { closeSync(fd); } catch { /* not held */ }
    throw new Error(`MRB-E-FLOCK: ${lockPath} status=${r.status} ${r.stderr || ''}`);
  }
  let released = false;
  return () => { if (!released) { released = true;
    try { closeSync(fd); } catch { /* released in-kernel */ } } };
}
export function withFileLock(lock, fn, waitSec = 10) {
  const release = acquireFileLock(lock, waitSec);
  try { return fn(); } finally { release(); }
}

// ---- durable atomic JSON publish ----
// Durability boundary: tmp file fsync -> rename -> directory fsync.
// Before the directory fsync completes, a power loss may revert the
// rename; after it, the publish is durable under POSIX/btrfs/ext4
// assumptions (true power-loss behaviour is not proven here).
// Returns { dirSynced }; callers must not treat dirSynced=false as
// committed-and-known: the rename may or may not survive.
export function fsyncDir(dir) {
  try { const fd = openSync(dir, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); } return true; }
  catch { return false; }
}
export function atomicWriteJsonDurable(path, obj, label = 'write') {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(obj));
  const fd = openSync(tmp, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
  point(`${label}:tmp-written`);
  renameSync(tmp, path);
  const inj = point(`${label}:renamed`);
  const dirSynced = inj?.failDirSync ? false : fsyncDir(dirname(path));
  if (dirSynced) point(`${label}:dir-synced`);
  return { dirSynced };
}

// ---- layout ----
export function layout(runDir) {
  const ex = join(runDir, 'exchange');
  return { runDir, ex,
    stateFile: join(ex, 'mrb.reconcile-state.json'),
    claimFile: join(ex, 'mrb.recovery-claim.json'),
    epochFile: join(ex, 'mrb.authorization-epoch.json'),
    stopFile: join(ex, 'mrb.stop-requested'),
    ledgerFile: join(runDir, 'mrb.ledger.jsonl'),
    anchorFile: join(runDir, 'mrb.anchor.json'),
    registryFile: join(runDir, 'mrb.genesis-registry.json'),
    markerFile: join(ex, 'mrb.format-version.json'),
    authorizationFile: join(ex, 'mrb.authorization.json') };
}
const stateLock = (l) => `${l.stateFile}.alloc-lock`;
const claimLock = (l) => `${l.claimFile}.lock`;
const epochLock = (l) => join(l.ex, 'mrb.authorization-epoch.lock');
function readJson(path, dflt = null) {
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return dflt; }
}

// ---- generation state reader (legacy-aware) ----
// Legacy format lacks claimed_by_key (frozen writer). Candidate
// format requires it once migrated; absence means "not yet migrated",
// never "nothing was ever claimed". The frozen reader rejects the
// candidate field (unknown-field whitelist) — downgrade is fail-closed
// corrupt, not silent; see REPORT rollback section.
const STATE_FIELDS = new Set(['generation', 'allocated_by_key',
  'allocated_epoch_by_key', 'allocated_authorization_by_key',
  'claimed_by_key', 'wake_walls',
  'key', 'desired', 'hash', 'allocated_wall', 'last_wake_wall', 'converged_wall']);
export function validLeaseShape(lease) {
  return !!lease && typeof lease === 'object' && !Array.isArray(lease)
    && lease.kind === 'lease'
    && typeof lease.boot_id === 'string' && lease.boot_id.length > 0
    && Number.isFinite(lease.claimed_boottime_ms) && lease.claimed_boottime_ms >= 0
    && Number.isFinite(lease.duration_ms) && lease.duration_ms > 0
    && Number.isFinite(lease.expires_boottime_ms)
    && lease.expires_boottime_ms === lease.claimed_boottime_ms + lease.duration_ms
    && (lease.issued_wall_ms === null || lease.issued_wall_ms === undefined
      || Number.isFinite(lease.issued_wall_ms));
}
const leaseEqual = (a, b) => validLeaseShape(a) && validLeaseShape(b)
  && a.boot_id === b.boot_id
  && a.claimed_boottime_ms === b.claimed_boottime_ms
  && a.duration_ms === b.duration_ms
  && a.expires_boottime_ms === b.expires_boottime_ms
  && (a.holder ?? null) === (b.holder ?? null);
export function parseGenerationState(stateFile) {
  if (!existsSync(stateFile)) return { state: null, legacy: false, absent: true };
  let prev;
  try { prev = JSON.parse(readFileSync(stateFile, 'utf8')); }
  catch { throw new Error('MRB-E-STATE-CORRUPT: generation state unparseable'); }
  const corrupt = (why) => { throw new Error(`MRB-E-STATE-CORRUPT: generation state ${why}`); };
  if (!prev || typeof prev !== 'object' || Array.isArray(prev)) corrupt('not an object');
  for (const k of Object.keys(prev)) if (!STATE_FIELDS.has(k)) corrupt(`unknown field ${k}`);
  if (!Number.isInteger(prev.generation) || prev.generation < 0
    || prev.generation >= Number.MAX_SAFE_INTEGER)
    corrupt('missing/invalid/overflow generation');
  const alloc = prev.allocated_by_key;
  if (!alloc || typeof alloc !== 'object' || Array.isArray(alloc))
    corrupt('missing/invalid allocated_by_key');
  const values = Object.values(alloc);
  for (const [k, v] of Object.entries(alloc)) {
    if (!k) corrupt('empty allocation key');
    if (!Number.isInteger(v) || v < 1 || v >= Number.MAX_SAFE_INTEGER)
      corrupt(`invalid allocated generation for ${k}`);
    if (v > prev.generation) corrupt(`allocated ${k}=${v} above generation=${prev.generation}`);
  }
  if (new Set(values).size !== values.length) corrupt('duplicate allocated generation');
  if (prev.generation === 0 && values.length) corrupt('generation 0 with allocations');
  const epochs = prev.allocated_epoch_by_key;
  if (values.length || epochs !== undefined) {
    if (!epochs || typeof epochs !== 'object' || Array.isArray(epochs))
      corrupt('missing/invalid allocated_epoch_by_key');
    if (Object.keys(epochs).sort().join('\0') !== Object.keys(alloc).sort().join('\0'))
      corrupt('allocated_epoch_by_key keys != allocated_by_key keys');
    for (const [k, v] of Object.entries(epochs))
      if (!(v === null || (Number.isInteger(v) && v >= 0)))
        corrupt(`invalid allocated epoch for ${k}`);
  }
  const legacy = prev.claimed_by_key === undefined;
  if (!legacy) {
    const claimed = prev.claimed_by_key;
    if (!claimed || typeof claimed !== 'object' || Array.isArray(claimed))
      corrupt('invalid claimed_by_key');
    const cvals = [];
    for (const [k, v] of Object.entries(claimed)) {
      if (!k || !v || typeof v !== 'object' || Array.isArray(v))
        corrupt(`invalid claimed marker for ${k}`);
      for (const f of Object.keys(v))
        if (!['generation', 'expires_wall', 'legacy_unproven', 'lease'].includes(f))
          corrupt(`unknown claimed marker field ${f}`);
      if (!Number.isInteger(v.generation) || v.generation < 1
        || v.generation > prev.generation)
        corrupt(`claimed generation for ${k} outside minted range`);
      if (!(v.expires_wall === null
        || (Number.isFinite(v.expires_wall) && v.expires_wall >= 0)))
        corrupt(`invalid claimed expires_wall for ${k}`);
      if (v.legacy_unproven !== undefined && v.legacy_unproven !== true)
        corrupt(`invalid legacy_unproven for ${k}`);
      if (v.lease !== undefined && !validLeaseShape(v.lease))
        corrupt(`invalid claimed lease for ${k}`);
      // A marker above the live allocation for the same key is
      // impossible: allocation is the latest mint for the key and a
      // claim can only bind the then-latest allocation. (Allocation
      // absent = released/completed; marker below allocation = new
      // allocation not yet claimed.)
      if (alloc[k] !== undefined && v.generation > alloc[k])
        corrupt(`claimed ${k}=${v.generation} above allocated ${alloc[k]}`);
      cvals.push(v.generation);
    }
    if (new Set(cvals).size !== cvals.length) corrupt('duplicate claimed generation');
    if (prev.generation === 0 && cvals.length) corrupt('generation 0 with claimed markers');
  }
  const allocAuth = prev.allocated_authorization_by_key;
  if (allocAuth !== undefined) {
    if (!allocAuth || typeof allocAuth !== 'object' || Array.isArray(allocAuth))
      corrupt('invalid allocated_authorization_by_key');
    for (const [k, v] of Object.entries(allocAuth))
      if (!(v === null || (typeof v === 'string' && v)))
        corrupt(`invalid allocated authorization for ${k}`);
  }
  if (prev.wake_walls !== undefined
    && (!Array.isArray(prev.wake_walls)
      || prev.wake_walls.some((v) => !Number.isFinite(v) || v < 0)))
    corrupt('invalid wake_walls');
  for (const f of ['allocated_wall', 'last_wake_wall', 'converged_wall'])
    if (prev[f] !== undefined && (!Number.isFinite(prev[f]) || prev[f] < 0))
      corrupt(`invalid ${f}`);
  if (prev.last_wake_wall !== undefined && Array.isArray(prev.wake_walls)
    && prev.wake_walls.length && prev.last_wake_wall !== Math.max(...prev.wake_walls))
    corrupt('last_wake_wall inconsistent with wake_walls');
  for (const f of ['key', 'desired', 'hash'])
    if (prev[f] !== undefined && typeof prev[f] !== 'string') corrupt(`invalid ${f}`);
  return { state: prev, legacy, absent: false };
}
export function readGenerationState(stateFile) {
  const { state, absent } = parseGenerationState(stateFile);
  return absent ? {} : state;
}

export function readClaimState(claimFile) {
  if (!existsSync(claimFile)) return null;
  try {
    const cur = JSON.parse(readFileSync(claimFile, 'utf8'));
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)
      || !Number.isInteger(cur.generation) || cur.generation < 1
      || typeof cur.key !== 'string' || !cur.key
      || (cur.tombstones !== undefined
        && (typeof cur.tombstones !== 'object' || cur.tombstones === null
          || Array.isArray(cur.tombstones)
          || Object.values(cur.tombstones).some((v) => !Number.isInteger(v) || v < 1)))
      || (cur.lease !== undefined && !validLeaseShape(cur.lease))
      || (cur.authorization_id !== undefined && cur.authorization_id !== null
        && (typeof cur.authorization_id !== 'string' || !cur.authorization_id))
      || (!cur.released && (typeof cur.token !== 'string' || !cur.token
        || !Number.isFinite(cur.expires_wall)))) return { corrupt: true };
    return cur;
  } catch { return { corrupt: true }; }
}

// ---- epoch record ----
export function readEpochRecord(ex) {
  const p = join(ex, 'mrb.authorization-epoch.json');
  if (!existsSync(p)) return { absent: true, epoch: 0, reason: null, corrupt: false };
  try {
    const t = JSON.parse(readFileSync(p, 'utf8'));
    if (!t || !Number.isInteger(t.epoch) || t.epoch < 0)
      return { absent: false, epoch: null, reason: null, corrupt: true };
    return { absent: false, epoch: t.epoch,
      reason: typeof t.reason === 'string' ? t.reason : null, corrupt: false };
  } catch { return { absent: false, epoch: null, reason: null, corrupt: true }; }
}
export const EPOCH_REASONS = ['genesis', 'adopted-genesis', 'pause', 'resume',
  'clear-fatal', 'materialize-resume', 'authorization-change'];

// ---- genesis registry: the trusted persistent genesis fact ----
// Written durably by materializeGenesis (intent first, complete at
// commit), by explicit adoptGenesis, or when a write path observes
// an already-operated state+epoch pair with no registry yet
// (observed-operated registration records an observed fact; it
// rewrites no authority file). genesisKnown === (status complete).
// Intent means genesis creation started but did not commit: every
// eligibility/write path HOLDs until materialize/adopt completes
// it, so a relation can never operate before genesis is complete
// and later claim its epoch loss was an incomplete genesis.
export function readGenesisRegistry(runDir) {
  const p = layout(runDir).registryFile;
  if (!existsSync(p)) return { status: 'absent', incarnation: null, mode: null };
  try {
    const t = JSON.parse(readFileSync(p, 'utf8'));
    if (!t || t.version !== 1
      || !['intent', 'complete'].includes(t.status)
      || !Number.isInteger(t.incarnation) || t.incarnation < 1)
      return { status: 'corrupt', incarnation: null, mode: null };
    return { status: t.status, incarnation: t.incarnation,
      mode: typeof t.mode === 'string' ? t.mode : null };
  } catch { return { status: 'corrupt', incarnation: null, mode: null }; }
}
function writeRegistry(l, status, incarnation, mode, now) {
  const r = atomicWriteJsonDurable(l.registryFile,
    { version: 1, status, incarnation, mode, wall: now },
    status === 'intent' ? 'genesis-registry-intent' : 'genesis-registry');
  // Registry is a candidate-only fact: the format marker (explicit
  // min-reader floor for rollback admission) must be durable with
  // it. Registry first, marker second: a crash between them leaves
  // the registry witness, which rollback admission also HOLDs on;
  // marker failure reports durability-unproven so callers retry
  // through the intent/complete path instead of proceeding.
  if (r.dirSynced && !ensureFormatMarker(l, now))
    return { dirSynced: false };
  return r;
}
// Format-version marker (INT-RB-01): exchange/mrb.format-version.json
// {version:1, format:'mrb-x-integration-1', min_reader:'integration-1'}.
// Written durably before/with the first candidate-only fact on every
// write path (registry, authorization record, legacy state
// migration, deadline terminal). Unmodified frozen code does not
// read it; it is the explicit floor for the independent rollback
// admission checker, whose fact scan also HOLDs when the marker is
// absent but candidate-only facts exist (pre-marker builds). The
// marker is NOT an authority witness: marker-only presence (crash
// after marker, before the fact) must not block candidate genesis,
// while rollback admission HOLDs on it (safe direction).
export function ensureFormatMarker(lOrRunDir, now = Date.now()) {
  const l = typeof lOrRunDir === 'string' ? layout(lOrRunDir) : lOrRunDir;
  try {
    if (existsSync(l.markerFile)) {
      const m = JSON.parse(readFileSync(l.markerFile, 'utf8'));
      return !!m && m.version === 1 && m.min_reader === 'integration-1';
    }
  } catch { return false; }
  mkdirSync(l.ex, { recursive: true });
  return atomicWriteJsonDurable(l.markerFile,
    { version: 1, format: 'mrb-x-integration-1',
      min_reader: 'integration-1', wall: now },
    'format-marker').dirSynced;
}

// ---- termination facts: shared reader in termination.mjs ----
// Identity binds authorization_id + deadline_wall_ms for deadline
// facts; clearance never clears a deadline terminal fact (enforced
// in the shared reader/cleanup, not only here).
export const BLOCKING = ['fatal', 'consumed', 'corrupt'];
export function readTerminationFacts(ex) { return readTermFactsShared(ex); }
export function readTermination(ex) {
  const facts = readTerminationFacts(ex).filter((f) => !f.cleared);
  if (!facts.length) return { category: 'unknown', epoch: null };
  const blocking = facts.filter((f) => BLOCKING.includes(f.category));
  const pool = blocking.length ? blocking : facts;
  return pool.sort((a, b) => (b.wall || 0) - (a.wall || 0))[0];
}
// Deadline terminal fact for a tenure, in F02 shape. A deadline
// fact without authorization binding is legacy-unbound: it is
// returned as a sentinel so callers HOLD for manual mapping
// instead of guessing its tenure (never default-allow, never
// default-block a new tenure).
export function deadlineTerminalFact(ex, authorizationId) {
  const facts = readTerminationFacts(ex)
    .filter((f) => f.category === 'deadline' && !f.cleared);
  const bound = facts.filter((f) => f.authorization_id);
  const mine = bound.find((f) => f.authorization_id === authorizationId);
  if (mine) return { kind: 'deadline-expired',
    authorization_id: mine.authorization_id,
    deadline_wall_ms: mine.deadline_wall_ms,
    observed_wall_ms: mine.wall };
  if (facts.some((f) => !f.authorization_id
    || !Number.isFinite(f.deadline_wall_ms)
    || !Number.isFinite(f.wall)))
    return { legacy_unbound: true };
  return null;
}

// ---- authority-missing guard ----
// Witness = pre-existing fact. Lock files are deliberately NOT
// witnesses: taking a lock on a fresh relation creates one, so
// lock-only presence must not HOLD a legit first initialization
// (crash after lock creation). Single-file loss in an operated
// relation always leaves a non-lock witness; lock-only + authority
// absent is either fresh or multi-file co-deletion (boundary).
const EXCHANGE_WITNESSES = ['mrb.reconcile-state.json', 'mrb.recovery-claim.json',
  'mrb.authorization-epoch.json', 'mrb.termination.json',
  'mrb.termination-intent.jsonl', 'mrb.termination-clearance.json',
  'mrb.termination-history.jsonl', 'mrb.stop-requested',
  'mrb.bootstrap-responsibility.json', 'mrb.authorization.json'];
export function witnesses(runDir) {
  const l = layout(runDir); const w = [];
  const nonempty = (p) => { try { return statSync(p).size > 0; } catch { return false; } };
  if (nonempty(l.ledgerFile)) w.push('ledger');
  if (existsSync(l.anchorFile)) w.push('anchor');
  if (existsSync(l.registryFile)) w.push('mrb.genesis-registry.json');
  for (const n of EXCHANGE_WITNESSES)
    if (existsSync(join(l.ex, n))) w.push(n);
  return w;
}
// Highest authorization epoch referenced by surviving facts; >0
// proves an epoch file existed (epoch only advances by writing it).
function epochReference(l, parsed, claim) {
  let ref = 0;
  const st = parsed.state;
  if (st) for (const v of Object.values(st.allocated_epoch_by_key || {}))
    if (Number.isInteger(v)) ref = Math.max(ref, v);
  if (claim && !claim.corrupt && Number.isInteger(claim.auth_epoch))
    ref = Math.max(ref, claim.auth_epoch);
  for (const f of readTerminationFacts(l.ex))
    if (Number.isInteger(f.epoch)) ref = Math.max(ref, f.epoch);
  const resp = readJson(join(l.ex, 'mrb.bootstrap-responsibility.json'), null);
  if (resp && Number.isInteger(resp.auth_epoch)) ref = Math.max(ref, resp.auth_epoch);
  const clr = readJson(join(l.ex, 'mrb.termination-clearance.json'), null);
  if (clr && Number.isInteger(clr.epoch)) ref = Math.max(ref, clr.epoch);
  return ref;
}
export function classifyAuthority(runDir, _opts = {}) {
  // _opts.genesisKnown is deliberately IGNORED: genesis knowledge
  // comes only from the durable registry fact, never a caller/test
  // parameter (F01-R01 contract).
  const l = layout(runDir);
  const w = witnesses(runDir);
  const registry = readGenesisRegistry(runDir);
  const genesisKnown = registry.status === 'complete';
  const holds = [];
  if (registry.status === 'corrupt') holds.push('genesis-registry-corrupt');
  if (registry.status === 'intent') holds.push('genesis-incomplete');
  let parsed = { state: null, legacy: false, absent: true };
  try { parsed = parseGenerationState(l.stateFile); }
  catch (e) { holds.push(`state-corrupt:${e.message}`); }
  const epochRec = readEpochRecord(l.ex);
  if (epochRec.corrupt) holds.push('epoch-corrupt');
  const claim = readClaimState(l.claimFile);
  const stateAbsent = parsed.absent && !holds.some((h) => h.startsWith('state-corrupt'));
  // State must exist if generation-domain artifacts survive (claim /
  // responsibility carry generation knowledge) or the ledger pair
  // proves the relation operated (whole-exchange loss), or genesis
  // was pre-materialized (registry knowledge outside runDir).
  // Epoch/stop/termination alone do not prove state ever existed
  // (pause or fatal before the first detector mint is legitimate).
  const stateWitness = w.some((x) => ['ledger', 'anchor',
    'mrb.recovery-claim.json', 'mrb.bootstrap-responsibility.json'].includes(x));
  if (stateAbsent && (genesisKnown || stateWitness))
    holds.push('state-absent-with-witness');
  // Epoch must exist if genesis was pre-materialized, or surviving
  // facts reference epoch > 0. Legacy epoch-0 operation with no
  // epoch file (no formal act yet) is legitimate and proceeds.
  const ref = epochReference(l, parsed, claim);
  if (epochRec.absent && (genesisKnown || ref > 0))
    holds.push('epoch-absent-with-witness');
  // Stop-requested loss witnessed by already-persisted epoch reason.
  if (!existsSync(l.stopFile) && epochRec.reason === 'pause')
    holds.push('stop-absent-but-epoch-reason-pause');
  // Ledger/anchor: single loss HOLDs (frozen Store semantics);
  // both absent with Host-operation witnesses HOLDs; both absent
  // with no Host witness is fresh or double-fault residual.
  const ledgerAbsent = !w.includes('ledger');
  const anchorAbsent = !w.includes('anchor');
  if (ledgerAbsent !== anchorAbsent) holds.push('ledger-anchor-single-absent');
  const hostWitness = w.some((x) => ['mrb.termination.json',
    'mrb.termination-intent.jsonl', 'mrb.termination-history.jsonl',
    'mrb.termination-clearance.json'].includes(x));
  if (ledgerAbsent && anchorAbsent && hostWitness)
    holds.push('ledger-absent-with-host-witness');
  // INT-F01-01: authorization-record absence/corruption is part
  // of the single classify judgment, so every path that consults
  // classify (gate / prepare / release / epoch guard) HOLDs on
  // operated loss without each re-deriving it. Bound-deadline-
  // fact-only absence is config-dependent (matching config id =
  // legacy migration completion) and is judged by the gate /
  // ensure paths that carry config, not here.
  const authAbsence = authorizationAbsence(l, { parsed, claim, epochRec,
    registry, witnessList: w,
    stateCorrupt: holds.some((h) => h.startsWith('state-corrupt')) });
  if (authAbsence.status === 'corrupt')
    holds.push('authorization-record-corrupt');
  else if (authAbsence.class === 'absent-with-witness'
    && authAbsence.classifyHold)
    holds.push('authorization-absent-with-witness');
  const operated = w.length > 0;
  return { verdict: holds.length ? 'HOLD' : operated ? 'operated' : 'initial',
    holds, witnesses: w, stateAbsent, epochAbsent: epochRec.absent,
    epoch: epochRec.epoch, epochReason: epochRec.reason, epochReference: ref,
    legacy: parsed.legacy, genesisKnown, genesisRegistry: registry,
    authorization: authAbsence };
}

// ---- genesis materialization / explicit adopt ----
// One contract for every path that can create a missing authority
// file (materialize / adopt / bump / pause / resume / gate mint):
// a missing file may be created only when surviving persistent
// facts prove it never existed (fresh, registry intent, or legacy
// epoch-never-advanced with ref 0 and no registry), or by explicit
// operator adopt in the narrow modes below. Runtime loss of a
// registered relation is HOLD + manual repair on EVERY path; no
// path resets epoch/generation to make the HOLD disappear.
const genesisState = () => ({ generation: 0, allocated_by_key: {},
  allocated_epoch_by_key: {}, allocated_authorization_by_key: {},
  claimed_by_key: {}, wake_walls: [] });
function isGenesisState(st) {
  return st && st.generation === 0
    && !Object.keys(st.allocated_by_key || {}).length
    && !(st.wake_walls || []).length;
}
function isCandidateGenesisState(st) {
  return isGenesisState(st) && st.claimed_by_key !== undefined
    && !Object.keys(st.claimed_by_key).length;
}
// Complete a registry-intent genesis: fill only genesis-shaped
// missing sides, then registry complete is the commit point.
// Caller holds epoch+state locks. Returns result object.
function completeIntentGenesis(l, registry, now, mode) {
  let parsed; try { parsed = parseGenerationState(l.stateFile); }
  catch (e) { return { ok: false, reason: 'authority-corrupt', detail: e.message }; }
  const epochRec = readEpochRecord(l.ex);
  if (epochRec.corrupt) return { ok: false, reason: 'authority-corrupt', detail: 'epoch-corrupt' };
  if (!parsed.absent && !isGenesisState(parsed.state))
    return { ok: false, reason: 'genesis-intent-but-operated-state-manual-repair' };
  if (!epochRec.absent && epochRec.epoch !== 0)
    return { ok: false, reason: 'genesis-intent-but-advanced-epoch-manual-repair' };
  const w = witnesses(l.runDir).filter((x) => !['mrb.genesis-registry.json',
    'mrb.reconcile-state.json', 'mrb.authorization-epoch.json',
    'ledger', 'anchor'].includes(x));
  if (w.length) return { ok: false, reason: 'genesis-intent-with-other-witnesses-manual-repair', witnesses: w };
  if (epochRec.absent) {
    const b = atomicWriteJsonDurable(l.epochFile,
      { epoch: 0, wall: now, reason: 'genesis' }, 'genesis-epoch');
    if (!b.dirSynced) return { ok: false, reason: 'durability-unproven', stage: 'epoch' };
    point('genesis:after-epoch');
  }
  if (parsed.absent) {
    const a = atomicWriteJsonDurable(l.stateFile, genesisState(), 'genesis-state');
    if (!a.dirSynced) return { ok: false, reason: 'durability-unproven', stage: 'state' };
    point('genesis:after-state');
  }
  // Genesis also materializes the ledger+anchor pair (one
  // genesis record): a later termination/deadline fact is then
  // never misread as ledger co-deletion, and single ledger/
  // anchor loss after genesis is witnessed from the start.
  if (!existsSync(l.ledgerFile) && !existsSync(l.anchorFile)) {
    try {
      const store = Store.open(l.runDir);
      if (store.status !== 'fresh')
        return { ok: false, reason: 'genesis-ledger-not-fresh' };
      store.append('mrb.genesis',
        { incarnation: registry.incarnation, mode });
    } catch (e) {
      return { ok: false, reason: 'durability-unproven',
        stage: 'ledger', detail: String(e?.message || e) };
    }
    point('genesis:after-ledger');
  }
  const r = writeRegistry(l, 'complete', registry.incarnation, mode, now);
  if (!r.dirSynced) return { ok: false, reason: 'durability-unproven', stage: 'registry' };
  return { ok: true, incarnation: registry.incarnation };
}
export function materializeGenesis(runDir, { now = Date.now(), waitSec = 10, config = null } = {}) {
  const l = layout(runDir);
  mkdirSync(l.ex, { recursive: true });
  const result = withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const registry = readGenesisRegistry(runDir);
    if (registry.status === 'corrupt')
      return { materialized: false, reason: 'genesis-registry-corrupt' };
    let parsed; try { parsed = parseGenerationState(l.stateFile); }
    catch (e) { return { materialized: false, reason: 'authority-corrupt', detail: e.message }; }
    const epochRec = readEpochRecord(l.ex);
    if (epochRec.corrupt)
      return { materialized: false, reason: 'authority-corrupt', detail: 'epoch-corrupt' };
    if (registry.status === 'intent') {
      // Retry of a crashed genesis creation completes it; this is
      // the same narrow completion adopt performs.
      const c = completeIntentGenesis(l, registry, now, 'genesis');
      return c.ok ? { materialized: true, completed_intent: true, incarnation: c.incarnation }
        : { materialized: false, ...c };
    }
    if (registry.status === 'complete') {
      if (!parsed.absent && !epochRec.absent
        && isGenesisState(parsed.state) && epochRec.epoch === 0)
        return { materialized: false, already: true, incarnation: registry.incarnation };
      // Registered relation with missing/operated authority:
      // materialize never recreates it (co-deletion is explicit
      // adopt; single loss is manual repair).
      return { materialized: false,
        reason: (!parsed.absent && !epochRec.absent)
          ? 'already-operated'
          : 'already-registered-requires-adopt-or-manual-repair',
        holds: classifyAuthority(runDir).holds };
    }
    // No registry: fresh creation, or observed genesis pair.
    const cls = classifyAuthority(runDir);
    const pairOnly = cls.witnesses.every((x) => ['mrb.reconcile-state.json',
      'mrb.authorization-epoch.json'].includes(x));
    if (!parsed.absent && !epochRec.absent && pairOnly
      && isGenesisState(parsed.state) && epochRec.epoch === 0) {
      const r = writeRegistry(l, 'complete', 1, 'observed-genesis', now);
      if (!r.dirSynced) return { materialized: false, reason: 'durability-unproven', stage: 'registry' };
      return { materialized: false, already: true, registered: true };
    }
    if (cls.witnesses.length)
      return { materialized: false, reason: 'witnesses-present-requires-adopt',
        witnesses: cls.witnesses, holds: cls.holds };
    // Legit first initialization only: intent durable FIRST, so
    // every crash window is genesis-incomplete HOLD, never a
    // silently operable half-genesis.
    const intent = writeRegistry(l, 'intent', 1, 'genesis', now);
    if (!intent.dirSynced)
      return { materialized: false, reason: 'durability-unproven', stage: 'registry-intent' };
    point('genesis:after-registry-intent');
    const c = completeIntentGenesis(l, { status: 'intent', incarnation: 1 }, now, 'genesis');
    return c.ok ? { materialized: true, incarnation: 1 }
      : { materialized: false, ...c };
  }, waitSec), waitSec);
  return finishGenesis(l, config, now, waitSec, result,
    (result.materialized || result.already) ? 'genesis' : null);
}
// Explicit operator adopt: the ONLY path that fills a missing
// authority file outside genesis creation. Narrow modes:
//  (a) registry-intent incomplete genesis -> complete the pair.
//  (b) registry complete + zero other witnesses (co-deletion) ->
//      new incarnation (intent incarnation+1 first, then pair,
//      then complete); explicit new-incarnation declaration, NOT
//      a rollback: it is refused if any authority witness survives.
//  (c) unregistered legacy state, epoch absent, epochReference 0,
//      no holds, state not candidate-genesis-shaped -> epoch0 +
//      registry (epoch provably never advanced by surviving refs;
//      candidate-genesis shape is excluded because pre-registry
//      epoch loss is indistinguishable there: manual repair).
//  (d) unregistered operated/genesis pair present -> registry only,
//      no authority file rewritten (register-existing migration).
// Registered single-file loss is always refused: filling it would
// mask the loss and reset tenure/generation (F01-R01).
export function adoptGenesis(runDir, { confirm, now = Date.now(), waitSec = 10, config = null } = {}) {
  if (confirm !== 'operator-adopt')
    return { adopted: false, reason: 'explicit-confirmation-required' };
  const l = layout(runDir);
  mkdirSync(l.ex, { recursive: true });
  const result = withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const registry = readGenesisRegistry(runDir);
    if (registry.status === 'corrupt')
      return { adopted: false, reason: 'genesis-registry-corrupt' };
    let parsed; try { parsed = parseGenerationState(l.stateFile); }
    catch (e) { return { adopted: false, reason: 'authority-corrupt', detail: e.message }; }
    const epochRec = readEpochRecord(l.ex);
    if (epochRec.corrupt)
      return { adopted: false, reason: 'authority-corrupt', detail: 'epoch-corrupt' };
    const cls = classifyAuthority(runDir);
    if (registry.status === 'intent') {
      const c = completeIntentGenesis(l, registry, now, 'adopted-genesis');
      return c.ok ? { adopted: true, mode: 'incomplete-genesis', incarnation: c.incarnation }
        : { adopted: false, ...c };
    }
    if (registry.status === 'complete') {
      if (!parsed.absent && !epochRec.absent)
        return { adopted: false, already: true, incarnation: registry.incarnation };
      const others = cls.witnesses.filter((x) => x !== 'mrb.genesis-registry.json');
      if (parsed.absent && epochRec.absent && !others.length) {
        const incarnation = registry.incarnation + 1;
        const intent = writeRegistry(l, 'intent', incarnation, 'co-deletion-readopt', now);
        if (!intent.dirSynced)
          return { adopted: false, reason: 'durability-unproven', stage: 'registry-intent' };
        const c = completeIntentGenesis(l, { status: 'intent', incarnation }, now, 'co-deletion-readopt');
        return c.ok ? { adopted: true, mode: 'co-deletion-readopt', incarnation }
          : { adopted: false, ...c };
      }
      return { adopted: false, reason: 'operated-authority-loss-manual-repair',
        holds: cls.holds, witnesses: cls.witnesses };
    }
    // Unregistered (legacy / pre-registry) relation.
    if (!parsed.absent && !epochRec.absent) {
      const r = writeRegistry(l, 'complete', 1, 'register-existing', now);
      if (!r.dirSynced) return { adopted: false, reason: 'durability-unproven', stage: 'registry' };
      return { adopted: true, mode: 'register-existing', holds: cls.holds };
    }
    if (!parsed.absent && epochRec.absent && cls.epochReference === 0
      && !cls.holds.length && !isCandidateGenesisState(parsed.state)) {
      const b = atomicWriteJsonDurable(l.epochFile,
        { epoch: 0, wall: now, reason: 'adopted-genesis' }, 'adopt-epoch');
      if (!b.dirSynced) return { adopted: false, reason: 'durability-unproven', stage: 'epoch' };
      const r = writeRegistry(l, 'complete', 1, 'legacy-epoch0', now);
      if (!r.dirSynced) return { adopted: false, reason: 'durability-unproven', stage: 'registry' };
      return { adopted: true, mode: 'legacy-epoch0' };
    }
    return { adopted: false, reason: 'operated-authority-loss-manual-repair',
      holds: cls.holds, witnesses: cls.witnesses };
  }, waitSec), waitSec);
  return finishGenesis(l, config, now, waitSec, result,
    (result.adopted || result.already) ? 'adopt' : null,
    result.mode || null);
}
// Observed-operated registration: a write path that finds a valid
// state+epoch pair and no registry records the genesis fact before
// proceeding, so future single-file loss is witnessed. Records an
// observed fact only; rewrites no authority file. Caller holds
// epoch+state locks. Returns true if registered/already, false on
// durability failure (caller must not proceed as if registered).
function ensureRegistered(l, now = Date.now()) {
  const registry = readGenesisRegistry(l.runDir);
  if (registry.status === 'complete') return true;
  if (registry.status !== 'absent') return false;
  const epochRec = readEpochRecord(l.ex);
  if (epochRec.absent || epochRec.corrupt) return true; // pair incomplete: nothing to register yet
  let parsed; try { parsed = parseGenerationState(l.stateFile); } catch { return true; }
  if (parsed.absent) return true;
  return writeRegistry(l, 'complete', 1, 'observed-operated', now).dirSynced;
}

// ---- authorization tenure record (authorization_id) ----
// Explicit persistent tenure identity, separate from epoch:
// pause/resume advance epoch only and never change the id, so a
// deadline terminal fact stays bound across pause/resume.
// Only newAuthorization() (explicit act) changes id+deadline.
export function readAuthorizationRecord(runDir) {
  const l = layout(runDir);
  if (!existsSync(l.authorizationFile)) return { status: 'absent' };
  try {
    const t = JSON.parse(readFileSync(l.authorizationFile, 'utf8'));
    if (!t || t.version !== 1
      || typeof t.authorization_id !== 'string' || !t.authorization_id
      || !Number.isFinite(t.deadline_wall_ms))
      return { status: 'corrupt' };
    return { status: 'present', authorization_id: t.authorization_id,
      deadline_wall_ms: t.deadline_wall_ms };
  } catch { return { status: 'corrupt' }; }
}
function writeAuthorizationRecord(l, authorizationId, deadlineWallMs, now) {
  // Marker before the candidate-only tenure record.
  if (!ensureFormatMarker(l, now)) return { dirSynced: false };
  return atomicWriteJsonDurable(l.authorizationFile,
    { version: 1, authorization_id: authorizationId,
      deadline_wall_ms: deadlineWallMs, wall: now }, 'authorization-record');
}
// ---- authorization absence classification (INT-F01-01) ----
// Surviving persistent facts decide what an absent record means;
// caller options never do. Classes:
//  initial            no witnesses: legit first initialization
//                     only via materializeGenesis/adopt.
//  genesis-pristine   genesis shape, no tenure-bound facts yet
//                     (crash before the record write, or record
//                     lost before any operation -- indistinguishable,
//                     and harmless: no allocation/claim/terminal
//                     fact ever bound the identity). Completion
//                     only via explicit materialize/adopt.
//  legacy-migration   provably pre-record stock relation: no
//                     registry, no candidate-era authorization
//                     references. First write / adopt synthesizes
//                     once (config id if given, else generated).
//                     A bound deadline fact matching config
//                     id+deadline exactly is migration evidence,
//                     not loss: recreating that exact identity
//                     keeps expiry sticky.
//  absent-with-witness operated loss: registry-complete operated
//                     relation, allocated/claim authorization
//                     references, candidate-operated state,
//                     bootstrap responsibility, epoch reason
//                     authorization-change, or a bound deadline
//                     fact config cannot name exactly. HOLD on
//                     every path; disposition is manual record
//                     repair or explicit newAuthorization (new
//                     id + deadline + epoch advance). Never
//                     auto-synthesize: a fresh identity orphans
//                     the terminal fact bound to the lost id.
function ledgerGenesisOnly(l) {
  if (!existsSync(l.ledgerFile) && !existsSync(l.anchorFile)) return true;
  try {
    const store = Store.analyze(l.runDir);
    return (store.status === 'ok' || store.status === 'fresh')
      && store.records.every((r) => r.kind === 'mrb.genesis');
  } catch { return false; }
}
function authorizationAbsence(l, { config = null, parsed = null,
  claim = undefined, epochRec = null, registry = null,
  witnessList = null, stateCorrupt = false } = {}) {
  const rec = readAuthorizationRecord(l.runDir);
  if (rec.status === 'present')
    return { status: 'present', class: 'present',
      authorization_id: rec.authorization_id,
      deadline_wall_ms: rec.deadline_wall_ms,
      evidence: [], hardEvidence: [], classifyHold: false };
  if (rec.status === 'corrupt')
    return { status: 'corrupt', class: 'corrupt',
      evidence: ['authorization-record-corrupt'],
      hardEvidence: ['authorization-record-corrupt'],
      classifyHold: true };
  if (!parsed) {
    try { parsed = parseGenerationState(l.stateFile); }
    catch { parsed = { state: null, legacy: false, absent: true };
      stateCorrupt = true; }
  }
  if (claim === undefined) claim = readClaimState(l.claimFile);
  if (!epochRec) epochRec = readEpochRecord(l.ex);
  if (!registry) registry = readGenesisRegistry(l.runDir);
  const w = witnessList || witnesses(l.runDir);
  const st = parsed.state;
  const evidence = []; const hard = [];
  if (stateCorrupt) hard.push('state-corrupt');
  if (st && Object.values(st.allocated_authorization_by_key || {})
    .some((v) => typeof v === 'string' && v))
    hard.push('allocated-authorization-reference');
  if (claim?.corrupt) hard.push('claim-corrupt');
  else if (claim?.authorization_id)
    hard.push('claim-authorization-reference');
  if (existsSync(join(l.ex, 'mrb.bootstrap-responsibility.json')))
    hard.push('bootstrap-responsibility');
  if (epochRec.reason === 'authorization-change')
    hard.push('epoch-reason-authorization-change');
  if (st && st.claimed_by_key !== undefined
    && (st.generation > 0
      || Object.keys(st.allocated_by_key || {}).length
      || (st.wake_walls || []).length
      || Object.keys(st.claimed_by_key).length))
    hard.push('candidate-operated-state');
  const boundFacts = readTerminationFacts(l.ex)
    .filter((f) => f.category === 'deadline' && !f.cleared
      && f.authorization_id);
  const boundMatching = boundFacts.length > 0
    && typeof config?.authorizationId === 'string'
    && !!config.authorizationId
    && boundFacts.every((f) => f.authorization_id === config.authorizationId
      && f.deadline_wall_ms === config.deadlineWall);
  if (boundFacts.length && !boundMatching)
    hard.push('bound-deadline-fact-unmatched');
  if (boundMatching) evidence.push('bound-deadline-fact-matching-config');
  const absent = (cls, classifyHold) => ({ status: 'absent', class: cls,
    evidence: [...evidence, ...hard], hardEvidence: hard, classifyHold });
  if (!w.length) return absent('initial', false);
  const pristine = !hard.length && !boundFacts.length
    && registry.status !== 'corrupt'
    && (registry.status === 'intent'
      || (st && isGenesisState(st)
        && !(st.claimed_by_key
          && Object.keys(st.claimed_by_key).length)))
    && (epochRec.absent
      ? registry.status === 'intent'
      : epochRec.epoch === 0
        && [null, 'genesis', 'adopted-genesis'].includes(epochRec.reason))
    && w.every((x) => ['mrb.genesis-registry.json',
      'mrb.reconcile-state.json', 'mrb.authorization-epoch.json',
      'ledger', 'anchor'].includes(x))
    && ledgerGenesisOnly(l);
  if (pristine) return absent('genesis-pristine', false);
  if (registry.status === 'complete') {
    evidence.push('registry-complete-operated');
    return absent('absent-with-witness', true);
  }
  if (registry.status === 'intent') {
    hard.push('genesis-intent-operated');
    return absent('absent-with-witness', true);
  }
  if (registry.status === 'corrupt') {
    hard.push('genesis-registry-corrupt');
    return absent('absent-with-witness', true);
  }
  if (hard.length)
    return absent('absent-with-witness',
      hard.some((e) => e !== 'bound-deadline-fact-unmatched'));
  return absent('legacy-migration', false);
}
export function classifyAuthorizationAbsence(runDir, config = null) {
  return authorizationAbsence(layout(runDir), { config });
}
const absenceHoldReason = (cls) => cls === 'absent-with-witness'
  ? 'authorization-absent-with-witness'
  : cls === 'genesis-pristine'
    ? 'authorization-initialization-incomplete'
    : cls === 'corrupt' ? 'authorization-record-corrupt'
    : 'authorization-unproven';
// Read-only tenure check (no synthesis): present+conflict rules,
// absent/corrupt HOLD reason by absence class.
function checkAuthorization(l, config) {
  if (!config || !Number.isFinite(config.deadlineWall))
    return { ok: false, reason: 'authorization-unproven', class: null };
  const rec = readAuthorizationRecord(l.runDir);
  if (rec.status === 'present') {
    if (rec.deadline_wall_ms !== config.deadlineWall)
      return { ok: false, reason: 'authorization-deadline-conflict',
        authorization_id: rec.authorization_id, class: 'present' };
    if (config.authorizationId
      && config.authorizationId !== rec.authorization_id)
      return { ok: false, reason: 'authorization-id-conflict',
        authorization_id: rec.authorization_id, class: 'present' };
    return { ok: true, authorization_id: rec.authorization_id,
      class: 'present' };
  }
  const absence = authorizationAbsence(l, { config });
  return { ok: false, reason: absenceHoldReason(absence.class),
    class: absence.class, evidence: absence.evidence };
}
// Caller holds epoch+state locks. Creates the tenure record ONLY
// in the contexts the absence class allows (see classification
// above); every other absent shape is HOLD with zero mutation.
// context: 'runtime' (recovery allocation paths) | 'genesis'
// (materialize success) | 'adopt' (explicit operator adopt;
// adoptMode register-existing/legacy-epoch0 is the stock-
// migration disposition for a just-registered legacy relation,
// allowed only with no hard authorization references).
function ensureAuthorization(l, config, now, context = 'runtime',
  adoptMode = null) {
  if (!config || !Number.isFinite(config.deadlineWall))
    return { ok: false, reason: 'authorization-unproven' };
  const rec = readAuthorizationRecord(l.runDir);
  if (rec.status === 'present') {
    const chk = checkAuthorization(l, config);
    return chk.ok ? { ...chk } : chk;
  }
  if (rec.status === 'corrupt')
    return { ok: false, reason: 'authorization-record-corrupt',
      class: 'corrupt' };
  const absence = authorizationAbsence(l, { config });
  const adoptMigration = context === 'adopt'
    && ['register-existing', 'legacy-epoch0'].includes(adoptMode)
    && !absence.hardEvidence.length;
  const allowed = adoptMigration
    || ((absence.class === 'initial'
        || absence.class === 'genesis-pristine')
      && (context === 'genesis' || context === 'adopt'))
    || (absence.class === 'legacy-migration'
      && (context === 'runtime' || context === 'adopt'));
  if (!allowed)
    return { ok: false, reason: absenceHoldReason(absence.class),
      class: absence.class, evidence: absence.evidence };
  const legacy = deadlineTerminalFact(l.ex, config.authorizationId || null);
  if (legacy?.legacy_unbound)
    return { ok: false, reason: 'legacy-deadline-fact-unbound-manual-adopt',
      class: absence.class };
  const id = config.authorizationId || `auth-${randomUUID()}`;
  const w = writeAuthorizationRecord(l, id, config.deadlineWall, now);
  if (!w.dirSynced) return { ok: false, reason: 'durability-unproven' };
  return { ok: true, authorization_id: id, synthesized: true,
    class: adoptMigration ? 'legacy-migration' : absence.class };
}
function finishGenesis(l, config, now, waitSec, result, context = null,
  adoptMode = null) {
  if (!config) return result;
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    // Synthesis only when the genesis/adopt act itself succeeded
    // (context set); a refused materialize/adopt gets a read-only
    // check so the HOLD is reported, never masked or repaired
    // as a side effect of a failed act.
    const auth = context
      ? ensureAuthorization(l, config, now, context, adoptMode)
      : checkAuthorization(l, config);
    return auth.ok
      ? { ...result, authorization_id: auth.authorization_id,
          authorization_class: auth.class || 'present' }
      : { ...result, authorization_hold: auth.reason,
          authorization_class: auth.class || null };
  }, waitSec), waitSec);
}
function resolveAuthorizationId(l, config) {
  const rec = readAuthorizationRecord(l.runDir);
  if (rec.status === 'present') return { ...rec, class: 'present' };
  if (rec.status === 'corrupt') return { ...rec, class: 'corrupt' };
  const absence = authorizationAbsence(l, { config });
  // Config identity is a tenure source ONLY for provably-legacy
  // stock relations (pre-record migration read compatibility).
  // Initial/pristine/witness absence never admits via config.
  if (absence.class === 'legacy-migration' && config?.authorizationId)
    return { status: 'legacy-config',
      authorization_id: config.authorizationId,
      deadline_wall_ms: config.deadlineWall, class: absence.class };
  return { status: 'absent', class: absence.class,
    reason: absenceHoldReason(absence.class),
    evidence: absence.evidence };
}
const resolveClock = (config, now, opts = {}) =>
  opts.clock || config?.clock || clockAt(now);
// Observe-and-persist deadline expiry BEFORE taking epoch locks
// (termination lock is outermost; persisting inside epoch->state
// would invert against clearTermination). Idempotent by
// (authorization_id, deadline). Returns persist outcome; a
// failed persist never makes the caller admissible.
export function observeAndPersistExpiry(config, now = Date.now(), opts = {}) {
  const l = layout(config.runDir);
  const auth = resolveAuthorizationId(l, config);
  if (auth.status === 'corrupt' || auth.status === 'absent')
    // Never persist a terminal fact under a config identity the
    // record loss made unproven; HOLD is the judgment.
    return { persisted: false,
      reason: auth.reason || `authorization-${auth.status}`,
      authorization_class: auth.class || null };
  if (Number.isFinite(config.deadlineWall)
    && auth.deadline_wall_ms !== config.deadlineWall)
    return { persisted: false, reason: 'authorization-deadline-conflict' };
  const fact = deadlineTerminalFact(l.ex, auth.authorization_id);
  if (fact?.legacy_unbound)
    return { persisted: false, reason: 'legacy-deadline-fact-unbound' };
  const clock = resolveClock(config, now, opts);
  const { verdict, factToPersist, alreadyTerminal } = observeExpiry({
    authorizationId: auth.authorization_id,
    deadlineWallMs: config.deadlineWall,
    terminationFact: fact, clock });
  if (alreadyTerminal) return { persisted: true, alreadyTerminal: true, verdict };
  if (!factToPersist) return { persisted: false, verdict };
  if (!ensureFormatMarker(l, now))
    return { persisted: false, reason: 'format-marker-unproven', verdict };
  const epochRec = readEpochRecord(l.ex);
  const r = persistDeadlineTerminal(l.ex, {
    authorization_id: factToPersist.authorization_id,
    deadline_wall_ms: factToPersist.deadline_wall_ms,
    observed_wall_ms: factToPersist.observed_wall_ms,
    epoch: epochRec.corrupt ? null : epochRec.epoch });
  return { ...r, verdict,
    reason: r.persisted ? undefined : 'termination-persist-unproven' };
}

// ---- authorization gate (single eligibility judgment) ----
// Priority: classify HOLD > blocking termination >
// expired-terminal > unknown (trusted time / tenure conflict) >
// expired-observed > paused > running. Every side-effect
// boundary must call this fresh; admissible is never cached
// across boundaries and assurance travels with the verdict.
export function authorizationGate(config, now = Date.now(), opts = {}) {
  const l = layout(config.runDir);
  const cls = classifyAuthority(config.runDir, opts);
  const clock = resolveClock(config, now, opts);
  const auth = resolveAuthorizationId(l, config);
  const holds = [...new Set(cls.holds)];
  const addHold = (h) => { if (!holds.includes(h)) holds.push(h); };
  let deadline = null;
  if (auth.status === 'corrupt') addHold('authorization-record-corrupt');
  else if (auth.status === 'absent') addHold(auth.reason);
  else if (Number.isFinite(config.deadlineWall)
    && auth.deadline_wall_ms !== config.deadlineWall)
    addHold('authorization-deadline-conflict');
  else if (config.authorizationId
    && auth.authorization_id !== config.authorizationId)
    addHold('authorization-id-conflict');
  else {
    const fact = deadlineTerminalFact(l.ex, auth.authorization_id);
    if (fact?.legacy_unbound) addHold('legacy-deadline-fact-unbound');
    else deadline = evaluateDeadline({
      authorizationId: auth.authorization_id,
      deadlineWallMs: config.deadlineWall,
      terminationFact: fact, clock });
  }
  const stopRequested = existsSync(l.stopFile);
  const termination = readTermination(l.ex);
  const blocking = BLOCKING.includes(termination.category);
  const desired = holds.length ? 'hold'
    : blocking ? 'blocked'
    : deadline?.state === DEADLINE_STATES.EXPIRED_TERMINAL ? 'expired'
    : deadline?.state === DEADLINE_STATES.UNKNOWN ? 'hold'
    : deadline?.state === DEADLINE_STATES.EXPIRED_OBSERVED ? 'expired'
    : stopRequested ? 'paused'
    : deadline?.admissible ? 'running' : 'hold';
  return { desired, allowed: desired === 'running',
    expired: desired === 'expired',
    deadline_state: deadline?.state || null,
    assurance: deadline?.assurance || 'none',
    unobserved_rollback: deadline?.unobserved_rollback || null,
    authorization_id: auth.authorization_id || null,
    authorization_class: auth.class || null,
    stop_requested: stopRequested, termination,
    deadline_wall: config.deadlineWall, epoch: cls.epoch,
    holds, classify: cls };
}
// Explicit new authorization / extension: new id + new deadline
// + epoch advance. The ONLY disposition for an expired tenure;
// old terminal facts remain and do not block the new id.
export function newAuthorization(config, { authorizationId, deadlineWallMs,
  now = Date.now(), waitSec = 10 } = {}) {
  if (typeof authorizationId !== 'string' || !authorizationId
    || !Number.isFinite(deadlineWallMs))
    return { ok: false, reason: 'malformed-authorization' };
  const l = layout(config.runDir);
  mkdirSync(l.ex, { recursive: true });
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const g = epochAdvanceGuard(l, 'restrictive');
    if (!g.ok) return { ok: false, reason: g.reason, holds: g.cls.holds };
    // Explicit new authorization dispositions an existing tenure
    // (present / corrupt / lost-with-witness / legacy stock); it
    // is not a genesis bypass on a relation with no witnesses.
    if (authorizationAbsence(l, { config }).class === 'initial')
      return { ok: false, reason: 'genesis-required' };
    const cur = readAuthorizationRecord(l.runDir);
    // Id reuse is judged against every surviving tenure
    // reference, not only the current record: reusing a lost
    // record's id (still bound in allocations/claim/terminal
    // facts) would splice the old tenure onto a new deadline.
    const referenced = new Set();
    if (cur.status === 'present') referenced.add(cur.authorization_id);
    try {
      const st = parseGenerationState(l.stateFile).state;
      for (const v of Object.values(
        st?.allocated_authorization_by_key || {}))
        if (typeof v === 'string' && v) referenced.add(v);
    } catch { /* state-corrupt HOLD persists past this act */ }
    const claimRec = readClaimState(l.claimFile);
    if (claimRec && !claimRec.corrupt && claimRec.authorization_id)
      referenced.add(claimRec.authorization_id);
    for (const f of readTerminationFacts(l.ex))
      if (f.category === 'deadline' && f.authorization_id)
        referenced.add(f.authorization_id);
    if (referenced.has(authorizationId))
      return { ok: false, reason: 'authorization-id-reuse' };
    const epoch = bumpEpochLocked(l, 'authorization-change', now, g.epochRec);
    const w = writeAuthorizationRecord(l, authorizationId, deadlineWallMs, now);
    if (!w.dirSynced)
      return { ok: false, reason: 'durability-unproven', epoch, retryable: true };
    return { ok: true, epoch, authorization_id: authorizationId,
      deadline_wall_ms: deadlineWallMs };
  }, waitSec), waitSec);
}

// ---- legacy migration (pure transform; caller persists durably) ----
// Backfill claimed_by_key from surviving claim/tombstone evidence.
// An allocated key with no claim evidence is indistinguishable
// between allocated-never-claimed and claimed-then-claim-file-lost
// (pre-migration), so it is marked legacy_unproven: same-generation
// claim is refused and recovery mints a new generation. One burned
// generation is the migration liveness cost; duplicate execution
// is never the price. A released claim also completes release
// semantics retroactively (allocation cleared).
export function migrateLegacyState(state, claim) {
  if (state.claimed_by_key !== undefined) return { state, migrated: false };
  const claimed = {};
  const alloc = { ...(state.allocated_by_key || {}) };
  const allocEpoch = { ...(state.allocated_epoch_by_key || {}) };
  const allocAuth = { ...(state.allocated_authorization_by_key || {}) };
  if (claim && !claim.corrupt) {
    for (const [k, g] of Object.entries(claim.tombstones || {}))
      claimed[k] = { generation: g, expires_wall: null };
    const prevMark = claimed[claim.key];
    if (!prevMark || claim.generation >= prevMark.generation)
      // Never fabricate a lease for a legacy claim: copy only a
      // lease the claim itself carries; otherwise the marker is
      // lease-less and drains by expires_wall, then burns.
      claimed[claim.key] = { generation: claim.generation,
        expires_wall: Number.isFinite(claim.expires_wall) ? claim.expires_wall : null,
        ...(validLeaseShape(claim.lease) ? { lease: claim.lease } : {}) };
    if (claim.released && alloc[claim.key] === claim.generation) {
      delete alloc[claim.key]; delete allocEpoch[claim.key];
      delete allocAuth[claim.key];
    }
  }
  for (const [k, g] of Object.entries(alloc)) {
    if (!claimed[k] || claimed[k].generation < g)
      claimed[k] = { generation: g, expires_wall: null, legacy_unproven: true };
  }
  return { migrated: true, state: { ...state, allocated_by_key: alloc,
    allocated_epoch_by_key: allocEpoch,
    allocated_authorization_by_key: allocAuth, claimed_by_key: claimed } };
}
// Inside state lock: classify + migrate + persist migration durably
// before any eligibility decision uses the state.
function prepareState(l, opts, now = Date.now(), config = null) {
  const cls = classifyAuthority(l.runDir, opts);
  if (cls.holds.length) return { cls, hold: true };
  let authorizationId = null;
  if (config) {
    // Before ensureRegistered: registering an observed legacy
    // pair first would reclassify stock migration as registered
    // operated loss. Runtime synthesis is legacy-migration only.
    const auth = ensureAuthorization(l, config, now, 'runtime');
    if (!auth.ok) return { cls, hold: true, authReason: auth.reason };
    authorizationId = auth.authorization_id;
  }
  if (!ensureRegistered(l, now)) return { cls, durability: false };
  // Backfill the marker on relations operated by pre-marker
  // candidate builds, before any migrated/minted candidate state.
  // (INT-RB-01 hunk relocated after ensureRegistered: INT-F01-01
  // inserted that call between authorization ensure and state
  // parse; semantics unchanged, marker still precedes migration.)
  if (!ensureFormatMarker(l, now)) return { cls, durability: false };
  const parsed = parseGenerationState(l.stateFile);
  let state = parsed.absent
    ? { generation: 0, allocated_by_key: {}, allocated_epoch_by_key: {},
        allocated_authorization_by_key: {}, claimed_by_key: {},
        wake_walls: [] }
    : parsed.state;
  if (parsed.legacy) {
    const claim = readClaimState(l.claimFile);
    const m = migrateLegacyState(state, claim);
    const w = atomicWriteJsonDurable(l.stateFile, m.state, 'migration');
    if (!w.dirSynced) return { cls, durability: false };
    state = m.state;
  }
  return { cls, state, authorizationId };
}

// ---- parameter bounds (wiring contract; loud at use site) ----
export const PARAM_BOUNDS = Object.freeze({
  leaseMs: [1000, 3600000], cooldownMs: [0, 604800000],
  windowMs: [1, 604800000], maxWakes: [1, 10000] });
function checkBounds(name, v) {
  const [lo, hi] = PARAM_BOUNDS[name];
  if (!Number.isInteger(v) || v < lo || v > hi)
    throw new Error(`MRB-E-PARAM-BOUNDS: ${name}=${v} outside [${lo},${hi}]`);
}
// ---- generation gate (budget/cooldown/inflight, durable persist) ----
// Wake admission via F02 evaluateWakeAdmission on UNPRUNED walls;
// pruning deletes only w <= effective_now - window (rollback can
// never release budget). Exponential cooldown: trial call with
// cooldownMs 0 for in-window count, then formal call (locked
// option (a) of the wiring design). Mint durably consumes budget
// + allocation; that consumption is separate from claim: a later
// lease-issuance failure neither refunds it nor burns the gen.
export function generationGate(ev, config, now = Date.now(), opts = {}) {
  const l = layout(config.runDir);
  const cooldownMs = opts.cooldownMs ?? 60000;
  const maxWakes = opts.maxWakes ?? 3;
  const windowMs = opts.windowMs ?? 3600000;
  const waitSec = opts.waitSec ?? 10;
  checkBounds('cooldownMs', cooldownMs);
  checkBounds('windowMs', windowMs);
  checkBounds('maxWakes', maxWakes);
  mkdirSync(l.ex, { recursive: true });
  observeAndPersistExpiry(config, now, opts);
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const prep = prepareState(l, opts, now, config);
    if (prep.hold) return { wake: false, generation: null, wakes: 0,
      suppress_reason: 'authority-hold',
      holds: prep.authReason ? [prep.authReason] : prep.cls.holds };
    if (prep.durability === false) return { wake: false, generation: null,
      wakes: 0, suppress_reason: 'durability-unproven' };
    const prev = prep.state;
    const clock = resolveClock(config, now, opts);
    const rawWalls = Array.isArray(prev.wake_walls) ? prev.wake_walls : [];
    const trial = evaluateWakeAdmission({ wakeWalls: rawWalls, clock,
      cooldownMs: 0, windowMs, budget: maxWakes });
    if (trial.reason === 'malformed-wake-history'
      || trial.reason === 'trusted-time-unavailable')
      return { wake: false, generation: prev.generation || 0, wakes: 0,
        suppress_reason: trial.reason };
    const walls = rawWalls
      .filter((w) => w > trial.effective_now_ms - windowMs);
    const generation = prev.generation || 0;
    const persist = (st, label) => atomicWriteJsonDurable(l.stateFile, st, label).dirSynced;
    if (ev.desired && ev.desired !== 'running')
      return { wake: false, generation, wakes: walls.length, suppress_reason: 'desired-not-running' };
    const gate = authorizationGate(config, now, opts);
    if (!gate.allowed)
      return { wake: false, generation, wakes: walls.length,
        suppress_reason: `authorization-${gate.desired}`, holds: gate.holds,
        deadline_state: gate.deadline_state };
    if ((Number.isInteger(ev.auth_epoch) && ev.auth_epoch !== gate.epoch)
      || (Number.isFinite(ev.deadline_wall) && ev.deadline_wall !== gate.deadline_wall)
      || (ev.authorization_id && ev.authorization_id !== gate.authorization_id))
      return { wake: false, generation, wakes: walls.length, suppress_reason: 'stale-authorization-snapshot' };
    if (ev.converged) {
      if (!existsSync(l.stateFile))
        return { wake: false, generation, wakes: walls.length,
          suppress_reason: 'converged' };
      const tmp = `${l.stateFile}.tmp-${process.pid}`;
      writeFileSync(tmp, JSON.stringify({ ...prev, key: 'converged',
        converged_wall: now, generation, wake_walls: walls,
        ...(walls.length ? { last_wake_wall: Math.max(...walls) } : {}) }));
      renameSync(tmp, l.stateFile);
      return { wake: false, generation, wakes: walls.length,
        suppress_reason: 'converged' };
    }
    // Inflight by monotonic lease, never wall expiry: same-boot
    // unexpired lease suppresses; cross-boot/expired does not
    // (holder cannot execute), budget/cooldown still count.
    // Lease-less legacy marker/claim drains by expires_wall.
    const claim = readClaimState(l.claimFile);
    const allocGen = prev.allocated_by_key?.[ev.key] || 0;
    const marker = prev.claimed_by_key?.[ev.key];
    const claimLeaseLive = claim && !claim.corrupt && !claim.released
      && (validLeaseShape(claim.lease)
        ? verifyLease(claim.lease, clock).valid
        : claim.expires_wall > now)
      && (prev.allocated_by_key?.[claim.key] || 0) === claim.generation
      && (prev.allocated_epoch_by_key?.[claim.key] ?? null) === claim.auth_epoch
      && claim.auth_epoch === gate.epoch
      && claim.deadline_wall === gate.deadline_wall
      && claim.authorization_id === gate.authorization_id;
    if (claimLeaseLive)
      return { wake: false, generation, wakes: walls.length,
        suppress_reason: 'recovery-in-flight', inflight_key: claim.key,
        inflight_generation: claim.generation };
    // A marker whose allocation tenure was fenced by an epoch
    // advance (pause/resume/clear/new authorization) no longer
    // suppresses minting: its holder's verify already fails on
    // epoch/authorization mismatch, so waiting out the old lease
    // is pure liveness loss. Same-generation re-claim stays
    // refused by the marker check in claimRecovery (duplicate
    // execution guard unchanged); recovery is the new generation.
    // Only a bound tenure that no longer matches is fenced;
    // legacy unbound allocation (null) is unproven, not fenced,
    // and its marker still drains by expires_wall.
    const allocEpoch = prev.allocated_epoch_by_key?.[ev.key] ?? null;
    const allocAuth = prev.allocated_authorization_by_key?.[ev.key] ?? null;
    const markerFenced =
      (Number.isInteger(allocEpoch) && allocEpoch !== gate.epoch)
      || (typeof allocAuth === 'string'
        && allocAuth !== gate.authorization_id);
    const markerLive = marker && allocGen === marker.generation
      && !markerFenced
      && !(claim && !claim.corrupt && claim.released
        && claim.generation === marker.generation)
      && (validLeaseShape(marker.lease)
        ? verifyLease(marker.lease, clock).valid
        : marker.expires_wall !== null && marker.expires_wall > now);
    if (markerLive)
      return { wake: false, generation, wakes: walls.length,
        suppress_reason: 'claimed-marker-inflight',
        inflight_key: ev.key, inflight_generation: marker.generation };
    const n = trial.budget_used;
    const cooldown = n ? cooldownMs * 2 ** Math.min(n - 1, 4) : 0;
    const admission = evaluateWakeAdmission({ wakeWalls: rawWalls, clock,
      cooldownMs: cooldown, windowMs, budget: maxWakes });
    if (admission.admissible) {
      if (generation >= Number.MAX_SAFE_INTEGER - 1)
        throw new Error('MRB-E-STATE-CORRUPT: generation overflow');
      const gen = generation + 1;
      const st = { ...prev, key: ev.key, desired: ev.desired, generation: gen,
        allocated_by_key: { ...prev.allocated_by_key, [ev.key]: gen },
        allocated_epoch_by_key: { ...prev.allocated_epoch_by_key, [ev.key]: gate.epoch },
        allocated_authorization_by_key:
          { ...(prev.allocated_authorization_by_key || {}),
            [ev.key]: gate.authorization_id },
        wake_walls: [...walls, now], last_wake_wall: now, hash: ev.structural_hash };
      if (!persist(st, 'gate-mint'))
        return { wake: false, generation, wakes: walls.length, suppress_reason: 'durability-unproven' };
      if (!ensureRegistered(l, now))
        return { wake: false, generation: gen, wakes: st.wake_walls.length,
          suppress_reason: 'durability-unproven', stage: 'registry' };
      return { wake: true, generation: gen, wakes: st.wake_walls.length,
        suppress_reason: null, authorization_id: gate.authorization_id,
        auth_epoch: gate.epoch, assurance: gate.assurance };
    }
    return { wake: false, generation, wakes: walls.length,
      suppress_reason: admission.reason,
      cooldown_remaining_ms: admission.cooldown_remaining_ms,
      budget_used: admission.budget_used };
  }, waitSec), waitSec);
}

export function allocateGeneration(config, now = Date.now(), key = null, opts = {}) {
  const l = layout(config.runDir);
  mkdirSync(l.ex, { recursive: true });
  observeAndPersistExpiry(config, now, opts);
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const prep = prepareState(l, opts, now, config);
    if (prep.hold) throw new Error(
      `MRB-E-AUTHORITY-HOLD: ${prep.authReason || prep.cls.holds.join(',')}`);
    if (prep.durability === false) throw new Error('MRB-E-DURABILITY: migration unproven');
    const prev = prep.state;
    if ((prev.generation || 0) >= Number.MAX_SAFE_INTEGER - 1)
      throw new Error('MRB-E-STATE-CORRUPT: generation overflow');
    const generation = (prev.generation || 0) + 1;
    const allocated_by_key = { ...prev.allocated_by_key };
    const allocated_epoch_by_key = { ...prev.allocated_epoch_by_key };
    const allocated_authorization_by_key =
      { ...(prev.allocated_authorization_by_key || {}) };
    if (key) {
      const gate = authorizationGate(config, now, opts);
      if (!gate.allowed)
        throw new Error(`MRB-E-AUTHORIZATION: allocate under desired=${gate.desired}`);
      allocated_by_key[key] = generation;
      allocated_epoch_by_key[key] = gate.epoch;
      allocated_authorization_by_key[key] = gate.authorization_id;
    }
    const w = atomicWriteJsonDurable(l.stateFile,
      { ...prev, generation, allocated_by_key, allocated_epoch_by_key,
        allocated_authorization_by_key, allocated_wall: now }, 'allocate');
    if (!w.dirSynced) throw new Error('MRB-E-DURABILITY: allocation unproven');
    if (!ensureRegistered(l, now))
      throw new Error('MRB-E-DURABILITY: genesis registry unproven');
    return generation;
  }, opts.waitSec ?? 10), opts.waitSec ?? 10);
}

// ---- claim: marker durable FIRST, claim file durable SECOND ----
export function claimRecovery(config, { key, generation, leaseMs = 180000,
  now = Date.now(), waitSec = 10, clock = null } = {}) {
  // genesisKnown option intentionally not accepted: derived from registry.
  checkBounds('leaseMs', leaseMs);
  const l = layout(config.runDir);
  mkdirSync(l.ex, { recursive: true });
  const opts = clock ? { clock } : {};
  observeAndPersistExpiry(config, now, opts);
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => withFileLock(claimLock(l), () => {
    const prep = prepareState(l, opts, now, config);
    if (prep.hold) return { claimed: false, reason: 'authority-hold',
      holds: prep.authReason ? [prep.authReason] : prep.cls.holds };
    if (prep.durability === false) return { claimed: false, reason: 'durability-unproven', stage: 'migration' };
    const state = prep.state;
    const prev = readClaimState(l.claimFile);
    if (prev?.corrupt) return { claimed: false, reason: 'claim-state-corrupt' };
    const clock = resolveClock(config, now, opts);
    const prevLive = prev && !prev.released && (validLeaseShape(prev.lease)
      ? verifyLease(prev.lease, clock).valid
      : prev.expires_wall > now);
    const tombstones = { ...(prev?.tombstones || {}) };
    if (prev && (prev.released || !prevLive))
      tombstones[prev.key] = Math.max(tombstones[prev.key] || 0, prev.generation);
    const gate = authorizationGate(config, now, opts);
    if (prevLive) {
      let superseded = !gate.allowed || prev.auth_epoch !== gate.epoch
        || prev.deadline_wall !== gate.deadline_wall
        || prev.authorization_id !== gate.authorization_id
        || (state.allocated_by_key?.[prev.key] || 0) !== prev.generation;
      if (!superseded)
        return { claimed: false, held_by: prev.pid, expires_wall: prev.expires_wall };
      tombstones[prev.key] = Math.max(tombstones[prev.key] || 0, prev.generation);
    }
    if (generation <= (tombstones[key] || 0))
      return { claimed: false, reason: 'generation-superseded', held_generation: tombstones[key] };
    if (!gate.allowed)
      return { claimed: false, reason: `authorization-${gate.desired}`, desired: gate.desired };
    const allocated = state.allocated_by_key?.[key] || 0;
    const allocatedEpoch = state.allocated_epoch_by_key?.[key] ?? null;
    if (generation !== allocated)
      return { claimed: false,
        reason: generation < allocated ? 'generation-superseded' : 'generation-unallocated',
        held_generation: allocated };
    if (allocatedEpoch !== gate.epoch)
      return { claimed: false,
        reason: allocatedEpoch === null ? 'allocation-tenure-unproven' : 'allocation-stale-tenure',
        allocated_epoch: allocatedEpoch, auth_epoch: gate.epoch };
    const allocatedAuth =
      state.allocated_authorization_by_key?.[key] ?? null;
    if (allocatedAuth !== gate.authorization_id)
      return { claimed: false,
        reason: allocatedAuth === null
          ? 'allocation-authorization-unproven'
          : 'allocation-stale-authorization' };
    // Claimed marker: this generation (or a newer one for the key)
    // was already claimed. Claim-file absence does not erase it.
    const marker = state.claimed_by_key?.[key];
    if (marker && marker.generation >= generation)
      return { claimed: false, reason: marker.legacy_unproven
          ? 'legacy-allocation-unproven' : 'generation-already-claimed-marker',
        held_generation: marker.generation };
    const issued = issueLease(clock, { durationMs: leaseMs, holder: key });
    if (!issued.ok)
      return { claimed: false, reason: issued.reason,
        budget_refunded: false, generation_burned: false };
    const lease = issued.lease;
    const expires = now + leaseMs; // diagnostic only; never judged
    const token = `${generation}:${now}:${process.pid}:${randomUUID()}`;
    // 1) Marker publish (durable) embedding the same lease.
    const marked = { ...state, claimed_by_key: { ...state.claimed_by_key,
      [key]: { generation, expires_wall: expires, lease } } };
    const mw = atomicWriteJsonDurable(l.stateFile, marked, 'claim-marker');
    if (!mw.dirSynced)
      return { claimed: false, reason: 'durability-unproven', stage: 'marker' };
    point('claim:after-marker');
    // 2) Claim publish (durable). Token issued only after this.
    const body = { key, generation, token, pid: process.pid,
      claimed_wall: now, expires_wall: expires, tombstones, lease,
      auth_epoch: gate.epoch, deadline_wall: gate.deadline_wall,
      authorization_id: gate.authorization_id };
    const cw = atomicWriteJsonDurable(l.claimFile, body, 'claim-file');
    if (!cw.dirSynced)
      return { claimed: false, reason: 'durability-unproven', stage: 'claim-file' };
    point('claim:after-claim-file');
    return { claimed: true, reclaimed: Boolean(prev), token,
      expires_wall: expires, lease,
      authorization_id: gate.authorization_id, auth_epoch: gate.epoch };
  }, waitSec), waitSec), waitSec);
}

export function verifyRecovery(config, token, now = Date.now(), opts = {}) {
  const l = layout(config.runDir);
  observeAndPersistExpiry(config, now, opts);
  const cur = readClaimState(l.claimFile);
  if (!cur || cur.corrupt || cur.released || !token || cur.token !== token)
    return false;
  // Monotonic lease is the only expiry judgment; a lease-less
  // legacy claim is never verifiable under integration (drain/
  // burn, no fabricated lease). Wall rollback cannot revive.
  const clock = resolveClock(config, now, opts);
  if (!validLeaseShape(cur.lease)
    || !verifyLease(cur.lease, clock).valid) return false;
  if (cur.generation <= (cur.tombstones?.[cur.key] || 0)) return false;
  const gate = authorizationGate(config, now, opts);
  if (!gate.allowed || cur.auth_epoch !== gate.epoch
    || cur.deadline_wall !== gate.deadline_wall
    || cur.authorization_id !== gate.authorization_id) return false;
  let parsed;
  try { parsed = parseGenerationState(l.stateFile); } catch { return false; }
  if (parsed.absent) return false;
  const st = parsed.state;
  const allocated = st.allocated_by_key?.[cur.key] || 0;
  const allocatedEpoch = st.allocated_epoch_by_key?.[cur.key] ?? null;
  const allocatedAuth = st.allocated_authorization_by_key?.[cur.key] ?? null;
  if (cur.generation !== allocated || allocatedEpoch !== cur.auth_epoch
    || allocatedAuth !== cur.authorization_id) return false;
  if (parsed.legacy) return false;
  const marker = st.claimed_by_key?.[cur.key];
  if (!marker || marker.generation !== cur.generation
    || !leaseEqual(marker.lease, cur.lease)) return false;
  return true;
}

// ---- release: state clear-allocation durable FIRST (commit point),
// claim tombstone SECOND. Retry after a committed-but-unreported
// release is recognized and completes the tombstone. ----
export function releaseRecovery(config, token = null, { now = Date.now(),
  waitSec = 10, clock = null } = {}) {
  if (!token) return { released: false, reason: 'token-required' };
  const l = layout(config.runDir);
  mkdirSync(l.ex, { recursive: true });
  const opts = {};
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => withFileLock(claimLock(l), () => {
    const cls = classifyAuthority(config.runDir, opts);
    if (cls.holds.length) return { released: false, reason: 'authority-hold', holds: cls.holds };
    if (!ensureRegistered(l, now))
      return { released: false, reason: 'durability-unproven', retryable: true, stage: 'registry' };
    const parsed = parseGenerationState(l.stateFile);
    if (parsed.absent) return { released: false, reason: 'state-absent' };
    const cur = readClaimState(l.claimFile);
    if (!cur) return { released: false, reason: 'claim-absent' };
    if (cur.corrupt) return { released: false, reason: 'claim-state-corrupt' };
    if (cur.token !== token) return { released: false, reason: 'token-mismatch' };
    let state = parsed.state;
    if (parsed.legacy) state = migrateLegacyState(state, cur).state;
    const allocated = state.allocated_by_key?.[cur.key] || 0;
    const marker = state.claimed_by_key?.[cur.key];
    const committed = allocated !== cur.generation
      && marker?.generation === cur.generation;
    if (cur.released) {
      // Tombstone already published; ensure allocation cleared.
      if (allocated === cur.generation) {
        const alloc = { ...state.allocated_by_key };
        const allocEpoch = { ...state.allocated_epoch_by_key };
        delete alloc[cur.key]; delete allocEpoch[cur.key];
        const allocAuth = { ...(state.allocated_authorization_by_key || {}) };
        delete allocAuth[cur.key];
        const w = atomicWriteJsonDurable(l.stateFile,
          { ...state, allocated_by_key: alloc, allocated_epoch_by_key: allocEpoch,
            allocated_authorization_by_key: allocAuth },
          'release-state');
        if (!w.dirSynced) return { released: false, reason: 'durability-unproven', retryable: true };
      } else if (parsed.legacy) {
        const w = atomicWriteJsonDurable(l.stateFile, state, 'migration');
        if (!w.dirSynced) return { released: false, reason: 'durability-unproven', retryable: true };
      }
      return { released: true, tombstone_published: true, already: true };
    }
    const leaseValid = validLeaseShape(cur.lease)
      ? verifyLease(cur.lease, resolveClock(config, now,
          clock ? { clock } : {})).valid
      : cur.expires_wall > now;
    if (!leaseValid && !committed)
      return { released: false, reason: 'lease-expired' };
    // Commit: clear allocation iff it is still this generation
    // (a superseded release never clears a newer allocation);
    // retain/ensure the claimed marker as the completion witness.
    const alloc = { ...state.allocated_by_key };
    const allocEpoch = { ...state.allocated_epoch_by_key };
    const allocAuth = { ...(state.allocated_authorization_by_key || {}) };
    if (alloc[cur.key] === cur.generation) {
      delete alloc[cur.key]; delete allocEpoch[cur.key];
      delete allocAuth[cur.key];
    }
    const claimed = { ...state.claimed_by_key };
    if (!claimed[cur.key] || claimed[cur.key].generation < cur.generation)
      claimed[cur.key] = { generation: cur.generation,
        expires_wall: cur.expires_wall,
        ...(validLeaseShape(cur.lease) ? { lease: cur.lease } : {}) };
    const next = { ...state, allocated_by_key: alloc,
      allocated_epoch_by_key: allocEpoch,
      allocated_authorization_by_key: allocAuth, claimed_by_key: claimed };
    if (JSON.stringify(next) !== JSON.stringify(state) || parsed.legacy) {
      const w = atomicWriteJsonDurable(l.stateFile, next, 'release-state');
      if (!w.dirSynced)
        return { released: false, reason: 'durability-unproven', retryable: true,
          note: 'commit may or may not have survived; retry is safe' };
    }
    point('release:after-state-commit');
    const tombstones = { ...(cur.tombstones || {}),
      [cur.key]: Math.max(cur.tombstones?.[cur.key] || 0, cur.generation) };
    const cw = atomicWriteJsonDurable(l.claimFile,
      { key: cur.key, generation: cur.generation, released: true,
        released_wall: now, tombstones, token: cur.token,
        auth_epoch: cur.auth_epoch, deadline_wall: cur.deadline_wall,
        authorization_id: cur.authorization_id ?? null,
        ...(validLeaseShape(cur.lease) ? { lease: cur.lease } : {}),
        expires_wall: cur.expires_wall }, 'release-tombstone');
    if (!cw.dirSynced)
      return { released: true, tombstone_published: false,
        reason: 'tombstone-durability-unproven', retryable: true };
    return { released: true, tombstone_published: true };
  }, waitSec), waitSec), waitSec);
}

// ---- pause / resume / epoch bump ----
// F01-R01 contract, identical guard on all three paths, evaluated
// inside epoch+state locks BEFORE any write; refusal = zero
// mutation (pause must not write stop first and then discover the
// epoch is gone):
//  - epoch corrupt / registry corrupt / registry intent: refuse.
//  - epoch absent: advance (creating epoch 1) ONLY when no registry
//    exists, epochReference is 0, stop is absent, and classify has
//    no holds. That is exactly "epoch provably never advanced":
//    fresh relation or legacy epoch-0 operation. Registered loss,
//    referenced loss, and the ambiguous stop-present/epoch-absent
//    shape (pause crash window vs paused-epoch loss) all refuse;
//    the ambiguous shape is explicit-adopt disposition only.
//  - epoch present: bump/pause are restrictive (monotonic tenure
//    advance, stop addition) and may proceed under other HOLDs --
//    the HOLD persists, nothing is masked, old claims are fenced.
//    Resume is permissive: it requires no holds, except the sole
//    stop-absent-but-epoch-reason-pause hold whose designed
//    disposition is a monotonic resume advance.
// Whole pause/resume runs under epoch+state locks (stop write /
// unlink inside), serialized against gate/allocate/claim/release.
function epochAdvanceGuard(l, direction) {
  const cls = classifyAuthority(l.runDir);
  const epochRec = readEpochRecord(l.ex);
  const registry = cls.genesisRegistry;
  if (registry.status === 'corrupt')
    return { ok: false, cls, epochRec, reason: 'genesis-registry-corrupt' };
  if (registry.status === 'intent')
    return { ok: false, cls, epochRec, reason: 'genesis-incomplete' };
  if (epochRec.corrupt)
    return { ok: false, cls, epochRec, reason: 'epoch-corrupt' };
  if (epochRec.absent) {
    if (registry.status === 'complete' || cls.epochReference > 0)
      return { ok: false, cls, epochRec, reason: 'epoch-absent-with-witness' };
    if (existsSync(l.stopFile))
      return { ok: false, cls, epochRec, reason: 'epoch-absent-with-stop-ambiguous' };
    if (cls.holds.length)
      return { ok: false, cls, epochRec, reason: 'authority-hold' };
    return { ok: true, cls, epochRec, createsEpoch: true };
  }
  if (epochRec.epoch >= Number.MAX_SAFE_INTEGER - 1)
    return { ok: false, cls, epochRec, reason: 'epoch-overflow' };
  if (direction === 'resume') {
    const soleStopHold = cls.holds.length === 1
      && cls.holds[0] === 'stop-absent-but-epoch-reason-pause';
    if (cls.holds.length && !soleStopHold)
      return { ok: false, cls, epochRec, reason: 'authority-hold' };
  }
  return { ok: true, cls, epochRec, createsEpoch: false };
}
// Caller holds epoch+state locks and guard passed.
function bumpEpochLocked(l, reason, now, epochRec) {
  const epoch = (epochRec.absent ? 0 : epochRec.epoch) + 1;
  const w = atomicWriteJsonDurable(l.epochFile, { epoch, wall: now, reason }, 'epoch-bump');
  if (!w.dirSynced) throw new Error('MRB-E-DURABILITY: epoch bump unproven');
  // Pair may have just completed (legacy state + first epoch):
  // record the genesis fact so future epoch loss is witnessed.
  if (!ensureRegistered(l, now))
    throw new Error('MRB-E-DURABILITY: genesis registry unproven');
  return epoch;
}
const BUMP_REASONS = ['authorization-change', 'clear-fatal', 'materialize-resume'];
export function bumpAuthorizationEpoch(runDir, reason = 'authorization-change',
  { now = Date.now(), waitSec = 10 } = {}) {
  if (!BUMP_REASONS.includes(reason))
    throw new Error(`MRB-E-AUTH-EPOCH-REASON: ${reason} must go through pause/resume/adopt, not bump`);
  const l = layout(runDir);
  mkdirSync(l.ex, { recursive: true });
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const g = epochAdvanceGuard(l, 'restrictive');
    if (!g.ok)
      throw new Error(`MRB-E-AUTHORITY-HOLD: epoch bump refused (${g.reason}; holds=${g.cls.holds.join(',') || 'none'})`);
    if (!ensureRegistered(l, now))
      throw new Error('MRB-E-DURABILITY: genesis registry unproven');
    return bumpEpochLocked(l, reason, now, g.epochRec);
  }, waitSec), waitSec);
}
export function pauseRelation(runDir, { now = Date.now(), waitSec = 10,
  config = null, clock = null } = {}) {
  // Restrictive: allowed even when expired-terminal; pausing
  // never clears or revives a deadline terminal fact.
  if (config) observeAndPersistExpiry(config, now, clock ? { clock } : {});
  const l = layout(runDir);
  mkdirSync(l.ex, { recursive: true });
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const g = epochAdvanceGuard(l, 'restrictive');
    if (!g.ok) return { paused: false, reason: g.reason, holds: g.cls.holds };
    if (!ensureRegistered(l, now))
      return { paused: false, reason: 'durability-unproven', stage: 'registry' };
    if (!existsSync(l.stopFile)) {
      const w = atomicWriteJsonDurable(l.stopFile, { wall: now, by: 'f01-pause' }, 'pause-stop');
      // stop file content is not parsed by the gate; durability of
      // its presence is what matters.
      if (!w.dirSynced) return { paused: false, reason: 'durability-unproven', stage: 'stop' };
    }
    point('pause:after-stop');
    const epoch = bumpEpochLocked(l, 'pause', now, g.epochRec);
    return { paused: true, epoch };
  }, waitSec), waitSec);
}
export function resumeRelation(runDir, { now = Date.now(), waitSec = 10,
  config = null, clock = null } = {}) {
  const l = layout(runDir);
  mkdirSync(l.ex, { recursive: true });
  // Observe/persist expiry before locks (termination outermost);
  // the eligibility judgment itself is made ONLY inside
  // epoch+state locks below. A lock-free precheck raced
  // concurrent pause/resume intermediate states and could
  // refuse on a transient HOLD that no longer exists by the
  // time the locks are held (M01 intermittent 11/12).
  if (config) observeAndPersistExpiry(config, now, clock ? { clock } : {});
  return withFileLock(epochLock(l), () => withFileLock(stateLock(l), () => {
    const g = epochAdvanceGuard(l, 'resume');
    if (!g.ok) return { resumed: false, reason: g.reason, holds: g.cls.holds };
    if (!config) {
      // Permissive direction without config still requires a
      // proven tenure: initial/pristine/witness/corrupt absence
      // refuses; legacy stock absence keeps pre-record semantics
      // (first config-carrying write migrates it).
      const absence = authorizationAbsence(l, {});
      if (absence.status !== 'present'
        && absence.class !== 'legacy-migration')
        return { resumed: false,
          reason: absenceHoldReason(absence.class),
          holds: g.cls.holds };
    }
    if (config) {
      const gate = authorizationGate(config, now, clock ? { clock } : {});
      // Permissive direction: expired-terminal / unknown trusted
      // time / tenure conflict refuse resume (zero mutation);
      // only explicit newAuthorization dispositions expiry. The
      // sole stop-witness HOLD is resume's designed disposition
      // and passes (epochAdvanceGuard already admitted it).
      const soleStopHold = gate.holds.length === 1
        && gate.holds[0] === 'stop-absent-but-epoch-reason-pause';
      if (gate.desired === 'expired' || gate.desired === 'blocked'
        || (gate.desired === 'hold' && !soleStopHold))
        return { resumed: false, reason: `authorization-${gate.desired}`,
          deadline_state: gate.deadline_state, holds: gate.holds };
    }
    if (!ensureRegistered(l, now))
      return { resumed: false, reason: 'durability-unproven', stage: 'registry' };
    const epoch = bumpEpochLocked(l, 'resume', now, g.epochRec);
    point('resume:after-bump');
    try { unlinkSync(l.stopFile); }
    catch (e) {
      if (e.code !== 'ENOENT')
        return { resumed: false, reason: 'stop-unlink-failed', epoch, retryable: true };
    }
    if (!fsyncDir(l.ex))
      return { resumed: false, reason: 'durability-unproven', stage: 'stop-unlink', epoch, retryable: true };
    return { resumed: true, epoch };
  }, waitSec), waitSec);
}
