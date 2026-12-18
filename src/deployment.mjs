// Unified deployment management: ONE trusted local entry for the
// communication binding, instead of hand-editing ownerOpenId /
// credentialsEnvPath / runDir across configs. Minimum sufficient:
// a mode-600 deployment record + this library + runtime/manage.mjs
// CLI. No GUI, no database, no resident management service, and
// nothing here is reachable from ordinary QQ messages — a stranger
// (or the model, by nickname/self-claim) can never bind an owner.
//
// Model: a deployment holds named relations (bot AppID + owner
// OpenID under that bot). Exactly one is active. Each relation
// owns its runDir/ledger/envelope; switching relations never
// copies queue, passive associations, callbacks, media
// credentials or proactive requests across. Rollback re-activates
// the previous relation against its untouched ledger (quota and
// dedup facts intact, nothing re-executed).
import {
  readFileSync, writeFileSync, existsSync, mkdirSync, renameSync,
  statSync, chmodSync, unlinkSync, openSync, fsyncSync, closeSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes, randomUUID, createHash, timingSafeEqual } from 'node:crypto';
import { Store } from './store.mjs';
import { KIND } from './records.mjs';
import { relationId, relationOf, maskOpenId, classifyChange } from './relation.mjs';
import { precheckCredentials, validateConfig } from '../runtime/q1.mjs';
import * as authority from './authority.mjs';
import { withFileLock, acquireFileLock } from './file-lock.mjs';
import { parseSystemdObservation } from './systemd-observation.mjs';
import {
  verifyLegacyAuthorizationEvidence,
  verifyLegacyAuthorizationProof,
} from './legacy-authorization.mjs';
import { spawnSync } from 'node:child_process';
import { Policy, dayKey } from './policy.mjs';
import { validateCarrierForConfig } from './carrier.mjs';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const err = (m) => { throw new Error(`MRB-E-DEPLOY: ${m}`); };

export function deploymentPath(dir) { return join(dir, 'deployment.json'); }

export function loadDeployment(dir) {
  const p = deploymentPath(dir);
  if (!existsSync(p)) err('no deployment record; run init first');
  const dep = JSON.parse(readFileSync(p, 'utf8'));
  dep._dir = resolve(dir);
  return dep;
}

// First install: scan-connect must work with no prior record.
// An empty deployment has no active relation and grants nothing;
// the first confirmed relation becomes active (no old relation
// to stop), later relations still require explicit switch.
export function ensureDeployment(dir) {
  if (existsSync(deploymentPath(dir))) return loadDeployment(dir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dep = { _dir: resolve(dir), version: 1, active: null,
    relations: {}, history: [], pairing: null };
  try {
    // O_EXCL create: a concurrent init/ensure winner's record is
    // never overwritten by an empty first-install record.
    const { _dir, ...record } = dep;
    writeFileSync(deploymentPath(dir), JSON.stringify(record, null, 2),
      { mode: 0o600, flag: 'wx' });
    fsyncDir(dir);
    return dep;
  } catch (e) {
    if (e.code === 'EEXIST') return loadDeployment(dir);
    throw e;
  }
}
function fsyncDir(dir) {
  try { const fd = openSync(dir, 'r'); fsyncSync(fd); closeSync(fd); }
  catch { /* some filesystems refuse dir fsync; rename already done */ }
}
function atomicWrite600(path, text) {
  const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  writeFileSync(tmp, text, { mode: 0o600 });
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, path);
  chmodSync(path, 0o600);
  fsyncDir(join(path, '..'));
}

// Management lock: one mutating management operation at a time,
// so start/restart/switch/rollback/scan/confirm cannot race
// each other into double-open or half-switched state. Kernel
// flock via the shared primitive (src/file-lock.mjs) — the old
// PID-file lock with dead-owner stealing was removed entirely:
// its read-dead-then-unlink-by-path protocol let two managers
// hold the lock simultaneously. Lock identity is the fixed
// deployment.lock.flock inode, never unlinked; holder death
// (incl. SIGKILL) releases in-kernel. Non-blocking: a live
// holder is a hard refusal, never silent queueing. Ordering:
// this global lock is always taken BEFORE per-relation
// management locks, never the reverse.
export function acquireDeploymentLock(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    return acquireFileLock(join(dir, 'deployment.lock'), 0);
  } catch {
    err('another management operation is in progress; retry after it finishes');
  }
}

export function saveDeployment(dep) {
  const dir = dep._dir;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const { _dir, ...record } = dep;
  atomicWrite600(deploymentPath(dir), JSON.stringify(record, null, 2));
  return dep;
}
// Deep snapshot for transaction rollback (record only, no _dir).
function snapshot(dep) {
  const { _dir, ...record } = dep;
  return JSON.parse(JSON.stringify(record));
}
function restore(dep, snap) {
  for (const k of Object.keys(dep)) if (k !== '_dir') delete dep[k];
  Object.assign(dep, JSON.parse(JSON.stringify(snap)));
}

function relationEntry({ label, appId, ownerOpenId, credentialsEnv, config }) {
  if (!appId || !ownerOpenId) err('appId and ownerOpenId required');
  if (!config?.runDir) err('config.runDir required');
  return {
    label: label || appId, app_id: String(appId),
    owner_openid: ownerOpenId, credentials_env: credentialsEnv || null,
    relation_id: relationId(String(appId), ownerOpenId),
    config: { ...config, ownerOpenId, appId: String(appId),
      credentialsEnvPath: credentialsEnv || config.credentialsEnvPath },
  };
}

export function initDeployment(dir, first) {
  if (existsSync(deploymentPath(dir))) err('deployment already exists');
  const entry = relationEntry(first);
  const key = entry.relation_id.slice(0, 12);
  const dep = { _dir: resolve(dir), version: 1, active: key,
    relations: { [key]: entry }, history: [], pairing: null };
  return saveDeployment(dep);
}

export function activeRelation(dep) {
  const rel = dep.relations[dep.active];
  if (!rel) err('active relation missing');
  return { key: dep.active, ...rel };
}

// ONE execution-eligibility fact for every management act that
// changes who may run: host alive, supervisor alive, or a start
// claim that may still become a supervisor. switch, rollback,
// rotate, same-relation scan confirm, adopt, restart-wait and
// claimStart all judge by this, never by a subset.
// Unit identity anchored in the relation record: explicit
// config.systemdUnit wins; otherwise deterministic from the
// relation key. Environment/CLI may confirm, never drift it.
export function resolveSystemdUnit(rel) {
  if (rel.config?.systemdUnit) return rel.config.systemdUnit;
  const key = rel.key || (rel.relation_id || '').slice(0, 12);
  return `mrb-host-${key}.service`;
}
// Per-relation management transaction lock (kernel flock).
// Credential/config mutations (rotate, adopt, switch,
// pairing-confirm rotation) and start acts (claimStart,
// manage-systemd start, bootstrap) serialize on this lock, and
// each re-judges eligibility INSIDE it: a start that wins the
// lock first is observed by the transaction; a transaction that
// wins first completes before any start can proceed. Check-then-
// act on a stale stopped observation is therefore impossible
// among formal entries.
export const managementLockPath = (runDir) => join(runDir, 'exchange', 'mrb.management.lock');
export function withManagementLock(runDir, fn) {
  mkdirSync(join(runDir, 'exchange'), { recursive: true });
  return withFileLock(managementLockPath(runDir), fn);
}
export function relationRunning(st) {
  // Unified eligibility: legacy pid/claim facts AND systemd
  // observation (active/activating/auto-restart may become or
  // already is a live host). Systemd state is observation only;
  // authorization comes from authorizationGate facts in status.
  // systemd_unknown fail-closed: an unobservable unit may be a
  // live host; management transactions must refuse, never read
  // unknown as not-running.
  return Boolean(st.host_alive || st.supervisor_alive || st.start_claimed
    || st.systemd_running || st.systemd_unknown);
}
export function runningReason(st) {
  return st.host_alive ? 'host alive'
    : st.supervisor_alive ? 'supervisor alive'
    : st.systemd_running ? `systemd unit ${st.systemd?.active}/${st.systemd?.sub} (observation)`
    : st.systemd_unknown ? `systemd unit ${st.systemd?.unit} state unknown (observation failed; fail-closed)`
    : st.start_claimed ? 'start claimed (supervisor may still be coming up)'
    : 'not running';
}
// Systemd observation for one relation (unit from config or
// MRB_UNIT). Unknown/absent systemctl = no observation, never
// fabricated authorization or liveness.
export function systemdObservation(rel) {
  const unit = resolveSystemdUnit(rel);
  if (process.env.MRB_UNIT && process.env.MRB_UNIT !== unit) {
    return { unit, load: 'unknown', active: 'unknown', sub: 'unknown', main_pid: null,
      observation_complete: false, stopped_reliable: false, running: false,
      unknown: true, identity_conflict: process.env.MRB_UNIT };
  }
  try {
    const r = spawnSync(process.env.MRB_SYSTEMCTL || 'systemctl',
      ['show', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', unit],
      { encoding: 'utf8', timeout: 5000 });
    const out = {};
    for (const line of (r.stdout || '').split('\n')) {
      const i = line.indexOf('='); if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
    }
    return { unit, ...parseSystemdObservation(out, r.status) };
  } catch { return { unit, load: 'unknown', active: 'unknown', sub: 'unknown', main_pid: null, observation_complete: false, stopped_reliable: false, running: false, unknown: true }; }
}
const pidAlive = (pid) => {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
};

// Ledger-derived facts for one relation, read-only (Store.analyze
// never mutates): identity state, envelope, quota, inbound.
export function relationStatus(rel) {
  const runDir = rel.config.runDir;
  const store = existsSync(runDir) ? Store.analyze(runDir) : null;
  const records = store?.records || [];
  const auth = [...records].reverse().find((r) => r.kind === KIND.AUTHORIZATION);
  const envelope = auth?.fields.envelope || null;
  const bound = envelope?.relation || null;
  const identity = !envelope ? 'fresh'
    : !bound ? 'legacy-unbound'
    : bound.relation_id === rel.relation_id ? 'bound' : 'mismatch';
  const used = {};
  for (const r of records) {
    if (r.kind === KIND.OP_INTENT) used[r.fields.category] = (used[r.fields.category] || 0) + 1;
  }
  const quota = {};
  for (const [c, total] of Object.entries(envelope?.quota || rel.config.quotas || {})) {
    quota[c] = { total, used: used[c] || 0,
      remaining: total === null || total === undefined ? null : total - (used[c] || 0) };
  }
  const pidFile = join(runDir, 'host.pid');
  let hostPid = null; let hostAlive = false;
  try {
    hostPid = Number(readFileSync(pidFile, 'utf8')) || null;
    if (hostPid) { process.kill(hostPid, 0); hostAlive = true; }
  } catch { /* not running */ }
  let supervisorPid = null; let supervisorAlive = false;
  try {
    supervisorPid = Number(readFileSync(join(runDir, 'supervisor.pid'), 'utf8')) || null;
    if (supervisorPid) { process.kill(supervisorPid, 0); supervisorAlive = true; }
  } catch { /* not running */ }
  let gateway = null;
  try { gateway = JSON.parse(readFileSync(join(runDir, 'exchange', 'mrb.gateway.json'), 'utf8')); } catch { /* none */ }
  // Real native Worker readiness: generated identity alone proves
  // nothing. Ready = fresh watcher heartbeat/ready file, identity
  // matches this relation, watcher pid actually alive. A simulated
  // or stale ready file never counts.
  const worker = { ready: false, identity_match: false, pid_alive: false,
    heartbeat_wall: null, age_ms: null };
  try {
    const r = JSON.parse(readFileSync(join(runDir, 'exchange', 'mrb.watcher-ready'), 'utf8'));
    const want = rel.config.workerIdentity || {};
    worker.identity_match = r.window_id === want.window_id
      && r.worker_id === want.worker_id && r.session_id === want.session_id;
    try { if (r.pid) { process.kill(r.pid, 0); worker.pid_alive = true; } } catch { /* dead */ }
    worker.heartbeat_wall = Number.isFinite(r.wall) ? r.wall : null;
    worker.age_ms = worker.heartbeat_wall ? Date.now() - worker.heartbeat_wall : null;
    worker.ready = worker.identity_match && worker.pid_alive
      && worker.age_ms !== null && worker.age_ms < 120000;
  } catch { /* no watcher yet */ }
  let startClaim = null;
  try {
    const c = JSON.parse(readFileSync(join(runDir, 'mrb.start-claim.json'), 'utf8'));
    // A claim counts while it is fresh (supervisor may not have
    // published its pid yet) or while either party to the handoff
    // is provably alive. Only a claim whose manage AND bound
    // supervisor are both dead and stale is replaceable.
    if (Date.now() - c.wall < 60000 || pidAlive(c.pid) || pidAlive(c.supervisor_pid)) {
      startClaim = c;
    }
  } catch { /* none or corrupt: claimStart replaces under lock */ }
  return {
    label: rel.label, app_id: rel.app_id,
    owner_openid_masked: maskOpenId(rel.owner_openid),
    relation_id: rel.relation_id, run_dir: runDir,
    identity, store_status: store?.status || 'absent',
    ledger_records: records.length,
    deadline_wall: envelope?.deadline_wall ?? rel.config.deadlineWall ?? null,
    scope: envelope?.scope ?? rel.config.scope ?? null,
    quota,
    inbound_admitted: records.filter((r) => r.kind === KIND.ITEM && !r.fields.internal).length,
    max_inbound: rel.config.maxInbound ?? null,
    stop_requested: existsSync(join(runDir, 'exchange', 'mrb.stop-requested')),
    ...(() => {
      const cfg = { runDir, deadlineWall: rel.config.deadlineWall,
        authorizationId: rel.config.authorizationId };
      authority.observeAndPersistExpiry(cfg);
      const gate = authority.authorizationGate(cfg);
      const systemd = systemdObservation(rel);
      return { desired: gate.desired, termination: gate.termination,
        systemd, systemd_unit: systemd?.unit || null,
        systemd_running: Boolean(systemd && systemd.running),
        systemd_stopped_reliable: Boolean(systemd && systemd.stopped_reliable),
        systemd_unknown: Boolean(systemd && systemd.unknown) };
    })(),
    host_pid: hostPid, host_alive: hostAlive,
    supervisor_pid: supervisorPid, supervisor_alive: supervisorAlive, gateway,
    worker, start_claimed: Boolean(startClaim),
    start_claim: startClaim ? { pid: startClaim.pid ?? null,
      supervisor_pid: startClaim.supervisor_pid ?? null, wall: startClaim.wall ?? null } : null,
  };
}

// Exact candidate identity the owner saw and confirms: bound to
// this pairing instance AND this bot+scanner pair. If another
// scan replaces the candidate, the id changes and a confirmation
// naming the old id refuses instead of confirming a different
// account. Hash only; the raw OpenID never leaves the record.
export function candidateIdOf(pairing) {
  if (!pairing?.candidate_openid) return null;
  return `cand-${pairing.pairing_id}-${sha(`${pairing.app_id}|${pairing.candidate_openid}`).slice(0, 12)}`;
}

export function deploymentStatus(dep) {
  return {
    active: dep.active,
    relations: Object.fromEntries(Object.entries(dep.relations)
      .map(([k, rel]) => [k, relationStatus(rel)])),
    pairing_pending: Boolean(dep.pairing && dep.pairing.expires_wall > Date.now()),
    candidate: dep.pairing && dep.pairing.expires_wall > Date.now() ? {
      via: dep.pairing.via || 'pairing-code', app_id: dep.pairing.app_id,
      candidate_openid_masked: dep.pairing.candidate_openid
        ? maskOpenId(dep.pairing.candidate_openid) : null,
      scanner_openid_pending_masked: dep.pairing.scanner_openid_pending
        ? maskOpenId(dep.pairing.scanner_openid_pending) : null,
      candidate_id: candidateIdOf(dep.pairing),
      expires_wall: dep.pairing.expires_wall,
    } : null,
    history: dep.history,
  };
}

// Offline precheck: config shape, credential file permissions and
// AppID agreement, identity-vs-ledger state. No secret is read
// into output; online qualification (token/user-info/proactive)
// is a separate explicitly-authorized step, never implicit here.
export function precheckRelation(dep, key = dep.active) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  const checks = [];
  const add = (name, ok, detail = null) => checks.push({ name, ok, detail });
  try { validateConfig({ ...rel.config, deadlineWall: Math.max(rel.config.deadlineWall || 0, Date.now() + 1) }); add('config', true); }
  catch (e) { add('config', false, e.message); }
  add('deadline', (rel.config.deadlineWall || 0) > Date.now(),
    rel.config.deadlineWall ? new Date(rel.config.deadlineWall).toISOString() : null);
  if (rel.credentials_env) {
    try {
      const { appId } = precheckCredentials(rel.credentials_env);
      add('credentials', appId === rel.app_id,
        appId === rel.app_id ? 'app_id matches relation' : 'credentials belong to a different bot');
    } catch (e) { add('credentials', false, e.message); }
  } else add('credentials', false, 'no credentials env bound');
  const st = relationStatus(rel);
  add('identity', st.identity === 'bound' || st.identity === 'fresh', st.identity);
  add('worker-identity', Boolean(rel.config.workerIdentity?.worker_id));
  const carrier = validateCarrierForConfig(rel.config);
  add('carrier', carrier.ok, carrier.ok ? carrier.detail
    : `${carrier.reason}: ${carrier.detail}`);
  return { key, ok: checks.every((c) => c.ok), checks, status: st };
}

// --- Pairing: the ONLY supported OpenID acquisition. Official
// docs expose OpenID solely inside that bot's events (C2C
// author.user_openid, FRIEND_ADD openid); there is no QQ-number
// conversion and no scan-binding API in the archive. So: the
// trusted entry mints a one-time code, the owner sends it to the
// bot FROM THE TARGET ACCOUNT, the pairing observer captures the
// author OpenID, and the owner confirms in the trusted entry.
// Ordinary chat alone grants nothing; the code is the consent
// bridge, confirmation is the authorization act.
// Unified candidate lifecycle (QR scan and pairing code share
// one slot): a candidate credential file exists only while its
// pairing is pending; expiry, cancellation and replacement
// delete it; confirmation atomically promotes it to the
// relation's effective env. Manual credentials supplied by the
// owner are NOT candidates and are never deleted here.
// Detach returns the candidate file to delete AFTER the record
// commit succeeds: deleting first would leave a committed record
// pointing at a vanished candidate if the save then failed.
function detachCandidate(dep) {
  const p = dep.pairing;
  dep.pairing = null;
  return (p?.credentials_candidate && p.credentials_env) ? p.credentials_env : null;
}
function deleteCandidateFile(path) {
  if (path) { try { unlinkSync(path); } catch { /* already gone */ } }
}
export function expirePairing(dep, now = Date.now()) {
  if (dep.pairing && now > dep.pairing.expires_wall) {
    const f = detachCandidate(dep); saveDeployment(dep); deleteCandidateFile(f);
    return true;
  }
  return false;
}
export function pairingCancel(dep) {
  if (!dep.pairing) return { cancelled: false, reason: 'no-pairing-pending' };
  const f = detachCandidate(dep); saveDeployment(dep); deleteCandidateFile(f);
  return { cancelled: true, candidate_credentials_deleted: true };
}
// Promotion is one leg of the confirm transaction. It returns
// enough facts to undo exactly: candidate path, target, and the
// displaced previous effective file. Callers commit the record
// and promotion together; any failure rolls both back, so the
// record never points at a credential state that does not exist
// and a candidate is never silently consumed by a failed commit.
function promoteCandidate(dep, key, appId) {
  const p = dep.pairing;
  if (!p?.credentials_candidate || !p.credentials_env) {
    return { effective: p?.credentials_env || null, undo: null };
  }
  const credDir = join(dep._dir, 'creds');
  mkdirSync(credDir, { recursive: true, mode: 0o700 });
  const target = join(credDir, `cred-${appId}-${key}.env`);
  // Crash recovery may already have repointed the candidate at
  // the promoted target; promoting again must be a no-op, not a
  // backup-then-rename-onto-itself failure.
  if (resolve(p.credentials_env) === resolve(target)) {
    return { effective: target, undo: null };
  }
  let backup = null;
  if (existsSync(target)) {
    backup = join(credDir, `cred-${appId}-${key}.prev-${Date.now()}.env`);
    renameSync(target, backup);
  }
  try { renameSync(p.credentials_env, target); }
  catch (e) {
    if (backup) { try { renameSync(backup, target); } catch { /* keep backup */ } }
    throw e;
  }
  chmodSync(target, 0o600);
  fsyncDir(credDir);
  return { effective: target,
    undo: { candidate: p.credentials_env, target, backup } };
}
function undoPromotion(undo) {
  if (!undo) return;
  try { renameSync(undo.target, undo.candidate); } catch { /* best effort */ }
  if (undo.backup) { try { renameSync(undo.backup, undo.target); } catch { /* keep */ } }
}

export function pairingStart(dep, { appId, credentialsEnv = null, ttlMs = 10 * 60 * 1000, now = Date.now() } = {}) {
  if (!appId) err('pairing requires the bot appId');
  if (credentialsEnv) {
    const { appId: credApp } = precheckCredentials(credentialsEnv);
    if (String(credApp) !== String(appId)) err('credentials belong to a different bot');
  }
  const snap = snapshot(dep);
  const replacedFile = detachCandidate(dep);
  const code = `MRB-PAIR-${randomBytes(4).toString('hex').toUpperCase()}`;
  dep.pairing = { pairing_id: randomBytes(8).toString('hex'),
    app_id: String(appId), credentials_env: credentialsEnv,
    credentials_candidate: false, via: 'pairing-code',
    code_hash: sha(code), expires_wall: now + ttlMs, candidate_openid: null,
    scanner_openid_pending: null };
  try { saveDeployment(dep); } catch (e) { restore(dep, snap); throw e; }
  deleteCandidateFile(replacedFile);
  return { code, expires_wall: dep.pairing.expires_wall,
    instruction: 'send this exact code to the bot from the target QQ account, then confirm here' };
}

export function pairingObserve(dep, ev, now = Date.now()) {
  const p = dep.pairing;
  if (!p) return { accepted: false, reason: 'no-pairing-pending' };
  // A listener bound to a replaced candidate must never capture
  // identity into the new candidate (old-listener race).
  if (ev?.pairing_id && p.pairing_id && ev.pairing_id !== p.pairing_id) {
    return { accepted: false, reason: 'candidate-replaced' };
  }
  if (now > p.expires_wall) { expirePairing(dep, now); return { accepted: false, reason: 'pairing-expired' }; }
  // Scan already identified the candidate: listening/observing
  // again must not overwrite it or wait for a code that does not
  // exist. Confirmation is the next act.
  if (p.candidate_openid) {
    return { accepted: true, already_candidate: true,
      candidate_openid_masked: maskOpenId(p.candidate_openid),
      candidate_id: candidateIdOf(p) };
  }
  if (!p.code_hash) return { accepted: false, reason: 'no-pairing-code' };
  if (String(ev?.app_id || '') !== p.app_id) return { accepted: false, reason: 'wrong-bot' };
  if (!ev?.author_openid || typeof ev.content !== 'string') return { accepted: false, reason: 'invalid-event' };
  const got = Buffer.from(sha(ev.content.trim()));
  const want = Buffer.from(p.code_hash);
  if (got.length !== want.length || !timingSafeEqual(got, want)) {
    return { accepted: false, reason: 'code-mismatch' }; // stranger chat: nothing changes
  }
  // Scanner OpenID (if the connector returned one) is pending
  // verification info only: the pairing-code sender must match
  // it, otherwise nothing is captured. Scan never skips this.
  if (p.scanner_openid_pending
      && ev.author_openid !== p.scanner_openid_pending) {
    return { accepted: false, reason: 'scanner-identity-mismatch' };
  }
  p.candidate_openid = ev.author_openid;
  try { saveDeployment(dep); } catch (e) { p.candidate_openid = null; throw e; }
  return { accepted: true, candidate_openid_masked: maskOpenId(ev.author_openid),
    candidate_id: candidateIdOf(p),
    change: dep.active && dep.relations[dep.active] ? classifyChange(
      relationOf(dep.relations[dep.active].app_id, dep.relations[dep.active].owner_openid),
      relationOf(p.app_id, ev.author_openid)) : 'first-bind' };
}

// Confirm creates the new relation (fresh runDir, fresh envelope
// on first start) but does NOT activate it: activation is the
// separate safe-switch act after the old relation is stopped.
// Default relation config generated by the program: the owner
// confirms identity + label in the trusted entry; runDir,
// worker identity, media dir, deadline and the Trial-02-proven
// quota/scope envelope are materialized here, not hand-written.
// Explicit config remains supported as an override.
// Authorization profiles are PROPOSALS the owner explicitly names
// at confirm time. Historical trial quotas are never silently
// inherited as a permanent grant: generated config requires an
// explicit days + profile act in the trusted entry.
export const AUTHORIZATION_PROFILES = {
  trial: { maxInbound: 1000,
    quotas: { passive: 2000, proactive: 60, ack: 200, upload: 100, management: 100 },
    subLimits: { proactivePerTrigger: 8, ackPerCard: 4 },
    scope: ['text', 'markdown', 'interaction', 'typing', 'media-image',
      'media-voice', 'media-video', 'media-file', 'quote', 'recall', 'card',
      'stream', 'material-image', 'material-list', 'material-delete', 'menu',
      'panel', 'user-info'] },
  // Formal (owner ruling 2026-12-16): daily-reset quotas
  // (Asia/Shanghai), scope identical to trial; duration is an
  // explicit owner act at confirm time (365 days recommended).
  formal: { maxInbound: 2000,
    quotas: { passive: 2000, proactive: 100, ack: 500, upload: 200, management: 100 },
    subLimits: { proactivePerTrigger: 8, ackPerCard: 4 },
    scope: ['text', 'markdown', 'interaction', 'typing', 'media-image',
      'media-voice', 'media-video', 'media-file', 'quote', 'recall', 'card',
      'stream', 'material-image', 'material-list', 'material-delete', 'menu',
      'panel', 'user-info'] },
  minimal: { maxInbound: 200,
    quotas: { passive: 200, proactive: 10, ack: 20, upload: 10, management: 0 },
    subLimits: { proactivePerTrigger: 1, ackPerCard: 4 },
    scope: ['text', 'markdown', 'interaction', 'quote', 'recall',
      'media-image', 'media-voice', 'media-file', 'user-info'] },
};
export const MAX_AUTHORIZATION_DAYS = 3650;
export function validateAuthorizationAct({ days, profile } = {}) {
  if (!Number.isInteger(days) || days <= 0
      || days > MAX_AUTHORIZATION_DAYS) {
    err(`explicit --days authorization required: positive integer `
      + `<= ${MAX_AUTHORIZATION_DAYS}`);
  }
  const prof = AUTHORIZATION_PROFILES[profile];
  if (!prof) {
    err(`explicit --profile required `
      + `(${Object.keys(AUTHORIZATION_PROFILES).join('|')})`);
  }
  return prof;
}
// pair-confirm --config override: same explicit authorization
// act as the generated path; the override may only NARROW the
// named profile (deadline within --days, quotas/sub-limits/
// maxInbound at or below profile caps, scope a subset).
// Grant fields omitted take profile values; unknown quota /
// sub-limit keys refuse. requireWorkerReady may not be
// overridden to false.
export function validateConfigOverride(config,
  { days, profile, now, dep = null, key = null }) {
  const prof = validateAuthorizationAct({ days, profile });
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    err('--config override must be a JSON object');
  }
  if (config.authorization_profile !== undefined
      && config.authorization_profile !== profile) {
    err(`--config authorization_profile `
      + `${config.authorization_profile} != --profile ${profile}`);
  }
  if (!Number.isFinite(config.deadlineWall)
      || config.deadlineWall <= now) {
    err('--config deadlineWall must be a finite future time '
      + 'within the --days authorization');
  }
  if (config.deadlineWall > now + days * 86400000) {
    err(`--config deadlineWall exceeds the explicit --days `
      + `${days} authorization`);
  }
  if (config.requireWorkerReady !== undefined
      && config.requireWorkerReady !== true) {
    err('--config requireWorkerReady may not be overridden to false');
  }
  const plainObject = (v, name) => {
    if (v !== undefined
        && (!v || typeof v !== 'object' || Array.isArray(v))) {
      err(`--config ${name} must be a JSON object`);
    }
    return v || {};
  };
  const quotaOverride = plainObject(config.quotas, 'quotas');
  for (const cat of Object.keys(quotaOverride)) {
    if (!(cat in prof.quotas)) {
      err(`--config quotas.${cat} is not a ${profile} profile category`);
    }
  }
  const quotas = {};
  for (const [cat, cap] of Object.entries(prof.quotas)) {
    const v = quotaOverride[cat];
    if (v !== undefined && (!Number.isFinite(v) || v < 0 || v > cap)) {
      err(`--config quotas.${cat} exceeds ${profile} profile cap ${cap}`);
    }
    quotas[cat] = v === undefined ? cap : v;
  }
  if (config.maxInbound !== undefined
      && (!Number.isFinite(config.maxInbound)
        || config.maxInbound <= 0
        || config.maxInbound > prof.maxInbound)) {
    err(`--config maxInbound exceeds ${profile} profile cap `
      + `${prof.maxInbound}`);
  }
  const subOverride = plainObject(config.subLimits, 'subLimits');
  for (const k of Object.keys(subOverride)) {
    if (!(k in prof.subLimits)) {
      err(`--config subLimits.${k} is not a ${profile} profile sub-limit`);
    }
  }
  const subLimits = {};
  for (const [k, cap] of Object.entries(prof.subLimits)) {
    const v = subOverride[k];
    if (v !== undefined
        && (!Number.isInteger(v) || v <= 0 || v > cap)) {
      err(`--config subLimits.${k} must be a positive integer `
        + `<= ${profile} profile cap ${cap}`);
    }
    subLimits[k] = v === undefined ? cap : v;
  }
  if (config.scope !== undefined) {
    if (!Array.isArray(config.scope) || !config.scope.length) {
      err('--config scope must be a non-empty array');
    }
    const extra = config.scope.filter((x) => !prof.scope.includes(x));
    if (extra.length) {
      err(`--config scope exceeds ${profile} profile: ${extra.join(',')}`);
    }
  }
  const identityOverride = plainObject(
    config.workerIdentity, 'workerIdentity');
  for (const f of ['window_id', 'worker_id', 'session_id']) {
    if (identityOverride[f] !== undefined
        && (typeof identityOverride[f] !== 'string'
          || !identityOverride[f].trim())) {
      err(`--config workerIdentity.${f} must be a non-empty string`);
    }
  }
  const base = (dep && key)
    ? defaultRelationConfig(dep, key, { days, profile, now })
    : { autoTyping: false, mode: 'continuous',
      mediaDirs: [], readyTimeoutMs: 60000, workerIdentity: {} };
  const { authorizationAdoption, identityAdoption, ...rest } = config;
  return {
    ...base, ...rest,
    authorization_profile: profile,
    deadlineWall: config.deadlineWall,
    maxInbound: config.maxInbound === undefined
      ? prof.maxInbound : config.maxInbound,
    quotas, subLimits,
    scope: config.scope === undefined
      ? [...prof.scope] : [...config.scope],
    requireWorkerReady: true,
    workerIdentity: { ...base.workerIdentity, ...identityOverride },
  };
}
export function defaultRelationConfig(dep, key, { days, profile, now = Date.now() } = {}) {
  const prof = validateAuthorizationAct({ days, profile });
  const runDir = join(dep._dir, 'runs', key);
  return {
    runDir, autoTyping: false, mode: 'continuous',
    authorization_profile: profile,
    deadlineWall: now + days * 86400000, maxInbound: prof.maxInbound,
    quotas: { ...prof.quotas },
    subLimits: { ...prof.subLimits },
    scope: [...prof.scope],
    mediaDirs: [join(runDir, 'assets')],
    readyTimeoutMs: 60000, requireWorkerReady: true,
    workerIdentity: { window_id: `win-${key}`, worker_id: `worker-${key}`,
      session_id: `sess-${key}` },
  };
}

export function pairingConfirm(dep, { label, config = null, days = null, profile = null, confirmCandidate = null, now = Date.now() } = {}) {
  const p = dep.pairing;
  if (!p?.candidate_openid) err('no pairing candidate; owner must send the code first');
  if (now > p.expires_wall) { expirePairing(dep, now); err('pairing expired'); }
  // Confirmation binds the exact candidate identity the owner
  // saw (scan/status output). A candidate replaced by another
  // scan in between has a different id and is never confirmed
  // by an act aimed at the previous account.
  if (!confirmCandidate || confirmCandidate !== candidateIdOf(p)) {
    err('confirmation must name the exact candidate_id shown for this candidate; re-check status and confirm that identity');
  }
  if (p.scanner_openid_pending
      && p.candidate_openid !== p.scanner_openid_pending) {
    err('pairing candidate differs from the pending scanner identity; refusing');
  }
  const relId = relationId(p.app_id, p.candidate_openid);
  const key = relId.slice(0, 12);
  // Same relation re-scanned/re-paired = credential rotation via
  // candidate: promote atomically, relation/ledger unchanged.
  // Refused while that relation is running (eligibility race:
  // live host must never have its credential file swapped).
  if (dep.relations[key]) {
    // Same-relation re-pair is credential rotation ONLY: it
    // never renews or re-profiles (use renew). Supplied
    // days/profile are validated, never silently ignored.
    if ((days !== null && days !== undefined)
        || (profile !== null && profile !== undefined)) {
      validateAuthorizationAct({ days, profile });
    }
    const rel = dep.relations[key];
    return withManagementLock(rel.config.runDir, () => {
    const st = relationStatus(rel);
    if (relationRunning(st)) {
      err(`relation is running (${runningReason(st)}); pause it before confirming new credentials`);
    }
    const snap = snapshot(dep);
    const { effective, undo } = promoteCandidate(dep, key, p.app_id);
    try {
      if (effective) { rel.credentials_env = effective; rel.config.credentialsEnvPath = effective; }
      dep.pairing = null;
      saveDeployment(dep);
    } catch (e) { undoPromotion(undo); restore(dep, snap); throw e; }
    return { key, relation_id: relId, rotated: true, active: dep.active,
      authorization_unchanged: true,
      deadline_wall: rel.config.deadlineWall ?? null,
      authorization_profile: rel.config.authorization_profile ?? null,
      note: 'credential rotation only; deadline/profile retained '
        + '(use renew to extend)',
      owner_openid_masked: maskOpenId(rel.owner_openid) };
    });
  }
  const cfg = config
    ? validateConfigOverride(config, { days, profile, now, dep, key })
    : defaultRelationConfig(dep, key, { days, profile, now });
  try {
    validateConfig({ ...cfg, ownerOpenId: p.candidate_openid,
      appId: p.app_id });
  } catch (e) {
    err(`merged relation config fails Host validateConfig: ${e.message}`);
  }
  if (!cfg.runDir) err('new relation requires config with a fresh runDir');
  const runDir = resolve(cfg.runDir);
  for (const rel of Object.values(dep.relations)) {
    if (resolve(rel.config.runDir) === runDir) err('runDir already belongs to another relation; platform facts must not cross');
  }
  if (existsSync(join(runDir, 'mrb.ledger.jsonl'))) err('runDir already has a ledger; a new relation starts fresh');
  const snap = snapshot(dep);
  const { effective, undo } = promoteCandidate(dep, key, p.app_id);
  let firstBind = false;
  try {
    const entry = relationEntry({ label, appId: p.app_id,
      ownerOpenId: p.candidate_openid, credentialsEnv: effective, config: cfg });
    dep.relations[key] = entry;
    dep.pairing = null;
    // First install: no old relation exists to stop, so the first
    // confirmed relation becomes active. Later relations require
    // the separate safe-switch act.
    firstBind = !dep.active;
    if (firstBind) dep.active = key;
    mkdirSync(join(runDir, 'assets'), { recursive: true, mode: 0o700 });
    mkdirSync(join(runDir, 'exchange'), { recursive: true, mode: 0o700 });
    saveDeployment(dep);
    // A non-active relation must not hold automatic-recovery
    // eligibility: default-pause it until an explicit switch +
    // resume/start sequence.
    if (!firstBind) pauseRelation(dep, key);
  } catch (e) { undoPromotion(undo); restore(dep, snap); throw e; }
  const entry = dep.relations[key];
  return { key, relation_id: entry.relation_id, first_bind: firstBind,
    run_dir: runDir, generated_config: !config,
    owner_openid_masked: maskOpenId(entry.owner_openid), active: dep.active };
}

// QR scan candidate: scan returns bot credentials and
// (optionally) the scanner OpenID. That is a CANDIDATE only:
// credential_acquired, not owner_verified, not authorized.
// The pairing code is ALWAYS minted and pair-listen owner
// verification + pair-confirm explicit authorization are never
// skipped; a scanner OpenID is recorded only as
// scanner_openid_pending and co-verified against the
// pairing-code sender (pairingObserve / pairingConfirm).
export function scanCandidate(dep, { appId, credentialsEnv, userOpenid = null, ttlMs = 10 * 60 * 1000, now = Date.now() }) {
  if (!appId || !credentialsEnv) err('scan candidate requires appId and stored credentials env');
  if (userOpenid !== null && userOpenid !== undefined
      && (typeof userOpenid !== 'string' || !userOpenid))
    err('scanner openid, when present, must be a non-empty string');
  const { appId: credApp } = precheckCredentials(credentialsEnv);
  if (String(credApp) !== String(appId)) err('stored credentials belong to a different bot');
  const snap = snapshot(dep);
  const replacedFile = detachCandidate(dep);
  const code = `MRB-PAIR-${randomBytes(4).toString('hex').toUpperCase()}`;
  dep.pairing = { pairing_id: randomBytes(8).toString('hex'),
    app_id: String(appId), credentials_env: credentialsEnv,
    credentials_candidate: true,
    code_hash: sha(code), via: 'qr-scan', expires_wall: now + ttlMs,
    candidate_openid: null,
    scanner_openid_pending: userOpenid || null };
  try { saveDeployment(dep); } catch (e) { restore(dep, snap); throw e; }
  deleteCandidateFile(replacedFile);
  return { app_id: String(appId), via: 'qr-scan',
    candidate_registered: true,
    candidate_openid_masked: null,
    scanner_openid_pending_masked: userOpenid ? maskOpenId(userOpenid) : null,
    candidate_id: null, // minted only after owner verification
    owner_verified: false,
    phases: { credential_acquired: true, owner_verified: false,
      communication_authorized: false },
    pairing_code_required: true,
    code,
    instruction: 'candidate registered only; run pair-listen and '
      + 'send this exact code to the bot from the target QQ '
      + 'account (owner verification), then pair-confirm '
      + '(explicit authorization), then provision --finalize' };
}

// Credential rotation: same AppID only. A different AppID is a
// bot change and must go through pairing (owner OpenID differs).
export function rotateCredentials(dep, key, credentialsEnv) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  return withManagementLock(rel.config.runDir, () => rotateCredentialsLocked(dep, key, credentialsEnv));
}
function rotateCredentialsLocked(dep, key, credentialsEnv) {
  const rel = dep.relations[key];
  const st = relationStatus(rel);
  if (relationRunning(st)) {
    err(`relation is running (${runningReason(st)}); pause it before rotating credentials`);
  }
  const { appId } = precheckCredentials(credentialsEnv);
  if (String(appId) !== rel.app_id) {
    err('credentials belong to a different bot; use pairing (change-bot), not rotation');
  }
  const snap = snapshot(dep);
  rel.credentials_env = credentialsEnv;
  rel.config.credentialsEnvPath = credentialsEnv;
  try { saveDeployment(dep); } catch (e) { restore(dep, snap); throw e; }
  return { key, app_id: rel.app_id, relation_id: rel.relation_id, rotated: true };
}


// Explicit renewal / re-profile of the SAME relation: the
// supported disposition for an expired or expiring tenure.
// Re-pairing is credential rotation only; renew is the
// authorization act that moves deadline/profile, via
// authority.newAuthorization (new authorization_id + deadline
// + epoch advance). Requires explicit --days/--profile and a
// reliably stopped relation (relationRunning is fail-closed
// on systemd unknown), judged inside the management lock.
// Renew never resumes. B2: renew also writes the verifiable
// adoption fact Bridge checks on next start
// (exchange/mrb.authorization-adoption.json, binding relation
// + new authorization_id/deadline + exact envelope), so the
// restarted Bridge actually adopts the new deadline, quotas,
// scope and sub-limits in both directions while historical
// (today) usage from the ledger is preserved.
export function renewAuthorization(dep, key = dep.active,
  { days = null, profile = null, now = Date.now() } = {}) {
  const prof = validateAuthorizationAct({ days, profile });
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  return withManagementLock(rel.config.runDir, () => {
    const st = relationStatus(rel);
    if (relationRunning(st)) {
      err(`relation is not reliably stopped (${runningReason(st)}); `
        + 'pause it and wait for the unit to stop before renew');
    }
    const runDir = rel.config.runDir;
    const oldConfig = { ...rel.config };
    const oldDeadline = oldConfig.deadlineWall ?? null;
    const oldProfile = oldConfig.authorization_profile ?? null;
    const todayUsage = () => {
      const records = existsSync(runDir)
        ? Store.analyze(runDir).records : [];
      const pol = Policy.fromRecords(records, {
        scope: oldConfig.scope || null,
        quota: oldConfig.quotas || {},
        deadlineWall: oldConfig.deadlineWall ?? null });
      pol.rollDay(now);
      return { quota_day: dayKey(now), used_today: { ...pol.used } };
    };
    const usageBefore = todayUsage();
    const absence = authority.classifyAuthorizationAbsence(
      runDir, oldConfig);
    if (absence.class === 'initial'
        || absence.class === 'genesis-pristine') {
      const mat = authority.materializeGenesis(runDir,
        { config: oldConfig, now });
      if (mat.authorization_hold) {
        err(`authorization HOLD: ${mat.authorization_hold}; `
          + 'repair the authorization record before renew');
      }
    }
    const newDeadline = now + days * 86400000;
    const authorizationId = `auth-${randomUUID()}`;
    const na = authority.newAuthorization(oldConfig, {
      authorizationId, deadlineWallMs: newDeadline, now });
    if (!na.ok) {
      err(`renew refused by authority: ${na.reason}`
        + (na.holds?.length ? ` (${na.holds.join(',')})` : ''));
    }
    const snap = snapshot(dep);
    rel.config = {
      ...rel.config,
      authorization_profile: profile,
      authorizationId,
      deadlineWall: newDeadline,
      maxInbound: prof.maxInbound,
      quotas: { ...prof.quotas },
      subLimits: { ...prof.subLimits },
      scope: [...prof.scope],
      authorizationAdoption: `adopt:${newDeadline}`,
    };
    try { saveDeployment(dep); } catch (e) {
      restore(dep, snap);
      err(`renew authority committed but deployment record save `
        + `failed (${e.message}); retry renew to converge`);
    }
    // Adoption fact: written before materializing config, so
    // any start after renew sees fact + config together.
    const ex = join(runDir, 'exchange');
    mkdirSync(ex, { recursive: true, mode: 0o700 });
    atomicWrite600(join(ex, 'mrb.authorization-adoption.json'),
      JSON.stringify({
        version: 1, relation_id: rel.relation_id,
        authorization_id: authorizationId,
        deadline_wall: newDeadline, epoch: na.epoch,
        authorization_profile: profile,
        quotas: { ...prof.quotas },
        sub_limits: { ...prof.subLimits },
        scope: [...prof.scope], max_inbound: prof.maxInbound,
        wall: now,
      }, null, 2) + '\n');
    const { config_path } = materializeConfig(dep, key,
      { resume: false });
    const usageAfter = todayUsage();
    const gate = authority.authorizationGate({ ...rel.config }, now);
    return {
      key, relation_id: rel.relation_id, renewed: true,
      authorization_id: authorizationId, epoch: na.epoch,
      old_deadline_wall: oldDeadline,
      new_deadline_wall: newDeadline,
      old_profile: oldProfile, new_profile: profile, days,
      quota_day: usageAfter.quota_day,
      used_today_before: usageBefore.used_today,
      used_today_after: usageAfter.used_today,
      usage_preserved: JSON.stringify(usageBefore.used_today)
        === JSON.stringify(usageAfter.used_today),
      quotas: { ...prof.quotas }, max_inbound: prof.maxInbound,
      adoption_fact: 'exchange/mrb.authorization-adoption.json',
      resume_performed: false, desired_after: gate.desired,
      config_path,
      note: 'ledger and today usage untouched; paused stays '
        + 'paused, start/resume is a separate explicit act',
    };
  });
}

// One-time explicit adoption for legacy ledgers whose envelope
// predates identity binding. Owner confirms the exact relation
// id in the trusted entry; it is written into that relation's
// config and consumed by the bridge on next start.
export function adoptIdentity(dep, key, confirmRelationId) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  return withManagementLock(rel.config.runDir, () => adoptIdentityLocked(dep, key, confirmRelationId));
}
function adoptIdentityLocked(dep, key, confirmRelationId) {
  const rel = dep.relations[key];
  if (confirmRelationId !== rel.relation_id) err('confirmation must name the exact relation_id');
  const st = relationStatus(rel);
  if (st.identity !== 'legacy-unbound') err(`identity state is ${st.identity}, adoption not applicable`);
  if (relationRunning(st)) err(`relation is running (${runningReason(st)}); pause it before adoption`);
  const snap = snapshot(dep);
  rel.config.identityAdoption = rel.relation_id;
  try { saveDeployment(dep); } catch (e) { restore(dep, snap); throw e; }
  return { key, relation_id: rel.relation_id, adoption_recorded: true };
}


// ---- DEP-03: stock (legacy) migration entry --------------------
// This is the ONLY executable stock-migration operation. It is a
// different operation from adoptIdentity above and the two must
// never be conflated:
//   adoptIdentity  historical identity adoption: records
//                  config.identityAdoption for a legacy-UNBOUND
//                  envelope so the bridge may bind it on next
//                  start. It writes no registry, no format
//                  marker, no authorization record; it does not
//                  migrate authority facts. On an already-bound
//                  envelope it is not applicable at all.
//   migrateStock   authority-fact stock migration: verifies the
//                  seq-1 legacy tenure evidence, derives the
//                  verifiable legacy authorization_id mapping
//                  (src/legacy-authorization.mjs), then calls the
//                  real candidate migration function
//                  authority.adoptGenesis(runDir,
//                  {confirm:'operator-adopt', config}) -- the
//                  register-existing path that writes the genesis
//                  registry + format marker + authorization
//                  tenure record bound to the ORIGINAL deadline.
//                  It never calls newAuthorization, never rotates
//                  the tenure, never moves deadline/scope/quota/
//                  sub-limits, and never resets generation, wake
//                  budget, epoch, ledger, or quota usage. The
//                  relation must already be paused (stop-requested
//                  + epoch reason=pause + unit reliably stopped)
//                  and stays paused: resume is a separate act.
//
// Confirmation binds the FULL relation_id. The 12-char relation
// key (directory/unit/binding key) is explicitly refused as a
// confirmation value, at this layer and at the launcher layer.
//
// Every check below runs before the first write; any HOLD throws
// with zero mutation (lock files excepted: they are not facts).
// Ordering after the checks: adoptGenesis first (authority facts
// are the commit), then the deployment record learns
// config.authorizationId + the mapping proof, then the run
// config is materialized WITHOUT resume. A crash between steps
// is completed by re-running migrate-stock: the already-migrated
// shape is recognized, re-verified against the same seq-1
// evidence, and only the recording steps are finished. A
// PARTIAL candidate-fact shape (e.g. registry present but
// authorization record absent) is HOLD for manual repair: it is
// indistinguishable from operated record loss (INT-F01-01) and
// this entry must not synthesize around that classification.
const deepEqualJson = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const sortedScope = (s) => Array.isArray(s) ? [...s].sort() : null;

export function migrateStock(dep, key, confirmRelationId, opts = {}) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  return withManagementLock(rel.config.runDir,
    () => migrateStockLocked(dep, key, confirmRelationId, opts));
}
function migrateStockLocked(dep, key, confirmRelationId,
  { now = Date.now() } = {}) {
  const rel = dep.relations[key];
  const runDir = rel.config.runDir;
  const ex = join(runDir, 'exchange');
  const hold = (reason, detail = '') => err(
    `HOLD migrate-stock ${reason}${detail ? `: ${detail}` : ''} `
    + '(zero mutation; keep paused, forward-fix / re-裁定)');
  // 1. Confirmation = full relation_id, active relation only.
  if (confirmRelationId !== rel.relation_id)
    hold('confirm-must-name-full-relation-id',
      `confirmation must equal the full relation_id `
      + `${rel.relation_id}; the short relation key ${key} is not `
      + 'an identity confirmation');
  if (key !== dep.active)
    hold('relation-not-active',
      `key ${key} != active ${dep.active}; stock migration is `
      + 'defined only for the active relation');
  if (!runDir || !existsSync(runDir)) hold('run-dir-absent', runDir);
  // 2. Ledger + seq-1 legacy evidence + derived mapping.
  const store = Store.analyze(runDir);
  if (store.status !== 'ok')
    hold('ledger-not-ok', `Store.analyze status=${store.status}`);
  const evidence = verifyLegacyAuthorizationEvidence({
    relationId: rel.relation_id,
    configDeadlineWallMs: rel.config.deadlineWall,
    records: store.records,
  });
  if (!evidence.ok) hold(evidence.reason, evidence.detail || '');
  const authorizationId = evidence.authorization_id;
  const deadlineWallMs = evidence.deadline_wall_ms;
  // Config must already agree with the seq-1 envelope on every
  // tenure field migration carries: no widening, no narrowing,
  // no silent rebind. Missing config fields are missing
  // evidence, not defaults.
  if (!deepEqualJson(sortedScope(rel.config.scope),
      sortedScope(evidence.envelope.scope)))
    hold('config-scope-mismatch',
      'config.scope must equal seq1 envelope scope exactly');
  if (!deepEqualJson(rel.config.quotas, evidence.envelope.quota))
    hold('config-quota-mismatch',
      'config.quotas must equal seq1 envelope quota exactly');
  if (!deepEqualJson(rel.config.subLimits,
      evidence.envelope.sub_limits))
    hold('config-sub-limits-mismatch',
      'config.subLimits must equal seq1 envelope sub_limits exactly');
  if (rel.config.authorizationId !== undefined
      && rel.config.authorizationId !== null
      && rel.config.authorizationId !== authorizationId)
    hold('config-authorization-id-mismatch',
      `config.authorizationId ${rel.config.authorizationId} != `
      + `derived legacy mapping ${authorizationId}; refusing to `
      + 'rotate or invent a tenure identity');
  if (rel.legacy_authorization_mapping !== undefined) {
    const v = verifyLegacyAuthorizationProof(
      rel.legacy_authorization_mapping, evidence);
    if (!v.ok) hold(v.reason, v.detail || '');
  }
  // 3. Paused + quiesced, proven from facts (not assumed).
  if (!existsSync(join(ex, 'mrb.stop-requested')))
    hold('not-paused', 'mrb.stop-requested absent');
  let epochRec = null;
  try {
    epochRec = JSON.parse(readFileSync(
      join(ex, 'mrb.authorization-epoch.json'), 'utf8'));
  } catch { hold('epoch-record-absent-or-corrupt'); }
  if (!Number.isInteger(epochRec.epoch) || epochRec.reason !== 'pause')
    hold('epoch-not-pause',
      `epoch=${epochRec.epoch} reason=${epochRec.reason}`);
  for (const pidFile of ['host.pid', 'supervisor.pid']) {
    try {
      const pid = Number(readFileSync(join(runDir, pidFile), 'utf8'));
      if (pidAlive(pid)) hold('process-alive', `${pidFile} pid ${pid}`);
    } catch (e) {
      if (String(e.message).includes('HOLD migrate-stock')) throw e;
      /* absent pid file: not running */
    }
  }
  try {
    const claim = JSON.parse(readFileSync(
      join(runDir, 'mrb.start-claim.json'), 'utf8'));
    if (Date.now() - claim.wall < 60000 || pidAlive(claim.pid)
        || pidAlive(claim.supervisor_pid))
      hold('start-claim-live');
  } catch (e) {
    if (String(e.message).includes('HOLD migrate-stock')) throw e;
  }
  try {
    const hb = JSON.parse(readFileSync(
      join(ex, 'mrb.watcher-heartbeat.json'), 'utf8'));
    if (pidAlive(hb.pid) && Number.isFinite(hb.wall)
        && now - hb.wall <= 10000)
      hold('watcher-heartbeat-fresh', `pid ${hb.pid}`);
  } catch (e) {
    if (String(e.message).includes('HOLD migrate-stock')) throw e;
  }
  const systemd = systemdObservation({ key, ...rel });
  if (!systemd.stopped_reliable)
    hold('unit-not-reliably-stopped',
      `unit ${systemd.unit} load=${systemd.load} `
      + `active=${systemd.active} sub=${systemd.sub} `
      + `unknown=${systemd.unknown}; observation is fail-closed`);
  // 4. Candidate-fact shape: pure legacy, already migrated, or
  //    partial (HOLD). No other shape may proceed.
  const registry = authority.readGenesisRegistry(runDir);
  const authRec = authority.readAuthorizationRecord(runDir);
  const markerPath = join(ex, 'mrb.format-version.json');
  let marker = null;
  if (existsSync(markerPath)) {
    try { marker = JSON.parse(readFileSync(markerPath, 'utf8')); }
    catch { hold('format-marker-corrupt'); }
  }
  const markerOk = !!marker && marker.version === 1
    && marker.format === 'mrb-x-integration-1'
    && marker.min_reader === 'integration-1';
  const pureLegacy = registry.status === 'absent'
    && authRec.status === 'absent' && !marker;
  const alreadyMigrated = registry.status === 'complete' && markerOk
    && authRec.status === 'present'
    && authRec.authorization_id === authorizationId
    && authRec.deadline_wall_ms === deadlineWallMs;
  if (!pureLegacy && !alreadyMigrated)
    hold('candidate-fact-shape-partial-or-conflicting',
      `registry=${registry.status} marker=${marker ? 'present' : 'absent'} `
      + `authorization=${authRec.status}`
      + (authRec.status === 'present'
        ? ` id=${authRec.authorization_id} deadline=${authRec.deadline_wall_ms}`
        : '')
      + '; partial/conflicting candidate facts are manual-repair '
      + 'HOLD, never synthesized around');
  const cls = authority.classifyAuthority(runDir);
  if (cls.holds.length)
    hold('authority-classify-hold', cls.holds.join(','));
  const absence = authority.classifyAuthorizationAbsence(runDir, {
    runDir, deadlineWall: deadlineWallMs, authorizationId });
  if (pureLegacy && absence.class !== 'legacy-migration')
    hold('authorization-absence-not-legacy-migration',
      `class=${absence.class} evidence=${(absence.evidence || []).join(',')}`);
  // Continuity snapshot (pre-write): ledger head, generation,
  // wake budget, epoch, quota usage derived from the ledger.
  const ledgerHead = { seq: store.lastSeq, hash: store.lastHash };
  let state = null;
  try {
    state = JSON.parse(readFileSync(
      join(ex, 'mrb.reconcile-state.json'), 'utf8'));
  } catch { hold('reconcile-state-absent-or-corrupt'); }
  const quotaUsed = {};
  for (const r of store.records) {
    if (r.kind === KIND.OP_INTENT)
      quotaUsed[r.fields.category] = (quotaUsed[r.fields.category] || 0) + 1;
  }
  // 5. The real authority-fact migration. adoptGenesis with the
  //    derived mapping as config.authorizationId and the ORIGINAL
  //    deadline; register-existing is the only acceptable mode.
  let adopt = null;
  if (pureLegacy) {
    adopt = authority.adoptGenesis(runDir, {
      confirm: 'operator-adopt', now,
      config: { ...rel.config, runDir,
        deadlineWall: deadlineWallMs, authorizationId },
    });
    if (!adopt.adopted || adopt.mode !== 'register-existing'
        || adopt.authorization_id !== authorizationId
        || adopt.authorization_hold)
      hold('adopt-genesis-refused',
        JSON.stringify(adopt)
        + ' (candidate facts may now exist; keep paused, '
        + 'forward-fix only, never rollback/strip)');
  }
  // 6. Record the mapping in the deployment record, then
  //    materialize the run config WITHOUT resume. Idempotent:
  //    re-running after a crash here only finishes recording.
  const snap = snapshot(dep);
  rel.config.authorizationId = authorizationId;
  rel.legacy_authorization_mapping = { ...evidence.proof,
    migrated_wall: rel.legacy_authorization_mapping?.migrated_wall
      ?? now };
  try { saveDeployment(dep); }
  catch (e) { restore(dep, snap); throw e; }
  materializeConfig(dep, key, { resume: false });
  // 7. Post-write verification: pause, deadline, ledger,
  //    generation, wake budget, epoch, quota all continuous.
  const authAfter = authority.readAuthorizationRecord(runDir);
  const storeAfter = Store.analyze(runDir);
  const epochAfter = JSON.parse(readFileSync(
    join(ex, 'mrb.authorization-epoch.json'), 'utf8'));
  const stateAfter = JSON.parse(readFileSync(
    join(ex, 'mrb.reconcile-state.json'), 'utf8'));
  const quotaAfter = {};
  for (const r of storeAfter.records) {
    if (r.kind === KIND.OP_INTENT)
      quotaAfter[r.fields.category] = (quotaAfter[r.fields.category] || 0) + 1;
  }
  const continuity = {
    paused: existsSync(join(ex, 'mrb.stop-requested')),
    deadline_wall_ms: authAfter.deadline_wall_ms,
    ledger_head: { seq: storeAfter.lastSeq, hash: storeAfter.lastHash },
    generation: stateAfter.generation,
    wake_walls: stateAfter.wake_walls,
    epoch: epochAfter.epoch,
    quota_used: quotaAfter,
  };
  if (!continuity.paused
      || authAfter.authorization_id !== authorizationId
      || authAfter.deadline_wall_ms !== deadlineWallMs
      || continuity.ledger_head.seq !== ledgerHead.seq
      || continuity.ledger_head.hash !== ledgerHead.hash
      || continuity.generation !== state.generation
      || !deepEqualJson(continuity.wake_walls, state.wake_walls)
      || continuity.epoch !== epochRec.epoch
      || !deepEqualJson(quotaAfter, quotaUsed))
    hold('post-migration-continuity-failed',
      JSON.stringify(continuity)
      + ' (keep paused; forward-fix only)');
  return {
    key,
    relation_id: rel.relation_id,
    migrated: pureLegacy,
    already_migrated: alreadyMigrated,
    mode: pureLegacy ? adopt.mode : 'already-migrated',
    authorization_id: authorizationId,
    deadline_wall_ms: deadlineWallMs,
    seq1: evidence.seq1,
    mapping: evidence.proof,
    new_authorization: false,
    tenure_rotated: false,
    resume_performed: false,
    continuity,
  };
}

export function pauseRelation(dep, key = dep.active) {
  if (!key) err('no active relation to pause');
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  const ex = join(rel.config.runDir, 'exchange');
  mkdirSync(ex, { recursive: true });
  if (!existsSync(join(ex, 'mrb.stop-requested'))) {
    const r = authority.pauseRelation(rel.config.runDir,
      { config: rel.config });
    if (!r.paused) err(`pause refused: ${r.reason}`);
  }
  return { key, pause_requested: true };
}

// Safe switch: revoke/stop the old relation first, prove its host
// is gone (in-flight unknown stays unknown in ITS ledger), verify
// the target, only then move the single active pointer. Any
// failure leaves the previous active relation in place; two owner
// identities are never open at once. Starting is explicit.
export function switchRelation(dep, key, opts = {}) {
  const target = dep.relations[key]; if (!target) err(`unknown relation ${key}`);
  const dirs = [...new Set([target.config.runDir,
    ...(dep.active && dep.relations[dep.active] ? [dep.relations[dep.active].config.runDir] : [])])].sort();
  const run = (i) => i >= dirs.length ? switchRelationLocked(dep, key, opts)
    : withManagementLock(dirs[i], () => run(i + 1));
  return run(0);
}
function switchRelationLocked(dep, key, { hostAlive = null } = {}) {
  const target = dep.relations[key];
  if (key === dep.active) return { active: key, unchanged: true };
  if (!dep.active) {
    const t0 = relationStatus(target);
    if (relationRunning(t0)) err(`target relation already running (${runningReason(t0)})`);
    const pre0 = precheckRelation(dep, key);
    if (!pre0.ok) err('target precheck failed');
    dep.active = key; saveDeployment(dep);
    return { active: key, previous: null, change: 'first-bind' };
  }
  const old = activeRelation(dep);
  const oldStatus = relationStatus(old);
  // Same eligibility fact as start/rotate/confirm: a fresh start
  // claim counts even before any pid file exists, so a switch can
  // never race a supervisor that is still coming up. The
  // hostAlive override can only add evidence, never remove it.
  const alive = relationRunning(oldStatus) || (hostAlive ? hostAlive(old) : false);
  if (alive) {
    // Pause revokes eligibility; supervisor honours the stop file
    // and must not resurrect the old relation after the switch.
    pauseRelation(dep, dep.active);
    err(`old relation still running (${runningReason(oldStatus)}); pause requested, switch not performed`);
  }
  const targetStatus = relationStatus(target);
  if (relationRunning(targetStatus)) {
    err(`target relation already running (${runningReason(targetStatus)}); refusing to open two identities`);
  }
  // Complete precheck, not identity only: config, deadline,
  // credentials, identity and worker identity must all pass.
  const pre = precheckRelation(dep, key);
  if (!pre.ok) {
    const bad = pre.checks.filter((c) => !c.ok).map((c) => `${c.name}:${c.detail}`).join(', ');
    err(`target precheck failed: ${bad}`);
  }
  // Revoke automatic-recovery eligibility BEFORE moving the
  // active pointer: pause BOTH relations (stop-requested +
  // authorization epoch advance). Interruption after this point
  // may leave the deployment temporarily unavailable (old still
  // active but paused, target paused), but never with two
  // relations holding automatic-recovery eligibility. Retry is
  // idempotent: pauses are transition-only, prechecks re-run.
  // Starting the target remains an explicit resume/start act.
  pauseRelation(dep, dep.active);
  pauseRelation(dep, key);
  const snap = snapshot(dep);
  dep.history.push({ from: dep.active, to: key, wall: Date.now(),
    change: classifyChange(relationOf(old.app_id, old.owner_openid),
      relationOf(target.app_id, target.owner_openid)) });
  dep.active = key;
  try { saveDeployment(dep); } catch (e) { restore(dep, snap); throw e; }
  return { active: key, previous: old.key,
    change: dep.history[dep.history.length - 1].change };
}

export function rollbackRelation(dep, opts = {}) {
  const last = [...dep.history].reverse().find((h) => h.to === dep.active);
  if (!last) err('no previous relation to roll back to');
  return switchRelation(dep, last.from, opts);
}

// Materialize the active relation's runtime config (mode 600) for
// supervise/q1. Resuming clears the pause file only as this
// explicit trusted-entry act.
export function materializeConfig(dep, key = dep.active, { resume = false } = {}) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  mkdirSync(rel.config.runDir, { recursive: true, mode: 0o700 });
  mkdirSync(join(rel.config.runDir, 'exchange'), { recursive: true, mode: 0o700 });
  mkdirSync(join(rel.config.runDir, 'assets'), { recursive: true, mode: 0o700 });
  rel.config.systemdUnit = resolveSystemdUnit({ key, ...rel });
  const configPath = join(rel.config.runDir, 'config.json');
  atomicWrite600(configPath, JSON.stringify(rel.config, null, 2));
  // Genesis + tenure record materialize with the config, so a
  // first start never runs on unproven authority. INT-F01-01:
  // an authorization HOLD (operated record loss / corrupt /
  // unmigrated legacy) is surfaced, never masked by proceeding
  // to resume/start; disposition is adoptGenesis with config
  // (stock migration), manual record repair, or explicit
  // newAuthorization.
  const mat = authority.materializeGenesis(rel.config.runDir,
    { config: rel.config });
  if (mat.authorization_hold)
    err(`authorization HOLD: ${mat.authorization_hold} `
      + `(${mat.authorization_class || 'unknown'}); `
      + 'adopt/migrate, repair the authorization record, or '
      + 'explicitly new-authorize before start');
  if (resume) {
    const ex = join(rel.config.runDir, 'exchange');
    if (existsSync(join(ex, 'mrb.stop-requested'))) {
      const r = authority.resumeRelation(rel.config.runDir,
        { config: rel.config });
      if (!r.resumed) err(`resume refused: ${r.reason}`);
    }
  }
  return { key, config_path: configPath };
}

// --- Native Worker wiring -------------------------------------
// There is no supported native API for a CLI to spawn a Muse
// Worker/Session: the genuine Worker is a Muse turn spawned by
// the main agent, running worker/watch.mjs with this relation's
// identity. Generated identity therefore does NOT create a
// Worker. The deployment program's job is to (a) emit the exact
// brief the main agent spawns from (no hand-prepared parameters),
// (b) verify REAL readiness (fresh heartbeat + identity + live
// watcher pid) before start, never a simulated ready file.
export function workerBrief(dep, key = dep.active, { codeDir } = {}) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  const runDir = rel.config.runDir;
  const id = rel.config.workerIdentity || {};
  const watchCmd = `node ${join(codeDir || '.', 'worker/watch.mjs')}`
    + ` --exchange-dir ${join(runDir, 'exchange')}`
    + ` --log ${join(runDir, 'watch.log')}`
    + ` --session-id ${id.session_id} --window-id ${id.window_id}`
    + ` --worker-id ${id.worker_id} --timeout-ms 3600000`;
  const brief = [
    `你是 QQ 私人通道的 Muse Worker（关系 ${rel.label}，真实智能，自然交流）。`,
    `先读 ${join(codeDir || '.', 'charter/CHARTER.md')}。`,
    `素材目录 ${join(runDir, 'assets')}。长守候主人 C2C（消息到达 watch 立即退出交付，呈递衔接秒级；最多100回合）：`,
    watchCmd,
    '执行 watch 的 exec 必须设置 yield_ms=3660000 使其前台等待交付，禁止默认 yield 后台化（后台化输出不交付是积压根因）；等待期间不做其他工具调用。',
    '回复经 respond.mjs 提交；主动联系经 proactive.mjs。入站图片/视频/文件经 fetch-media 同步按需获取；返回 attachment-host-unreachable-vm-path 时不要重试等待，如实说明暂时无法取得（HOLD — ENVIRONMENT，非永久限制），不猜测内容，签名URL不入日志/报告；成功取得本地文件后原生视觉/视频理解（ffprobe/ffmpeg抽帧字幕音轨自由组合），区分下载/理解/QQ回复。',
    '管理类不删历史素材/面板，只删本轮新建。不要直接发送 QQ，不要改配置/部署记录。',
  ].join('\n');
  const briefPath = join(runDir, 'worker-brief.md');
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  writeFileSync(briefPath, brief + '\n', { mode: 0o600 });
  const st = relationStatus(rel);
  return { key, label: rel.label, brief_path: briefPath, brief,
    watch_command: watchCmd, worker_ready: st.worker.ready,
    worker: st.worker,
    standing_pointer: `QQ 私人入口：自主决定经 QQ 联系主人时，同步调用 ${join(codeDir || '.', 'worker/proactive.mjs')} --exchange-dir ${join(runDir, 'exchange')}，契约见 charter/CHARTER.md；是否使用自主判断。`,
    note: 'main agent spawns the genuine Worker from this brief; start verifies real watcher readiness, generated identity alone is not readiness' };
}

// Start claim: closes the gap between manage start returning and
// the supervisor publishing supervisor.pid. Claimed O_EXCL before
// spawn, under the management lock; a fresh claim refuses a
// second start even if pid files are not yet visible. Supervisor
// removes the claim once it publishes its own pid.
export function claimStart(dep, key = dep.active) {
  const rel = dep.relations[key]; if (!rel) err(`unknown relation ${key}`);
  return withManagementLock(rel.config.runDir, () => claimStartLocked(dep, key));
}
function claimStartLocked(dep, key) {
  const rel = dep.relations[key];
  const st = relationStatus(rel);
  if (relationRunning(st)) {
    err(`active relation already running (${runningReason(st)}); pause/restart instead of double start`);
  }
  mkdirSync(rel.config.runDir, { recursive: true, mode: 0o700 });
  const claimPath = join(rel.config.runDir, 'mrb.start-claim.json');
  try {
    writeFileSync(claimPath, JSON.stringify(
      { pid: process.pid, wall: Date.now(), key }), { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if (e.code !== 'EEXIST') throw e;
    // Stale claim (crashed manage, supervisor never came up):
    // relationStatus already judged it not fresh; replace it.
    unlinkSync(claimPath);
    writeFileSync(claimPath, JSON.stringify(
      { pid: process.pid, wall: Date.now(), key }), { mode: 0o600, flag: 'wx' });
  }
  const writeClaim = (supervisorPid) => atomicWrite600(claimPath, JSON.stringify(
    { pid: process.pid, wall: Date.now(), key, supervisor_pid: supervisorPid }));
  return { claim_path: claimPath,
    // Bind the spawned supervisor into the claim so it can prove
    // the claim is its own before deleting it, and so a later
    // start can tell a live handoff from a crashed one.
    bindSupervisor: (pid) => {
      // Only bind into a claim that is still ours: if the
      // supervisor already published its pid and deleted the
      // claim, recreating it would fake a fresh start claim.
      try {
        const c = JSON.parse(readFileSync(claimPath, 'utf8'));
        if (c.pid === process.pid) writeClaim(pid);
      } catch { /* supervisor took it; pid file is authoritative */ }
    },
    release: () => {
      try {
        const c = JSON.parse(readFileSync(claimPath, 'utf8'));
        if (c.pid === process.pid) unlinkSync(claimPath);
      } catch { /* supervisor took it or already gone */ }
    } };
}

// --- Crash recovery (process death, NOT sync exception) -------
// Sync exceptions inside one management act roll back above
// (snapshot restore + promotion undo). A process CRASH between
// credential promotion (rename) and record commit cannot roll
// back; it leaves a deterministic, reconcilable state instead:
// the record still names the candidate path, the candidate file
// is gone, and the promoted target exists. recoverDeployment,
// run under the management lock before any command commits,
// reconciles exactly that state and nothing else:
//  - new relation: repoint the pairing at the promoted target;
//    owner confirmation (bound to candidate_id) is still required.
//  - same-relation rotation: promotion already made the new
//    credentials effective at the relation's env path; complete
//    the act by clearing the pairing. No re-execution, no send.
//  - candidate file and target both gone / wrong bot: the
//    candidate is unusable; clear it rather than confirm air.
// Orphan candidate files from a crash after record commit are
// inert (mode 600, unreferenced) and deliberately NOT swept: a
// concurrent scan stores its candidate before taking the lock,
// so sweeping could delete a live uncommitted candidate.
// This is reconciliation of known states, not a claim of
// multi-file atomicity: record rename + dir fsync is the commit
// point, and fsync failure on exotic filesystems can still lose
// the last commit across power loss (documented, not hidden).
export function recoverDeployment(dep, { apply = true } = {}) {
  // Query zero side effects (model I7): with apply=false this
  // only REPORTS the pending reconciliation; it mutates neither
  // the in-memory record nor disk. Read-only commands use that;
  // mutating commands reconcile under the management lock first.
  const recovered = [];
  const p = dep.pairing;
  if (p?.credentials_candidate && p.credentials_env && !existsSync(p.credentials_env)) {
    let action = null;
    if (p.candidate_openid) {
      const key = relationId(p.app_id, p.candidate_openid).slice(0, 12);
      const target = join(dep._dir, 'creds', `cred-${p.app_id}-${key}.env`);
      let targetOk = false;
      try { targetOk = existsSync(target)
        && String(precheckCredentials(target).appId) === String(p.app_id); } catch { /* unusable */ }
      if (targetOk && dep.relations[key]) {
        action = 'rotation-promotion-completed';
        if (apply) {
          const rel = dep.relations[key];
          rel.credentials_env = target;
          rel.config.credentialsEnvPath = target;
          dep.pairing = null;
        }
      } else if (targetOk) {
        action = 'candidate-repointed-to-promoted-credentials';
        if (apply) p.credentials_env = target;
      }
    }
    if (!action) action = 'unusable-candidate-cleared';
    if (!apply) return { recovered: [], pending: [action] };
    if (action === 'unusable-candidate-cleared') dep.pairing = null;
    dep.history.push({ recovery: action, wall: Date.now() });
    saveDeployment(dep);
    recovered.push(action);
  }
  return { recovered, pending: [] };
}

