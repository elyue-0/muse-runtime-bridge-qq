#!/usr/bin/env node
// install-only systemd unit job (independent candidate,
// not a production release).
//
// The seam this closes: SWITCH-CHECKLIST §2.6 offered only
// (a) formal Hook --recover, which stands down without rendering
//     when desired != running (hook: desired check before render),
//     so it cannot install a unit while paused; or
// (b) launcher manage systemd-start --canonical, whose manage
//     semantics include resume=true and may clear a persistent
//     pause. Neither is "install the new unit while staying
//     paused". Also, replacing the unit file alone does not
//     replace the unit systemd has loaded: daemon-reload is
//     required, and its effect must be verified.
//
// This job does exactly three things, in order:
//   1. atomically install the guard-rendered canonical unit bytes
//      at binding.unit.installedPath (tmp + fsync + rename +
//      dir fsync, mode 644);
//   2. systemctl daemon-reload (exactly once on the success path);
//   3. verify: installed bytes == canonical bytes, loaded
//      FragmentPath == installedPath, NeedDaemonReload=no,
//      host still not active, enablement unchanged, and the
//      desired-state file byte-identical to before the job.
// It NEVER starts/restarts/enables the unit, never clears pause,
// and never touches recovery allocation / generation mint /
// ledger / authorization: the systemctl verb allowlist below is
// the whole surface (is-active, is-enabled, show, daemon-reload),
// enforced in code before every spawn.
//
// Preconditions (all fail-closed HOLD, exit 4, no side effect):
//   - adjacent binding.json (same guard dir as this script) with
//     an installOnly section; the current formal binding has no
//     such section, so this script refuses against it until a
//     migration window re-pins a binding that names the
//     authoritative desired-state source and systemctl path;
//   - guard assets (launcher, render-unit, template) hash-pinned
//     in the binding and matching;
//   - canonical unit inside binding.renderDir, versioned name,
//     not a symlink, byte-identical to a fresh guard-template
//     render, its EnvironmentFile present in the render dir;
//   - desired == "paused" (and stopRequested, if present, true)
//     in binding.installOnly.desiredStateFile, read-only here;
//   - host RELIABLY STOPPED under the candidate's single systemd
//     observation semantics (src/systemd-observation.mjs, mirrored
//     inline below because the guard is standalone): systemctl
//     show exit 0, LoadState/ActiveState/SubState/MainPID all
//     present and valid, MainPID=0, and one exact coherent stopped
//     combination (loaded+inactive+dead, loaded+failed+failed/dead,
//     not-found+inactive+dead), cross-checked against is-active.
//     ActiveState=unknown, any missing/invalid field, contradictory
//     combination, spawn/show failure, or is-active mismatch is
//     observation failure -> HOLD, before AND after install
//     (post-install failure rolls back, then HOLDs). Absence of a
//     running match is never proof of stopped;
//   - no shadowing: if systemd has the unit loaded from a
//     FragmentPath other than installedPath, or any drop-ins,
//     installing to installedPath would not take effect -> HOLD;
//   - no pre-existing HOLD marker (a previous unrecovered failure
//     must be cleared by an operator, never auto-cleared here).
//
// Failure closure: if daemon-reload or post-verify fails after
// the install rename, the previous installed bytes are restored
// atomically (or the file removed if none existed) and
// daemon-reload is run again, so the loaded unit returns to the
// old bytes; exit 4 with rolledBack=true. If even that fails, a
// HOLD marker is written at binding.installOnly.holdPath and
// every later run refuses until an operator removes it; the
// state is then explicitly HOLD, never silently half-installed.
// Re-running after success (or after a crash between install and
// reload) converges: install is skipped when bytes already match,
// daemon-reload + verify still run. Idempotent.
//
// Modes:
//   install-unit-only.mjs install --canonical <rendered unit>
//   install-unit-only.mjs verify  --canonical <rendered unit>
// verify is read-only: no install, no daemon-reload.
// Exit codes: 0 ok, 2 usage, 4 HOLD.
import {
  readFileSync, writeFileSync, existsSync, renameSync, chmodSync,
  lstatSync, unlinkSync, openSync, fsyncSync, closeSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const guardDir = dirname(fileURLToPath(import.meta.url));
const SYSTEMCTL_VERBS = new Set(['is-active', 'is-enabled', 'show', 'daemon-reload']);
const MAX_UNIT_BYTES = 1024 * 1024;

function sha256Buf(buf) { return createHash('sha256').update(buf).digest('hex'); }
function emit(obj) { console.log(JSON.stringify(obj)); }
function hold(reason, extra = {}) {
  emit({ ok: false, hold: true, reason, ...extra });
  console.error(`install-unit-only HOLD: ${reason}`);
  process.exit(4);
}

// ---------- arguments ----------
const [mode, ...rest] = process.argv.slice(2);
if (!['install', 'verify'].includes(mode)) {
  console.error('usage: install-unit-only.mjs install|verify --canonical <path>');
  process.exit(2);
}
let canonicalArg;
for (let i = 0; i < rest.length; i += 2) {
  if (rest[i] !== '--canonical' || rest[i + 1] === undefined || canonicalArg !== undefined) {
    console.error('usage: install-unit-only.mjs install|verify --canonical <path>');
    process.exit(2);
  }
  canonicalArg = rest[i + 1];
}
if (!canonicalArg) {
  console.error('usage: install-unit-only.mjs install|verify --canonical <path>');
  process.exit(2);
}

// ---------- binding ----------
let b;
try { b = JSON.parse(readFileSync(join(guardDir, 'binding.json'), 'utf8')); }
catch (e) { hold(`binding unreadable: ${e.message}`); }
if (b.schema !== 'mrb-guard-binding/1') hold('binding schema mismatch');
if (resolve(b.guardDir) !== resolve(guardDir)) {
  hold(`binding guardDir ${b.guardDir} != script dir ${guardDir} (binding copied without re-pin?)`);
}
const io = b.installOnly;
if (!io || typeof io !== 'object') {
  hold('binding has no installOnly section; refusing until a window re-pins one naming desiredStateFile/systemctlPath/holdPath');
}
for (const k of ['desiredStateFile', 'systemctlPath', 'holdPath']) {
  if (typeof io[k] !== 'string' || !io[k].startsWith('/')) {
    hold(`binding installOnly.${k} must be an absolute path`);
  }
}
const unitName = b.unit?.name;
const installedPath = b.unit?.installedPath;
if (!/^mrb-host-[0-9a-f]+\.service$/.test(unitName ?? '')) hold(`binding unit.name malformed: ${unitName}`);
if (!installedPath || !installedPath.endsWith('/' + unitName)) {
  hold(`binding unit.installedPath ${installedPath} does not end with /${unitName}`);
}
if (!existsSync(io.systemctlPath)) hold(`systemctlPath missing: ${io.systemctlPath}`);

// ---------- guard assets ----------
function verifyPinnedFile(path, expected, what) {
  if (!existsSync(path)) hold(`${what} missing: ${path}`);
  if (lstatSync(path).isSymbolicLink()) hold(`${what} is a symlink: ${path}`);
  const h = sha256Buf(readFileSync(path));
  if (h !== expected) hold(`${what} hash mismatch ${h} != ${expected}`);
}
verifyPinnedFile(join(guardDir, 'launcher.mjs'), b.guard.launcherSha256, 'launcher');
verifyPinnedFile(join(guardDir, 'render-unit.mjs'), b.guard.renderUnitSha256, 'render-unit');
verifyPinnedFile(join(guardDir, 'mrb-host.service.template'), b.unit.templateSha256, 'unit template');

// ---------- HOLD marker ----------
if (existsSync(io.holdPath)) {
  hold(`pre-existing HOLD marker at ${io.holdPath}; operator must inspect and clear it, this job never auto-clears`);
}

// ---------- canonical unit (same byte gate as launcher) ----------
const canonicalPath = resolve(canonicalArg);
const renderDir = resolve(b.renderDir);
if (dirname(canonicalPath) !== renderDir
    || !/^canonical-guard\.[0-9a-f]{16}\.service$/.test(canonicalPath.split(sep).pop())) {
  hold(`--canonical must be ${renderDir}/canonical-guard.<16hex>.service`);
}
if (!existsSync(canonicalPath)) hold(`canonical unit missing: ${canonicalPath}`);
if (lstatSync(canonicalPath).isSymbolicLink()) hold('canonical unit is a symlink');
const canonicalBytes = readFileSync(canonicalPath);
if (canonicalBytes.length > MAX_UNIT_BYTES) hold('canonical unit implausibly large');
const canonicalText = canonicalBytes.toString('utf8');
const envLines = canonicalText.split('\n').filter((l) => l.startsWith('EnvironmentFile='));
if (envLines.length !== 1) hold('canonical unit must have exactly one EnvironmentFile line');
const envFile = envLines[0].slice('EnvironmentFile='.length);
if (dirname(resolve(envFile)) !== renderDir
    || !/^host-env\.[0-9a-f]{16}\.env$/.test(envFile.split(sep).pop())) {
  hold(`canonical EnvironmentFile outside pinned render dir/pattern: ${envFile}`);
}
if (!existsSync(envFile) || lstatSync(envFile).isSymbolicLink()) {
  hold(`EnvironmentFile missing or symlink: ${envFile} (installing would leave a unit that cannot start when later resumed)`);
}
const template = readFileSync(join(guardDir, 'mrb-host.service.template'), 'utf8');
const expectedText = template
  .replaceAll('{{GUARD_DIR}}', b.guardDir)
  .replaceAll('{{CONFIG_PATH}}', b.configPath)
  .replaceAll('{{ENV_FILE}}', envFile);
if (canonicalText !== expectedText) {
  hold('canonical unit is not byte-identical to guard-template render (Exec/constraint drift refused)');
}
const newSha = sha256Buf(canonicalBytes);

// ---------- desired state (read-only snapshot) ----------
function readDesired() {
  let raw;
  try { raw = readFileSync(io.desiredStateFile); }
  catch (e) { hold(`desired-state file unreadable: ${e.message}`); }
  let parsed;
  try { parsed = JSON.parse(raw.toString('utf8')); }
  catch { hold('desired-state file is not JSON'); }
  return { raw, sha: sha256Buf(raw), parsed };
}
// Soft variant for post-install checks: returns null instead of
// HOLDing directly, so install rollback runs before the HOLD.
function readDesiredSoft() {
  try {
    const raw = readFileSync(io.desiredStateFile);
    return { raw, sha: sha256Buf(raw), parsed: JSON.parse(raw.toString('utf8')) };
  } catch { return null; }
}
const desiredBefore = readDesired();
if (desiredBefore.parsed.desired !== 'paused') {
  hold(`desired=${desiredBefore.parsed.desired} != paused; install-only job runs only while paused`,
    { desired: desiredBefore.parsed.desired ?? null });
}
if ('stopRequested' in desiredBefore.parsed && desiredBefore.parsed.stopRequested !== true) {
  hold('desired=paused but stopRequested!=true; inconsistent desired facts');
}

// ---------- systemctl (allowlisted verbs only) ----------
function systemctl(verb, args = []) {
  if (!SYSTEMCTL_VERBS.has(verb)) {
    // Unreachable by construction; kept as a hard internal gate.
    hold(`internal: systemctl verb not on install-only allowlist: ${verb}`);
  }
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('MRB_')) delete env[k];
  delete env.NODE_OPTIONS; delete env.NODE_PATH; delete env.LD_PRELOAD;
  const r = spawnSync(io.systemctlPath, [verb, ...args], { encoding: 'utf8', env });
  return { status: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim(), error: r.error };
}
const ENABLED_STATES = new Set(['enabled', 'enabled-runtime', 'disabled',
  'static', 'indirect', 'generated', 'transient', 'masked', 'masked-runtime',
  'linked', 'linked-runtime', 'alias']);
function enabledState() {
  const r = systemctl('is-enabled', [unitName]);
  if (r.error || !ENABLED_STATES.has(r.stdout)) return null; // observation failure
  return r.stdout;
}
// Reliable-stopped observation, mirroring candidate
// src/systemd-observation.mjs parseSystemdObservation exactly
// (guard is standalone and cannot import the candidate tree).
// Returns { props, obs } or { error } -- never holds directly, so
// post-install callers can roll back before HOLDing.
function observe() {
  const r = systemctl('show', [unitName,
    '-p', 'LoadState', '-p', 'FragmentPath', '-p', 'NeedDaemonReload',
    '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'DropInPaths']);
  if (r.error) return { error: `systemctl show spawn failed: ${r.error.message}` };
  if (r.status !== 0) return { error: `systemctl show failed (${r.status}): ${r.stderr}` };
  const props = {};
  for (const line of r.stdout.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) props[line.slice(0, i)] = line.slice(i + 1);
  }
  const LOAD = ['loaded', 'not-found', 'masked', 'error'];
  const ACTIVE = ['active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'];
  const load = props.LoadState || 'unknown';
  const active = props.ActiveState || 'unknown';
  const sub = props.SubState || 'unknown';
  const pidValid = typeof props.MainPID === 'string' && /^\d+$/.test(props.MainPID);
  const mainPid = pidValid ? Number(props.MainPID) : null;
  const complete = LOAD.includes(load) && ACTIVE.includes(active)
    && sub !== 'unknown' && sub !== '' && pidValid;
  const stoppedReliable = complete && mainPid === 0 && (
    (load === 'loaded' && active === 'inactive' && sub === 'dead')
    || (load === 'loaded' && active === 'failed' && (sub === 'failed' || sub === 'dead'))
    || (load === 'not-found' && active === 'inactive' && sub === 'dead'));
  const obs = { load, active, sub, mainPid, complete, stoppedReliable };
  if (!stoppedReliable) {
    return { props, obs, error: `host not reliably stopped (LoadState=${load} ActiveState=${active} SubState=${sub} MainPID=${props.MainPID ?? 'missing'}); unknown/incomplete/contradictory observation is HOLD, never stopped-by-absence` };
  }
  // Cross-check: is-active must agree with show ActiveState.
  const ia = systemctl('is-active', [unitName]);
  if (ia.error || ia.stdout !== active) {
    return { props, obs, error: `is-active observation disagrees (stdout=${JSON.stringify(ia.stdout)} status=${ia.status}${ia.error ? ` spawn=${ia.error.message}` : ''}) vs show ActiveState=${active}` };
  }
  return { props, obs };
}

const beforeObs = observe();
if (beforeObs.error) {
  hold(`pre-install observation: ${beforeObs.error}`,
    { activeState: beforeObs.obs?.active ?? 'unknown', stoppedReliable: false });
}
const activeBefore = beforeObs.obs.active;
const enabledBefore = enabledState();
if (enabledBefore === null) {
  hold('pre-install observation: is-enabled returned unknown/empty or failed; observation failure is HOLD',
    { activeState: activeBefore, stoppedReliable: true });
}
const propsBefore = beforeObs.props;
if (propsBefore.DropInPaths) {
  hold(`drop-ins present (${propsBefore.DropInPaths}); installed bytes would not be the whole loaded unit`);
}
if (propsBefore.LoadState === 'loaded'
    && propsBefore.FragmentPath
    && resolve(propsBefore.FragmentPath) !== resolve(installedPath)) {
  hold(`loaded FragmentPath ${propsBefore.FragmentPath} != installedPath ${installedPath}; another fragment shadows the install target`);
}

// ---------- current installed bytes ----------
let oldBytes = null;
if (existsSync(installedPath)) {
  if (lstatSync(installedPath).isSymbolicLink()) hold(`installed unit is a symlink: ${installedPath}`);
  oldBytes = readFileSync(installedPath);
  if (oldBytes.length > MAX_UNIT_BYTES) hold('installed unit implausibly large; refusing to snapshot/overwrite');
}
const oldSha = oldBytes ? sha256Buf(oldBytes) : null;
const oldMode = oldBytes ? (lstatSync(installedPath).mode & 0o777) : null;
// Byte-identical but wrong mode (e.g. a manual install under a
// restrictive umask) is not converged: rewrite atomically so the
// installed unit ends at exactly canonical bytes + mode 644.
const alreadyInstalled = oldSha === newSha && oldMode === 0o644;

function fsyncDir(dir) {
  const fd = openSync(dir, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
function atomicInstall(bytes) {
  const tmp = `${installedPath}.dep02-tmp-${process.pid}`;
  try {
    writeFileSync(tmp, bytes, { mode: 0o644 });
    chmodSync(tmp, 0o644);
    const fd = openSync(tmp, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, installedPath);
    fsyncDir(dirname(installedPath));
  } catch (e) {
    try { if (existsSync(tmp)) unlinkSync(tmp); } catch { /* best effort */ }
    throw e;
  }
}
function writeHoldMarker(reason) {
  const marker = JSON.stringify({
    schema: 'mrb-install-unit-hold/1', reason, unit: unitName,
    oldSha256: oldSha, newSha256: newSha, at: new Date().toISOString(),
  }) + '\n';
  const tmp = `${io.holdPath}.tmp-${process.pid}`;
  writeFileSync(tmp, marker, { mode: 0o600 });
  renameSync(tmp, io.holdPath);
  fsyncDir(dirname(io.holdPath));
}

// Post-state verification shared by install and verify modes.
// Returns a failure reason string, or null when converged.
function verifyConverged() {
  if (!existsSync(installedPath)) return 'installed unit missing after install';
  const installed = readFileSync(installedPath);
  if (!installed.equals(canonicalBytes)) {
    return `installed bytes sha256 ${sha256Buf(installed)} != canonical ${newSha}`;
  }
  const modeBits = lstatSync(installedPath).mode & 0o777;
  if (modeBits !== 0o644) return `installed unit mode ${modeBits.toString(8)} != 644`;
  const afterObs = observe();
  if (afterObs.error) return `post-install observation: ${afterObs.error}`;
  const props = afterObs.props;
  if (props.LoadState !== 'loaded') return `LoadState=${props.LoadState} != loaded after daemon-reload`;
  if (resolve(props.FragmentPath ?? '') !== resolve(installedPath)) {
    return `loaded FragmentPath ${props.FragmentPath} != installedPath ${installedPath}`;
  }
  if (props.NeedDaemonReload !== 'no') {
    return `NeedDaemonReload=${props.NeedDaemonReload} != no; loaded unit may still be the old bytes`;
  }
  if (props.DropInPaths) return `drop-ins appeared: ${props.DropInPaths}`;
  const enabled = enabledState();
  if (enabled === null) return 'post-install observation: is-enabled unknown/failed';
  if (enabled !== enabledBefore) return `enablement changed ${enabledBefore} -> ${enabled}`;
  const desiredAfter = readDesiredSoft();
  if (!desiredAfter) return 'desired-state file unreadable/invalid after install-only job';
  if (desiredAfter.sha !== desiredBefore.sha) {
    return 'desired-state file changed during install-only job';
  }
  return null;
}

if (mode === 'verify') {
  const failure = verifyConverged();
  if (failure) hold(`verify: ${failure}`, { unit: unitName, installedSha256: oldSha, canonicalSha256: newSha });
  emit({
    ok: true, mode, unit: unitName, installedPath,
    installedSha256: newSha, canonicalSha256: newSha,
    desired: 'paused', activeState: activeBefore, enabledState: enabledBefore,
    stoppedReliable: true, daemonReload: false,
  });
  process.exit(0);
}

// ---------- install + daemon-reload + verify, with rollback ----------
let installedByUs = false;
try {
  if (!alreadyInstalled) {
    atomicInstall(canonicalBytes);
    installedByUs = true;
  }
} catch (e) {
  hold(`atomic install failed before rename completed: ${e.message}`,
    { unit: unitName, oldSha256: oldSha, newSha256: newSha });
}

const reload = systemctl('daemon-reload');
let failure = null;
if (reload.status !== 0) {
  failure = `daemon-reload failed (${reload.status}): ${reload.stderr}`;
} else {
  failure = verifyConverged();
}

if (failure) {
  // Restore previous bytes (or absence) and reload again so the
  // loaded unit returns to the old state. Never leave a silently
  // half-installed unit: unrecovered failure writes a HOLD marker.
  let rollbackError = null;
  try {
    if (installedByUs) {
      if (oldBytes) atomicInstall(oldBytes);
      else { unlinkSync(installedPath); fsyncDir(dirname(installedPath)); }
    }
    const reload2 = systemctl('daemon-reload');
    if (reload2.status !== 0) throw new Error(`rollback daemon-reload failed (${reload2.status}): ${reload2.stderr}`);
    const restoredSha = existsSync(installedPath) ? sha256Buf(readFileSync(installedPath)) : null;
    if (restoredSha !== oldSha) throw new Error(`restored sha256 ${restoredSha} != old ${oldSha}`);
    const desiredAfter = readDesiredSoft();
    if (!desiredAfter || desiredAfter.sha !== desiredBefore.sha) throw new Error('desired-state file changed/unreadable during job/rollback');
    const rollbackObs = observe();
    if (rollbackObs.error) throw new Error(`rollback observation: ${rollbackObs.error}`);
  } catch (e) {
    rollbackError = e.message;
  }
  if (rollbackError) {
    let markerError = null;
    try { writeHoldMarker(`${failure}; rollback failed: ${rollbackError}`); }
    catch (e) { markerError = e.message; }
    hold(`${failure}; rollback failed: ${rollbackError}` +
      (markerError ? `; HOLD marker write also failed: ${markerError}` : `; HOLD marker written at ${io.holdPath}`),
      { unit: unitName, oldSha256: oldSha, newSha256: newSha, rolledBack: false, holdMarker: !markerError });
  }
  hold(`${failure}; previous installed unit restored and daemon-reloaded`,
    { unit: unitName, oldSha256: oldSha, newSha256: newSha, rolledBack: true });
}

emit({
  ok: true, mode, unit: unitName, installedPath,
  oldSha256: oldSha, newSha256: newSha, alreadyInstalled,
  daemonReload: true, desired: 'paused',
  desiredStateSha256: desiredBefore.sha,
  activeState: activeBefore, enabledState: enabledBefore, stoppedReliable: true,
  loadedFragmentPath: installedPath, needDaemonReload: 'no',
});
