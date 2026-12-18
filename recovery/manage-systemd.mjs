#!/usr/bin/env node
// manage/deployment systemd adapter (candidate v3).
// Management surface mapping Supervisor contracts onto systemd:
//   status      unit state + MainPID + evaluate() desired/observed
//   start       explicit owner/management act: bootstrap if unit
//               missing, else reset-failed (only when desired
//               allows) + systemctl start. Start claim = unit
//               single-instance + tenure flock (no claim file).
//   stop        owner stop: systemctl stop. Coordinator never
//               restarts a loaded inactive unit, so stop sticks.
//   pause       stop-requested file + systemctl stop (durable
//               pause survives unit deletion / VM replacement).
//   resume      remove stop-requested + start.
//   restart     stop (wait inactive) + start.
//   clear-fatal explicit authorization act: archive termination
//               history + clear blocking fact + reset-failed.
//               Requires --confirm-clear-fatal. This is the ONLY
//               fatal clearance path (no circular lock).
// Usage: manage-systemd.mjs <cmd> --unit <u> --config <cfg>
//        [--canonical <unit-file>] [--confirm-clear-fatal]
import { readFileSync, writeFileSync, existsSync, unlinkSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { evaluate, sysShow, clearTermination, withFileLock } from './reconcile.mjs';
import * as authority from '../src/authority.mjs';
import { validateCarrierForConfig } from '../src/carrier.mjs';
import { writeFirstInstallComplete } from '../src/first-install.mjs';

const args = process.argv.slice(2);
const cmd = args[0];
const opt = {};
for (let i = 1; i < args.length; i++) {
  if (args[i].startsWith('--')) {
    const k = args[i].slice(2);
    if (k in opt) {
      console.error(`duplicate option refused: --${k}`);
      process.exit(2);
    }
    opt[k] = (args[i + 1] && !args[i + 1].startsWith('--')) ? args[++i] : true;
  }
}
const systemctl = process.env.MRB_SYSTEMCTL || 'systemctl';
const config = process.env.MRB_CONFIG_JSON
  ? JSON.parse(process.env.MRB_CONFIG_JSON)
  : JSON.parse(readFileSync(opt.config || process.env.MRB_CONFIG, 'utf8'));
// Anchored identity: config.systemdUnit wins; --unit/env confirm only.
const unit = config.systemdUnit || opt.unit || process.env.MRB_UNIT || 'mrb-host.service';
for (const requested of [opt.unit, process.env.MRB_UNIT]) {
  if (requested && config.systemdUnit && requested !== config.systemdUnit) {
    console.error(`MRB-E-UNIT-IDENTITY: requested ${requested} != anchored ${config.systemdUnit}`);
    process.exit(2);
  }
}
const ex = join(config.runDir, 'exchange');
const out = (o) => console.log(JSON.stringify(o, null, 2));
const sys = (...a) => spawnSync(systemctl, a, { encoding: 'utf8' });
const ev = () => evaluate({ config, unitState: sysShow(unit) });

function markFirstInstall(source) {
  try { return writeFirstInstallComplete(ex, { unit, source }); }
  catch (e) { return { written: false, reason: e.message }; }
}
function start() {
  const carrier = validateCarrierForConfig(config);
  if (!carrier.ok) {
    return { started: false, reason: carrier.reason, carrier };
  }
  const e = ev();
  if (e.desired !== 'running') return { started: false, reason: `desired=${e.desired}`, termination: e.termination };
  if (e.unit.active === 'active') {
    const marker = markFirstInstall('systemd-start-already-active');
    return { started: true, already_active: true, main_pid: e.unit.main_pid,
      first_install_complete: Boolean(marker.written || marker.already) };
  }
  if (e.unit.load === 'not-found') {
    if (!opt.canonical) return { started: false, reason: 'unit-missing, --canonical required' };
    const r = spawnSync(process.execPath,
      [new URL('./reconcile.mjs', import.meta.url).pathname, 'bootstrap',
       '--unit', unit, '--config', opt.config || '', '--canonical', opt.canonical,
       '--explicit-first-install'],  // this explicit start act is the approval
      { encoding: 'utf8' });
    const after = sysShow(unit);
    const started = after.active === 'active';
    const marker = started ? markFirstInstall('explicit-systemd-start') : null;
    return { started, via: 'bootstrap', main_pid: after.main_pid,
      first_install_complete: Boolean(marker?.written || marker?.already),
      log: (r.stdout || '').trim() };
  }
  // Direct start serializes with management transactions on the
  // per-relation lock and re-judges inside it. The bootstrap
  // delegation above takes the same lock in the child process.
  return withFileLock(join(ex, 'mrb.management.lock'), () => {
    const e2 = ev();
    if (e2.desired !== 'running') return { started: false, reason: `desired=${e2.desired}`, termination: e2.termination };
    if (e2.unit.active === 'active') return { started: true, already_active: true, main_pid: e2.unit.main_pid };
    if (e2.unit.active === 'failed') {
      if (e2.unit.result === 'start-limit-hit') return { started: false, reason: 'start-limit-hit; fault protection not bypassed' };
      sys('reset-failed', unit);
    }
    const r = sys('start', unit);
    const after = sysShow(unit);
    const started = after.active === 'active';
    const marker = started ? markFirstInstall('explicit-systemd-start') : null;
    return { started, main_pid: after.main_pid, start_status: r.status,
      first_install_complete: Boolean(marker?.written || marker?.already) };
  });
}
async function waitInactive(ms = 20000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const s = sysShow(unit);
    if (s.active !== 'active' && s.active !== 'activating' && s.active !== 'deactivating') return s;
    await new Promise((r) => setTimeout(r, 250));
  }
  return sysShow(unit);
}

// One truthful stop judgment: intent and service state are
// separate facts. A refused stop is reported as such, never
// as a quiet success.
async function stopService() {
  const before = sysShow(unit);
  const wasActive = ['active', 'activating', 'deactivating',
    'reloading'].includes(before.active);
  if (!wasActive && !before.unknown) {
    return { stop_result: 'already-inactive', stop_status: null,
      service_active: false, active: before.active };
  }
  const r = sys('stop', unit);
  const after = await waitInactive(r.status === 0 ? 20000 : 2000);
  const serviceActive = after.unknown ? null
    : ['active', 'activating', 'deactivating', 'reloading']
      .includes(after.active);
  return {
    stop_result: serviceActive === false ? 'stopped'
      : serviceActive === null ? 'unknown'
        : r.status !== 0 ? 'stop-refused' : 'still-active',
    stop_status: r.status, service_active: serviceActive,
    active: after.active,
  };
}

switch (cmd) {
  case 'status': {
    const e = ev();
    out({ unit, desired: e.desired, termination: e.termination, unit_state: e.unit,
      watcher: e.watcher, converged: e.converged, divergences: e.divergences });
    break;
  }
  case 'start': {
    const r = start(); out(r);
    if (!r.started) process.exitCode = 1;
    break;
  }
  case 'stop': {
    const stop = await stopService();
    const stopped = stop.service_active === false;
    out({ stopped, partial: !stopped, ...stop,
      note: 'TEMPORARY stop: unit only, no persistent intent; unit loss may bootstrap. Use pause for durable owner stop.' });
    if (!stopped) process.exitCode = 1;
    break;
  }
  case 'pause': {
    // pause_intent/authorization_committed (durable
    // stop-requested) and service_active/stop_result (what
    // systemctl actually did) are separate fields. paused=true
    // only when both hold; a refused stop is partial +
    // nonzero, and retrying pause is idempotent.
    mkdirSync(ex, { recursive: true });
    const intentAlready = existsSync(join(ex, 'mrb.stop-requested'));
    if (!intentAlready) {
      const r = authority.pauseRelation(config.runDir, { config });
      if (!r.paused) {
        out({ paused: false, pause_intent: false,
          authorization_committed: false, service_active: null,
          stop_result: 'not-attempted', partial: false,
          reason: r.reason });
        process.exitCode = 1;
        break;
      }
    }
    const stop = await stopService();
    const fully = stop.service_active === false;
    out({ paused: fully, pause_intent: true,
      authorization_committed: true,
      authorization_commit_source: intentAlready
        ? 'already-committed' : 'this-command',
      partial: !fully, ...stop,
      ...(fully ? {} : { reason: 'pause intent is committed '
        + `(stop-requested durable) but the service is still `
        + `${stop.active} (stop_result=${stop.stop_result}); `
        + 'retry pause -- the retry is idempotent' }),
      note: 'PERSISTENT pause: stop-requested survives unit loss/VM replacement; bootstrap respects it' });
    if (!fully) process.exitCode = 1;
    break;
  }
  case 'resume': {
    // Carrier refusal is judged before committing the resume
    // intent, so a refused resume leaves the pause intact.
    const carrier = validateCarrierForConfig(config);
    if (!carrier.ok) {
      out({ resumed: false, started: false,
        authorization_committed: !existsSync(join(ex, 'mrb.stop-requested')),
        reason: carrier.reason, carrier });
      process.exitCode = 1;
      break;
    }
    const alreadyCommitted = !existsSync(join(ex, 'mrb.stop-requested'));
    if (!alreadyCommitted) {
      const r = authority.resumeRelation(config.runDir, { config });
      if (!r.resumed) {
        out({ resumed: false, authorization_committed: false,
          started: false, reason: r.reason });
        process.exitCode = 1;
        break;
      }
    }
    const r = start();
    out({ ...r, resumed: r.started === true,
      authorization_committed: true,
      authorization_commit_source: alreadyCommitted
        ? 'already-committed' : 'this-command',
      partial: r.started !== true });
    if (r.started !== true) process.exitCode = 1;
    break;
  }
  case 'restart': {
    const stop = await stopService();
    if (stop.service_active !== false) {
      out({ restarted: false, partial: true, ...stop,
        reason: 'restart not performed: service did not stop' });
      process.exitCode = 1;
      break;
    }
    const r = start();
    out({ ...r, restarted: r.started === true });
    if (r.started !== true) process.exitCode = 1;
    break;
  }
  case 'clear-fatal': {
    // Confirmation is a valueless flag; any value (false/true/
    // arbitrary string) is ambiguous operator intent: refuse.
    // Exit contract: 0 cleared or explicit noop; 1 refusal or
    // commit/archive failure; 3 partial (cleared, later stage
    // failed). Structured result always printed.
    if (opt['confirm-clear-fatal'] !== true) {
      out({ cleared: false, outcome: 'refused',
        reason: opt['confirm-clear-fatal'] === undefined
          ? 'explicit authorization required: --confirm-clear-fatal'
          : 'ambiguous confirmation value refused: --confirm-clear-fatal takes no value' });
      process.exit(1);
    }
    let r;
    try { r = clearTermination(config, { by: 'manage-clear-fatal' }); }
    catch (e) {
      out({ cleared: false, outcome: 'failed', stage: 'clearance-commit',
        reason: e.message });
      process.exit(1);
    }
    if (r.outcome === 'failed') { out(r); process.exit(1); }
    // D4: cleanup-retry partial (cleared:false) is not a noop.
    if (!r.cleared && r.outcome === 'partial') { out(r); process.exit(3); }
    if (r.cleared) {
      const rf = sys('reset-failed', unit);
      if (rf.status !== 0) {
        out({ ...r, outcome: 'partial', stage: 'reset-failed',
          reset_failed_status: rf.status });
        process.exit(3);
      }
      if (r.outcome === 'partial') { out(r); process.exit(3); }
    }
    out(r);
    break;
  }
  default:
    console.error('usage: manage-systemd.mjs status|start|stop|pause|resume|restart|clear-fatal --unit <u> --config <cfg> [--canonical <f>] [--confirm-clear-fatal]');
    process.exit(2);
}
