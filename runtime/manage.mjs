// Unified trusted deployment entry (local CLI). This is the ONLY
// management surface: it is not reachable from QQ messages, the
// model cannot invoke it by chat, and secrets are never printed.
// Usage: node runtime/manage.mjs <command> --deployment <dir> [opts]
//   status | precheck [key]
//   init --i-understand-migration --config <q1-config.json>
//     --credentials <env> --label <name>  (MIGRATION ONLY:
//     creates an active relation from a local config without
//     pairing; first install is pair-*, never init)
//   scan-connect [--deadline-ms <ms>]
//     [--presentation terminal|native-image]  (optional QR scan via
//     the Tencent connector YOU install yourself, exact version +
//     integrity check; UNLICENSED, never declared/bundled here.
//     First-install skeleton only: provision --defer-app-id or
//     --app-id first. Registers a candidate credential only:
//     pair-listen pairing code + pair-confirm explicit
//     authorization still required; scan alone grants nothing.
//     Existing-instance scan (rotate/change-bot/change-owner) is
//     not enabled. The connect URL is never printed. Default
//     presentation is the owner terminal (route A; owner runs it
//     in their own terminal). native-image (route B) renders the
//     QR in-process to a 0600 PNG under the instance dir and emits
//     whitelist status JSON (generation + image path) on stderr
//     for presentation in the owner's PRIVATE session only: the
//     image itself contains the sensitive binding info, so
//     presenting it puts that payload into the session
//     context/history -- never log, report, or share it; local
//     image deleted on expiry and at terminal state. Old-code
//     invalidation is unverified. Manual pair-start remains the
//     supported fallback and needs no connector.)
//   pair-start --app-id <id> [--credentials <env>]  (manual fallback)
//   pair-listen            (connect bot gateway, await pairing code)
//   pair-confirm --label <name> --days <n> --profile trial|minimal|formal
//     --confirm-candidate <candidate_id from scan/status output>
//     (binds confirmation to the exact identity the owner saw)
//     [--config <override.json>]  (explicit authorization act;
//     generated config/runDir/worker identity by the program)
//   worker-brief [key]  (exact brief for main agent to spawn the
//     genuine native Worker; reports REAL watcher readiness)
//   pair-cancel            (discard candidate + candidate credentials)
//   renew --days <n> --profile minimal|trial|formal [key]
//     (explicit renewal/re-profile of the same relation;
//     requires reliably stopped; re-pairing never renews)
//   rotate --credentials <env> [key]
//   adopt --confirm <relation_id> [key]  (historical identity
//     adoption for legacy-unbound envelopes ONLY; not migration)
//   migrate-stock --confirm <full relation_id> [key]
//     (DEP-03 stock migration: seq-1 legacy evidence -> derived
//     authorization mapping -> authority.adoptGenesis
//     register-existing; paused before and after, no resume,
//     no new authorization / tenure rotation / deadline move)
//   pause | start | restart | switch <key> | rollback
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  loadDeployment, initDeployment, deploymentStatus,
  precheckRelation, pairingStart, pairingObserve, pairingConfirm,
  pairingCancel, rotateCredentials, adoptIdentity, migrateStock,
  pauseRelation,
  switchRelation, rollbackRelation, materializeConfig, activeRelation,
  acquireDeploymentLock, relationStatus,
  workerBrief, claimStart, recoverDeployment, relationRunning, resolveSystemdUnit,
  renewAuthorization,
} from '../src/deployment.mjs';
import { loadQrSdk, scanConnectIntoInstance } from '../src/qr-connect.mjs';
import { loadQrRenderer } from '../src/qr-presentation.mjs';
import { precheckCredentials } from './q1.mjs';
import { QqTransport } from '../adapter/transport-qq.mjs';
import { normalizeEvent } from '../adapter/gateway-qq.mjs';

const args = process.argv.slice(2);
const cmd = args[0];
// Duplicate options refuse outright: a repeated flag must
// never let the second value (or a valueless confirmation
// after a valued one) bypass authorization/carrier checks
// that judged the first.
{
  const seen = new Set();
  for (const a of args.slice(1)) {
    if (!a.startsWith('--')) continue;
    if (seen.has(a)) {
      console.error(`duplicate option refused: ${a}`);
      process.exit(2);
    }
    seen.add(a);
  }
}
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : null;
};
const positional = args.slice(1).filter((a, i, all) =>
  !a.startsWith('--') && !(i > 0 && all[i - 1].startsWith('--')));
const dir = opt('deployment') || process.env.MRB_DEPLOYMENT_DIR;
if (!cmd || !dir) {
  console.error('usage: manage.mjs <command> --deployment <dir>');
  process.exit(2);
}
const out = (obj) => console.log(JSON.stringify(obj, null, 2));
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
// Crash-state reconciliation under the management lock, before
// any command reads eligibility or commits (see deployment.mjs).
const recover = (dep, { readOnly = false } = {}) => {
  // Read-only commands never reconcile/mutate (model I7); they
  // report pending recovery instead of performing it.
  const r = recoverDeployment(dep, { apply: !readOnly });
  for (const a of r.recovered) console.error(`recovered: ${a}`);
  for (const a of r.pending || []) console.error(`recovery pending (read-only query, not applied): ${a}`);
  return dep;
};


const codeDir = join(dirname(fileURLToPath(import.meta.url)), '..');

async function pairListen(snapshot) {
  // Pairing listener: gateway only, no bridge window, no owner
  // rights granted by anything observed here. It captures the
  // author OpenID of the exact one-time code and stops. The
  // listener is bound to one pairing_id: if the candidate is
  // replaced/expired/cancelled meanwhile, it exits instead of
  // capturing identity into a different candidate.
  const p = snapshot.pairing;
  if (!p) throw new Error('no pairing pending; run pair-start first');
  if (p.candidate_openid) {
    return { accepted: true, already_candidate: true,
      note: 'scan already identified candidate; pair-confirm is next, no listening needed' };
  }
  if (!p.credentials_env) throw new Error('pairing has no credentials env to listen with');
  if (!p.code_hash) throw new Error('pairing has no code to listen for');
  const credentials = precheckCredentials(p.credentials_env);
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (fn, v) => { if (!done) { done = true; clearTimeout(timer); clearInterval(poll); transport.close(); fn(v); } };
    const timer = setTimeout(() => finish(reject, new Error('pairing listen timeout')),
      Math.max(1000, p.expires_wall - Date.now()));
    const poll = setInterval(() => {
      try {
        const cur = loadDeployment(dir).pairing;
        if (!cur || cur.pairing_id !== p.pairing_id) {
          finish(reject, new Error('candidate replaced or cancelled; listener stopped'));
        } else if (cur.candidate_openid) {
          finish(resolve, { accepted: true, already_candidate: true });
        }
      } catch { /* record momentarily unreadable; keep listening */ }
    }, 1000);
    const transport = new QqTransport({
      credentials,
      socketFactory: (url) => new WebSocket(url),
      onEvent: (raw) => {
        const ev = normalizeEvent(raw);
        if (!ev) return;
        const release = acquireDeploymentLock(dir);
        let r;
        try {
          r = pairingObserve(loadDeployment(dir), {
            app_id: p.app_id, author_openid: ev.authorOpenId,
            content: ev.content, pairing_id: p.pairing_id,
          });
        } finally { release(); }
        if (r.reason === 'candidate-replaced') {
          finish(reject, new Error('candidate replaced; listener stopped'));
        } else if (r.accepted) finish(resolve, r);
      },
      onFatal: (d) => finish(reject, new Error(`gateway fatal ${d?.close_code ?? ''}`)),
    });
    transport.connect().catch((e) => finish(reject, e));
  });
}

function startActive(dep) {
  if (!dep.active) throw new Error('no active relation; scan-connect + pair-confirm first');
  const rel = activeRelation(dep);
  const st = relationStatus(rel);
  // Real Worker gate: generated identity is not a Worker. Start
  // refuses until a genuine watcher (spawned by the main agent
  // from worker-brief) shows fresh heartbeat + live pid, instead
  // of spawning a supervisor into a worker-not-ready restart loop.
  if (rel.config.requireWorkerReady && !st.worker.ready) {
    const brief = workerBrief(dep, dep.active, { codeDir });
    out({ started: false, reason: 'worker-not-ready',
      worker: st.worker, brief_path: brief.brief_path,
      note: 'spawn genuine Worker from brief, then start again' });
    process.exit(1);
  }
  const pre = precheckRelation(dep);
  if (!pre.ok) { out({ started: false, precheck: pre }); process.exit(1); }
  // Claim BEFORE spawn, still under management lock: closes the
  // gap between start returning and supervisor.pid appearing.
  const claim = claimStart(dep, dep.active);
  try {
    const { config_path } = materializeConfig(dep, dep.active, { resume: true });
    const supPath = join(dirname(fileURLToPath(import.meta.url)), 'supervise.mjs');
    const child = spawn(process.execPath, [supPath, config_path],
      { detached: true, stdio: 'ignore' });
    child.unref();
    claim.bindSupervisor(child.pid);
    // Publish supervisor pid synchronously; supervisor verifies
    // and rewrites the same pid, then removes its bound claim.
    // If this publish fails the claim (bound to the live
    // supervisor pid) still guards eligibility.
    let pidPublished = true;
    try { writeFileSync(join(rel.config.runDir, 'supervisor.pid'), String(child.pid)); }
    catch { pidPublished = false; }
    return { started: true, supervisor_pid: child.pid, config_path,
      supervisor_pid_published: pidPublished,
      relation: rel.label, worker_ready: st.worker.ready };
  } catch (e) { claim.release(); throw e; }
}

// Unified management transaction: the lock is acquired BEFORE
// any deployment record is read or created (init included), and
// every mutation commits against the record read inside the
// lock. Long external waits (QR scan, pairing listen) run
// WITHOUT the lock and re-acquire + re-read before committing,
// so no stale snapshot is ever written back.
try {
  if (cmd === 'scan-connect') {
    // First-install skeleton only (provision --defer-app-id or
    // --app-id first); eligibility double-check, scan flock, and
    // candidate registration under the deployment lock live in
    // scanConnectIntoInstance. An absent/unknown directory is
    // refused, never silently initialized.
    if (opt('intent')) {
      throw new Error('scan-connect --intent rotate/change-bot/'
        + 'change-owner is not enabled; scan is first-install only');
    }
    const presentationMode = opt('presentation') || 'terminal';
    if (!['terminal', 'native-image'].includes(presentationMode)) {
      throw new Error('scan-connect --presentation must be '
        + 'terminal or native-image');
    }
    const sdk = await loadQrSdk();
    const presentation = presentationMode === 'native-image'
      ? { mode: 'native-image', renderQrPng: await loadQrRenderer(),
          onStatus: (st) => console.error(JSON.stringify(st)) }
      : { mode: 'terminal' };
    const ac = new AbortController();
    const onSigint = () => ac.abort();
    process.once('SIGINT', onSigint);
    try {
      out(await scanConnectIntoInstance({ dir, sdk, presentation,
        deadlineMs: Number(opt('deadline-ms') || 5 * 60 * 1000),
        displayQrCode: presentationMode === 'terminal',
        signal: ac.signal,
        onQrDisplayed: presentationMode === 'terminal'
          ? () => console.error(
            'scan the QR above with mobile QQ (another device; '
            + 'the connect URL is never printed)')
          : undefined,
        onQrExpired: presentationMode === 'terminal'
          ? () => console.error(
            'QR expired and was refreshed; scan the newest code')
          : undefined }));
    } finally { process.removeListener('SIGINT', onSigint); }
  } else if (cmd === 'pair-listen') {
    const release = acquireDeploymentLock(dir);
    let snapshot;
    try { snapshot = recover(loadDeployment(dir)); } finally { release(); }
    out(await pairListen(snapshot));
  } else {
    const release = acquireDeploymentLock(dir);
    try {
      if (cmd === 'init') {
        // Migration-only entry: init creates an ACTIVE
        // relation from a local config with no pairing act,
        // so it requires an explicit valueless confirmation.
        const fi = args.indexOf('--i-understand-migration');
        if (fi < 0 || (args[fi + 1] && !args[fi + 1].startsWith('--'))) {
          throw new Error('init is MIGRATION ONLY (creates an '
            + 'active relation from a local config without '
            + 'pairing); first install uses pair-start/'
            + 'pair-listen/pair-confirm. Re-run with '
            + '--i-understand-migration only for a genuine '
            + 'migration of an existing relation');
        }
        const config = readJson(opt('config'));
        const credentialsEnv = opt('credentials') || config.credentialsEnvPath;
        const { appId } = precheckCredentials(credentialsEnv);
        const dep = initDeployment(dir, {
          label: opt('label') || appId, appId,
          ownerOpenId: config.ownerOpenId, credentialsEnv, config,
        });
        out(deploymentStatus(dep));
      } else {
        const READ_ONLY = ['status', 'precheck', 'worker-brief', 'systemd-status'];
        const dep = recover(loadDeployment(dir), { readOnly: READ_ONLY.includes(cmd) });
        switch (cmd) {
          case 'status': out(deploymentStatus(dep)); break;
          case 'precheck': out(precheckRelation(dep, positional[0] || dep.active)); break;
          case 'worker-brief':
            out(workerBrief(dep, positional[0] || dep.active, { codeDir })); break;
          case 'pair-start':
            out(pairingStart(dep, { appId: opt('app-id'), credentialsEnv: opt('credentials') }));
            break;
          case 'pair-confirm':
            out(pairingConfirm(dep, { label: opt('label'),
              confirmCandidate: opt('confirm-candidate'),
              days: opt('days') ? Number(opt('days')) : null,
              profile: opt('profile'),
              config: opt('config') ? readJson(opt('config')) : null }));
            break;
          case 'pair-cancel': out(pairingCancel(dep)); break;
          case 'renew':
            out(renewAuthorization(dep, positional[0] || dep.active, {
              days: opt('days') ? Number(opt('days')) : null,
              profile: opt('profile') }));
            break;
          case 'rotate':
            out(rotateCredentials(dep, positional[0] || dep.active, opt('credentials')));
            break;
          case 'adopt':
            out(adoptIdentity(dep, positional[0] || dep.active, opt('confirm')));
            break;
          case 'migrate-stock':
            out(migrateStock(dep, positional[0] || dep.active, opt('confirm')));
            break;
          case 'pause': {
            // Supervisor-path pause commits durable intent
            // only; no systemd stop is attempted here.
            const pr = pauseRelation(dep);
            out({ ...pr, paused: true, pause_intent: true,
              authorization_committed: true, service_active: null,
              stop_result: 'not-attempted',
              note: 'pause intent committed; use systemd-pause '
                + 'to also stop the systemd service and verify' });
            break;
          }
          case 'start': out(startActive(dep)); break;
          case 'restart': {
            pauseRelation(dep);
            const deadline = Date.now() + 30000;
            const alive = () => relationRunning(relationStatus(activeRelation(dep)));
            while (alive() && Date.now() < deadline) {
              await new Promise((r) => setTimeout(r, 250));
            }
            if (alive()) {
              throw new Error('host/supervisor/start-claim did not clear within 30s; restart not performed');
            }
            out(startActive(dep));
            break;
          }
          case 'systemd-status': case 'systemd-start': case 'systemd-stop':
          case 'systemd-pause': case 'systemd-resume': case 'systemd-restart':
          case 'clear-fatal': {
            // Formal manage/deployment systemd transaction adapter
            // (v3 closure): same deployment lock + materialized
            // config as legacy path; execution delegated to
            // recovery/manage-systemd.mjs. Supervisor start above
            // remains the documented safe fallback (same runDir/
            // ledger/quotas); systemd is the retirement target.
            const rel2 = activeRelation(dep);
            // Read/mutation separation: ONLY explicit start/
            // resume/restart may clear the persistent pause
            // (resume). status/stop/pause/clear-fatal never
            // change owner authorization; a status query must
            // leave pause facts byte-identical.
            const mayResume = ['systemd-start', 'systemd-resume', 'systemd-restart'].includes(cmd);
            // Carrier/credential gate: any act that can start
            // the Host passes precheck (placeholder carrier or
            // credentials refuse) BEFORE materialize/resume
            // clears any pause.
            if (mayResume) {
              const pre = precheckRelation(dep, dep.active);
              if (!pre.ok) {
                out({ started: false, reason: 'precheck-failed', precheck: pre });
                process.exit(1);
              }
            }
            // Unit identity anchored in the relation record;
            // --unit/MRB_UNIT may only confirm it.
            const anchoredUnit = resolveSystemdUnit(rel2);
            const requestedUnit = opt('unit') || process.env.MRB_UNIT || null;
            if (requestedUnit && requestedUnit !== anchoredUnit) {
              throw new Error(`unit identity drift refused: requested ${requestedUnit} != anchored ${anchoredUnit}`);
            }
            const existingCfg = join(rel2.config.runDir, 'config.json');
            // Strictly read-only query / non-start acts never
            // materialize config: pass relation config in-memory.
            let config_path = null; const childEnv = { ...process.env };
            if (mayResume) {
              config_path = materializeConfig(dep, dep.active, { resume: true }).config_path;
            } else if (existsSync(existingCfg)) {
              config_path = existingCfg;
            } else {
              childEnv.MRB_CONFIG_JSON = JSON.stringify({ ...rel2.config, systemdUnit: anchoredUnit });
            }
            const sub = cmd === 'clear-fatal' ? 'clear-fatal' : cmd.replace('systemd-', '');
            const argv = [join(dirname(fileURLToPath(import.meta.url)), '..', 'recovery', 'manage-systemd.mjs'),
              sub, '--unit', anchoredUnit];
            if (config_path) argv.push('--config', config_path);
            if (opt('canonical')) argv.push('--canonical', opt('canonical'));
            // Forward confirmation verbatim incl. any value, so
            // the inner entry can refuse ambiguous values; never
            // silently upgrade `--confirm-clear-fatal false`.
            const ci = args.indexOf('--confirm-clear-fatal');
            if (ci >= 0) {
              argv.push('--confirm-clear-fatal');
              if (args[ci + 1] && !args[ci + 1].startsWith('--')) argv.push(args[ci + 1]);
            }
            const r = spawnSync(process.execPath, argv, { encoding: 'utf8', env: childEnv });
            if (r.stdout) process.stdout.write(r.stdout);
            if (r.status !== 0) { if (r.stderr) process.stderr.write(r.stderr); process.exit(r.status || 1); }
            break;
          }
          case 'switch': out(switchRelation(dep, positional[0])); break;
          case 'rollback': out(rollbackRelation(dep)); break;
          default: console.error(`unknown command ${cmd}`); process.exit(2);
        }
      }
    } finally { release(); }
  }
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
