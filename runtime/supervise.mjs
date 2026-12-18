// Host supervisor: the host process is not trusted to stay alive
// (Trial 02 silent exit). The supervisor restarts it from ledger
// facts within the same authorization (continuous mode), with
// backoff, a restart budget, and durable logging. It never widens
// authorization: deadline, stop file, and exit code 3
// (window-consumed / stop-requested) end supervision.
// Usage: node runtime/supervise.mjs <config.json>
import { spawn } from 'node:child_process';
import { readFileSync, existsSync, appendFileSync, writeFileSync, mkdirSync, unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as authority from '../src/authority.mjs';

export function supervise(config, deps = {}) {
  const spawnFn = deps.spawnFn || spawn;
  const hostPath = deps.hostPath
    || join(dirname(fileURLToPath(import.meta.url)), 'q1.mjs');
  const configPath = deps.configPath;
  const maxRestarts = deps.maxRestarts ?? 50;
  const baseMs = deps.baseMs ?? 1000;
  const stopGraceMs = deps.stopGraceMs ?? 15000;
  const healthyMs = deps.healthyMs ?? 600000;
  const stopFile = join(config.runDir, 'exchange', 'mrb.stop-requested');
  const log = (line) => {
    try {
      appendFileSync(join(config.runDir, 'supervisor.log'),
        `${new Date().toISOString()} ${line}\n`);
    } catch { /* best effort */ }
    deps.onLog?.(line);
  };
  let restarts = 0;
  let child = null;
  let stopping = false;
  let finished = false;
  let timer = null;
  let graceTimer = null;
  let lastExit = null; // {code, signal} of the most recent child exit
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });

  function finish(reason) {
    if (finished) return;
    finished = true;
    if (timer) clearTimeout(timer);
    if (graceTimer) clearTimeout(graceTimer);
    log(`supervisor done reason=${reason} restarts=${restarts}`);
    // Stop completion, stop timeout and actual child exit are
    // distinct facts: 'stop-timeout' means the child's fate is
    // UNKNOWN and must never be presented as a successful stop.
    resolveDone({ reason, restarts,
      child_exited: reason !== 'stop-timeout',
      last_exit: lastExit });
  }
  function launch() {
    if (finished) return;
    if (stopping) return finish('stopped');
    authority.observeAndPersistExpiry(config);
    if (!authority.authorizationGate(config).allowed)
      return finish(authority.authorizationGate(config).desired);
    const launchedAt = Date.now();
    let settled = false;
    try {
      child = spawnFn(process.execPath, [hostPath, configPath],
        { stdio: deps.stdio || 'inherit', detached: true }); // own process group: group signals cannot kill host+supervisor together
    } catch (err) {
      // Synchronous spawn failure is a failed launch, not a
      // supervisor crash: same restart-budget path as a crash exit.
      log(`host spawn failed: ${err.message || err}`);
      child = null;
      return onChildGone(null, null, launchedAt);
    }
    try { writeFileSync(join(config.runDir, 'host.pid'), String(child.pid)); } catch (err) { log(`host.pid publish failed: ${err.message || err}`); }
    log(`host started pid=${child.pid} restart=${restarts}`);
    const gone = (code, signal) => {
      if (settled) return; // 'error' and 'exit' may both fire
      settled = true;
      onChildGone(code, signal, launchedAt);
    };
    child.on('error', (err) => {
      // 'error' alone does not prove the child exited (it may
      // still be running); only 'exit' is exit evidence. If no
      // exit follows, stop() bounds the wait and reports
      // stop-timeout/unknown instead of a false success. A spawn
      // failure also emits 'exit'/'close' in Node, so the restart
      // path still runs exactly once via the settled guard.
      log(`host process error: ${err.message || err}`);
      if (child.pid === undefined) gone(null, null); // never spawned
    });
    child.on('exit', (code, signal) => gone(code, signal));
  }
  function onChildGone(code, signal, launchedAt) {
    lastExit = { code, signal };
    log(`host exited code=${code} signal=${signal}`);
    child = null;
    if (finished) return;
    if (stopping) return finish('stopped');
    if (code === 0) return finish('host-complete');
    if (code === 3) return finish('not-reopenable');
    authority.observeAndPersistExpiry(config);
    if (!authority.authorizationGate(config).allowed)
      return finish(authority.authorizationGate(config).desired);
    // A host that ran healthily for a long stretch earns its
    // restart budget back; the budget bounds crash loops, not
    // cumulative lifetime incidents over a 7-day trial.
    if (Date.now() - launchedAt >= healthyMs) restarts = 0;
    if (restarts >= maxRestarts) return finish('restart-budget-exhausted');
    restarts += 1;
    const backoff = Math.min(baseMs * 2 ** Math.min(restarts - 1, 5), 30000);
    log(`host restart #${restarts} in ${backoff}ms`);
    timer = setTimeout(launch, backoff);
  }
  // Start handoff contract: the start claim is the ONLY guard
  // against double start until supervisor.pid is published.
  // It is deleted only after a verified publish, and only if it
  // is this supervisor's claim. Publish failure or a claim bound
  // to a different supervisor means this process must NOT launch
  // the host and must NOT delete the claim: eligibility stays
  // visibly claimed instead of silently opening a second host.
  try { mkdirSync(config.runDir, { recursive: true }); } catch { /* publish will judge */ }
  const claimPath = join(config.runDir, 'mrb.start-claim.json');
  let claim = null; let claimUnreadable = false;
  if (existsSync(claimPath)) {
    try { claim = JSON.parse(readFileSync(claimPath, 'utf8')); }
    catch { claimUnreadable = true; }
  }
  if (claimUnreadable) {
    log('start claim unreadable; refusing to launch, claim preserved');
    finish('start-claim-unreadable');
  } else if (claim?.supervisor_pid && claim.supervisor_pid !== process.pid) {
    log(`start claim bound to supervisor ${claim.supervisor_pid}; superseded, not launching`);
    finish('superseded-start-claim');
  } else {
    let published = false;
    try {
      writeFileSync(join(config.runDir, 'supervisor.pid'), String(process.pid));
      published = Number(readFileSync(join(config.runDir, 'supervisor.pid'), 'utf8')) === process.pid;
    } catch (err) { log(`supervisor.pid publish failed: ${err.message || err}`); }
    if (!published) {
      log('supervisor.pid unpublishable; refusing to launch, start claim preserved');
      finish('supervisor-pid-unpublishable');
    } else {
      try { unlinkSync(claimPath); } catch { /* none */ }
      launch();
    }
  }
  return {
    done,
    get restarts() { return restarts; },
    async stop() {
      if (finished) return done;
      stopping = true;
      if (timer) clearTimeout(timer);
      try {
        mkdirSync(join(config.runDir, 'exchange'), { recursive: true });
        writeFileSync(stopFile, String(Date.now()));
      } catch { /* best effort */ }
      if (!child) { finish('stopped'); return done; }
      // Bounded stop: SIGTERM, grace, SIGKILL, grace, then finish
      // anyway with the fact logged. A wedged host must never make
      // owner pause hang forever.
      const victim = child;
      try { victim.kill('SIGTERM'); } catch { /* gone */ }
      graceTimer = setTimeout(() => {
        log('host did not stop on SIGTERM; SIGKILL');
        try { victim.kill('SIGKILL'); } catch { /* gone */ }
        graceTimer = setTimeout(() => {
          log('host still present after SIGKILL grace; finishing anyway');
          finish('stop-timeout');
        }, stopGraceMs);
      }, stopGraceMs);
      return done;
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const configPath = process.argv[2];
  const config = JSON.parse(readFileSync(configPath, 'utf8'));
  const sup = supervise(config, { configPath });
  const shutdown = async (sig) => { console.error('supervisor signal', sig); await sup.stop(); process.exit(0); };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGHUP', () => console.error('supervisor SIGHUP ignored'));
  const r = await sup.done;
  console.log('supervisor', r);
  process.exit(['restart-budget-exhausted', 'stop-timeout',
    'supervisor-pid-unpublishable', 'superseded-start-claim',
    'start-claim-unreadable'].includes(r.reason) ? 1 : 0);
}
