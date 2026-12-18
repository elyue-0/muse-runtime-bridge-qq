#!/usr/bin/env node
// Core combination tests: authority/recovery wired candidate.
// Usage: node test/run-tests.mjs  (self-contained, offline)
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync,
  existsSync, unlinkSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const A = await import(join(here, '../src/authority.mjs'));
const T = await import(join(here, '../src/termination.mjs'));
const R = await import(join(here, '../recovery/reconcile.mjs'));
const { FakeClock } = await import(join(here, 'fake-clock.mjs'));
const { writeProjection } = await import(join(here, '../src/projection.mjs'));

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, pass: !!cond, detail: String(detail) });
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`);
  if (!cond) process.exitCode = 1;
}
const T0 = Date.UTC(2026, 11, 13, 12, 0, 0);
function fresh({ deadline = T0 + 3600000, authId = 'auth-1' } = {}) {
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-x-int-'));
  const clock = new FakeClock({ wallMs: T0, bootId: 'boot-1', boottimeMs: 100000 });
  const config = { runDir, deadlineWall: deadline, authorizationId: authId, clock };
  const m = A.materializeGenesis(runDir, { now: T0, config });
  return { runDir, clock, config, m, ex: join(runDir, 'exchange') };
}
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
const stateOf = (runDir) => readJson(join(runDir, 'exchange/mrb.reconcile-state.json'));

// 1 genesis + registry + authorization record
{
  const { runDir, config, m } = fresh();
  check('genesis-registry-authorization', m.materialized
    && A.readGenesisRegistry(runDir).status === 'complete'
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-1');
  const g = A.authorizationGate(config, T0);
  check('gate-running-observed-only', g.allowed
    && g.assurance === 'observed-only'
    && g.unobserved_rollback === 'undetectable', g.desired);
}
// 2 mint -> claim lease wiring, marker==claim lease, verify, release
{
  const { runDir, clock, config } = fresh();
  const gate = A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  check('mint-consumes-budget', gate.wake && gate.generation === 1
    && stateOf(runDir).wake_walls.length === 1);
  const claim = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 60000, now: T0, clock });
  const st = stateOf(runDir);
  const claimFile = readJson(join(runDir, 'exchange/mrb.recovery-claim.json'));
  check('marker-claim-same-lease', claim.claimed
    && JSON.stringify(st.claimed_by_key.k.lease)
      === JSON.stringify(claimFile.lease)
    && claimFile.authorization_id === 'auth-1');
  check('verify-ok', A.verifyRecovery(config, claim.token, T0, { clock }));
  clock.rollbackWall(3600000); // wall rollback: lease unaffected
  check('verify-wall-rollback-no-effect',
    A.verifyRecovery(config, claim.token, clock.wallMs, { clock }));
  clock.forwardWall(3600000 + 7200000); // wall forward past deadline:
  // gate deadline observed-expired refuses verify (safe direction)
  check('verify-wall-forward-deadline-refuses',
    !A.verifyRecovery(config, claim.token, clock.wallMs, { clock }));
  clock.setWall(T0);
  clock.advance(61000); // boottime past lease
  check('verify-lease-expired-boottime',
    !A.verifyRecovery(config, claim.token, clock.wallMs, { clock }));
  const rel = A.releaseRecovery(config, claim.token,
    { now: clock.wallMs, clock });
  check('release-expired-lease-refused', !rel.released
    && rel.reason === 'lease-expired');
}
// 3 lease issue failure: budget not refunded, generation not burned
{
  const { runDir, clock, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const badClock = new FakeClock({ wallMs: T0, bootId: 'boot-1',
    boottimeMs: 1e308 });
  const fail = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 3600000, now: T0, clock: badClock });
  const st = stateOf(runDir);
  check('lease-issue-fail-no-refund-no-burn', !fail.claimed
    && ['lease-expiry-overflow','lease-expiry-not-representable'].includes(fail.reason)
    && st.wake_walls.length === 1 && st.generation === 1
    && !st.claimed_by_key.k, fail.reason);
  const retry = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 60000, now: T0, clock });
  check('claim-retry-same-generation', retry.claimed);
}
// 4 cross-boot lease invalid, same-gen re-claim refused, new gen mints
{
  const { clock, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const c1 = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 60000, now: T0, clock });
  clock.reboot({ bootId: 'boot-2', wallMs: T0 + 1000 });
  check('cross-boot-verify-invalid',
    !A.verifyRecovery(config, c1.token, clock.wallMs, { clock }));
  const re = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 60000, now: clock.wallMs, clock });
  check('cross-boot-same-gen-marker-refused', !re.claimed);
  const g2 = A.generationGate({ key: 'k', desired: 'running' }, config,
    clock.wallMs, { cooldownMs: 0 });
  check('cross-boot-new-gen-mints-no-inflight-suppress',
    g2.wake && g2.generation === 2, g2.suppress_reason);
}
// 5 deadline terminal sticky: observe, rollback, pause/resume/clearance
{
  const { runDir, clock, config, ex } = fresh();
  clock.setWall(T0 + 3600000); // at deadline
  const g1 = A.generationGate({ key: 'k', desired: 'running' }, config,
    clock.wallMs, { cooldownMs: 0 });
  check('deadline-observed-no-mint', !g1.wake
    && g1.suppress_reason === 'authorization-expired');
  const facts = T.readTerminationFacts(ex)
    .filter((f) => f.category === 'deadline');
  check('deadline-terminal-persisted-bound', facts.length >= 1
    && facts.every((f) => f.authorization_id === 'auth-1'
      && f.deadline_wall_ms === T0 + 3600000));
  clock.rollbackWall(7200000); // wall back before deadline
  const g2 = A.authorizationGate(config, clock.wallMs);
  check('rollback-does-not-revive', !g2.allowed
    && g2.deadline_state === 'expired-terminal', g2.desired);
  const pause = A.pauseRelation(runDir, { now: clock.wallMs, config, clock });
  check('pause-restrictive-allowed-expired', pause.paused);
  const resume = A.resumeRelation(runDir, { now: clock.wallMs, config, clock });
  check('resume-refused-expired-terminal', !resume.resumed
    && existsSync(join(ex, 'mrb.stop-requested')));
  const clear = R.clearTermination(config, { by: 'test', now: clock.wallMs });
  const g3 = A.authorizationGate(config, clock.wallMs);
  check('clearance-does-not-clear-deadline', !g3.allowed
    && g3.deadline_state === 'expired-terminal',
    `clear=${JSON.stringify(clear)}`);
  const clean = T.cleanupTerminationResidue(ex, { nonBlocking: true });
  check('cleanup-never-removes-deadline',
    T.readTerminationFacts(ex).some((f) => f.category === 'deadline')
    && clean.length === 0);
  // explicit new authorization is the only disposition
  const na = A.newAuthorization(config, { authorizationId: 'auth-2',
    deadlineWallMs: clock.wallMs + 3600000, now: clock.wallMs });
  const cfg2 = { ...config, deadlineWall: clock.wallMs + 3600000,
    authorizationId: 'auth-2' };
  // still paused: resume now allowed, then gate running
  const resume2 = A.resumeRelation(runDir,
    { now: clock.wallMs, config: cfg2, clock });
  const g4 = A.authorizationGate(cfg2, clock.wallMs);
  check('new-authorization-dispositions-expiry', na.ok && resume2.resumed
    && g4.allowed && g4.authorization_id === 'auth-2', g4.desired);
}
// 6 pause/resume keep authorization_id, epoch advances, old claim fenced
{
  const { runDir, clock, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const c = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 600000, now: T0, clock });
  A.pauseRelation(runDir, { now: T0 + 1000, config, clock });
  check('pause-fences-claim', !A.verifyRecovery(config, c.token, T0 + 1000,
    { clock }));
  const r = A.resumeRelation(runDir, { now: T0 + 2000, config, clock });
  check('resume-same-auth-id-old-claim-dead', r.resumed
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-1'
    && !A.verifyRecovery(config, c.token, T0 + 2000, { clock }));
  // C04: epoch-fenced marker must not suppress mint until the
  // old lease expires; same-generation re-claim stays refused.
  const reClaim = A.claimRecovery(config, { key: 'k', generation: 1,
    leaseMs: 60000, now: T0 + 2000, clock });
  const gMint = A.generationGate({ key: 'k', desired: 'running' }, config,
    T0 + 2000, { cooldownMs: 0 });
  check('c04-fenced-marker-mints-immediately', !reClaim.claimed
    && gMint.wake && gMint.generation === 2,
    `reclaim=${reClaim.reason} mint=${gMint.suppress_reason}`);
}
// 7 F01-R01: epoch loss all write paths refuse, HOLD persists
{
  const { runDir, config, ex } = fresh();
  A.pauseRelation(runDir, { now: T0, config });
  A.resumeRelation(runDir, { now: T0, config });
  A.pauseRelation(runDir, { now: T0, config }); // epoch 3, stop present
  unlinkSync(join(ex, 'mrb.authorization-epoch.json'));
  const resume = A.resumeRelation(runDir, { now: T0, config });
  const pause = A.pauseRelation(runDir, { now: T0, config });
  let bumpThrew = false;
  try { A.bumpAuthorizationEpoch(runDir, 'authorization-change', { now: T0 }); }
  catch { bumpThrew = true; }
  const adopt = A.adoptGenesis(runDir, { confirm: 'operator-adopt', now: T0 });
  check('epoch-loss-all-writes-refuse-hold',
    !resume.resumed && !pause.paused && bumpThrew && !adopt.adopted
    && !existsSync(join(ex, 'mrb.authorization-epoch.json'))
    && A.classifyAuthority(runDir).verdict === 'HOLD');
}
// 8 wake rollback: budget not released, cooldown conservative
{
  const { clock, config } = fresh({ deadline: T0 + 86400000 });
  const opts = { cooldownMs: 60000, maxWakes: 1, windowMs: 3600000 };
  const g1 = A.generationGate({ key: 'k', desired: 'running' }, config, T0, opts);
  clock.rollbackWall(1800000);
  const g2 = A.generationGate({ key: 'k', desired: 'running' }, config,
    clock.wallMs, opts);
  check('wake-rollback-budget-not-released', g1.wake && !g2.wake
    && (g2.suppress_reason === 'cooldown'
      || g2.suppress_reason === 'budget-exhausted'), g2.suppress_reason);
}
// 9 legacy migration: no fabricated lease, burn after drain
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-x-legacy-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'boot-1', boottimeMs: 0 });
  const config = { runDir, deadlineWall: T0 + 3600000,
    authorizationId: 'auth-legacy', clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 }, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  writeFileSync(join(ex, 'mrb.recovery-claim.json'), JSON.stringify({
    key: 'k', generation: 1, token: 'legacy-token', pid: 1,
    claimed_wall: T0 - 1000, expires_wall: T0 + 60000, tombstones: {},
    auth_epoch: 0, deadline_wall: T0 + 3600000 }));
  check('legacy-claim-not-verifiable',
    !A.verifyRecovery(config, 'legacy-token', T0, { clock }));
  const g = A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const st = stateOf(runDir);
  check('legacy-migration-no-fabricated-lease-drain',
    !g.wake && g.suppress_reason === 'claimed-marker-inflight'
    && st.claimed_by_key.k.lease === undefined, g.suppress_reason);
  clock.setWall(T0 + 61000);
  const g2 = A.generationGate({ key: 'k', desired: 'running' }, config,
    clock.wallMs, { cooldownMs: 0 });
  check('legacy-burns-generation-after-drain', g2.wake && g2.generation === 2);
}
// 10 legacy unbound deadline fact -> HOLD manual, not guessed
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-x-legacy2-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  writeFileSync(join(ex, 'mrb.termination.json'), JSON.stringify({
    category: 'deadline', reason: 'deadline-reached', epoch: 0,
    wall: T0, pid: 1 }));
  writeFileSync(join(runDir, 'mrb.ledger.jsonl'), '{"seq":1}\n');
  writeFileSync(join(runDir, 'mrb.anchor.json'), '{"seq":1}');
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 0, allocated_by_key: {}, allocated_epoch_by_key: {},
    wake_walls: [] }));
  writeFileSync(join(ex, 'mrb.authorization-epoch.json'),
    JSON.stringify({ epoch: 0, wall: T0, reason: 'genesis' }));
  const config = { runDir, deadlineWall: T0 + 3600000,
    authorizationId: 'auth-x',
    clock: new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 }) };
  const g = A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  check('legacy-unbound-deadline-hold', !g.wake
    && (g.holds || []).join(',').includes('legacy-deadline'),
    JSON.stringify(g));
}
// 11 marker/claim lease mismatch -> verify false
{
  const { runDir, clock, config, ex } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const c = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 60000, now: T0, clock });
  const claimPath = join(ex, 'mrb.recovery-claim.json');
  const body = readJson(claimPath);
  body.lease = { ...body.lease, holder: 'other' };
  writeFileSync(claimPath, JSON.stringify(body));
  check('lease-mismatch-verify-false',
    !A.verifyRecovery(config, c.token, T0, { clock }));
  check('state-reader-accepts-integration-fields',
    R.readGenerationState(join(ex, 'mrb.reconcile-state.json')).generation === 1);
}
// 12 reconcile delegation + clear-fatal still works, deadline survives it
{
  const { runDir, clock, config, ex } = fresh();
  const gen = R.allocateGeneration(join(ex, 'mrb.reconcile-state.json'),
    T0, 'k', config);
  const c = R.claimRecovery(join(ex, 'mrb.recovery-claim.json'),
    { key: 'k', generation: gen, leaseMs: 60000, now: T0, config, clock });
  check('reconcile-delegates-claim-verify', c.claimed
    && R.verifyRecovery(join(ex, 'mrb.recovery-claim.json'), c.token, T0,
      { config, clock }));
  // fatal + deadline both present: clearance clears fatal only
  writeFileSync(join(ex, 'mrb.termination.json'), JSON.stringify({
    category: 'fatal', reason: 'boom', epoch: 0, wall: T0, pid: 1 }));
  T.persistDeadlineTerminal(ex, { authorization_id: 'auth-1',
    deadline_wall_ms: T0 + 3600000, observed_wall_ms: T0 + 3600000, epoch: 0 });
  const clear = R.clearTermination(config, { by: 'test', now: T0 + 1000 });
  const g = A.authorizationGate(config, T0 + 1000);
  check('clear-fatal-clears-fatal-not-deadline', clear.cleared
    && !g.allowed && g.deadline_state === 'expired-terminal',
    JSON.stringify(clear));
}
// 13 W1: only three projection sites; loss/rollback reader fail-closed
{
  const srcDir = join(here, '../src');
  const workerDir = join(here, '../worker');
  let sites = [];
  for (const [dir, files] of [[srcDir, readdirSync(srcDir)],
    [workerDir, readdirSync(workerDir)]]) {
    for (const f of files.filter((x) => x.endsWith('.mjs'))) {
      const text = readFileSync(join(dir, f), 'utf8');
      for (const line of text.split('\n'))
        if (/writeProjection\(join/.test(line)) sites.push(`${f}:${line.trim()}`);
    }
  }
  check('w1-only-three-projection-writes', sites.length === 3,
    sites.join(' | '));
  const { runDir, config, ex } = fresh();
  writeProjection(join(ex, 'mrb.watcher-heartbeat.json'),
    JSON.stringify({ pid: process.pid, wall: T0, state: 'waiting' }));
  const ev1 = R.evaluate({ config,
    unitState: { running: false, active: 'inactive', main_pid: 0 }, now: T0 });
  unlinkSync(join(ex, 'mrb.watcher-heartbeat.json')); // projection loss
  const ev2 = R.evaluate({ config,
    unitState: { running: false, active: 'inactive', main_pid: 0 },
    now: T0 + 60000 });
  check('w1-projection-loss-fail-closed-liveness',
    ev1.watcher?.alive === true && ev2.watcher?.alive !== true,
    JSON.stringify({ a: ev1.watcher, b: ev2.watcher }));
}
// 14 param bounds loud
{
  const { config } = fresh();
  let threw = false;
  try {
    A.claimRecovery(config, { key: 'k', generation: 1, leaseMs: 10, now: T0 });
  } catch { threw = true; }
  check('lease-ms-bounds-loud', threw);
}
// 15 unknown trusted time fail-closed
{
  const { config } = fresh();
  const bad = { ...config,
    clock: new FakeClock({ wallMs: 0, bootId: 'b', boottimeMs: 0 }) };
  const g = A.authorizationGate(bad, 0);
  check('unknown-trusted-time-hold', !g.allowed && g.desired === 'hold',
    g.deadline_state);
}

// 16 marker crash window: throw after marker durable, before claim
{
  const { clock, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  A.__setFaultHook((name) => {
    if (name === 'claim:after-marker') throw new Error('simulated-crash');
  });
  let threw = false;
  try {
    A.claimRecovery(config, { key: 'k', generation: 1, leaseMs: 60000,
      now: T0, clock });
  } catch { threw = true; }
  A.__setFaultHook(null);
  const re = A.claimRecovery(config, { key: 'k', generation: 1,
    leaseMs: 60000, now: T0, clock });
  check('marker-crash-window-no-duplicate', threw && !re.claimed,
    re.reason);
}
// 17 real multi-process claim: exactly one wins
{
  const { runDir, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  const procs = Array.from({ length: 8 }, () => new Promise((resolve) => {
    const child = spawn(process.execPath,
      [join(here, 'worker.mjs'), runDir, String(T0 + 3600000), String(T0)],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => resolve(out.trim()));
  }));
  const outs = await Promise.all(procs);
  const wins = outs.filter((o) => {
    try { return JSON.parse(o).claimed; } catch { return false; }
  }).length;
  check('concurrent-claim-exactly-one', wins === 1, `wins=${wins}`);
}
// 18 M01: concurrent pause/resume all succeed, epoch exact,
// final state coherent (no lock-free precheck transient HOLD)
{
  const { runDir, ex } = fresh();
  const modes = [...Array(6).fill('pause'), ...Array(6).fill('resume')];
  const procs = modes.map((mode) => new Promise((resolve) => {
    const child = spawn(process.execPath,
      [join(here, 'worker.mjs'), mode, runDir,
        String(T0 + 3600000), String(T0)],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => resolve(out.trim()));
  }));
  const outs = await Promise.all(procs);
  const oks = outs.filter((o) => {
    try { return JSON.parse(o).ok; } catch { return false; }
  }).length;
  const epochRec = readJson(join(ex, 'mrb.authorization-epoch.json'));
  const stop = existsSync(join(ex, 'mrb.stop-requested'));
  const coherent = (stop && epochRec.reason === 'pause')
    || (!stop && epochRec.reason === 'resume');
  check('m01-concurrent-pause-resume-12-of-12',
    oks === 12 && epochRec.epoch === 12 && coherent,
    `oks=${oks} epoch=${epochRec.epoch} reason=${epochRec.reason} stop=${stop} outs=${outs.join('|')}`);
}

const passed = results.filter((r) => r.pass).length;
console.log(`\n${passed}/${results.length} PASS`);
if (passed !== results.length) process.exit(1);
