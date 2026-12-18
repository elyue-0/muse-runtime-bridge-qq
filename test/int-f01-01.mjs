#!/usr/bin/env node
// INT-F01-01 counterexample + contract tests.
// Authorization record single-file loss must HOLD on every read /
// management / initialization / recovery write path; no path may
// auto-synthesize a tenure identity to clear the HOLD. Legit
// first initialization (materializeGenesis), provably-legacy
// stock migration, genesis-pristine completion via explicit
// materialize/adopt, and explicit newAuthorization remain.
// Usage: node test/int-f01-01.mjs
//   MRB_CANDIDATE_DIR=<candidate-dir> node test/int-f01-01.mjs
// (env form runs the same assertions against another candidate
// copy, e.g. the pre-fix candidate, where they must FAIL.)
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync,
  existsSync, unlinkSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const base = resolve(process.env.MRB_CANDIDATE_DIR || join(here, '..'));
console.log(`candidate under test: ${base}`);
const A = await import(join(base, 'src/authority.mjs'));
const T = await import(join(base, 'src/termination.mjs'));
const R = await import(join(base, 'recovery/reconcile.mjs'));
const D = await import(join(base, 'src/deployment.mjs'));
const { FakeClock } = await import(join(base, 'test/fake-clock.mjs'));

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, pass: !!cond });
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`);
  if (!cond) process.exitCode = 1;
}
const T0 = Date.UTC(2026, 11, 13, 12, 0, 0);
const DL = T0 + 3600000;
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
const authPath = (runDir) => join(runDir, 'exchange/mrb.authorization.json');
const stateOf = (runDir) =>
  readJson(join(runDir, 'exchange/mrb.reconcile-state.json'));
const epochOf = (runDir) =>
  readJson(join(runDir, 'exchange/mrb.authorization-epoch.json')).epoch;
function fresh({ authId = undefined, deadline = DL } = {}) {
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-'));
  const clock = new FakeClock({ wallMs: T0, bootId: 'boot-1', boottimeMs: 100000 });
  const config = { runDir, deadlineWall: deadline, clock,
    ...(authId ? { authorizationId: authId } : {}) };
  const m = A.materializeGenesis(runDir, { now: T0, config });
  return { runDir, clock, config, m, ex: join(runDir, 'exchange') };
}
const absenceClass = (runDir, config) =>
  typeof A.classifyAuthorizationAbsence === 'function'
    ? A.classifyAuthorizationAbsence(runDir, config).class : '(no export)';

// 1 CORE: expired-terminal + wall rollback + auth record loss.
//    Generated config carries no authorizationId; the record is
//    the sole tenure identity. Recovery allocation must HOLD,
//    never synthesize a fresh identity that revives expiry.
{
  const { runDir, clock, config, ex } = fresh();
  const oldId = A.readAuthorizationRecord(runDir).authorization_id;
  const mint = A.generationGate({ key: 'k', desired: 'running' },
    config, T0, { cooldownMs: 0 });
  const claim = A.claimRecovery(config,
    { key: 'k', generation: 1, leaseMs: 600000, now: T0, clock });
  clock.setWall(DL); // observe expiry, persist terminal fact
  A.generationGate({ key: 'k', desired: 'running' }, config, DL,
    { cooldownMs: 0 });
  clock.rollbackWall(7200000); // wall back before deadline
  const gExp = A.authorizationGate(config, clock.wallMs);
  check('core-expired-terminal-before-loss', mint.wake && claim.claimed
    && !gExp.allowed && gExp.deadline_state === 'expired-terminal',
    `oldId=${oldId} desired=${gExp.desired}`);
  const genBefore = stateOf(runDir).generation;
  const wakesBefore = stateOf(runDir).wake_walls.length;
  const epochBefore = epochOf(runDir);
  unlinkSync(authPath(runDir)); // single-file loss
  check('core-absence-class-witness',
    absenceClass(runDir, config) === 'absent-with-witness',
    absenceClass(runDir, config));
  const g = A.authorizationGate(config, clock.wallMs);
  check('core-gate-hold-after-loss', !g.allowed && g.desired === 'hold'
    && g.holds.includes('authorization-absent-with-witness')
    && g.authorization_id === null,
    `desired=${g.desired} holds=${g.holds} id=${g.authorization_id}`);
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, clock.wallMs, { cooldownMs: 0 });
  check('core-generation-gate-no-synthesis', !gate.wake
    && !existsSync(authPath(runDir))
    && stateOf(runDir).generation === genBefore
    && stateOf(runDir).wake_walls.length === wakesBefore,
    `wake=${gate.wake} reason=${gate.suppress_reason} authExists=${existsSync(authPath(runDir))}`);
  let allocThrew = false;
  try { A.allocateGeneration(config, clock.wallMs, 'k'); }
  catch { allocThrew = true; }
  let allocNoKeyThrew = false;
  try { A.allocateGeneration(config, clock.wallMs, null); }
  catch { allocNoKeyThrew = true; }
  const claim2 = A.claimRecovery(config,
    { key: 'k', generation: genBefore, leaseMs: 60000,
      now: clock.wallMs, clock });
  check('core-allocate-claim-verify-refused', allocThrew && allocNoKeyThrew
    && !claim2.claimed
    && !A.verifyRecovery(config, claim.token, clock.wallMs, { clock })
    && !existsSync(authPath(runDir))
    && stateOf(runDir).generation === genBefore,
    `alloc=${allocThrew}/${allocNoKeyThrew} claim=${claim2.reason}`);
  const rel = A.releaseRecovery(config, claim.token,
    { now: clock.wallMs, clock });
  check('core-release-refused-hold', !rel.released
    && rel.reason === 'authority-hold' && !existsSync(authPath(runDir)),
    JSON.stringify(rel));
  const mat = A.materializeGenesis(runDir, { now: clock.wallMs, config });
  const adopt = A.adoptGenesis(runDir,
    { confirm: 'operator-adopt', now: clock.wallMs, config });
  check('core-materialize-adopt-no-synthesis',
    mat.authorization_hold === 'authorization-absent-with-witness'
    && adopt.authorization_hold === 'authorization-absent-with-witness'
    && !existsSync(authPath(runDir)),
    `mat=${JSON.stringify(mat)} adopt=${JSON.stringify(adopt)}`);
  const pause = A.pauseRelation(runDir, { now: clock.wallMs, config, clock });
  const resume = A.resumeRelation(runDir, { now: clock.wallMs, config, clock });
  const resumeNoCfg = A.resumeRelation(runDir, { now: clock.wallMs });
  check('core-pause-restrictive-resume-refused', pause.paused
    && !resume.resumed && !resumeNoCfg.resumed
    && existsSync(join(ex, 'mrb.stop-requested'))
    && !existsSync(authPath(runDir)),
    `pause=${JSON.stringify(pause)} resume=${JSON.stringify(resume)}`);
  // clear-fatal clears fatal only; auth HOLD + deadline fact persist
  writeFileSync(join(ex, 'mrb.termination.json'), JSON.stringify({
    category: 'fatal', reason: 'boom', epoch: epochOf(runDir),
    wall: clock.wallMs, pid: 1 }));
  const clear = R.clearTermination(config, { by: 'test', now: clock.wallMs });
  const gAfterClear = A.authorizationGate(config, clock.wallMs);
  check('core-clear-fatal-keeps-auth-hold-and-deadline', clear.cleared
    && gAfterClear.desired === 'hold'
    && gAfterClear.holds.includes('authorization-absent-with-witness')
    && T.readTerminationFacts(ex).some((f) => f.category === 'deadline'
      && f.authorization_id === oldId)
    && !existsSync(authPath(runDir)),
    `clear=${JSON.stringify(clear)} desired=${gAfterClear.desired}`);
  const epochPreBump = epochOf(runDir);
  const bumped = A.bumpAuthorizationEpoch(runDir, 'clear-fatal',
    { now: clock.wallMs });
  check('core-bump-restrictive-keeps-auth-hold',
    bumped === epochPreBump + 1 && !existsSync(authPath(runDir))
    && A.authorizationGate(config, clock.wallMs).desired === 'hold');
  const epochPreNew = epochOf(runDir);
  const reuse = A.newAuthorization(config, { authorizationId: oldId,
    deadlineWallMs: clock.wallMs + 3600000, now: clock.wallMs });
  check('core-new-authorization-id-reuse-refused', !reuse.ok
    && reuse.reason === 'authorization-id-reuse'
    && epochOf(runDir) === epochPreNew && !existsSync(authPath(runDir)),
    JSON.stringify(reuse));
  const na = A.newAuthorization(config, { authorizationId: 'auth-new',
    deadlineWallMs: clock.wallMs + 3600000, now: clock.wallMs });
  const cfg2 = { ...config, deadlineWall: clock.wallMs + 3600000,
    authorizationId: 'auth-new' };
  const resume2 = A.resumeRelation(runDir,
    { now: clock.wallMs, config: cfg2, clock });
  const gNew = A.authorizationGate(cfg2, clock.wallMs);
  check('core-explicit-new-authorization-dispositions', na.ok
    && na.epoch === epochPreNew + 1 && resume2.resumed && gNew.allowed
    && gNew.authorization_id === 'auth-new'
    && stateOf(runDir).generation === genBefore
    && stateOf(runDir).wake_walls.length === wakesBefore
    && T.readTerminationFacts(ex).some((f) => f.category === 'deadline'
      && f.authorization_id === oldId),
    `na=${JSON.stringify(na)} desired=${gNew.desired} epochBefore=${epochBefore}`);
}

// 2 config-id variant: same id in config still HOLDs, no recreate
{
  const { runDir, clock, config } = fresh({ authId: 'auth-1' });
  clock.setWall(DL);
  A.generationGate({ key: 'k', desired: 'running' }, config, DL,
    { cooldownMs: 0 });
  clock.rollbackWall(7200000);
  unlinkSync(authPath(runDir));
  const g = A.authorizationGate(config, clock.wallMs);
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, clock.wallMs, { cooldownMs: 0 });
  check('config-id-loss-still-hold-no-recreate', g.desired === 'hold'
    && !gate.wake && !existsSync(authPath(runDir)),
    `desired=${g.desired} holds=${g.holds} authExists=${existsSync(authPath(runDir))}`);
}

// 3 non-expired operated loss: budget/generation untouched
{
  const { runDir, config } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  unlinkSync(authPath(runDir));
  const tg0 = T.authorizationGate({ ...config, authorizationId: 'auth-x' }, T0);
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, T0 + 1000, { cooldownMs: 0 });
  check('operated-loss-hold-budget-preserved', !gate.wake
    && !existsSync(authPath(runDir))
    && stateOf(runDir).generation === 1
    && stateOf(runDir).wake_walls.length === 1,
    `reason=${gate.suppress_reason}`);
  check('termination-gate-absent-never-admits', !tg0.allowed
    && tg0.desired === 'hold', `desired=${tg0.desired} holds=${tg0.holds}`);
  // deployment management initialization surfaces the HOLD
  const dep = { active: 'k1', relations: { k1: {
    label: 't', app_id: 'a', owner_openid: 'o', relation_id: 'r1',
    config: { runDir, deadlineWall: DL } } } };
  let depThrew = false;
  try { D.materializeConfig(dep, 'k1', { resume: true }); }
  catch (e) { depThrew = /authorization/.test(e.message); }
  check('deployment-materialize-surfaces-auth-hold', depThrew
    && !existsSync(authPath(runDir)));
}

// 4 legit first initialization vs runtime auto-init
{
  const { runDir, config, m } = fresh();
  check('first-init-materialize-creates-record', m.materialized
    && existsSync(authPath(runDir))
    && A.authorizationGate(config, T0).allowed);
  const runDir2 = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-fresh-'));
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const cfg2 = { runDir: runDir2, deadlineWall: DL, clock };
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    cfg2, T0, { cooldownMs: 0 });
  check('fresh-runtime-gate-no-auto-init', !gate.wake
    && !existsSync(authPath(runDir2))
    && !existsSync(join(runDir2, 'exchange/mrb.reconcile-state.json')),
    `reason=${gate.suppress_reason} holds=${gate.holds}`);
}

// 5 genesis-pristine crash window: runtime HOLD, explicit
//    materialize completion synthesizes (no tenure facts yet)
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-pristine-'));
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL, clock };
  A.materializeGenesis(runDir, { now: T0 }); // no config: no record yet
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, T0, { cooldownMs: 0 });
  const cls = absenceClass(runDir, config);
  const mat = A.materializeGenesis(runDir, { now: T0, config });
  check('genesis-pristine-runtime-hold-materialize-completes',
    !gate.wake && cls === 'genesis-pristine'
    && existsSync(authPath(runDir))
    && A.authorizationGate(config, T0).allowed,
    `gate=${gate.suppress_reason}/${gate.holds} class=${cls} mat=${JSON.stringify(mat)}`);
}

// 6 legacy stock migration (provably pre-record relation)
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-legacy-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'boot-1', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL,
    authorizationId: 'auth-legacy', clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 }, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  writeFileSync(join(ex, 'mrb.recovery-claim.json'), JSON.stringify({
    key: 'k', generation: 1, token: 'legacy-token', pid: 1,
    claimed_wall: T0 - 1000, expires_wall: T0 + 60000, tombstones: {},
    auth_epoch: 0, deadline_wall: DL }));
  const cls = absenceClass(runDir, config);
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 }); // drain; migration synthesizes exact id
  clock.setWall(T0 + 61000);
  const g2 = A.generationGate({ key: 'k', desired: 'running' },
    config, clock.wallMs, { cooldownMs: 0 });
  check('legacy-migration-synthesizes-exact-id', cls === 'legacy-migration'
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-legacy'
    && g2.wake && g2.generation === 2,
    `class=${cls} mint=${g2.suppress_reason}`);
}
{
  // legacy expired bound fact matching config: migration
  // completion recreates exact identity, expiry stays sticky
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-legacyexp-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL,
    authorizationId: 'auth-legacy', clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 0, allocated_by_key: {}, allocated_epoch_by_key: {},
    wake_walls: [] }));
  writeFileSync(join(runDir, 'mrb.ledger.jsonl'), '{"seq":1}\n');
  writeFileSync(join(runDir, 'mrb.anchor.json'), '{"seq":1}');
  T.persistDeadlineTerminal(ex, { authorization_id: 'auth-legacy',
    deadline_wall_ms: DL, observed_wall_ms: DL, epoch: 0 });
  const g = A.authorizationGate(config, T0);
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, T0, { cooldownMs: 0 });
  const g2 = A.authorizationGate(config, T0);
  check('legacy-bound-expiry-migration-keeps-sticky',
    g.deadline_state === 'expired-terminal' && !gate.wake
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-legacy'
    && g2.deadline_state === 'expired-terminal' && !g2.allowed,
    `g=${g.desired}/${g.deadline_state} g2=${g2.desired}/${g2.deadline_state}`);
}
{
  // bound fact but config cannot name it: random synthesis would
  // revive expiry -> HOLD, no record
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-bound-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL, clock }; // no id
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 }, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  writeFileSync(join(runDir, 'mrb.ledger.jsonl'), '{"seq":1}\n');
  writeFileSync(join(runDir, 'mrb.anchor.json'), '{"seq":1}');
  T.persistDeadlineTerminal(ex, { authorization_id: 'auth-old',
    deadline_wall_ms: DL, observed_wall_ms: DL, epoch: 0 });
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, T0, { cooldownMs: 0 });
  check('bound-fact-unnamed-config-hold', !gate.wake
    && !existsSync(authPath(runDir))
    && absenceClass(runDir, config) === 'absent-with-witness',
    `wake=${gate.wake} reason=${gate.suppress_reason} holds=${gate.holds} class=${absenceClass(runDir, config)} authExists=${existsSync(authPath(runDir))}`);
}

// 7 adopt: legacy pair synthesizes; candidate-operated refs HOLD
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-adopt-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL,
    authorizationId: 'auth-legacy', clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 }, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  writeFileSync(join(ex, 'mrb.authorization-epoch.json'),
    JSON.stringify({ epoch: 0, wall: T0, reason: 'genesis' }));
  const adopt = A.adoptGenesis(runDir,
    { confirm: 'operator-adopt', now: T0, config });
  check('adopt-legacy-register-synthesizes', adopt.adopted
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-legacy',
    JSON.stringify(adopt));
}
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-adopt2-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL, clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 },
    allocated_authorization_by_key: { k: 'auth-old' },
    claimed_by_key: {}, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  writeFileSync(join(ex, 'mrb.authorization-epoch.json'),
    JSON.stringify({ epoch: 0, wall: T0, reason: 'genesis' }));
  const adopt = A.adoptGenesis(runDir,
    { confirm: 'operator-adopt', now: T0, config });
  check('adopt-candidate-refs-no-synthesis',
    adopt.authorization_hold === 'authorization-absent-with-witness'
    && !existsSync(authPath(runDir)), JSON.stringify(adopt));
}

// 8 corrupt record: HOLD, never overwritten except explicit new auth
{
  const { runDir, config } = fresh({ authId: 'auth-1' });
  writeFileSync(authPath(runDir), '{"version":1,"authorization_id":');
  const g = A.authorizationGate(config, T0);
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, T0, { cooldownMs: 0 });
  const stillCorrupt = readFileSync(authPath(runDir), 'utf8')
    .includes('"authorization_id":');
  const na = A.newAuthorization(config, { authorizationId: 'auth-2',
    deadlineWallMs: DL + 3600000, now: T0 });
  const cfg2 = { ...config, deadlineWall: DL + 3600000,
    authorizationId: 'auth-2' };
  check('corrupt-record-hold-explicit-new-auth-replaces',
    g.desired === 'hold' && !gate.wake && stillCorrupt && na.ok
    && A.authorizationGate(cfg2, T0).allowed,
    `g=${g.desired}/${g.holds} na=${JSON.stringify(na)}`);
}

// 9 observe-expiry under loss persists nothing under config identity
{
  const { runDir, clock, config, ex } = fresh({ authId: 'auth-1' });
  unlinkSync(authPath(runDir));
  clock.setWall(DL + 1000);
  const obs = A.observeAndPersistExpiry(config, clock.wallMs);
  const facts = T.readTerminationFacts(ex)
    .filter((f) => f.category === 'deadline');
  check('observe-expiry-under-loss-persists-nothing',
    !obs.persisted && facts.length === 0
    && A.authorizationGate(config, clock.wallMs).desired === 'hold',
    `obs=${JSON.stringify(obs)} facts=${facts.length}`);
}

// 10 recovery/management entry wrappers + precondition process
{
  const { runDir, config, ex } = fresh();
  A.generationGate({ key: 'k', desired: 'running' }, config, T0,
    { cooldownMs: 0 });
  unlinkSync(authPath(runDir));
  const ev = R.evaluate({ config,
    unitState: { running: false, active: 'inactive', main_pid: 0 },
    now: T0 + 1000 });
  const det = R.generationGate(ev, join(ex, 'mrb.reconcile-state.json'),
    T0 + 1000, join(ex, 'mrb.recovery-claim.json'), config);
  const cl = R.claimRecovery(join(ex, 'mrb.recovery-claim.json'),
    { key: 'k', generation: 1, leaseMs: 60000, now: T0 + 1000,
      config, clock: config.clock });
  check('reconcile-evaluate-detector-claim-hold',
    ev.desired === 'hold' && !det.wake && !cl.claimed
    && !existsSync(authPath(runDir)),
    `desired=${ev.desired} det=${det.suppress_reason} claim=${cl.reason}`);
  const cfgPath = join(runDir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(
    { runDir, deadlineWall: Date.now() + 3600000 }));
  const pre = spawnSync(process.execPath,
    [join(base, 'recovery/precondition.mjs'), cfgPath],
    { encoding: 'utf8' });
  check('precondition-process-refuses-loss', pre.status === 1
    && !existsSync(authPath(runDir)), pre.stdout.trim());
}

// 11 explicit acts boundaries: newAuthorization is not genesis;
//    co-deletion re-adopt and legacy-epoch0 adopt remain explicit
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-newauth-'));
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL, clock };
  const na = A.newAuthorization(config, { authorizationId: 'auth-1',
    deadlineWallMs: DL, now: T0 });
  check('new-authorization-not-genesis-bypass', !na.ok
    && na.reason === 'genesis-required' && !existsSync(authPath(runDir))
    && !existsSync(join(runDir, 'exchange/mrb.authorization-epoch.json')),
    JSON.stringify(na));
}
{
  const { runDir, config, ex } = fresh();
  // co-deletion: every witness except registry gone; explicit
  // operator adopt declares a new incarnation (not rollback)
  for (const f of ['mrb.reconcile-state.json',
    'mrb.authorization-epoch.json', 'mrb.authorization.json'])
    unlinkSync(join(ex, f));
  unlinkSync(join(runDir, 'mrb.ledger.jsonl'));
  unlinkSync(join(runDir, 'mrb.anchor.json'));
  const adopt = A.adoptGenesis(runDir,
    { confirm: 'operator-adopt', now: T0, config });
  check('co-deletion-readopt-explicit-incarnation', adopt.adopted
    && adopt.mode === 'co-deletion-readopt' && adopt.incarnation === 2
    && existsSync(authPath(runDir)), JSON.stringify(adopt));
}
{
  const runDir = mkdtempSync(join(tmpdir(), 'mrb-int-f01-01-adopt3-'));
  const ex = join(runDir, 'exchange'); mkdirSync(ex, { recursive: true });
  const clock = new FakeClock({ wallMs: T0, bootId: 'b', boottimeMs: 0 });
  const config = { runDir, deadlineWall: DL,
    authorizationId: 'auth-legacy', clock };
  writeFileSync(join(ex, 'mrb.reconcile-state.json'), JSON.stringify({
    generation: 1, allocated_by_key: { k: 1 },
    allocated_epoch_by_key: { k: 0 }, wake_walls: [T0 - 1000],
    last_wake_wall: T0 - 1000 }));
  const adopt = A.adoptGenesis(runDir,
    { confirm: 'operator-adopt', now: T0, config });
  check('adopt-legacy-epoch0-synthesizes', adopt.adopted
    && adopt.mode === 'legacy-epoch0'
    && A.readAuthorizationRecord(runDir).authorization_id === 'auth-legacy',
    JSON.stringify(adopt));
}

const passed = results.filter((r) => r.pass).length;
console.log(`\n${passed}/${results.length} PASS`);
if (passed !== results.length) process.exit(1);
