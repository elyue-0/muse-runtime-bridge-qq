#!/usr/bin/env node
// Must-fix regression tests (clean OSS tree): CLI authorization,
// pause truthfulness, recovery-lease release, B2 renew adoption,
// B3 proactive request dedup, B4 concurrent quota, first-install
// gate + placeholder refusal, provision --finalize synthetic
// instance. Offline only; fake systemctl.
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync,
  existsSync, chmodSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const D = await import(join(root, 'src/deployment.mjs'));
const A = await import(join(root, 'src/authority.mjs'));
const R = await import(join(root, 'recovery/reconcile.mjs'));
const { Bridge } = await import(join(root, 'src/bridge.mjs'));
const { Policy } = await import(join(root, 'src/policy.mjs'));
const { precheckCredentials, assemble } = await import(join(root, 'runtime/q1.mjs'));
const { validateCarrierForConfig } = await import(join(root, 'src/carrier.mjs'));
const { writeFirstInstallComplete } = await import(join(root, 'src/first-install.mjs'));

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, pass: !!cond });
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`);
  if (!cond) process.exitCode = 1;
}
const tmp = (p) => mkdtempSync(join(tmpdir(), p));
const run = (argv, env = {}) => spawnSync(process.execPath, argv,
  { encoding: 'utf8', env: { ...process.env, ...env } });

// Fake systemctl: state in a JSON file named by env.
const fakeDir = tmp('mrb-fake-systemd-');
const fakeState = join(fakeDir, 'state.json');
const fakeCtl = join(fakeDir, 'systemctl.mjs');
writeFileSync(fakeCtl, `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
const sf = process.env.MRB_FAKE_SYSTEMD_STATE;
const st = JSON.parse(readFileSync(sf, 'utf8'));
const [cmd] = process.argv.slice(2);
const save = () => writeFileSync(sf, JSON.stringify(st));
if (cmd === 'show') {
  console.log('LoadState=' + st.load);
  console.log('ActiveState=' + st.active);
  console.log('SubState=' + st.sub);
  console.log('MainPID=' + st.pid);
  console.log('ExecMainStatus=0'); console.log('Result=success');
  console.log('NRestarts=0');
  process.exit(0);
}
if (cmd === 'stop') {
  if (st.stop_status) { console.error('Access denied'); process.exit(st.stop_status); }
  st.active = 'inactive'; st.sub = 'dead'; st.pid = 0; save(); process.exit(0);
}
if (cmd === 'start') {
  if (st.start_status) { console.error('Access denied'); process.exit(st.start_status); }
  st.load = 'loaded'; st.active = 'active'; st.sub = 'running'; st.pid = 4242; save(); process.exit(0);
}
process.exit(0);
`);
chmodSync(fakeCtl, 0o755);
const setFake = (st) => writeFileSync(fakeState, JSON.stringify(
  { load: 'loaded', active: 'inactive', sub: 'dead', pid: 0,
    stop_status: 0, start_status: 0, ...st }));
const fakeEnv = { MRB_SYSTEMCTL: fakeCtl, MRB_FAKE_SYSTEMD_STATE: fakeState };
process.env.MRB_SYSTEMCTL = fakeCtl;
process.env.MRB_FAKE_SYSTEMD_STATE = fakeState;

function credsFile(dir, appId = '123456789') {
  const p = join(dir, 'cred.env');
  writeFileSync(p, `QQ_APP_ID=${appId}\nQQ_APP_SECRET=test-secret-value\n`,
    { mode: 0o600 });
  return p;
}
function makeRelation(profile = 'minimal', days = 7) {
  const dir = tmp('mrb-dep-');
  const dep = D.ensureDeployment(dir);
  const cred = credsFile(dir);
  const started = D.pairingStart(dep,
    { appId: '123456789', credentialsEnv: cred });
  const obs = D.pairingObserve(dep, { app_id: '123456789',
    author_openid: 'owner-openid-1', content: started.code });
  const conf = D.pairingConfirm(dep, { label: 'test', days, profile,
    confirmCandidate: obs.candidate_id });
  return { dir, dep, cred, key: conf.key, rel: dep.relations[conf.key] };
}
function countingGateway({ uploadDelayMs = 0, outcome = 'unknown' } = {}) {
  return {
    capabilities: ['text', 'markdown', 'media-image', 'interaction'],
    sends: 0, uploads: 0,
    onInbound() {},
    async sendOp() { this.sends += 1; return { outcome }; },
    async uploadMedia() {
      this.uploads += 1;
      if (uploadDelayMs) await new Promise((r) => setTimeout(r, uploadDelayMs));
      return { outcome: 'sent', fileInfo: 'file-info-1', ttl: 300 };
    },
    async ackInteraction() { return { outcome: 'sent' }; },
  };
}
async function bridgeFor(runDir, cfg, gateway) {
  const policy = new Policy({
    scope: cfg.scope, quota: { management: 0, ...cfg.quotas },
    deadlineWall: cfg.deadlineWall, subLimits: cfg.subLimits || {} });
  const bridge = await new Bridge({
    runDir, gateway, ownerOpenId: cfg.ownerOpenId || 'owner-openid-1',
    policy, appId: cfg.appId || '123456789', autoTyping: false,
    mediaDirs: cfg.mediaDirs || [runDir],
  }).init();
  return bridge;
}

// ---- 1. CLI must not bypass authorization ----
{
  const dir = tmp('mrb-cli-');
  const cfgPath = join(dir, 'cfg.json');
  writeFileSync(cfgPath, JSON.stringify({ runDir: join(dir, 'run'),
    ownerOpenId: 'owner-openid-1' }));
  const cred = credsFile(dir);
  const r = run([join(root, 'runtime/manage.mjs'), 'init',
    '--deployment', dir, '--config', cfgPath, '--credentials', cred]);
  check('cli-init-without-migration-flag-refused',
    r.status !== 0 && !existsSync(join(dir, 'deployment.json')),
    `status=${r.status}`);
  const dup = run([join(root, 'runtime/manage.mjs'), 'status',
    '--deployment', dir, '--deployment', dir]);
  check('cli-duplicate-option-refused', dup.status === 2, `status=${dup.status}`);
  const dup2 = run([join(root, 'recovery/manage-systemd.mjs'), 'status',
    '--unit', 'a.service', '--unit', 'b.service',
    '--config', cfgPath]);
  check('manage-systemd-duplicate-option-refused', dup2.status === 2);
  const dup3 = run([join(root, 'recovery/reconcile.mjs'), 'evaluate',
    '--config', cfgPath, '--config', cfgPath]);
  check('reconcile-duplicate-option-refused', dup3.status === 2);
}
{
  // pair-confirm --config may not skip days/profile or widen.
  const dir = tmp('mrb-pair-');
  const dep = D.ensureDeployment(dir);
  const cred = credsFile(dir);
  const started = D.pairingStart(dep,
    { appId: '123456789', credentialsEnv: cred });
  const obs = D.pairingObserve(dep, { app_id: '123456789',
    author_openid: 'owner-openid-1', content: started.code });
  const wide = { runDir: join(dir, 'runs', 'x'),
    deadlineWall: Date.now() + 3650 * 86400000,
    quotas: { passive: 999999, proactive: 999999, ack: 999999,
      upload: 999999, management: 999999 } };
  let threw1 = false; let threw2 = false;
  try {
    D.pairingConfirm(dep, { label: 'x', config: wide,
      confirmCandidate: obs.candidate_id });
  } catch { threw1 = true; }
  try {
    D.pairingConfirm(dep, { label: 'x', config: wide, days: 7,
      profile: 'minimal', confirmCandidate: obs.candidate_id });
  } catch { threw2 = true; }
  check('pair-confirm-config-cannot-skip-or-widen-authorization',
    threw1 && threw2 && !dep.active);
}

// ---- 2. pause must not fake success ----
{
  const runDir = tmp('mrb-pause-');
  const deadline = Date.now() + 86400000;
  const config = { runDir, deadlineWall: deadline,
    authorizationId: 'auth-pause', systemdUnit: 'mrb-host-test.service',
    ownerOpenId: 'owner-openid-1', appId: '123456789' };
  A.materializeGenesis(runDir, { config });
  const cfgPath = join(runDir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(config));
  setFake({ active: 'active', sub: 'running', pid: 4242, stop_status: 1 });
  const r1 = run([join(root, 'recovery/manage-systemd.mjs'), 'pause',
    '--unit', 'mrb-host-test.service', '--config', cfgPath], fakeEnv);
  const o1 = JSON.parse(r1.stdout);
  check('pause-stop-refused-nonzero-truthful',
    r1.status === 1 && o1.paused === false && o1.pause_intent === true
      && o1.authorization_committed === true
      && o1.service_active === true
      && o1.stop_result === 'stop-refused',
    `status=${r1.status} ${r1.stdout}`);
  setFake({ active: 'active', sub: 'running', pid: 4242, stop_status: 0 });
  const r2 = run([join(root, 'recovery/manage-systemd.mjs'), 'pause',
    '--unit', 'mrb-host-test.service', '--config', cfgPath], fakeEnv);
  const o2 = JSON.parse(r2.stdout);
  check('pause-retry-converges',
    r2.status === 0 && o2.paused === true
      && o2.authorization_commit_source === 'already-committed');
}

// ---- 3. recovery lease release carries config ----
{
  const runDir = tmp('mrb-release-');
  const deadline = Date.now() + 86400000;
  const config = { runDir, deadlineWall: deadline,
    authorizationId: 'auth-release', systemdUnit: 'mrb-host-test.service' };
  A.materializeGenesis(runDir, { config });
  const cfgPath = join(runDir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(config));
  const gate = A.generationGate({ key: 'k', desired: 'running' },
    config, Date.now(), { cooldownMs: 0 });
  const claimR = run([join(root, 'recovery/reconcile.mjs'), 'claim',
    '--config', cfgPath, '--key', 'k',
    '--generation', String(gate.generation)], fakeEnv);
  const claim = JSON.parse(claimR.stdout);
  const relR = run([join(root, 'recovery/reconcile.mjs'), 'release',
    '--config', cfgPath, '--token', claim.token], fakeEnv);
  check('reconcile-release-cli-actually-releases',
    claim.claimed && relR.status === 0
      && JSON.parse(relR.stdout).released === true,
    relR.stdout);
  const rel2 = run([join(root, 'recovery/reconcile.mjs'), 'release',
    '--config', cfgPath, '--token', 'bogus-token'], fakeEnv);
  check('reconcile-release-bogus-token-truthful-nonzero',
    rel2.status === 1 && JSON.parse(rel2.stdout).released === false);
}

// ---- 4. B2 renew adoption: upgrade, downgrade, arbitrary edit ----
{
  setFake({}); // reliably stopped
  const { dep, key, rel } = makeRelation('minimal', 7);
  const runDir = rel.config.runDir;
  D.materializeConfig(dep, key, { resume: false });
  const gw1 = countingGateway({ outcome: 'sent' });
  const b1 = await bridgeFor(runDir, rel.config, gw1);
  b1.openWindow();
  const sent = await b1.standaloneOp({ kind: 'text', content: 'hi',
    proactive: false });
  check('b2-setup-minimal-send', sent.outcome === 'sent'
    && b1.policy.quota.passive === 200 && b1.policy.used.passive === 1);
  await b1.stop();

  const up = D.renewAuthorization(dep, key, { days: 30, profile: 'formal' });
  const cfgUp = dep.relations[key].config;
  const b2 = await bridgeFor(runDir, cfgUp, countingGateway());
  check('b2-renew-upgrade-adopted-usage-preserved',
    up.renewed && b2.policy.quota.passive === 2000
      && b2.policy.quota.proactive === 100
      && b2.policy.deadlineWall === up.new_deadline_wall
      && b2.policy.scope.has('panel')
      && b2.policy.subLimits.proactivePerTrigger === 8
      && b2.policy.used.passive === 1,
    `quota=${b2.policy.quota.passive} used=${b2.policy.used.passive}`);
  await b2.stop();

  const down = D.renewAuthorization(dep, key, { days: 7, profile: 'minimal' });
  const cfgDown = dep.relations[key].config;
  const b3 = await bridgeFor(runDir, cfgDown, countingGateway());
  check('b2-renew-downgrade-adopted-usage-preserved',
    down.renewed && b3.policy.quota.passive === 200
      && b3.policy.deadlineWall === down.new_deadline_wall
      && !b3.policy.scope.has('panel')
      && b3.policy.subLimits.proactivePerTrigger === 1
      && b3.policy.used.passive === 1);
  await b3.stop();

  // Arbitrary config widening without a renew fact: durable kept.
  const forged = { ...cfgDown,
    deadlineWall: Date.now() + 365 * 86400000,
    quotas: { ...D.AUTHORIZATION_PROFILES.formal.quotas },
    scope: [...D.AUTHORIZATION_PROFILES.formal.scope],
    subLimits: { ...D.AUTHORIZATION_PROFILES.formal.subLimits },
    authorizationAdoption: `adopt:${Date.now() + 365 * 86400000}` };
  const b4 = await bridgeFor(runDir, forged, countingGateway());
  check('b2-arbitrary-config-edit-does-not-widen',
    b4.policy.quota.passive === 200
      && b4.policy.deadlineWall === down.new_deadline_wall);
  await b4.stop();
}
{
  // Expired tenure, then renew: new deadline adopted.
  setFake({});
  const { dep, key, rel } = makeRelation('minimal', 7);
  const runDir = rel.config.runDir;
  D.materializeConfig(dep, key, { resume: false });
  const b1 = await bridgeFor(runDir, rel.config, countingGateway());
  await b1.stop();
  const past = Date.now() - 2 * 86400000;
  D.renewAuthorization(dep, key, { days: 1, profile: 'minimal', now: past });
  const renewed = D.renewAuthorization(dep, key,
    { days: 30, profile: 'trial' });
  const b2 = await bridgeFor(runDir, dep.relations[key].config,
    countingGateway());
  check('b2-renew-after-expiry-adopted',
    renewed.renewed
      && b2.policy.deadlineWall === renewed.new_deadline_wall
      && b2.policy.quota.proactive === 60);
  await b2.stop();
}

// ---- 5. B3 proactive dedup after crash reappearance ----
{
  const runDir = tmp('mrb-b3-');
  const deadline = Date.now() + 86400000;
  const cfg = { runDir, deadlineWall: deadline,
    authorizationId: 'auth-b3', ownerOpenId: 'owner-openid-1',
    appId: '123456789', scope: ['text', 'media-image'],
    quotas: { passive: 10, proactive: 10, ack: 10, upload: 10,
      management: 0 },
    subLimits: { proactivePerTrigger: 8, ackPerCard: 4 },
    maxInbound: 100, mode: 'continuous', requireWorkerReady: false,
    mediaDirs: [runDir] };
  A.materializeGenesis(runDir, { config: cfg });
  const gw1 = countingGateway({ outcome: 'unknown' });
  const b1 = await bridgeFor(runDir, cfg, gw1);
  b1.openWindow();
  const r1 = await b1.standaloneOp({ kind: 'text', content: 'hi',
    proactive: true, trigger_id: 't1', request_id: 'req-1' });
  check('b3-setup-unknown-committed',
    r1.outcome === 'unknown' && gw1.sends === 1
      && b1.policy.used.proactive === 1);
  await b1.stop();

  const gw2 = countingGateway({ outcome: 'sent' });
  const b2 = await bridgeFor(runDir, cfg, gw2);
  b2.openWindow();
  const usedBefore = b2.policy.used.proactive;
  const r2 = await b2.standaloneOp({ kind: 'text', content: 'hi',
    proactive: true, trigger_id: 't1', request_id: 'req-1' });
  check('b3-committed-request-never-reexecuted',
    r2.outcome === 'unknown' && r2.duplicate === true
      && gw2.sends === 0 && b2.policy.used.proactive === usedBefore,
    JSON.stringify(r2));
  await b2.stop();

  // Same request reappears in the proactive inbox (claim rename
  // lost): drain republishes ledger settlement, gateway untouched.
  const gw3 = countingGateway({ outcome: 'sent' });
  const rt = await assemble(cfg, { gateway: gw3, offline: true });
  const started = await rt.start();
  const inbox = join(runDir, 'exchange', 'proactive', 'inbox');
  const resultsDir = join(runDir, 'exchange', 'proactive', 'results');
  mkdirSync(inbox, { recursive: true });
  writeFileSync(join(inbox, 'req-1.json'), JSON.stringify({
    id: 'req-1', source: 'native-turn', trigger_id: 't1',
    wall: Date.now(),
    op: { kind: 'text', content: 'hi', proactive: true,
      trigger_id: 't1' } }));
  let published = null;
  for (let i = 0; i < 40 && !published; i++) {
    await new Promise((r) => setTimeout(r, 50));
    try {
      published = JSON.parse(
        readFileSync(join(resultsDir, 'req-1.json'), 'utf8'));
    } catch { /* not yet */ }
  }
  check('b3-inbox-reappearance-settles-from-ledger',
    started.opened && published?.outcome === 'unknown'
      && published?.recovered === true && gw3.sends === 0
      && rt.bridge.policy.used.proactive === 1,
    JSON.stringify(published));
  await rt.stop();
}

// ---- 6. B4 concurrent quota during media upload ----
{
  const runDir = tmp('mrb-b4-');
  const deadline = Date.now() + 86400000;
  const cfg = { runDir, deadlineWall: deadline,
    authorizationId: 'auth-b4', ownerOpenId: 'owner-openid-1',
    appId: '123456789', scope: ['text', 'media-image'],
    quotas: { passive: 1, proactive: 10, ack: 10, upload: 1,
      management: 0 },
    subLimits: { proactivePerTrigger: 8, ackPerCard: 4 },
    maxInbound: 100, mediaDirs: [runDir] };
  A.materializeGenesis(runDir, { config: cfg });
  const gw = countingGateway({ uploadDelayMs: 80, outcome: 'unknown' });
  const b = await bridgeFor(runDir, cfg, gw);
  b.openWindow();
  const mediaP = b.standaloneOp({ kind: 'media-image',
    url: 'https://example.invalid/a.png', proactive: false });
  await new Promise((r) => setTimeout(r, 10));
  const textP = b.standaloneOp({ kind: 'text', content: 'hi',
    proactive: false });
  const [mediaR, textR] = await Promise.all([mediaP, textP]);
  check('b4-upload-wait-cannot-overspend-daily-quota',
    b.policy.used.passive <= 1 && gw.sends <= 1
      && b.policy.used.upload === 1
      && [mediaR, textR].some((r) => r.outcome === 'refused'
        && r.reason === 'quota-passive'),
    `used=${JSON.stringify(b.policy.used)} sends=${gw.sends} `
      + `media=${mediaR.outcome}/${mediaR.reason} text=${textR.outcome}/${textR.reason}`);
  await b.stop();
}

// ---- 7. first-install gate + placeholders ----
{
  const dir = tmp('mrb-placeholder-');
  const bad = join(dir, 'cred.env');
  writeFileSync(bad, 'QQ_APP_ID=<FILL_ME>\nQQ_APP_SECRET=<FILL_ME>\n',
    { mode: 0o600 });
  let msg = '';
  try { precheckCredentials(bad); } catch (e) { msg = e.message; }
  check('credentials-placeholder-refused', /PLACEHOLDER/.test(msg), msg);
  const dup = join(dir, 'dup.env');
  writeFileSync(dup, 'QQ_APP_ID=1\nQQ_APP_ID=2\nQQ_APP_SECRET=x\n',
    { mode: 0o600 });
  msg = '';
  try { precheckCredentials(dup); } catch (e) { msg = e.message; }
  check('credentials-duplicate-refused', /DUPLICATE/.test(msg), msg);

  const carrierPath = join(dir, 'worker-carrier.json');
  writeFileSync(carrierPath, JSON.stringify({
    native_chat: { chat_id: '<SET_ME_NATIVE_CHAT_ID>' },
    bridge_worker_identity: { session_id: 's', window_id: 'w',
      worker_id: 'wk' } }));
  const carrier = validateCarrierForConfig(
    { runDir: join(dir, 'runs', 'k'), carrierFile: carrierPath,
      workerIdentity: { session_id: 's', window_id: 'w', worker_id: 'wk' } });
  check('carrier-placeholder-refused',
    !carrier.ok && carrier.reason === 'carrier-placeholder');
}
{
  const runDir = tmp('mrb-first-install-');
  const deadline = Date.now() + 86400000;
  const config = { runDir, deadlineWall: deadline,
    authorizationId: 'auth-fi', systemdUnit: 'mrb-host-test.service' };
  A.materializeGenesis(runDir, { config });
  const missing = { load: 'not-found', active: 'inactive', sub: 'dead',
    main_pid: 0, running: false, stopped_reliable: true, unknown: false };
  const ev1 = R.evaluate({ config, unitState: missing });
  check('first-install-missing-unit-report-only',
    ev1.first_install.complete === false
      && ev1.divergences.some((d) => d.kind === 'first-install-pending')
      && !ev1.divergences.some((d) => d.kind === 'host-bootstrap'),
    JSON.stringify(ev1.divergences));
  const cfgPath = join(runDir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(config));
  setFake({ load: 'not-found', active: 'inactive', sub: 'dead', pid: 0 });
  const det = run([join(root, 'recovery/reconcile.mjs'), 'detector',
    '--config', cfgPath, '--unit', 'mrb-host-test.service'], fakeEnv);
  check('first-install-detector-silent',
    det.status === 0 && JSON.parse(det.stdout).decision === 'silent',
    det.stdout);
  const boot = run([join(root, 'recovery/reconcile.mjs'), 'bootstrap',
    '--config', cfgPath, '--unit', 'mrb-host-test.service',
    '--canonical', join(runDir, 'unit')], fakeEnv);
  check('first-install-bootstrap-refused-without-approval',
    boot.status === 4 && /first-install-pending/.test(boot.stdout),
    boot.stdout);
  writeFirstInstallComplete(join(runDir, 'exchange'),
    { unit: 'mrb-host-test.service', source: 'explicit-systemd-start' });
  const ev2 = R.evaluate({ config, unitState: missing });
  check('first-install-complete-restores-bootstrap-divergence',
    ev2.first_install.complete === true
      && ev2.divergences.some((d) => d.kind === 'host-bootstrap'));
}

// ---- 8. provision --finalize synthetic instance ----
{
  const prov = join(root, 'scripts/provision.mjs');
  const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
  const shaFile = (f) => sha256(readFileSync(f));
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    // Root-only deployment: non-root finalize must refuse.
    const dir = tmp('mrb-finalize-nonroot-');
    const r = run([prov, '--finalize', '--instance-dir', dir]);
    check('finalize-non-root-refused', r.status !== 0
      && /root-only/.test(r.stderr), `status=${r.status}`);
  } else {
    const inst = join(tmp('mrb-finalize-'), 'inst');
    const init = run([prov, '--instance-dir', inst,
      '--app-id', '123456789']);
    check('finalize-synthetic-init', init.status === 0, init.stderr);
    writeFileSync(join(inst, 'creds/cred.env'),
      'QQ_APP_ID=123456789\nQQ_APP_SECRET=synthetic-secret\n',
      { mode: 0o600 });
    // Unconfirmed relation: refused, no binding written.
    const early = run([prov, '--finalize', '--instance-dir', inst]);
    check('finalize-unconfirmed-relation-refused',
      early.status !== 0
        && !existsSync(join(inst, 'guard/binding.json')),
      `status=${early.status} ${early.stderr}`);
    const dup = run([prov, '--finalize', '--finalize',
      '--instance-dir', inst]);
    check('finalize-duplicate-argument-refused', dup.status === 2);
    // Confirm a relation through the real pairing API (synthetic).
    const dep = D.ensureDeployment(inst);
    const started = D.pairingStart(dep, { appId: '123456789',
      credentialsEnv: join(inst, 'creds/cred.env') });
    const obs = D.pairingObserve(dep, { app_id: '123456789',
      author_openid: 'owner-openid-1', content: started.code });
    const conf = D.pairingConfirm(dep, { label: 'test', days: 7,
      profile: 'minimal', confirmCandidate: obs.candidate_id });
    const key = conf.key;
    // Placeholder carrier chat_id: refused before any binding.
    const ph = run([prov, '--finalize', '--instance-dir', inst]);
    check('finalize-placeholder-carrier-refused',
      ph.status !== 0 && /chat_id still placeholder/.test(ph.stderr)
        && !existsSync(join(inst, 'guard/binding.json')),
      `status=${ph.status} ${ph.stderr}`);
    const carrierPath = join(inst, 'worker-carrier.json');
    const carrier0 = JSON.parse(readFileSync(carrierPath, 'utf8'));
    carrier0.native_chat.chat_id = 'synthetic-chat-id-1';
    writeFileSync(carrierPath, JSON.stringify(carrier0, null, 2) + '\n',
      { mode: 0o600 });
    const fin = run([prov, '--finalize', '--instance-dir', inst]);
    const out = fin.status === 0 ? JSON.parse(fin.stdout) : {};
    check('finalize-synthetic-ok-no-grant-no-start',
      fin.status === 0 && out.ok === true && out.finalized === true
        && out.authorization_granted === false
        && out.service_started === false
        && out.hook_switch_present === false,
      `status=${fin.status} ${fin.stderr}`);
    const bindingPath = join(inst, 'guard/binding.json');
    const b = JSON.parse(readFileSync(bindingPath, 'utf8'));
    const runDir = join(inst, 'runs', key);
    check('finalize-binding-identity-and-dirs',
      b.schema === 'mrb-guard-binding/1' && b.relation === key
        && /^[0-9a-f]{64}$/.test(b.relationId)
        && b.relationId.slice(0, 12) === key
        && b.guardDir === join(inst, 'guard')
        && b.deploymentDir === inst && b.runDir === runDir
        && b.exchangeDir === join(runDir, 'exchange')
        && b.renderDir === join(runDir, 'rendered')
        && b.configPath === join(runDir, 'config.json'));
    check('finalize-binding-candidate-and-entry-pins',
      b.candidate.dir === join(inst, out.candidate)
        && b.candidate.manifestSha256
          === shaFile(join(b.candidate.dir, 'SHA256SUMS.txt'))
        && Object.keys(b.entries).sort().join(',')
          === 'fetchMedia,host,manage,manageSystemd,precondition,'
            + 'proactive,reconcile,respond,watch'
        && Object.values(b.entries).every((e) =>
          e.sha256 === shaFile(join(b.candidate.dir, e.rel))));
    check('finalize-binding-guard-unit-checker-hooks-pins',
      b.guard.launcherSha256 === shaFile(join(inst, 'guard/launcher.mjs'))
        && b.guard.renderUnitSha256
          === shaFile(join(inst, 'guard/render-unit.mjs'))
        && b.guard.charterSha256 === shaFile(join(inst, 'guard/CHARTER.md'))
        && b.unit.name === `mrb-host-${key}.service`
        && b.unit.templateSha256
          === shaFile(join(inst, 'guard/mrb-host.service.template'))
        && b.checker.path === join(inst, 'guard/rollback-admission.mjs')
        && b.checker.sha256 === shaFile(b.checker.path)
        && b.hooks.formal.sha256 === shaFile(b.hooks.formal.script)
        && b.hooks.readonly.sha256 === shaFile(b.hooks.readonly.script)
        && b.watcher.sessionId === `sess-${key}`
        && b.watcher.windowId === `win-${key}`
        && b.watcher.workerId === `worker-${key}`
        && b.watcher.carrierFile === carrierPath);
    const hookTexts = ['mrb-recovery-formal.sh',
      'mrb-recovery-readonly.sh']
      .map((n) => readFileSync(join(inst, 'hooks', n), 'utf8'));
    check('finalize-hooks-rendered-no-placeholder-residue',
      hookTexts.every((t) => !/<(DEPLOYMENT_DIR|HOOKS_DIR|RELATION)>/.test(t)
        && t.includes(inst)));
    check('finalize-hook-switch-not-created',
      !existsSync(join(inst, 'hooks/state/mrb-recovery-formal.enabled')));
    const carrier = JSON.parse(readFileSync(carrierPath, 'utf8'));
    check('finalize-carrier-identity-regenerated-chat-preserved',
      carrier.native_chat.chat_id === 'synthetic-chat-id-1'
        && carrier.bridge_worker_identity.session_id === `sess-${key}`
        && carrier.bridge_worker_identity.window_id === `win-${key}`
        && carrier.bridge_worker_identity.worker_id === `worker-${key}`);
    const vb = run([join(inst, 'guard/launcher.mjs'), 'verify-binding']);
    const vu = run([join(inst, 'guard/launcher.mjs'), 'verify-unit',
      out.canonical_unit]);
    check('finalize-launcher-verify-binding-and-unit',
      vb.status === 0 && JSON.parse(vb.stdout).ok === true
        && vu.status === 0 && JSON.parse(vu.stdout).ok === true,
      `${vb.stderr} ${vu.stderr}`);
    // Idempotent: same inputs, byte-identical binding.
    const bindingBytes = readFileSync(bindingPath, 'utf8');
    const fin2 = run([prov, '--finalize', '--instance-dir', inst]);
    const out2 = fin2.status === 0 ? JSON.parse(fin2.stdout) : {};
    check('finalize-idempotent-same-inputs',
      fin2.status === 0 && out2.binding_changed === false
        && out2.candidate_changed === false
        && readFileSync(bindingPath, 'utf8') === bindingBytes);
    // Changed candidate input is reported explicitly: simulate a
    // previous binding pinned to another manifest.
    const tampered = JSON.parse(bindingBytes);
    tampered.candidate.manifestSha256 = '0'.repeat(64);
    writeFileSync(bindingPath, JSON.stringify(tampered, null, 2) + '\n');
    const fin3 = run([prov, '--finalize', '--instance-dir', inst]);
    const out3 = fin3.status === 0 ? JSON.parse(fin3.stdout) : {};
    check('finalize-candidate-change-reported',
      fin3.status === 0 && out3.candidate_changed === true
        && out3.previous_manifest_sha256 === '0'.repeat(64)
        && readFileSync(bindingPath, 'utf8') === bindingBytes);
    // Placeholder credentials refused; binding untouched.
    writeFileSync(join(inst, 'creds/cred.env'),
      'QQ_APP_ID=123456789\nQQ_APP_SECRET=<FILL_ME>\n', { mode: 0o600 });
    const badCred = run([prov, '--finalize', '--instance-dir', inst]);
    check('finalize-placeholder-credentials-refused',
      badCred.status !== 0
        && readFileSync(bindingPath, 'utf8') === bindingBytes);
  }
}

const passed = results.filter((r) => r.pass).length;
console.log(`\n${passed}/${results.length} PASS`);
if (passed !== results.length) process.exit(1);
