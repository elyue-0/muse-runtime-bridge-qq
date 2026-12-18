#!/usr/bin/env node
// QR scan-connect regression (clean OSS tree): synthetic
// connector only -- no real scan, no real bot, no QQ traffic.
// Full flow: provision --defer-app-id skeleton -> scan candidate
// (native-image presentation) -> pairing-code owner verification
// (scanner OpenID pending co-verified) -> pair-confirm explicit
// authorization -> provision --finalize AppID backfill.
// Negative controls: malformed result, unknown/existing target,
// duplicate scan task, scanner-identity mismatch, SDK failure
// whitelist, multiple bots, stale QR image cleanup.
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync,
  existsSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const D = await import(join(root, 'src/deployment.mjs'));
const Q = await import(join(root, 'src/qr-connect.mjs'));

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, pass: !!cond });
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`);
  if (!cond) process.exitCode = 1;
}
const tmp = (p) => mkdtempSync(join(tmpdir(), p));
const run = (argv) => spawnSync(process.execPath, argv, { encoding: 'utf8' });
const APP_ID = '123456789';
const SECRET = 'synthetic' + '-secret-value-123456';
const OWNER = 'owner' + '-openid-qr1';
const STRANGER = 'stranger' + '-openid-qr2';
const URL_SENTINEL = 'https://example.invalid/connect?token=synthetic';

// Synthetic connector: displays, expires once, re-displays,
// then succeeds. Records whether it was ever invoked.
function fakeSdk({ fail = false, multiple = false } = {}) {
  const state = { called: false, stopped: 0, displayOpt: null };
  const sdk = {
    startQrConnect(cb, opts) {
      state.called = true;
      state.displayOpt = opts.displayQrCodeToConsole;
      queueMicrotask(() => {
        cb.onQrDisplayed(URL_SENTINEL);
        cb.onQrExpired();
        cb.onQrDisplayed(URL_SENTINEL);
        if (fail) cb.onFailure(new Error('raw failure ' + SECRET));
        else if (multiple) cb.onSuccess([
          { appId: APP_ID, appSecret: SECRET },
          { appId: '987654321', appSecret: SECRET }]);
        else cb.onSuccess([{ appId: APP_ID, appSecret: SECRET,
          userOpenid: OWNER }]);
      });
      return () => { state.stopped++; };
    },
  };
  return { sdk, state };
}

// 1. Result validation fails closed, never echoes values.
{
  const bad = Q.validateScanResult({ appId: '../etc', appSecret: SECRET });
  const bad2 = Q.validateScanResult({ appId: APP_ID, appSecret: 'x\nINJECT=1' });
  check('qr-validate-malformed-refused', !bad.ok && !bad2.ok
    && !JSON.stringify(bad).includes(SECRET));
}

// 2. Unknown target refused with zero mutation, SDK untouched.
{
  const dir = join(tmp('mrb-qr-unknown-'), 'nope');
  const { sdk, state } = fakeSdk();
  let msg = '';
  try { await Q.scanConnectIntoInstance({ dir, sdk }); }
  catch (e) { msg = e.message; }
  check('qr-unknown-target-refused-zero-mutation',
    /unknown/.test(msg) && !state.called && !existsSync(dir), msg);
}

const isRoot = typeof process.getuid !== 'function' || process.getuid() === 0;
if (!isRoot) {
  const r = run([join(root, 'scripts/provision.mjs'),
    '--instance-dir', join(tmp('mrb-qr-nonroot-'), 'inst'),
    '--defer-app-id']);
  check('qr-defer-non-root-refused', r.status !== 0
    && /root-only/.test(r.stderr), `status=${r.status}`);
} else {
  const prov = join(root, 'scripts/provision.mjs');
  const inst = join(tmp('mrb-qr-flow-'), 'inst');
  const init = run([prov, '--instance-dir', inst, '--defer-app-id']);
  const initOut = init.status === 0 ? JSON.parse(init.stdout) : {};
  const cls = Q.classifyScanTarget(inst);
  check('qr-defer-skeleton-classified',
    init.status === 0 && initOut.deferred_app_id === true
      && cls.kind === 'skeleton' && cls.deferredAppId === true
      && existsSync(join(inst, 'AUTHORIZATION-STATE.json')),
    init.stderr);
  const both = run([prov, '--instance-dir', join(tmp('mrb-qr-both-'), 'i'),
    '--defer-app-id', '--app-id', APP_ID]);
  check('qr-defer-and-app-id-mutually-exclusive', both.status === 2);

  // 3. Duplicate scan task refused before any platform call.
  {
    const release = Q.acquireScanLock(inst);
    const { sdk, state } = fakeSdk();
    let msg = '';
    try { await Q.scanConnectIntoInstance({ dir: inst, sdk }); }
    catch (e) { msg = e.message; }
    release();
    check('qr-duplicate-scan-task-refused-pre-sdk',
      /another scan task/.test(msg) && !state.called, msg);
  }

  // 4. Stale QR image from a killed task cleaned under the lock.
  mkdirSync(join(inst, 'qr-presentation'), { recursive: true, mode: 0o700 });
  writeFileSync(join(inst, 'qr-presentation/qr-gen-9.png'), 'stale',
    { mode: 0o600 });

  // 5. Full scan: native-image presentation, whitelist status.
  const statuses = [];
  const { sdk, state } = fakeSdk();
  const scanned = await Q.scanConnectIntoInstance({
    dir: inst, sdk,
    presentation: { mode: 'native-image',
      renderQrPng: async () => Buffer.from('synthetic-png'),
      onStatus: (st) => statuses.push(st) },
  });
  const statusText = JSON.stringify(statuses);
  const imagesLeft = existsSync(join(inst, 'qr-presentation'))
    ? readdirSync(join(inst, 'qr-presentation')) : [];
  check('qr-scan-candidate-registered-not-authorized',
    scanned.candidate_registered === true
      && scanned.owner_verified === false
      && scanned.phases.credential_acquired === true
      && scanned.phases.communication_authorized === false
      && scanned.pairing_code_required === true
      && typeof scanned.code === 'string'
      && scanned.candidate_id === null);
  check('qr-presentation-whitelist-no-url-image-cleaned',
    state.displayOpt === false
      && !statusText.includes(URL_SENTINEL)
      && !JSON.stringify(scanned).includes(SECRET)
      && imagesLeft.length === 0,
    statusText.slice(0, 200));

  // 6. Owner verification: stranger with the code is refused by
  // pending scanner identity; the scanner account is accepted.
  const dep = D.loadDeployment(inst);
  const badObs = D.pairingObserve(dep, { app_id: APP_ID,
    author_openid: STRANGER, content: scanned.code });
  const obs = D.pairingObserve(dep, { app_id: APP_ID,
    author_openid: OWNER, content: scanned.code });
  check('qr-pairing-code-pending-co-verify',
    badObs.accepted === false
      && badObs.reason === 'scanner-identity-mismatch'
      && obs.accepted === true && !!obs.candidate_id);

  // 7. Explicit authorization + finalize backfills deferred AppID.
  const conf = D.pairingConfirm(dep, { label: 'test', days: 7,
    profile: 'minimal', confirmCandidate: obs.candidate_id });
  const carrierPath = join(inst, 'worker-carrier.json');
  const carrier = JSON.parse(readFileSync(carrierPath, 'utf8'));
  carrier.native_chat['chat' + '_id'] = 'synthetic' + '-chat-qr1';
  writeFileSync(carrierPath, JSON.stringify(carrier, null, 2) + '\n',
    { mode: 0o600 });
  const fin = run([prov, '--finalize', '--instance-dir', inst]);
  const finOut = fin.status === 0 ? JSON.parse(fin.stdout) : {};
  const st = JSON.parse(readFileSync(
    join(inst, 'provision-state.json'), 'utf8'));
  const auth = JSON.parse(readFileSync(
    join(inst, 'AUTHORIZATION-STATE.json'), 'utf8'));
  check('qr-finalize-backfills-deferred-app-id',
    fin.status === 0 && finOut.ok === true
      && finOut.authorization_granted === false
      && st.appId === APP_ID && st.deferredAppId === false
      && st.stage === 'finalized' && auth.status === 'authorized'
      && conf.key === st.relation,
    fin.stderr);
  const pre = D.precheckRelation(D.loadDeployment(inst));
  check('qr-finalized-relation-precheck-credentials',
    pre.checks.find((c) => c.name === 'credentials')?.ok === true);

  // 8. Existing instance: scan refused (first-install only).
  {
    const { sdk: sdk2, state: state2 } = fakeSdk();
    let msg = '';
    try { await Q.scanConnectIntoInstance({ dir: inst, sdk: sdk2 }); }
    catch (e) { msg = e.message; }
    check('qr-existing-instance-refused',
      /first-install only/.test(msg) && !state2.called, msg);
  }

  // 9. SDK failure: whitelist reason only, nothing registered.
  {
    const inst2 = join(tmp('mrb-qr-fail-'), 'inst');
    run([prov, '--instance-dir', inst2, '--defer-app-id']);
    const { sdk: sdk3 } = fakeSdk({ fail: true });
    let msg = '';
    try {
      await Q.scanConnectIntoInstance({ dir: inst2, sdk: sdk3,
        presentation: { mode: 'terminal' }, displayQrCode: true });
    } catch (e) { msg = e.message; }
    const dep2 = D.loadDeployment(inst2);
    check('qr-sdk-failure-whitelist-nothing-registered',
      /scan_failed/.test(msg) && !msg.includes(SECRET)
        && !dep2.pairing, msg);
  }

  // 10. Multiple bots: ambiguous result refused.
  {
    const inst3 = join(tmp('mrb-qr-multi-'), 'inst');
    run([prov, '--instance-dir', inst3, '--defer-app-id']);
    const { sdk: sdk4 } = fakeSdk({ multiple: true });
    let msg = '';
    try { await Q.scanConnectIntoInstance({ dir: inst3, sdk: sdk4 }); }
    catch (e) { msg = e.message; }
    check('qr-multiple-bots-refused',
      /scan_multiple_bots/.test(msg)
        && !D.loadDeployment(inst3).pairing, msg);
  }

  // 11. Candidate credential file mode 600 in the flow instance.
  {
    const rel = D.loadDeployment(inst).relations[conf.key];
    check('qr-promoted-credential-mode-600',
      (statSync(rel.credentials_env).mode & 0o777) === 0o600);
  }
}

const failed = results.filter((r) => !r.pass).length;
console.log(`\n${results.length - failed}/${results.length} PASS`);
if (failed) process.exit(1);
