// Optional QQ QR scan connect (joint wiring candidate).
//
// The Tencent connector package is NOT a declared dependency of
// this project: it is UNLICENSED (no LICENSE file, verified from
// the installed package metadata), so it is never declared,
// bundled, or redistributed here. Tencent's official Agent
// access documentation describes this scan SDK as the third-party
// access path; an owner who wants it installs the exact version
// themselves (see docs/部署指南.md: exact-version pin +
// integrity/license re-verification) and this wrapper dynamically
// loads it. Manual AppID/AppSecret entry remains the supported
// path and needs no connector. The undocumented bind protocol
// behind the connector is NOT reimplemented here, and no platform
// identity is impersonated: source stays '' ("third-party bot")
// unless Tencent assigns a platform name.
//
// Wiring contract (three independent stages, never auto-advanced):
//   1. credential_acquired      -- scan result registered as a
//      candidate credential in the pairing slot (this module +
//      scanCandidate). Grants nothing.
//   2. owner_verified           -- pairing code sent to the bot
//      from the target account, captured by pair-listen /
//      pairingObserve. NEVER skipped by a scan result: the
//      documented connector return is only appId/appSecret; a
//      scanner OpenID, if one is returned anyway, is recorded
//      only as pending-verification info and co-verified against
//      the pairing-code sender.
//   3. communication_authorized -- explicit pair-confirm act,
//      then provision --finalize binds the confirmed relation.
// Scan scope in this candidate is first-install only: the target
// must be a legitimate provision skeleton (deferred or recorded
// AppID, awaiting pairing, no relation/pairing, unauthorized,
// placeholder credentials). Existing instances are refused --
// rotate / change-bot / change-owner via scan are NOT enabled.
import {
  writeFileSync, mkdirSync, chmodSync, readFileSync, lstatSync,
  readdirSync, unlinkSync, openSync, fsyncSync, closeSync, statSync,
} from 'node:fs';
import { randomBytes, createHash } from 'node:crypto';
import { join } from 'node:path';
import { maskOpenId } from './relation.mjs';
import {
  acquireDeploymentLock, loadDeployment, recoverDeployment,
  scanCandidate,
} from './deployment.mjs';
import { acquireFileLock } from './file-lock.mjs';
import {
  QrImagePresenter, cleanupStaleQrImages,
} from './qr-presentation.mjs';

const err = (m) => { throw new Error(`MRB-E-QR: ${m}`); };

// Shape validation for scan results, before any filesystem
// mutation; error messages never echo the value. Prevents path
// traversal via appId and env-file injection via secret/openid.
export const APP_ID_RE = /^[0-9]{5,20}$/;
export const APP_SECRET_RE = /^[A-Za-z0-9._\-+/=]{16,256}$/;
export const OPENID_RE = /^[A-Za-z0-9_-]{8,128}$/;
export function validateScanResult(result) {
  if (!result || typeof result !== 'object' || Array.isArray(result))
    return { ok: false, reason: 'result_not_object' };
  const { appId, appSecret, userOpenid } = result;
  if (typeof appId !== 'string' || !APP_ID_RE.test(appId))
    return { ok: false, reason: 'app_id_malformed' };
  if (typeof appSecret !== 'string' || !APP_SECRET_RE.test(appSecret))
    return { ok: false, reason: 'app_secret_malformed' };
  if (userOpenid !== undefined && userOpenid !== null
      && (typeof userOpenid !== 'string' || !OPENID_RE.test(userOpenid)))
    return { ok: false, reason: 'user_openid_malformed' };
  return { ok: true, value: { appId, appSecret, userOpenid: userOpenid ?? null } };
}

export async function loadQrSdk() {
  try {
    return await import('@tencent-connect/qqbot-connector');
  } catch {
    err('optional QR connector not installed; use manual '
      + 'AppID/AppSecret entry (supported path), or independently '
      + 'install the Tencent connector at the exact documented '
      + 'version at your own license judgment (it is UNLICENSED '
      + 'and is not declared or distributed by this project)');
  }
}

// Bounded scan flow. sdk is injectable for offline tests (the
// joint suite injects a synthetic SDK; no mock/backdoor exists in
// the CLI). onQrDisplayed is notified that a QR was presented.
// onQrUrl (experiment candidate, native-image route only) is the
// ONE channel that receives the connect URL, in-process, for
// local PNG rendering (src/qr-presentation.mjs); the URL is
// never returned, printed, or logged by this layer. Note the
// rendered QR image itself carries the binding payload into the
// owner's private session when presented -- see the exposure
// registration in qr-presentation.mjs; URL-text non-output must
// not be read as "secret never entered model context". The SDK auto-refreshes expired QR codes and has no
// overall deadline, so this wrapper bounds the flow and aborts
// deterministically; unknown/malformed results fail closed.
//
// Terminal discipline (QR-J02): ALL state -- settled flag, stop
// handle, deadline timer, abort listener -- is initialized
// BEFORE the SDK is invoked, because an SDK may call back
// synchronously inside startQrConnect. Exactly one terminal
// outcome wins (success / failure / cancel / timeout); late or
// duplicate callbacks are inert. Every non-success terminal
// invokes the SDK stop callback exactly once -- including when
// the terminal fired synchronously before startQrConnect
// returned the stop handle (deferred stop). Errors are a
// whitelist of enum reasons: raw SDK errors (message, stack,
// task identifiers, anything credential-shaped) never propagate
// to callers, stdout, or logs.
export const SCAN_ERROR_REASONS = [
  'scan_failed', 'scan_sdk_error', 'scan_cancelled',
  'scan_deadline_exceeded', 'scan_no_credentials',
  'scan_multiple_bots', 'scan_result_refused',
  'scan_presentation_failed',
];
const scanErr = (reason, detail = '') =>
  new Error(`MRB-E-QR: ${reason}${detail ? ` (${detail})` : ''}; nothing stored`);
export function scanConnect({ sdk, deadlineMs = 5 * 60 * 1000,
  onQrDisplayed, onQrExpired, onQrUrl, source = '',
  displayQrCode = false, signal } = {}) {
  if (!sdk?.startQrConnect) err('sdk.startQrConnect required');
  if (signal?.aborted)
    return Promise.reject(scanErr('scan_cancelled'));
  return new Promise((resolve, reject) => {
    let settled = false;
    let stop = null;
    let stopPending = false;
    let stopCalled = false;
    const callStop = () => {
      if (stopCalled) return;
      if (typeof stop !== 'function') { stopPending = true; return; }
      stopCalled = true;
      try { stop(); } catch { /* SDK stop errors are not surfaced */ }
    };
    const onAbort = () => finish(reject, scanErr('scan_cancelled'), true);
    const timer = setTimeout(() => {
      finish(reject, scanErr('scan_deadline_exceeded',
        'scan deadline exceeded; no binding performed'), true);
    }, deadlineMs);
    function finish(fn, v, stopSdk = false) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onAbort);
      if (stopSdk) callStop();
      fn(v);
    }
    signal?.addEventListener?.('abort', onAbort, { once: true });
    const notify = (cb) => { try { cb?.(); } catch { /* presentation only */ } };
    let returned;
    try {
      returned = sdk.startQrConnect({
        onSuccess: (creds) => {
          const c = Array.isArray(creds) ? creds[0] : null;
          if (!c?.appId || !c?.appSecret)
            return finish(reject, scanErr('scan_no_credentials',
              'scan returned no credentials'), true);
          if (creds.length !== 1)
            return finish(reject, scanErr('scan_multiple_bots',
              'scan returned multiple bots; refusing ambiguous result'), true);
          const v = validateScanResult({
            appId: String(c.appId), appSecret: c.appSecret,
            userOpenid: c.userOpenid || null });
          if (!v.ok)
            return finish(reject, scanErr('scan_result_refused', v.reason), true);
          finish(resolve, { ...v.value, count: creds.length });
        },
        // Raw SDK failure is deliberately discarded: it may embed
        // task identifiers or credential-shaped material.
        onFailure: () => finish(reject, scanErr('scan_failed'), true),
        onQrDisplayed: (url) => {
          if (settled) return; // late display notice: inert
          notify(onQrDisplayed);
          if (!onQrUrl) return; // URL discarded (terminal route)
          // URL goes only to the in-process presentation handler.
          // Presentation failure fails closed: stop the SDK task,
          // register nothing, whitelist reason only.
          Promise.resolve()
            .then(() => onQrUrl(url))
            .catch(() => finish(reject,
              scanErr('scan_presentation_failed',
                'qr image presentation failed; scan stopped'), true));
        },
        onQrExpired: () => {
          if (settled) return; // late refresh notice: inert
          notify(onQrExpired);
        },
      }, { displayQrCodeToConsole: displayQrCode, source });
    } catch {
      // Synchronous SDK throw, same whitelist treatment.
      finish(reject, scanErr('scan_sdk_error'), true);
      return;
    }
    stop = typeof returned === 'function' ? returned : null;
    if (stopPending) callStop();
  });
}

// Independent scan-task lock (QR-J01): the same kernel flock
// primitive as QR-1 / the deployment lock, on its own inode
// (qr-scan.lock.flock, never unlinked). It covers the WHOLE scan
// task lifecycle -- eligibility, SDK task creation, the wait,
// candidate landing -- so one instance can never run two scan
// SDK tasks concurrently (no duplicate platform-side operation),
// while the deployment management lock is still taken only for
// the short final-recheck + registration critical section.
// Lock ordering (no inversion): qr-scan lock -> deployment lock.
// Management acts take the deployment lock alone and never the
// scan lock, so no cycle exists. Holder death (incl. SIGKILL)
// releases in-kernel; flock unavailable fails closed. A second
// scan task is refused explicitly BEFORE any SDK/platform call.
export function acquireScanLock(dir) {
  try {
    return acquireFileLock(join(dir, 'qr-scan.lock'), 0);
  } catch (e) {
    if (/status=null/.test(e.message))
      err('scan lock unavailable (flock); refusing scan (fail-closed)');
    err('another scan task is already active for this instance; '
      + 'refusing before any platform operation (retry after it finishes)');
  }
}

// --- First-install skeleton classification (eligibility gate) ---
// Authoritative facts: provision-state.json (stage/relation),
// deployment.json (relations/active/pairing -- the real relation
// and lifecycle record), creds/cred.env (placeholder or filled).
// AUTHORIZATION-STATE.json is a notice, NOT an authority fact: it
// never grants anything; but a legitimate provision skeleton
// always carries it with a known status, so a missing/unknown
// notice means this is not a known skeleton and fails closed.
//   skeleton: awaiting-pairing, unauthorized, empty deployment,
//     placeholder credentials; appId deferred (null) or recorded.
//   existing: finalized / relation / pairing / authorized /
//     filled credentials. Scan refused (not enabled here).
//   unknown:  missing/unreadable/corrupt/malformed anything.
//     Always refused, zero mutation. Absent/empty dir is NOT a
//     skeleton: provision first.
const STATE_FILES = ['provision-state.json', 'AUTHORIZATION-STATE.json',
  'deployment.json', 'creds/cred.env'];
function readStateFile(file) {
  let lst;
  try { lst = lstatSync(file); }
  catch (e) { return { kind: e.code === 'ENOENT' ? 'absent' : 'unreadable' }; }
  if (lst.isSymbolicLink() || !lst.isFile()) return { kind: 'unreadable' };
  try { return { kind: 'ok', raw: readFileSync(file, 'utf8') }; }
  catch { return { kind: 'unreadable' }; }
}
function parseJsonObject(raw) {
  try {
    const v = JSON.parse(raw);
    return (v && typeof v === 'object' && !Array.isArray(v)) ? v : null;
  } catch { return null; }
}
const isPlainObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const unknown = (reason) => ({ kind: 'unknown', reason });

export function classifyScanTarget(instanceDir) {
  let lst;
  try { lst = lstatSync(instanceDir); }
  catch (e) {
    return unknown(e.code === 'ENOENT'
      ? 'instance_dir_absent' : 'instance_dir_unreadable');
  }
  if (lst.isSymbolicLink() || !lst.isDirectory())
    return unknown('instance_not_directory');
  const files = {};
  for (const rel of STATE_FILES)
    files[rel] = readStateFile(join(instanceDir, rel));
  const fingerprint = createHash('sha256').update(STATE_FILES.map(
    (rel) => `${rel}:${files[rel].kind}:${files[rel].kind === 'ok'
      ? createHash('sha256').update(files[rel].raw).digest('hex') : ''}`,
  ).join('\n')).digest('hex');

  const stF = files['provision-state.json'];
  if (stF.kind === 'absent') {
    let entries = null;
    try { entries = readdirSync(instanceDir); } catch { /* unreadable */ }
    if (entries === null) return unknown('instance_dir_unreadable');
    return unknown(entries.length === 0
      ? 'no_skeleton_empty_dir' : 'unknown_nonempty_dir');
  }
  if (stF.kind !== 'ok') return unknown(`provision_state_${stF.kind}`);
  const s = parseJsonObject(stF.raw);
  if (!s) return unknown('provision_state_corrupt');
  if (s.version !== 2) return unknown('provision_state_version_unknown');
  if (!['awaiting-pairing', 'finalized'].includes(s.stage))
    return unknown('stage_unknown');
  if (s.appId !== null && s.appId !== undefined
      && (typeof s.appId !== 'string' || !APP_ID_RE.test(s.appId)))
    return unknown('provision_state_app_id_malformed');
  for (const k of ['relation', 'relationId'])
    if (s[k] !== null && s[k] !== undefined
        && (typeof s[k] !== 'string' || s[k] === ''))
      return unknown(`provision_state_${k}_malformed`);
  if (s.initial_state !== undefined && s.initial_state !== 'unauthorized')
    return unknown('initial_state_unknown');

  const authF = files['AUTHORIZATION-STATE.json'];
  if (authF.kind === 'absent') return unknown('authorization_state_absent');
  if (authF.kind !== 'ok') return unknown(`authorization_state_${authF.kind}`);
  const auth = parseJsonObject(authF.raw);
  if (!auth) return unknown('authorization_state_corrupt');
  if (!['unauthorized', 'authorized'].includes(auth.status))
    return unknown('authorization_state_status_unknown');
  if (auth.appId !== null && auth.appId !== undefined
      && typeof auth.appId !== 'string')
    return unknown('authorization_state_app_id_malformed');
  const authorized = auth.status === 'authorized';

  const depF = files['deployment.json'];
  if (depF.kind === 'absent') return unknown('deployment_state_absent');
  if (depF.kind !== 'ok') return unknown(`deployment_state_${depF.kind}`);
  const dep = parseJsonObject(depF.raw);
  if (!dep) return unknown('deployment_state_corrupt');
  if (dep.version !== 1) return unknown('deployment_state_version_unknown');
  if (!isPlainObject(dep.relations))
    return unknown('deployment_relations_malformed');
  if (dep.active !== null && dep.active !== undefined
      && typeof dep.active !== 'string')
    return unknown('deployment_active_malformed');
  if (dep.pairing !== null && dep.pairing !== undefined
      && !isPlainObject(dep.pairing))
    return unknown('deployment_pairing_malformed');
  for (const rel of Object.values(dep.relations)) {
    if (!isPlainObject(rel)) return unknown('deployment_relation_malformed');
    if (rel.relation_id !== undefined
        && (typeof rel.relation_id !== 'string' || rel.relation_id === ''))
      return unknown('deployment_relation_id_malformed');
  }
  const hasRelation = Object.keys(dep.relations).length > 0
    || !!dep.active || !!dep.pairing;

  const credF = files['creds/cred.env'];
  if (credF.kind === 'absent') return unknown('credentials_absent');
  if (credF.kind !== 'ok') return unknown(`credentials_${credF.kind}`);
  const idM = credF.raw.match(/^QQ_APP_ID=(.*)$/m);
  const secM = credF.raw.match(new RegExp('^QQ_APP_' + 'SECRET=(.*)$', 'm'));
  if (!idM || !secM) return unknown('credentials_malformed');
  const credAppId = idM[1].trim();
  const secret = secM[1].trim();
  if (credAppId !== '' && credAppId !== '<FILL_ME>'
      && !APP_ID_RE.test(credAppId))
    return unknown('credentials_app_id_malformed');
  if (s.appId && credAppId && credAppId !== '<FILL_ME>'
      && credAppId !== s.appId)
    return unknown('credentials_app_id_differs_from_skeleton');
  const filled = secret !== '' && secret !== '<FILL_ME>';

  if (s.stage === 'finalized' || s.relation || s.relationId
      || authorized || filled || hasRelation)
    return { kind: 'existing', stage: s.stage, appId: s.appId ?? null,
      authorized, filledCredentials: filled, fingerprint };
  return { kind: 'skeleton', stage: s.stage, appId: s.appId ?? null,
    deferredAppId: !s.appId, fingerprint };
}

export function assertScanSkeleton(instanceDir) {
  const cls = classifyScanTarget(instanceDir);
  if (cls.kind === 'unknown')
    err(`instance state unknown (${cls.reason}); scan refused, `
      + 'nothing changed (provision a first-install skeleton first)');
  if (cls.kind === 'existing')
    err('scan-connect is first-install only in this candidate: '
      + 'existing instance refused; rotate/change-bot/change-owner '
      + 'via scan are not enabled (use the manual management acts)');
  return cls;
}

// Persist scanned credentials as a CANDIDATE, never at the
// effective path: re-scanning must not overwrite live credentials
// before owner confirmation. Each scan gets a unique candidate
// file (wx, 0600, dirs 0700); pair-confirm promotion renames it
// to the relation's effective env. The expected-owner line, when
// a scanner OpenID was returned, is pending-verification info in
// a 0600 file only; public status masks it.
export function storeScannedCredentials(dir, result) {
  const v = validateScanResult(result);
  if (!v.ok) err(`candidate credential refused (${v.reason}); nothing stored`);
  const { appId, appSecret, userOpenid } = v.value;
  const candDir = join(dir, 'candidates');
  mkdirSync(candDir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  chmodSync(candDir, 0o700);
  const p = join(candDir, `cand-${appId}-${randomBytes(6).toString('hex')}.env`);
  const text = '# MRB candidate credential: stage=credential_acquired; '
    + 'owner not verified; communication not authorized.\n'
    + `QQ_APP_ID=${appId}\n`
    + 'QQ_APP_SECRET=' + appSecret + '\n'
    + (userOpenid ? `MRB_EXPECTED_OWNER_OPENID=${userOpenid}\n` : '');
  const fd = openSync(p, 'wx', 0o600);
  try { writeFileSync(fd, text); fsyncSync(fd); }
  catch (e) {
    try { closeSync(fd); } catch { /* closing */ }
    try { unlinkSync(p); } catch { /* no half-written residue */ }
    throw e;
  }
  closeSync(fd);
  chmodSync(p, 0o600);
  if ((statSync(p).mode & 0o777) !== 0o600) {
    try { unlinkSync(p); } catch { /* removed */ }
    err('candidate credential mode not 0600; removed');
  }
  return p;
}
export function isCandidateCredentialsPath(p) {
  return typeof p === 'string' && p.includes('/candidates/cand-');
}

// Whitelisted public summary: no secret, no full OpenID, no
// connect URL. Guidance is stage-accurate: candidate registered
// -> owner verification (pairing code) -> explicit authorization
// (pair-confirm) -> finalize. Never "confirm then switch".
export function scanSummary({ appId, userOpenid, count }) {
  return { app_id: appId, credentials_stored: true,
    scanner_openid_pending_masked: userOpenid ? maskOpenId(userOpenid) : null,
    owner_verified: false,
    phases: { credential_acquired: true, owner_verified: false,
      communication_authorized: false },
    bots_returned: count,
    next_step: 'pair-listen',
    next: 'candidate registered only (credential acquired); '
      + 'owner verification next: pair-listen and send the '
      + 'pairing code to the bot from the target account, then '
      + 'pair-confirm (explicit authorization), then provision '
      + '--finalize. Scan alone grants no owner rights.' };
}

// Full first-install scan wiring, shared by the management CLI
// (real connector SDK) and the offline joint suite (synthetic
// SDK injected here; the CLI has no mock path).
//
// Coordination: eligibility is judged twice -- before the scan
// wait and again immediately before candidate landing -- and the
// final recheck + candidate credential landing + candidate
// registration all run under the SAME deployment management lock
// (deployment.lock.flock, the inode every management act takes),
// so they serialize against pair/authorize/finalize. The long
// scan wait holds only the independent scan lock (QR-J01, see
// acquireScanLock), never the deployment lock, so management
// acts are not blocked for minutes and a second scan task is
// refused before any platform operation. Lock ordering:
// qr-scan lock -> deployment lock, never reversed. The two-point
// state fingerprint is an eligibility recheck, NOT a
// transaction: it detects state change during the wait and
// refuses landing; atomicity of the registration itself comes
// from the deployment lock, exactly as for every other
// management act. A writer ignoring the locks is outside the
// management boundary, as elsewhere in this system.
export async function scanConnectIntoInstance({ dir, sdk,
  deadlineMs = 5 * 60 * 1000, displayQrCode = false,
  onQrDisplayed, onQrExpired, source = '', signal,
  presentation = null } = {}) {
  // presentation: null/'terminal' = route A (connector renders
  // in the owner terminal). { mode:'native-image', renderQrPng,
  // onStatus } = route B: displayQrCodeToConsole forced off, URL
  // rendered in-process to a 0600 PNG under the instance dir,
  // whitelist status (generation + image path) via onStatus for
  // private-session presentation, image deleted on expiry and at
  // every terminal state. Scan lock / candidate protection /
  // pairing / explicit authorization are unchanged either way.
  const nativeImage = presentation?.mode === 'native-image';
  if (presentation && !nativeImage && presentation.mode !== 'terminal')
    err('unknown presentation mode; refusing scan');
  // Read-only classification BEFORE taking any lock: the lock
  // helpers create their files, and an absent/empty/unknown
  // target must be refused with zero mutation. The locked
  // re-classification is the authoritative "before".
  assertScanSkeleton(dir);
  const releaseScan = acquireScanLock(dir);
  try {
    let release = acquireDeploymentLock(dir);
    let before;
    try { before = assertScanSkeleton(dir); } finally { release(); }
    // QR-P01: remove QR images a previous abnormally-killed task
    // left behind. Runs under the scan flock (held here) and
    // before any SDK/platform operation, in BOTH presentation
    // modes (a terminal-route task after a killed native-image
    // task cleans up too); never outside the lock, so a live
    // task's image is never touched. Anomalous directory shape
    // fails closed here, before the SDK exists.
    cleanupStaleQrImages(dir);
    const presenter = nativeImage ? new QrImagePresenter({
      dir, renderQrPng: presentation.renderQrPng,
      onStatus: presentation.onStatus }) : null;
    let scanned;
    try {
      scanned = await scanConnect({ sdk, deadlineMs, source,
        displayQrCode: nativeImage ? false : displayQrCode,
        onQrDisplayed,
        onQrExpired: () => { presenter?.expired(); onQrExpired?.(); },
        onQrUrl: presenter ? (url) => presenter.displayed(url) : undefined,
        signal });
    } catch (e) {
      const m = /MRB-E-QR: ([a-z_]+)/.exec(e.message || '');
      presenter?.finish(m ? m[1] : 'scan_failed');
      throw e;
    }
    presenter?.finish('completed');
    release = acquireDeploymentLock(dir);
    try {
      const after = assertScanSkeleton(dir);
      if (after.kind !== before.kind
          || after.fingerprint !== before.fingerprint)
        err('instance state changed during scan wait; candidate '
          + 'landing refused, nothing registered');
      if (before.appId && scanned.appId !== before.appId)
        err('scanned bot differs from the skeleton AppID; '
          + 'candidate landing refused, nothing registered');
      const dep = loadDeployment(dir);
      recoverDeployment(dep);
      const credentialsEnv = storeScannedCredentials(join(dir, 'creds'), scanned);
      try {
        const cand = scanCandidate(dep, { appId: scanned.appId,
          credentialsEnv, userOpenid: scanned.userOpenid });
        return { ...scanSummary(scanned), ...cand,
          presentation: { mode: nativeImage ? 'native-image' : 'terminal',
            generations: presenter ? presenter.generation : 0 } };
      } catch (e) {
        try { unlinkSync(credentialsEnv); } catch { /* orphan cleanup */ }
        throw e;
      }
    } finally { release(); }
  } finally { releaseScan(); }
}
