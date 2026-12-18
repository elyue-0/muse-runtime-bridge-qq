#!/usr/bin/env node
// MRB minimal provisioning: generate LOCAL instance configuration
// from config/*.example. Root-only deployment (Linux + systemd +
// Node >= 22); mixed-UID / non-root deploying accounts are not
// supported and are refused here rather than half-supported.
//
// What this does (and only this):
//   init   create the instance skeleton: deployment.json (empty,
//          unauthorized), creds/cred.env (AppID filled or, with
//          --defer-app-id, left blank for scan-connect; Secret
//          placeholder, mode 600), AUTHORIZATION-STATE.json
//          (unauthorized notice), worker-carrier.json (chat id
//          placeholder), guard/ + hooks/ + templates/ + charter/
//          assets copied from this tree, provision-state.json.
//          Grants no relation, no pairing, no authorization,
//          no tenure, no quota.
//   check  validate an instance: Node >= 22, running as root,
//          credential/carrier placeholders replaced, cred.env
//          mode has no group/other bits, deployment.json parses.
//          Any placeholder left => refuse (exit 3), never guess.
//   --finalize
//          bind the pairing-CONFIRMED active relation (created by
//          pair-confirm, the authorization act): materialize the
//          content-addressed candidate copy + SHA256SUMS.txt,
//          refresh guard assets, render hooks (placeholders
//          replaced, residue refused), write guard/binding.json
//          (schema mrb-guard-binding/1, hash pins for candidate
//          entries + guard/hooks/checker), regenerate the carrier
//          identity (chat_id must already be filled; placeholder
//          refused), and render the canonical unit pair.
//          Finalize grants NO authorization, creates NO hook
//          switch file, registers/enables NO hook, and starts
//          NO service. Unconfirmed relation, placeholder
//          credentials/carrier, duplicate arguments, non-root,
//          or Node < 22 are refused before any write. Repeat
//          finalize with the same inputs is byte-idempotent; a
//          changed candidate manifest is reported explicitly
//          (candidate_changed + previous_manifest_sha256) and
//          binds a NEW candidate dir, never overwriting the old.
//
// Pairing + explicit authorization (pair-start/pair-listen/
// pair-confirm) are the management entry's job
// (runtime/manage.mjs); see docs/部署指南.md.
// Credentials only ever live in the local instance files; this
// script never prints a secret value.
import {
  readFileSync, writeFileSync, existsSync, mkdirSync, copyFileSync,
  readdirSync, chmodSync, statSync, lstatSync, renameSync, rmSync,
  openSync, fsyncSync, closeSync,
} from 'node:fs';
import { join, resolve, dirname, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fail = (msg, code = 3) => {
  console.error(`provision HOLD: ${msg}`); process.exit(code);
};

function checkNode() {
  const major = Number(process.versions.node.split('.')[0]);
  if (major < 22 || typeof WebSocket !== 'function') {
    fail(`Node >= 22 with global WebSocket required (found ${process.versions.node})`, 2);
  }
}
function checkRoot() {
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    fail('root-only deployment: run as root (mixed-UID / non-root '
      + 'deploying accounts are not supported)', 2);
  }
}
// Strict args: duplicates refused, never last-wins.
function parseArgs(argv) {
  const opt = {}; const flags = new Set();
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (!tok.startsWith('--')) fail(`unexpected argument ${tok}`, 2);
    const k = tok.slice(2);
    if (['check', 'dry-run', 'finalize', 'defer-app-id'].includes(k)) {
      if (flags.has(k)) fail(`duplicate argument --${k} refused`, 2);
      flags.add(k);
    } else if (['instance-dir', 'app-id'].includes(k)) {
      if (k in opt) fail(`duplicate argument --${k} refused`, 2);
      if (argv[i + 1] === undefined) fail(`argument --${k} requires a value`, 2);
      opt[k] = argv[++i];
    } else fail(`unknown argument --${k} refused`, 2);
  }
  return { opt, flags };
}
const isPlaceholder = (v) => !v || /<[^>]*>|SET_ME|FILL_ME|redacted/i.test(v);

function copyTree(src, dst) {
  mkdirSync(dst, { recursive: true, mode: 0o700 });
  for (const name of readdirSync(src).sort()) {
    const s = join(src, name); const d = join(dst, name);
    if (lstatSync(s).isSymbolicLink()) fail(`symlink refused in source tree: ${s}`);
    if (statSync(s).isDirectory()) copyTree(s, d);
    else copyFileSync(s, d);
  }
}

function init(opt, flags) {
  if (!opt['instance-dir']) fail('--instance-dir required', 2);
  // Scan-first skeleton: --defer-app-id leaves the AppID unknown
  // until scan-connect registers a candidate and pair-confirm +
  // --finalize backfill it from the confirmed relation. Manual
  // --app-id entry remains the supported path; no connector is
  // declared or bundled either way.
  const defer = flags.has('defer-app-id');
  if (defer && opt['app-id']) {
    fail('--defer-app-id and --app-id are mutually exclusive', 2);
  }
  if (!defer && !opt['app-id']) {
    fail('--app-id required (your QQ bot AppID), or --defer-app-id '
      + 'for a scan-first skeleton', 2);
  }
  if (!defer && (isPlaceholder(opt['app-id']) || /\s/.test(opt['app-id'])
      || !/^[0-9]{5,20}$/.test(opt['app-id']))) {
    fail('--app-id must be the real numeric AppID (no placeholder/whitespace)', 2);
  }
  const appId = defer ? null : opt['app-id'];
  const inst = resolve(opt['instance-dir']);
  if (/\s/.test(inst)) fail('instance path must not contain whitespace', 2);
  if (existsSync(inst) && readdirSync(inst).length > 0
      && !existsSync(join(inst, 'provision-state.json'))) {
    fail(`instance dir ${inst} is non-empty and not an MRB instance; refusing to touch it`);
  }
  if (flags.has('dry-run')) {
    console.log(JSON.stringify({ ok: true, dry_run: true, instance_dir: inst,
      app_id: appId, deferred_app_id: defer, stage: 'awaiting-pairing',
      would_create: ['deployment.json', 'creds/cred.env', 'worker-carrier.json',
        'guard/', 'hooks/', 'templates/', 'charter/', 'provision-state.json',
        'AUTHORIZATION-STATE.json'] }));
    return;
  }
  mkdirSync(join(inst, 'creds'), { recursive: true, mode: 0o700 });
  chmodSync(inst, 0o700);
  const depExample = readFileSync(join(repoRoot, 'config/deployment.example.json'), 'utf8');
  const dep = JSON.parse(depExample); delete dep._comment;
  if (!existsSync(join(inst, 'deployment.json'))) {
    writeFileSync(join(inst, 'deployment.json'),
      JSON.stringify(dep, null, 2) + '\n', { mode: 0o600 });
  }
  const credPath = join(inst, 'creds/cred.env');
  if (!existsSync(credPath)) {
    writeFileSync(credPath,
      '# Fill QQ_APP_SECRET locally; never commit, never paste into chat.\n'
      + (defer ? '# Deferred AppID: leave this template untouched and use\n'
        + '# scan-connect; the scanned candidate credential is\n'
        + '# registered separately and promoted only by pair-confirm.\n' : '')
      + `QQ_APP_ID=${appId ?? ''}\nQQ_APP_SECRET=<FILL_ME>\n`, { mode: 0o600 });
  }
  chmodSync(credPath, 0o600);
  const carrierPath = join(inst, 'worker-carrier.json');
  if (!existsSync(carrierPath)) {
    const carrier = JSON.parse(readFileSync(
      join(repoRoot, 'config/worker-carrier.example.json'), 'utf8'));
    delete carrier._comment;
    writeFileSync(carrierPath, JSON.stringify(carrier, null, 2) + '\n',
      { mode: 0o600 });
  }
  for (const d of ['guard', 'hooks', 'templates', 'charter']) {
    copyTree(join(repoRoot, d), join(inst, d));
  }
  const authPath = join(inst, 'AUTHORIZATION-STATE.json');
  if (!existsSync(authPath)) {
    writeFileSync(authPath, JSON.stringify({
      status: 'unauthorized', appId,
      note: 'Provisioning grants no relation, pairing, communication '
        + 'authorization, tenure, or quota. Scan-connect (optional, '
        + 'connector you install yourself) or manual credential entry '
        + 'only acquires a candidate; pair-listen pairing code + '
        + 'pair-confirm explicit authorization are still required, '
        + 'then provision --finalize. This file is a notice, not an '
        + 'authority fact.',
      enabled_by: null,
    }, null, 2) + '\n', { mode: 0o600 });
  }
  writeFileSync(join(inst, 'provision-state.json'), JSON.stringify({
    version: 2, kind: 'mrb-provision-state', appId,
    deferredAppId: defer, stage: 'awaiting-pairing',
    relation: null, relationId: null, initial_state: 'unauthorized',
    authorized: false,
    note: 'Skeleton only. Pairing + explicit pair-confirm create the '
      + 'relation and authorization; then fill the carrier chat_id '
      + 'and run provision --finalize to bind it. See docs/部署指南.md.',
  }, null, 2) + '\n', { mode: 0o600 });
  console.log(JSON.stringify({ ok: true, instance_dir: inst, authorized: false,
    app_id: appId, deferred_app_id: defer, stage: 'awaiting-pairing',
    next: defer
      ? 'scan-connect via runtime/manage.mjs (optional Tencent connector '
        + 'you install yourself; candidate registration only, grants '
        + 'nothing), or fill creds/cred.env manually and pair-start; '
        + 'either way pair-listen (send the pairing code) + pair-confirm '
        + '(explicit authorization), fill worker-carrier.json chat_id, '
        + 'then provision --finalize backfills the AppID'
      : 'fill creds/cred.env QQ_APP_SECRET, then pair-start/pair-listen/'
        + 'pair-confirm via runtime/manage.mjs, fill worker-carrier.json '
        + 'chat_id, then provision --finalize (docs/部署指南.md)' }));
}

function check(opt) {
  if (!opt['instance-dir']) fail('--instance-dir required', 2);
  const inst = resolve(opt['instance-dir']);
  const problems = [];
  const credPath = join(inst, 'creds/cred.env');
  if (!existsSync(credPath)) problems.push('creds/cred.env missing');
  else {
    if (statSync(credPath).mode & 0o077) {
      problems.push('creds/cred.env has group/other permission bits (want 600)');
    }
    const vars = {};
    for (const line of readFileSync(credPath, 'utf8').split('\n')) {
      const m = line.match(/^(QQ_APP_ID|QQ_APP_SECRET)=(.*)$/);
      if (m) {
        if (m[1] in vars) problems.push(`duplicate ${m[1]} in cred.env`);
        vars[m[1]] = m[2].trim();
      }
    }
    for (const k of ['QQ_APP_ID', 'QQ_APP_SECRET']) {
      if (isPlaceholder(vars[k])) problems.push(`${k} still placeholder/empty in cred.env`);
    }
  }
  const carrierPath = join(inst, 'worker-carrier.json');
  if (!existsSync(carrierPath)) problems.push('worker-carrier.json missing');
  else {
    try {
      const c = JSON.parse(readFileSync(carrierPath, 'utf8'));
      if (isPlaceholder(c.native_chat?.chat_id)) {
        problems.push('worker-carrier.json native_chat.chat_id still placeholder');
      }
    } catch { problems.push('worker-carrier.json is not valid JSON'); }
  }
  try { JSON.parse(readFileSync(join(inst, 'deployment.json'), 'utf8')); }
  catch { problems.push('deployment.json missing or not valid JSON'); }
  if (problems.length) {
    console.error(JSON.stringify({ ok: false, instance_dir: inst, problems }));
    process.exit(3);
  }
  console.log(JSON.stringify({ ok: true, instance_dir: inst,
    note: 'placeholders replaced; this does not prove authorization or QQ reachability' }));
}

// ---- finalize ----------------------------------------------------
// Candidate code set: exactly the dirs the pinned entries import
// from (old-tree CODE_DIRS). guard/hooks/config/docs/test are NOT
// candidate assets: guard + hooks live in the instance and are
// pinned separately in the binding.
const CODE_DIRS = ['src', 'adapter', 'feed', 'runtime', 'worker',
  'recovery', 'charter', 'templates'];
const ENTRIES = {
  host: 'runtime/q1.mjs', precondition: 'recovery/precondition.mjs',
  manage: 'runtime/manage.mjs',
  manageSystemd: 'recovery/manage-systemd.mjs',
  reconcile: 'recovery/reconcile.mjs', watch: 'worker/watch.mjs',
  respond: 'worker/respond.mjs', proactive: 'worker/proactive.mjs',
  fetchMedia: 'worker/fetch-media.mjs',
};
const HOOK_NAMES = ['mrb-recovery-formal.sh', 'mrb-recovery-readonly.sh'];
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const shaFile = (p) => sha(readFileSync(p));

// Durable per-file publish: content fsync -> rename -> dir fsync.
function atomicWrite(path, content, mode = 0o600) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, content, { mode });
  const fd = openSync(tmp, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
  chmodSync(path, mode);
  const dfd = openSync(dirname(path), 'r');
  try { fsyncSync(dfd); } finally { closeSync(dfd); }
}
function readJsonFile(path, what) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch { fail(`${what} missing or not valid JSON: ${path}`); }
}
function walkFiles(dir, base = dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    const st = lstatSync(p);
    if (st.isSymbolicLink()) fail(`symlink refused: ${p}`);
    if (st.isDirectory()) walkFiles(p, base, out);
    else if (st.isFile()) out.push(relative(base, p).split(sep).join('/'));
    else fail(`non-regular file refused: ${p}`);
  }
  return out;
}
// Existing candidate dir must match its manifest exactly (every
// listed file re-hashed, no unlisted files/symlinks): the same
// rule guard/launcher.mjs enforces at exec time. A mismatch is a
// refusal, never an in-place repair/overwrite.
function verifyCandidateDir(dir, manifest, manifestSha) {
  const sumsPath = join(dir, 'SHA256SUMS.txt');
  if (!existsSync(sumsPath)) fail(`candidate ${dir} has no SHA256SUMS.txt; refusing`);
  if (shaFile(sumsPath) !== manifestSha) {
    fail(`candidate ${dir} manifest differs from this source tree; `
      + 'refusing to overwrite (a changed source binds a new candidate dir)');
  }
  const listed = new Map();
  for (const line of manifest.split('\n')) {
    if (!line.trim()) continue;
    const m = line.match(/^([0-9a-f]{64})  \.\/(.+)$/);
    if (!m) fail(`candidate manifest malformed line: ${line.slice(0, 80)}`);
    listed.set(m[2], m[1]);
  }
  for (const [rel, expected] of listed) {
    const p = join(dir, rel);
    if (!existsSync(p) || lstatSync(p).isSymbolicLink()
        || shaFile(p) !== expected) {
      fail(`candidate asset ${rel} missing/symlink/hash-mismatch; refusing`);
    }
  }
  for (const rel of walkFiles(dir)) {
    if (rel !== 'SHA256SUMS.txt' && !listed.has(rel)) {
      fail(`candidate tree unlisted file refused: ${rel}`);
    }
  }
}
function validateCredentialsFile(path, expectedAppId) {
  if (!existsSync(path)) fail(`credentials file missing: ${path}`);
  if (lstatSync(path).isSymbolicLink()) fail(`credentials file is a symlink: ${path}`);
  if (statSync(path).mode & 0o077) {
    fail('credentials file has group/other permission bits (want 600)');
  }
  const vars = {};
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const m = line.match(/^(QQ_APP_ID|QQ_APP_SECRET)=(.*)$/);
    if (m) {
      if (m[1] in vars) fail(`duplicate ${m[1]} in credentials file`);
      vars[m[1]] = m[2].trim();
    }
  }
  for (const k of ['QQ_APP_ID', 'QQ_APP_SECRET']) {
    if (isPlaceholder(vars[k])) {
      fail(`${k} still placeholder/empty in credentials file; `
        + 'fill it locally before finalize');
    }
  }
  if (String(vars.QQ_APP_ID) !== String(expectedAppId)) {
    fail('credentials QQ_APP_ID does not match the confirmed relation app_id; '
      + 'refusing to bind a different bot');
  }
}

function finalize(opt, flags) {
  if (!opt['instance-dir']) fail('--instance-dir required', 2);
  if (opt['app-id'] || flags.has('defer-app-id')) fail('--app-id/--defer-app-id not accepted with --finalize (the confirmed relation names the bot)', 2);
  const inst = resolve(opt['instance-dir']);
  if (/\s/.test(inst)) fail('instance path must not contain whitespace', 2);
  const statePath = join(inst, 'provision-state.json');
  if (!existsSync(statePath)) {
    fail('no provisioned instance to finalize; run provision init first');
  }
  const st = readJsonFile(statePath, 'provision-state.json');
  // Confirmed relation only: pair-confirm is the authorization
  // act; finalize never creates/confirms one.
  const dep = readJsonFile(join(inst, 'deployment.json'), 'deployment.json');
  const relation = dep?.active;
  const rel = relation ? dep.relations?.[relation] : null;
  if (!relation || !rel) {
    fail('no pairing-confirmed active relation yet; complete '
      + 'pair-start/pair-listen/pair-confirm via runtime/manage.mjs '
      + 'first (finalize grants no pairing or authorization)');
  }
  const relationId = rel.relation_id;
  if (!/^[0-9a-f]{64}$/.test(relationId || '')
      || relation !== relationId.slice(0, 12)) {
    fail('confirmed relation_id missing/invalid or relation key is not its prefix; refusing');
  }
  if (isPlaceholder(rel.owner_openid) || isPlaceholder(String(rel.app_id || ''))) {
    fail('confirmed relation record incomplete (owner/app placeholder); refusing');
  }
  const skeletonAppId = st.appId ?? st.app_id ?? null;
  if (skeletonAppId && String(skeletonAppId) !== String(rel.app_id)) {
    fail('confirmed relation app_id differs from provisioned app_id; '
      + 'refusing to bind a different bot');
  }
  const cfg = rel.config || {};
  if (cfg.mode === 'unauthorized' || !(Number(cfg.deadlineWall) > 0)) {
    fail('relation config carries no authorization deadline; '
      + 'pair-confirm must authorize before finalize');
  }
  const runDir = join(inst, 'runs', relation);
  if (!cfg.runDir || resolve(cfg.runDir) !== resolve(runDir)) {
    fail(`relation config.runDir ${cfg.runDir} != instance run dir ${runDir}; `
      + 'binding paths would diverge, refusing');
  }
  const unitName = `mrb-host-${relation}.service`;
  if (cfg.systemdUnit && cfg.systemdUnit !== unitName) {
    fail(`relation config.systemdUnit ${cfg.systemdUnit} != ${unitName}; refusing`);
  }
  const carrierPath = join(inst, 'worker-carrier.json');
  if (cfg.carrierFile && resolve(cfg.carrierFile) !== resolve(carrierPath)) {
    fail(`relation config.carrierFile ${cfg.carrierFile} != ${carrierPath}; refusing`);
  }
  const identity = cfg.workerIdentity || {};
  for (const f of ['session_id', 'window_id', 'worker_id']) {
    if (isPlaceholder(identity[f])) {
      fail(`relation config.workerIdentity.${f} missing/placeholder; `
        + 'pairing record incomplete, refusing');
    }
  }
  const credPath = resolve(rel.credentials_env || cfg.credentialsEnvPath
    || join(inst, 'creds/cred.env'));
  validateCredentialsFile(credPath, rel.app_id);
  // Carrier: chat_id must already be the real dedicated Side Chat
  // id (docs step 6 prerequisite); placeholder refused before any
  // write. Bridge identity is regenerated from the relation
  // config below, so its template placeholders are not accepted
  // as-is either -- they are replaced deterministically.
  const prevCarrier = readJsonFile(carrierPath, 'worker-carrier.json');
  const chatId = prevCarrier?.native_chat?.chat_id;
  if (isPlaceholder(chatId)) {
    fail('worker-carrier.json native_chat.chat_id still placeholder; '
      + 'create the dedicated Side Chat and fill its real chat id '
      + 'before finalize (never locate a session by name search)');
  }
  // Previous binding (if any) must name the same relation; a
  // different relation is a switch/rebind decision, not finalize.
  const guardDir = join(inst, 'guard');
  const hooksDir = join(inst, 'hooks');
  const bindingPath = join(guardDir, 'binding.json');
  let prevBinding = null;
  if (existsSync(bindingPath)) {
    prevBinding = readJsonFile(bindingPath, 'guard/binding.json');
    if (prevBinding.relationId !== relationId) {
      fail('existing binding names a different relation; refusing '
        + '(relation switch needs its own explicit act)');
    }
  }
  // Candidate manifest from this source tree (read-only here).
  const files = [];
  for (const d of CODE_DIRS) {
    for (const rel2 of walkFiles(join(repoRoot, d))) files.push(`${d}/${rel2}`);
  }
  files.push('package.json');
  files.sort();
  const manifest = files
    .map((rel2) => `${shaFile(join(repoRoot, rel2))}  ./${rel2}\n`).join('');
  const manifestSha = sha(manifest);
  const candidateName = `candidate-${manifestSha.slice(0, 8)}`;
  const candidateDir = join(inst, candidateName);
  const candidateExists = existsSync(candidateDir);
  if (candidateExists) verifyCandidateDir(candidateDir, manifest, manifestSha);
  const prevManifestSha = prevBinding?.candidate?.manifestSha256 || null;
  const candidateChanged = !!prevManifestSha && prevManifestSha !== manifestSha;
  // Intended guard/hooks bytes (from this source tree), so pins
  // are computed before writes and dry-run reports the same pins.
  const guardFiles = readdirSync(join(repoRoot, 'guard')).sort()
    .filter((n) => n !== 'binding.json');
  for (const n of guardFiles) {
    if (lstatSync(join(repoRoot, 'guard', n)).isSymbolicLink()
        || !statSync(join(repoRoot, 'guard', n)).isFile()) {
      fail(`guard asset not a regular file: guard/${n}`);
    }
  }
  const guardHash = (n) => shaFile(join(repoRoot, 'guard', n));
  const renderedHooks = {};
  for (const name of HOOK_NAMES) {
    const text = readFileSync(join(repoRoot, 'hooks', name), 'utf8')
      .replaceAll('<DEPLOYMENT_DIR>', inst)
      .replaceAll('<HOOKS_DIR>', hooksDir)
      .replaceAll('<RELATION>', relation);
    if (/<(DEPLOYMENT_DIR|HOOKS_DIR|RELATION)>/.test(text)) {
      fail(`hook ${name} still has unrendered placeholders after substitution; refusing`);
    }
    renderedHooks[name] = text;
  }
  // Canonical unit pair: digest binds env content + template
  // identity, identical derivation to hooks/mrb-recovery-formal.sh
  // and guard/launcher.mjs verify-unit. Values never logged.
  const renderDir = join(runDir, 'rendered');
  let envContent = '';
  for (const k of ['https_proxy', 'HTTPS_PROXY', 'http_proxy',
    'no_proxy', 'SSL_CERT_FILE']) {
    if (process.env[k]) envContent += `${k}=${process.env[k]}\n`;
  }
  envContent += 'NODE_USE_ENV_PROXY=1\n';
  const template = readFileSync(
    join(repoRoot, 'guard/mrb-host.service.template'), 'utf8');
  const digest = sha(envContent
    + `template-sha256:${sha(template)}\n`).slice(0, 16);
  const envFile = join(renderDir, `host-env.${digest}.env`);
  const unitPath = join(renderDir, `canonical-guard.${digest}.service`);
  const renderedUnit = template
    .replaceAll('{{GUARD_DIR}}', guardDir)
    .replaceAll('{{CONFIG_PATH}}', join(runDir, 'config.json'))
    .replaceAll('{{ENV_FILE}}', envFile);
  if (/\{\{[A-Z_]+\}\}/.test(renderedUnit)) {
    fail('canonical unit still has unsubstituted placeholders; refusing');
  }
  if (existsSync(envFile) && readFileSync(envFile, 'utf8') !== envContent) {
    fail(`existing rendered env file ${envFile} differs from its digest; refusing overwrite`);
  }
  if (existsSync(unitPath) && readFileSync(unitPath, 'utf8') !== renderedUnit) {
    fail(`existing canonical unit ${unitPath} differs from guard render; refusing overwrite`);
  }
  const entries = {};
  for (const [name, rel2] of Object.entries(ENTRIES)) {
    if (!files.includes(rel2)) fail(`entry ${name} (${rel2}) not in candidate set`);
    entries[name] = { rel: rel2, sha256: shaFile(join(repoRoot, rel2)) };
  }
  const binding = {
    schema: 'mrb-guard-binding/1',
    status: 'provisioned: pins generated by scripts/provision.mjs '
      + '--finalize for the pairing-confirmed relation; finalize '
      + 'grants no communication authorization',
    relation, relationId,
    guardDir, deploymentDir: inst, runDir,
    configPath: join(runDir, 'config.json'),
    exchangeDir: join(runDir, 'exchange'),
    renderDir,
    candidate: {
      dir: candidateDir, manifestSha256: manifestSha,
      assets: files.length,
      note: 'dir name embeds manifest prefix; a new version gets a '
        + 'new dir + new binding, never in-place overwrite; launcher '
        + 're-hashes every manifest-listed asset and refuses '
        + 'unlisted files',
    },
    checker: {
      path: join(guardDir, 'rollback-admission.mjs'),
      sha256: guardHash('rollback-admission.mjs'),
      role: 'rollback admission only; never the Host ExecCondition',
    },
    guard: {
      launcherSha256: guardHash('launcher.mjs'),
      renderUnitSha256: guardHash('render-unit.mjs'),
      charterSha256: guardHash('CHARTER.md'),
      installUnitOnlySha256: guardHash('install-unit-only.mjs'),
      desiredProjectionSha256: guardHash('desired-projection.mjs'),
    },
    unit: {
      name: unitName, installedPath: null,
      templateSha256: guardHash('mrb-host.service.template'),
    },
    entries,
    hooks: {
      formal: {
        id: 'mrb-recovery-formal',
        script: join(hooksDir, 'mrb-recovery-formal.sh'),
        sha256: sha(renderedHooks['mrb-recovery-formal.sh']),
        switch: join(hooksDir, 'state/mrb-recovery-formal.enabled'),
        hold: join(hooksDir, 'state/mrb-recovery-formal.hold'),
        envOverrides: 'none honored (script unsets MRB_*)',
      },
      readonly: {
        id: 'mrb-recovery-readonly',
        script: join(hooksDir, 'mrb-recovery-readonly.sh'),
        sha256: sha(renderedHooks['mrb-recovery-readonly.sh']),
      },
    },
    watcher: {
      // Binding watcher ids are camelCase (guard/launcher.mjs
      // contract); config.workerIdentity and carrier
      // bridge_worker_identity are snake_case. Same values.
      sessionId: identity.session_id, windowId: identity.window_id,
      workerId: identity.worker_id,
      carrierFile: carrierPath,
      note: 'identity is self-reported; readiness is proven by '
        + 'fresh heartbeat + live watcher, never by generated ids',
    },
    precheck: {
      path: join(guardDir, 'precheck.mjs'),
      sha256: guardHash('precheck.mjs'),
      role: 'readiness precheck; identity pins read from this binding',
    },
  };
  const bindingText = JSON.stringify(binding, null, 2) + '\n';
  const bindingChanged = !existsSync(bindingPath)
    || readFileSync(bindingPath, 'utf8') !== bindingText;
  const switchPath = join(hooksDir, 'state/mrb-recovery-formal.enabled');
  const report = {
    ok: true, finalized: !flags.has('dry-run'),
    dry_run: flags.has('dry-run'),
    instance_dir: inst, relation, relationId,
    candidate: candidateName, candidate_dir: candidateDir,
    manifestSha256: manifestSha, candidate_assets: files.length,
    candidate_changed: candidateChanged,
    previous_manifest_sha256: prevManifestSha,
    binding: bindingPath, binding_changed: bindingChanged,
    canonical_unit: unitPath, env_file: envFile, unit: unitName,
    carrier_file: carrierPath,
    hook_switch: switchPath, hook_switch_present: existsSync(switchPath),
    authorization_granted: false, service_started: false,
    next: 'register hooks dry-run first (formal switch stays absent '
      + 'until owner approval), worker-brief, then owner-approved '
      + 'first systemd-start; finalize granted no authorization '
      + 'and started nothing',
  };
  if (flags.has('dry-run')) { console.log(JSON.stringify(report)); return; }
  // ---- writes (all validation above passed) ----
  if (!candidateExists) {
    const staging = join(inst, `.${candidateName}.tmp-${process.pid}`);
    rmSync(staging, { recursive: true, force: true });
    try {
      for (const rel2 of files) {
        const dst = join(staging, rel2);
        mkdirSync(dirname(dst), { recursive: true, mode: 0o700 });
        copyFileSync(join(repoRoot, rel2), dst);
      }
      writeFileSync(join(staging, 'SHA256SUMS.txt'), manifest, { mode: 0o644 });
      verifyCandidateDir(staging, manifest, manifestSha);
      renameSync(staging, candidateDir);
    } catch (e) {
      rmSync(staging, { recursive: true, force: true });
      if (e?.code && existsSync(candidateDir)) {
        verifyCandidateDir(candidateDir, manifest, manifestSha);
      } else throw e;
    }
  }
  for (const d of ['exchange', 'rendered', 'assets']) {
    mkdirSync(join(runDir, d), { recursive: true, mode: 0o700 });
  }
  mkdirSync(guardDir, { recursive: true, mode: 0o700 });
  for (const n of guardFiles) {
    atomicWrite(join(guardDir, n),
      readFileSync(join(repoRoot, 'guard', n)), 0o644);
  }
  mkdirSync(join(hooksDir, 'state'), { recursive: true, mode: 0o700 });
  for (const name of HOOK_NAMES) {
    atomicWrite(join(hooksDir, name), renderedHooks[name], 0o755);
  }
  // Switch file is NEVER created here: formal recovery stays
  // disabled until the owner approves (docs step 11). An
  // already-existing switch (re-finalize after approval) is
  // preserved and reported, never silently removed.
  atomicWrite(carrierPath, JSON.stringify({
    version: 1, kind: 'muse-side-chat',
    native_chat: { chat_id: chatId },
    bridge_worker_identity: {
      session_id: identity.session_id, window_id: identity.window_id,
      worker_id: identity.worker_id,
    },
    config_path: join(runDir, 'config.json'),
    exchange_dir: join(runDir, 'exchange'),
    run_dir: runDir, systemd_unit: unitName,
  }, null, 2) + '\n', 0o600);
  atomicWrite(bindingPath, bindingText, 0o600);
  if (!existsSync(envFile)) atomicWrite(envFile, envContent, 0o600);
  if (!existsSync(unitPath)) atomicWrite(unitPath, renderedUnit, 0o444);
  atomicWrite(join(inst, 'AUTHORIZATION-STATE.json'), JSON.stringify({
    status: 'authorized', appId: String(rel.app_id),
    note: 'Notice only, not an authority fact: authorization lives in '
      + 'the pair-confirm act and the relation record. Finalize '
      + 'granted no authorization and started no service.',
    enabled_by: 'pair-confirm',
  }, null, 2) + '\n', 0o600);
  atomicWrite(statePath, JSON.stringify({
    ...st, version: 2, appId: String(rel.app_id), deferredAppId: false,
    stage: 'finalized', relation, relationId,
    candidate: candidateName, manifestSha256: manifestSha,
    relation_confirmed: true,
    note: 'Finalized: relation bound to guard/hooks/carrier/unit. '
      + 'Finalize granted no authorization, created no hook switch, '
      + 'started no service. See docs/部署指南.md.',
  }, null, 2) + '\n', 0o600);
  // Whole-binding re-verification through the pinned launcher
  // itself: binding pins, candidate tree, hooks, canonical pair.
  for (const args of [['verify-binding'], ['verify-unit', unitPath]]) {
    const r = spawnSync(process.execPath,
      [join(guardDir, 'launcher.mjs'), ...args], { encoding: 'utf8' });
    if (r.status !== 0) {
      fail(`final binding re-verification failed (${args[0]}: `
        + `${(r.stderr || r.stdout || '').trim().slice(0, 300)}); `
        + 'fix the drift and re-run --finalize');
    }
  }
  report.hook_switch_present = existsSync(switchPath);
  console.log(JSON.stringify(report));
}

const { opt, flags } = parseArgs(process.argv.slice(2));
checkNode();
if (!flags.has('dry-run')) checkRoot();
if (flags.has('check') && flags.has('finalize')) {
  fail('--check and --finalize are mutually exclusive', 2);
}
if (flags.has('check')) check(opt);
else if (flags.has('finalize')) finalize(opt, flags);
else init(opt, flags);
