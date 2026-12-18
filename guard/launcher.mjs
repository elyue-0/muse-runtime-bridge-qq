#!/usr/bin/env node
// MRB formal fixed-version launcher (deployment-final candidate,
// not a production release). Lives OUTSIDE any code tree
// (proposed: deployment/guard/). Every formal entry point
// (systemd ExecCondition/ExecStart, formal/readonly Hook,
// Watcher carrier brief, AGENTS proactive pointer, management)
// goes through this launcher, which only execs the candidate
// version pinned in the binding.json ADJACENT to this file.
//
// Formal-version differences from the deployment-prep candidate:
//  1. The drill binding override env branch is DELETED. The
//     binding is always the adjacent file; no environment
//     variable can re-point it. (Isolated drills copy the whole
//     guard directory and edit the copy's binding, exactly like
//     a deployment copy.)
//  2. Integrity is NOT the manifest digest alone: before any
//     exec, every file listed in the candidate SHA256SUMS.txt is
//     re-hashed and compared, unlisted files / symlinks /
//     duplicate or escaping manifest paths are refused, and the
//     binding entry table must agree with the manifest lines.
//     A matching manifest digest with a tampered runtime asset
//     therefore still HOLDs.
//  3. Guard assets (this launcher, render-unit, unit template)
//     and the rollback checker are hash-pinned in the binding
//     and verified before exec; verify-binding additionally
//     verifies the installed Hook scripts.
//  4. Argument pinning: config/unit/exchange/deployment/identity
//     arguments must equal the binding values (or are injected
//     when absent), so a caller cannot re-point a pinned entry
//     at another relation/runDir by argument. Every command's
//     argument surface is explicit: duplicate/unknown/malformed
//     arguments are refused and the child argv is constructed
//     from validated values (carrier fixed to the binding path),
//     never forwarded raw. --canonical unit
//     files (bootstrap / manage-systemd start paths) must be
//     byte-identical to a fresh guard-template render; reconcile
//     bootstrap therefore cannot install a unit whose Exec lines
//     point anywhere but this launcher.
//  5. Management surface is allowlisted: supervisor start,
//     worker-brief regeneration (it would re-emit tree-internal
//     watch/proactive pointers and a charter path absent from
//     the candidate), rollback/switch/init/pair/rotate are
//     refused here; they need a separate owner decision / new binding.
//  6. All MRB_* environment overrides and code-injection env
//     (NODE_OPTIONS/NODE_PATH/LD_PRELOAD) are stripped, never
//     honored. Proxy/CA env is preserved (host egress needs it).
//  7. Signals are forwarded to the child and the child's exit
//     status is propagated, so systemd stop (control-group) and
//     Watcher foreground-wait termination keep their semantics
//     through the launcher layer.
//
// Same-UID honesty: this prevents accidental downgrade /
// mixed-version entry and argument/env re-pointing by callers
// that use the formal entries. It is not a security boundary
// against a local process that directly runs an old tree or
// rewrites guard/deployment facts (residual R-B1).
// Checker red line: rollback-check guards the OLD/frozen entry
// only (ADMIT = provably pure legacy). It is never the
// candidate Host ExecCondition; precondition is.
import { readFileSync, existsSync, lstatSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { dirname, join, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const guardDir = dirname(fileURLToPath(import.meta.url));
const bindingPath = join(guardDir, 'binding.json');

function sha256Buf(buf) { return createHash('sha256').update(buf).digest('hex'); }
function sha256File(p) { return sha256Buf(readFileSync(p)); }
function fail(msg, code = 4) {
  console.error(`launcher HOLD: ${msg}`);
  process.exit(code);
}
function loadBinding() {
  let b;
  try { b = JSON.parse(readFileSync(bindingPath, 'utf8')); }
  catch (e) { fail(`binding unreadable: ${e.message}`); }
  if (b.schema !== 'mrb-guard-binding/1') fail('binding schema mismatch');
  // binding carries BOTH identities, never conflated:
  // relation = 12-char relation KEY (dirs/unit/watcher ids);
  // relationId = FULL 64-hex relation_id (identity confirmation
  // for adopt / migrate-stock). A binding without the full id,
  // or whose key is not the full id's prefix, is unproven: HOLD
  // before any exec rather than confirming against the short key
  // (which the inner manage entry rightly refuses).
  if (!/^[0-9a-f]{64}$/.test(b.relationId || ''))
    fail('binding relationId (full 64-hex relation_id) missing/invalid');
  if (b.relation !== b.relationId.slice(0, 12))
    fail(`binding relation key ${b.relation} != relationId prefix ${b.relationId.slice(0, 12)}`);
  if (resolve(b.guardDir) !== resolve(guardDir)) {
    fail(`binding guardDir ${b.guardDir} != launcher dir ${guardDir} (binding copied without re-pin?)`);
  }
  return b;
}
function verifyPinnedFile(path, expected, what) {
  if (!existsSync(path)) fail(`${what} missing: ${path}`);
  if (lstatSync(path).isSymbolicLink()) fail(`${what} is a symlink: ${path}`);
  const h = sha256File(path);
  if (h !== expected) fail(`${what} hash mismatch ${h} != ${expected}`);
}
function verifyGuardAssets(b) {
  verifyPinnedFile(join(guardDir, 'launcher.mjs'), b.guard.launcherSha256, 'launcher');
  verifyPinnedFile(join(guardDir, 'render-unit.mjs'), b.guard.renderUnitSha256, 'render-unit');
  verifyPinnedFile(join(guardDir, 'mrb-host.service.template'), b.unit.templateSha256, 'unit template');
  verifyPinnedFile(b.checker.path, b.checker.sha256, 'checker');
}
// Whole-candidate verification: manifest digest AND every listed
// file AND no unlisted files. Returns Map rel -> sha256.
function verifyCandidate(b) {
  const dir = resolve(b.candidate.dir);
  const sumsPath = join(dir, 'SHA256SUMS.txt');
  if (!existsSync(sumsPath)) fail('candidate SHA256SUMS.txt missing');
  const sumsBuf = readFileSync(sumsPath);
  const mh = sha256Buf(sumsBuf);
  if (mh !== b.candidate.manifestSha256) fail(`candidate manifest mismatch ${mh}`);
  const listed = new Map();
  for (const line of sumsBuf.toString('utf8').split('\n')) {
    if (!line.trim()) continue;
    const m = line.match(/^([0-9a-f]{64})  \.\/(.+)$/);
    if (!m) fail(`candidate manifest malformed line: ${line.slice(0, 80)}`);
    const rel = m[2];
    if (rel.startsWith('/') || rel.split('/').includes('..')) fail(`candidate manifest escaping path: ${rel}`);
    if (listed.has(rel)) fail(`candidate manifest duplicate path: ${rel}`);
    listed.set(rel, m[1]);
  }
  if (!listed.size) fail('candidate manifest empty');
  for (const [rel, expected] of listed) {
    verifyPinnedFile(join(dir, rel), expected, `candidate asset ${rel}`);
  }
  // No unlisted regular files or symlinks anywhere in the tree:
  // an added module/config must not ride along unverified.
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const st = lstatSync(p);
      const rel = relative(dir, p).split(sep).join('/');
      if (st.isSymbolicLink()) fail(`candidate tree symlink refused: ${rel}`);
      if (st.isDirectory()) walk(p);
      else if (rel !== 'SHA256SUMS.txt' && !listed.has(rel)) {
        fail(`candidate tree unlisted file refused: ${rel}`);
      }
    }
  };
  walk(dir);
  // Binding entry table must agree with the manifest, so the two
  // pins cannot drift apart silently.
  for (const [name, e] of Object.entries(b.entries)) {
    if (listed.get(e.rel) !== e.sha256) {
      fail(`entry ${name} pin disagrees with manifest (${e.rel})`);
    }
  }
  return listed;
}
function verifyHooks(b) {
  verifyPinnedFile(b.hooks.formal.script, b.hooks.formal.sha256, 'formal hook script');
  verifyPinnedFile(b.hooks.readonly.script, b.hooks.readonly.sha256, 'readonly hook script');
}
function cleanEnv() {
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('MRB_')) delete env[k];
  delete env.NODE_OPTIONS; delete env.NODE_PATH; delete env.LD_PRELOAD;
  return env;
}
// --- canonical unit verification (bootstrap re-render gate) ---
function renderExpectedUnit(b, envFile) {
  const template = readFileSync(join(guardDir, 'mrb-host.service.template'), 'utf8');
  return template
    .replaceAll('{{GUARD_DIR}}', b.guardDir)
    .replaceAll('{{CONFIG_PATH}}', b.configPath)
    .replaceAll('{{ENV_FILE}}', envFile);
}
// Full canonical verification, identical in strength to the
// install-time gate: regular-file
// (non-symlink) canonical in the pinned render dir with a
// digest-pair name, byte-identical guard-template render,
// and the EnvironmentFile verified by TYPE and CONTENT
// digest (regular file, same-digest pair name, bytes hashing
// to the name digest with the template identity). The
// standalone verify-unit entry therefore proves the same
// thing the installer proves -- not merely render structure.
function verifyCanonicalUnit(b, canonicalPath) {
  if (!canonicalPath) fail('canonical unit path required');
  const p = resolve(canonicalPath);
  if (!existsSync(p)) fail(`canonical unit missing: ${p}`);
  const canonicalStat = lstatSync(p);
  if (canonicalStat.isSymbolicLink() || !canonicalStat.isFile()) {
    fail('canonical unit is not a regular file');
  }
  const renderDir = resolve(b.renderDir);
  const name = p.split(sep).pop();
  const nameMatch = name.match(/^canonical-guard\.([0-9a-f]{16})\.service$/);
  if (dirname(p) !== renderDir || !nameMatch) {
    fail(`canonical must be ${renderDir}/canonical-guard.<16hex>.service`);
  }
  const contentBuf = readFileSync(p);
  const content = contentBuf.toString('utf8');
  const envLines = content.split('\n')
    .filter((l) => l.startsWith('EnvironmentFile='));
  if (envLines.length !== 1) fail('canonical unit must have exactly one EnvironmentFile line');
  const envFile = envLines[0].slice('EnvironmentFile='.length);
  const envName = envFile.split(sep).pop();
  const envMatch = envName.match(/^host-env\.([0-9a-f]{16})\.env$/);
  if (dirname(resolve(envFile)) !== renderDir || !envMatch
      || envMatch[1] !== nameMatch[1]) {
    fail(`canonical EnvironmentFile ${envFile} is not the same-digest host-env pair in the pinned render dir`);
  }
  const expected = renderExpectedUnit(b, envFile);
  if (content !== expected) {
    fail('canonical unit is not byte-identical to guard-template render (Exec/constraint drift refused)');
  }
  const envPath = resolve(envFile);
  if (!existsSync(envPath)) fail(`EnvironmentFile missing: ${envPath}`);
  const envStat = lstatSync(envPath);
  if (envStat.isSymbolicLink() || !envStat.isFile()) {
    fail('EnvironmentFile is not a regular file');
  }
  const templateSha = sha256File(join(guardDir, 'mrb-host.service.template'));
  const envDigest = sha256Buf(Buffer.concat([
    readFileSync(envPath),
    Buffer.from(`template-sha256:${templateSha}\n`, 'utf8'),
  ])).slice(0, 16);
  if (envDigest !== envMatch[1]) {
    fail('EnvironmentFile content digest does not match its file-name digest (env drifted or substituted; re-render the canonical pair)');
  }
  return { sha256: sha256Buf(contentBuf), envFile: envPath,
    env_verified: true };
}
// --- argument pinning helpers ---
// Strict argument surface (audit4 I2): every command has an
// explicit spec of value options, flag options and
// positional count. Duplicate options, unknown options,
// --name=value forms, missing values and excess positionals
// are refused (exit 2) BEFORE any verification or exec, and
// the child argv is CONSTRUCTED from the validated values
// (pinned options always carry the binding value) -- raw
// caller argv is never forwarded, so a repeated carrier /
// config / unit option cannot make the Guard check one
// file while the child reads another.
function parseStrict(label, argv,
  { values = [], flags = [], positionals = 0 } = {}) {
  const opt = new Map(); const flagSet = new Set(); const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const name = /^--([a-z][a-z0-9-]*)$/.exec(tok)?.[1];
      if (!name) {
        fail(`${label}: malformed argument (expected --name `
          + 'value or a known flag)', 2);
      }
      if (flags.includes(name)) {
        if (flagSet.has(name)) {
          fail(`${label}: duplicate argument --${name} refused`, 2);
        }
        flagSet.add(name);
      } else if (values.includes(name)) {
        if (opt.has(name)) {
          fail(`${label}: duplicate argument --${name} refused`, 2);
        }
        if (argv[i + 1] === undefined) {
          fail(`${label}: argument --${name} requires a value`, 2);
        }
        opt.set(name, argv[++i]);
      } else {
        fail(`${label}: unknown argument --${name} refused`, 2);
      }
    } else {
      if (pos.length >= positionals) {
        fail(`${label}: unexpected positional argument refused`, 2);
      }
      pos.push(tok);
    }
  }
  return { opt, flags: flagSet, pos };
}
// A pinned option: supplied value must equal the binding
// value (path options compare resolved); the constructed
// child argv always carries the binding value itself.
function pinnedValue(parsed, name, expected,
  { path = true, inject = true } = {}) {
  const v = parsed.opt.get(name);
  if (v !== undefined
      && v !== expected
      && !(path && resolve(v) === resolve(expected))) {
    fail(`argument --${name} != pinned ${expected}`, 2);
  }
  return (v !== undefined || inject) ? expected : undefined;
}
// The carrier path is fixed to the binding for every
// carrier-bearing branch (reconcile carrier-check/bootstrap,
// manage-systemd): a caller-supplied --carrier must name
// exactly the binding file, and the child always receives
// the binding path even when the caller omitted it. With no
// binding carrier, a supplied --carrier is refused rather
// than trusted.
function pinnedCarrier(b, parsed) {
  const bound = b.watcher?.carrierFile || null;
  const v = parsed.opt.get('carrier');
  if (!bound) {
    if (v !== undefined) {
      fail('argument --carrier refused: binding carries no '
        + 'watcher.carrierFile to pin it against', 2);
    }
    return undefined;
  }
  return pinnedValue(parsed, 'carrier', bound);
}
function buildArgs(pos, pairs, flagSet = new Set()) {
  const out = [...pos];
  for (const [name, value] of pairs) {
    if (value !== undefined) out.push(`--${name}`, value);
  }
  for (const name of flagSet) out.push(`--${name}`);
  return out;
}
function execPinned(b, name, args) {
  verifyGuardAssets(b);
  verifyCandidate(b);
  const e = b.entries[name];
  if (!e) fail(`unknown entry ${name}`, 2);
  const p = resolve(b.candidate.dir, e.rel);
  const child = spawn(process.execPath, [p, ...args],
    { stdio: 'inherit', env: cleanEnv() });
  const fwd = (sig) => () => { try { child.kill(sig); } catch { /* gone */ } };
  for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(sig, fwd(sig));
  child.on('error', (err) => { console.error(`launcher spawn failed: ${err.message}`); process.exit(4); });
  child.on('exit', (code, signal) => {
    if (signal) {
      // Child died by signal: report 128+signo, never success.
      const signo = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15, SIGKILL: 9 }[signal] || 1;
      process.exit(128 + signo);
    }
    process.exit(code === null ? 4 : code);
  });
}

const [cmd, ...rest] = process.argv.slice(2);
const b = loadBinding();
switch (cmd) {
  case 'verify-binding': {
    parseStrict('verify-binding', rest);
    verifyGuardAssets(b);
    const listed = verifyCandidate(b);
    verifyHooks(b);
    verifyPinnedFile(join(guardDir, 'CHARTER.md'), b.guard.charterSha256, 'charter');
    console.log(JSON.stringify({ ok: true, relation: b.relation, relationId: b.relationId, unit: b.unit.name,
      candidateManifest: b.candidate.manifestSha256, checker: b.checker.sha256,
      candidateAssets: listed.size, entries: Object.keys(b.entries),
      launcher: b.guard.launcherSha256 }));
    break;
  }
  case 'verify-unit': {
    const parsed = parseStrict('verify-unit', rest,
      { positionals: 1 });
    if (parsed.pos.length !== 1) {
      fail('usage: launcher verify-unit <canonical.service>', 2);
    }
    verifyGuardAssets(b);
    const v = verifyCanonicalUnit(b, parsed.pos[0]);
    console.log(JSON.stringify({ ok: true, unit: b.unit.name,
      sha256: v.sha256, env_file: v.envFile,
      env_verified: true, level: 'full' }));
    break;
  }
  case 'precondition':
  case 'host': {
    // Positional config path, pinned; the child receives
    // the binding path, not the caller's spelling of it.
    const parsed = parseStrict(cmd, rest, { positionals: 1 });
    if (parsed.pos.length !== 1) {
      fail(`usage: launcher ${cmd} <config.json>`, 2);
    }
    if (resolve(parsed.pos[0]) !== resolve(b.configPath)) {
      fail(`${cmd} config != pinned ${b.configPath}`, 2);
    }
    execPinned(b, cmd, [b.configPath]);
    break;
  }
  case 'reconcile': {
    const mode = rest[0];
    if (!['evaluate', 'detector', 'claim', 'verify', 'release',
      'bootstrap', 'carrier-check', 'first-install-check',
      'permissions-check',
      'first-install-migration-confirm'].includes(mode)) {
      fail(`reconcile mode not on formal surface: ${mode}`, 2);
    }
    // Per-mode option surface: carrier/canonical/key/token
    // options exist only where the mode consumes them.
    const values = ['config', 'unit'];
    if (mode === 'carrier-check' || mode === 'bootstrap') {
      values.push('carrier');
    }
    if (mode === 'bootstrap') values.push('canonical');
    if (mode === 'claim') values.push('key', 'generation');
    if (mode === 'verify' || mode === 'release') {
      values.push('token');
    }
    // Audit5 I4: explicit migration confirmation is an
    // operator act reachable via the Guard (still requires
    // naming the full relation_id; reconcile re-checks it
    // and refuses paused/hold/expired/blocked relations (any non-running desired state)). It is
    // never invoked by the automatic Hook paths.
    if (mode === 'first-install-migration-confirm') {
      values.push('confirm-relation');
    }
    const parsed = parseStrict(`reconcile ${mode}`,
      rest.slice(1), { values });
    const pairs = [
      ['config', pinnedValue(parsed, 'config', b.configPath)],
      ['unit', pinnedValue(parsed, 'unit', b.unit.name,
        { path: false })],
    ];
    if (values.includes('carrier')) {
      pairs.push(['carrier', pinnedCarrier(b, parsed)]);
    }
    if (mode === 'bootstrap') {
      verifyGuardAssets(b);
      const canonical = parsed.opt.get('canonical');
      verifyCanonicalUnit(b, canonical);
      pairs.push(['canonical', resolve(canonical)]);
    }
    for (const name of ['key', 'generation', 'token', 'confirm-relation']) {
      if (parsed.opt.has(name)) {
        pairs.push([name, parsed.opt.get(name)]);
      }
    }
    execPinned(b, 'reconcile', buildArgs([mode], pairs));
    break;
  }
  case 'manage-systemd': {
    const sub = rest[0];
    if (!['status', 'start', 'stop', 'pause', 'resume', 'restart', 'reinstall', 'clear-fatal'].includes(sub)) {
      fail(`manage-systemd command not on formal surface: ${sub}`, 2);
    }
    const parsed = parseStrict(`manage-systemd ${sub}`,
      rest.slice(1), {
        values: ['config', 'unit', 'canonical', 'carrier'],
        flags: ['no-start', 'confirm-clear-fatal'],
      });
    if (parsed.flags.has('no-start') && sub !== 'reinstall') {
      fail('--no-start only allowed for manage-systemd reinstall', 2);
    }
    if (parsed.flags.has('confirm-clear-fatal')
        && sub !== 'clear-fatal') {
      fail('--confirm-clear-fatal only allowed for '
        + 'manage-systemd clear-fatal', 2);
    }
    const pairs = [
      ['config', pinnedValue(parsed, 'config', b.configPath)],
      ['unit', pinnedValue(parsed, 'unit', b.unit.name,
        { path: false })],
      // Carrier self-selection is narrowed to the fixed
      // binding path (audit4 I2): supplied must equal it,
      // absent is injected, duplicates already refused.
      ['carrier', pinnedCarrier(b, parsed)],
    ];
    const canonical = parsed.opt.get('canonical');
    if (canonical !== undefined) {
      verifyGuardAssets(b);
      verifyCanonicalUnit(b, canonical);
      pairs.push(['canonical', resolve(canonical)]);
    }
    execPinned(b, 'manageSystemd',
      buildArgs([sub], pairs, parsed.flags));
    break;
  }
  case 'manage': {
    const sub = rest[0];
    const allowed = ['status', 'precheck', 'adopt', 'migrate-stock',
      'systemd-status', 'systemd-start', 'systemd-stop', 'systemd-pause',
      'systemd-resume', 'systemd-restart', 'systemd-reinstall', 'clear-fatal'];
    if (!allowed.includes(sub)) {
      fail(`manage command not on formal surface: ${sub} ` +
        '(supervisor start/worker-brief/rollback/switch/init/pair/rotate ' +
        'need separate owner decision; systemd-* is the formal lifecycle surface)', 2);
    }
    const labelSubs = ['precheck', 'adopt', 'migrate-stock'];
    const values = ['deployment', 'unit', 'canonical'];
    if (sub === 'adopt' || sub === 'migrate-stock') {
      values.push('confirm');
    }
    const parsed = parseStrict(`manage ${sub}`, rest.slice(1), {
      values,
      flags: ['no-start', 'confirm-clear-fatal'],
      positionals: labelSubs.includes(sub) ? 1 : 0,
    });
    if (parsed.flags.has('no-start')
        && sub !== 'systemd-reinstall') {
      fail('--no-start only allowed for manage systemd-reinstall', 2);
    }
    if (parsed.flags.has('confirm-clear-fatal')
        && sub !== 'clear-fatal') {
      fail('--confirm-clear-fatal only allowed for '
        + 'manage clear-fatal', 2);
    }
    const pairs = [
      ['deployment',
        pinnedValue(parsed, 'deployment', b.deploymentDir)],
      ['unit', pinnedValue(parsed, 'unit', b.unit.name,
        { path: false, inject: false })],
    ];
    const canonical = parsed.opt.get('canonical');
    if (canonical !== undefined) {
      verifyGuardAssets(b);
      verifyCanonicalUnit(b, canonical);
      pairs.push(['canonical', resolve(canonical)]);
    }
    // adopt (historical identity adoption) and
    // migrate-stock (authority-fact stock migration via
    // adoptGenesis) are different operations; BOTH confirm
    // against the FULL relation_id, matching the inner manage
    // entry. Confirming the short relation key is refused here
    // (exit 2, before exec) and would also be refused inside.
    if (sub === 'adopt' || sub === 'migrate-stock') {
      if (parsed.opt.get('confirm') !== b.relationId) {
        fail(`${sub} --confirm must name the pinned full relation_id ${b.relationId} (not the short relation key ${b.relation})`, 2);
      }
      pairs.push(['confirm', b.relationId]);
    }
    execPinned(b, 'manage',
      buildArgs([sub, ...parsed.pos], pairs, parsed.flags));
    break;
  }
  case 'watch': {
    const parsed = parseStrict('watch', rest, {
      values: ['exchange-dir', 'log', 'session-id', 'window-id',
        'worker-id', 'timeout-ms', 'inline-max'],
    });
    const pairs = [
      ['exchange-dir',
        pinnedValue(parsed, 'exchange-dir', b.exchangeDir)],
      ['log', pinnedValue(parsed, 'log',
        join(b.runDir, 'watch.log'))],
      ['session-id', pinnedValue(parsed, 'session-id',
        b.watcher.sessionId, { path: false })],
      ['window-id', pinnedValue(parsed, 'window-id',
        b.watcher.windowId, { path: false })],
      ['worker-id', pinnedValue(parsed, 'worker-id',
        b.watcher.workerId, { path: false })],
      ['timeout-ms', pinnedValue(parsed, 'timeout-ms',
        '3600000', { path: false })],
    ];
    if (parsed.opt.has('inline-max')) {
      pairs.push(['inline-max', parsed.opt.get('inline-max')]);
    }
    execPinned(b, 'watch', buildArgs([], pairs));
    break;
  }
  case 'respond':
  case 'proactive': {
    const values = cmd === 'respond'
      ? ['exchange-dir', 'turn-id', 'ops-file', 'quote',
        'content', 'content-file', 'image', 'file', 'voice',
        'video']
      : ['exchange-dir', 'trigger-id', 'assoc-msg-id',
        'assoc-event-id', 'assoc-wall', 'ops-file', 'markdown',
        'content', 'image', 'file', 'voice', 'video',
        'unit-ids', 'source', 'timeout-ms'];
    const parsed = parseStrict(cmd, rest, {
      values,
      flags: cmd === 'respond' ? ['markdown'] : [],
    });
    const pairs = [['exchange-dir',
      pinnedValue(parsed, 'exchange-dir', b.exchangeDir)]];
    for (const name of values.slice(1)) {
      if (parsed.opt.has(name)) {
        pairs.push([name, parsed.opt.get(name)]);
      }
    }
    execPinned(b, cmd, buildArgs([], pairs, parsed.flags));
    break;
  }
  case 'fetch-media': {
    const parsed = parseStrict('fetch-media', rest, {
      // exchange-dir rides along in the worker-brief base
      // command; pinned when supplied, never injected.
      values: ['exchange-dir', 'url', 'out', 'timeout-ms',
        'max-bytes'],
      flags: ['allow-direct'],
    });
    const out = parsed.opt.get('out');
    if (out !== undefined) {
      const assets = resolve(join(b.runDir, 'assets'));
      if (!resolve(out).startsWith(assets + sep)) {
        fail(`fetch-media --out outside pinned assets dir: ${out}`, 2);
      }
    }
    const pairs = [['exchange-dir',
      pinnedValue(parsed, 'exchange-dir', b.exchangeDir,
        { inject: false })]];
    for (const name of ['url', 'out', 'timeout-ms', 'max-bytes']) {
      if (parsed.opt.has(name)) {
        pairs.push([name, parsed.opt.get(name)]);
      }
    }
    execPinned(b, 'fetchMedia',
      buildArgs([], pairs, parsed.flags));
    break;
  }
  case 'rollback-check': {
    // Guards OLD/frozen entry only. Never candidate ExecCondition.
    const parsed = parseStrict('rollback-check', rest, {
      values: ['run-dir', 'config', 'deadline-wall',
        'authorization-id', 'now-ms'],
      flags: ['exec-condition', 'require-quiesced', 'human'],
    });
    verifyGuardAssets(b);
    const pairs = [];
    for (const name of ['run-dir', 'config', 'deadline-wall',
      'authorization-id', 'now-ms']) {
      if (parsed.opt.has(name)) {
        pairs.push([name, parsed.opt.get(name)]);
      }
    }
    const r = spawnSync(process.execPath,
      [b.checker.path, ...buildArgs([], pairs, parsed.flags)],
      { stdio: 'inherit', env: cleanEnv() });
    process.exit(r.status === null ? 4 : r.status);
  }
  default:
    console.error('usage: launcher.mjs verify-binding|verify-unit|precondition|host|reconcile|manage|manage-systemd|watch|respond|proactive|fetch-media|rollback-check [args...]');
    process.exit(2);
}
