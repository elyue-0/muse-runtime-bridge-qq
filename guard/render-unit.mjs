#!/usr/bin/env node
// MRB formal canonical unit renderer (deployment-final
// candidate, not a production release).
// Renders ONLY from the template + binding adjacent to this file
// in the guard directory. The deployment-prep candidate's
// --binding/--template re-pointing options are DELETED: no
// argument or environment variable can substitute another
// template or binding. --out/--env-file must be the pinned
// render-dir versioned pair (canonical-guard.<digest>.service /
// host-env.<digest>.env, same digest), so a render cannot be
// written over the installed unit or an unrelated path.
// Invoke as `node -- render-unit.mjs ...`: bare `node
// render-unit.mjs --env-file ...` lets Node itself consume
// --env-file as a Node option before the script sees it.
// Writes atomically (tmp + rename, mode 444: rendered canonical
// units are immutable versioned artifacts). Refuses to overwrite
// an existing file with different content. Never installs to
// /etc itself: installation stays with reconcile bootstrap via
// the launcher, which re-verifies the canonical bytes against a
// fresh guard render before exec, and the formal Hook verifies
// the installed unit byte-for-byte afterwards.
import { readFileSync, writeFileSync, existsSync, renameSync, chmodSync, lstatSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const guardDir = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = {};
for (let i = 0; i < args.length; i += 2) {
  if (!args[i].startsWith('--') || args[i + 1] === undefined) {
    console.error('usage: render-unit.mjs --out <path> --env-file <path>');
    process.exit(2);
  }
  const k = args[i].slice(2);
  if (k in opt) {
    console.error(`render-unit: duplicate argument --${k} refused`);
    process.exit(2);
  }
  opt[k] = args[i + 1];
}
for (const k of Object.keys(opt)) {
  if (!['out', 'env-file'].includes(k)) {
    console.error(`render HOLD: option --${k} not on formal surface (binding/template are guard-adjacent only)`);
    process.exit(2);
  }
}
if (!opt.out || !opt['env-file']) {
  console.error('usage: render-unit.mjs --out <path> --env-file <path>');
  process.exit(2);
}
const binding = JSON.parse(readFileSync(join(guardDir, 'binding.json'), 'utf8'));
if (binding.schema !== 'mrb-guard-binding/1') {
  console.error('render HOLD: binding schema mismatch'); process.exit(4);
}
if (resolve(binding.guardDir) !== resolve(guardDir)) {
  console.error('render HOLD: binding guardDir != renderer dir'); process.exit(4);
}
const renderDir = resolve(binding.renderDir);
const outPath = resolve(opt.out);
const envPath = resolve(opt['env-file']);
const outName = outPath.split(sep).pop();
const envName = envPath.split(sep).pop();
const outM = outName.match(/^canonical-guard\.([0-9a-f]{16})\.service$/);
const envM = envName.match(/^host-env\.([0-9a-f]{16})\.env$/);
if (dirname(outPath) !== renderDir || !outM) {
  console.error(`render HOLD: --out must be ${renderDir}/canonical-guard.<16hex>.service`);
  process.exit(4);
}
if (dirname(envPath) !== renderDir || !envM || envM[1] !== outM[1]) {
  console.error('render HOLD: --env-file must be the same-digest host-env.<digest>.env in the render dir');
  process.exit(4);
}
const template = readFileSync(join(guardDir, 'mrb-host.service.template'), 'utf8');
const th = createHash('sha256').update(template).digest('hex');
if (th !== binding.unit.templateSha256) {
  console.error(`render HOLD: template hash ${th} != pinned ${binding.unit.templateSha256}`);
  process.exit(4);
}
const rendered = template
  .replaceAll('{{GUARD_DIR}}', binding.guardDir)
  .replaceAll('{{CONFIG_PATH}}', binding.configPath)
  .replaceAll('{{ENV_FILE}}', envPath);
const required = [
  `ExecCondition=/usr/bin/node ${binding.guardDir}/launcher.mjs precondition ${binding.configPath}`,
  `ExecStart=/usr/bin/node ${binding.guardDir}/launcher.mjs host ${binding.configPath}`,
  'Restart=always', 'RestartSec=2', 'RestartPreventExitStatus=3 4',
  'StartLimitIntervalSec=300', 'StartLimitBurst=10', 'MemoryMax=512M',
  'KillMode=control-group', 'TimeoutStopSec=15', 'WantedBy=multi-user.target',
];
for (const line of required) {
  if (!rendered.split('\n').includes(line)) {
    console.error(`render HOLD: missing constraint line: ${line}`); process.exit(4);
  }
}
if (/\{\{[A-Z_]+\}\}/.test(rendered)) { console.error('render HOLD: unsubstituted placeholder'); process.exit(4); }
if (/formal-v1|q7-capability|candidate-recovery/.test(rendered)) {
  console.error('render HOLD: rendered unit points into a code tree'); process.exit(4);
}
const digest = createHash('sha256').update(rendered).digest('hex');
if (existsSync(outPath)) {
  if (lstatSync(outPath).isSymbolicLink()) {
    console.error('render HOLD: --out is a symlink'); process.exit(4);
  }
  const cur = createHash('sha256').update(readFileSync(outPath)).digest('hex');
  if (cur !== digest) {
    console.error('render HOLD: existing canonical differs from guard render; refusing overwrite');
    process.exit(4);
  }
  console.log(JSON.stringify({ ok: true, out: outPath, sha256: digest, unit: binding.unit.name, reused: true }));
  process.exit(0);
}
const tmp = `${outPath}.tmp-${process.pid}`;
writeFileSync(tmp, rendered, { mode: 0o444 });
chmodSync(tmp, 0o444);
// Audit9 I3: canonical render is a durable commit --
// content sync before rename, directory sync after; a
// refusal is a HOLD, never a reported render that a
// crash could silently lose or revert.
try {
  const fd = openSync(tmp, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, outPath);
  const dfd = openSync(dirname(outPath), 'r');
  try { fsyncSync(dfd); } finally { closeSync(dfd); }
} catch (e) {
  console.error(`render HOLD: canonical durability unproven: ${e.code || e.message}`);
  process.exit(4);
}
console.log(JSON.stringify({ ok: true, out: outPath, sha256: digest, unit: binding.unit.name }));
