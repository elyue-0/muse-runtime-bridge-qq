#!/usr/bin/env node
// Clone-and-verify entry: environment checks + offline tests +
// release-manifest/hash verification + sensitive-pattern scan.
// Missing FILE-LIST.txt / SHA256SUMS.txt is an explicit ERROR
// (exit 2), never a silent pass: an unmanifested tree cannot be
// verified. Proves the offline shell only; it does NOT prove the
// real QQ/systemd/Side Chat/Hook loop (docs/known-limitations.md).
import { spawnSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let failed = false;
const major = Number(process.versions.node.split('.')[0]);
console.log(`node ${process.versions.node} ${major >= 22 ? 'ok' : 'TOO OLD (>=22 required)'}`);
if (major < 22) failed = true;
const wsOk = typeof WebSocket === 'function';
console.log(`global WebSocket ${wsOk ? 'ok' : 'MISSING (Node >=22 required)'}`);
if (!wsOk) failed = true;
console.log(`platform ${process.platform} (Linux + systemd + root required for deployment; tests are offline)`);

// --- manifest + hashes (hard requirement) ---
const listPath = join(root, 'FILE-LIST.txt');
const sumsPath = join(root, 'SHA256SUMS.txt');
if (!existsSync(listPath) || !existsSync(sumsPath)) {
  console.error('verify ERROR: FILE-LIST.txt and/or SHA256SUMS.txt missing; '
    + 'refusing to claim verification of an unmanifested tree');
  process.exit(2);
}
const listed = readFileSync(listPath, 'utf8').split('\n')
  .map((s) => s.trim()).filter(Boolean);
const sums = new Map();
for (const line of readFileSync(sumsPath, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  const m = line.match(/^([0-9a-f]{64})  (?:\.\/)?(.+)$/);
  if (!m) { console.error(`verify FAIL: malformed SHA256SUMS line: ${line.slice(0, 80)}`); failed = true; continue; }
  if (sums.has(m[2])) { console.error(`verify FAIL: duplicate SHA256SUMS path ${m[2]}`); failed = true; }
  sums.set(m[2], m[1]);
}
let hashBad = 0;
for (const rel of listed) {
  const p = join(root, rel);
  if (!existsSync(p)) { console.error(`verify FAIL: listed file missing: ${rel}`); hashBad++; continue; }
  if (rel === 'SHA256SUMS.txt') continue; // cannot hash itself
  const expected = sums.get(rel);
  if (!expected) { console.error(`verify FAIL: no SHA256SUMS entry for ${rel}`); hashBad++; continue; }
  const actual = createHash('sha256').update(readFileSync(p)).digest('hex');
  if (actual !== expected) { console.error(`verify FAIL: hash mismatch ${rel}`); hashBad++; }
}
console.log(`manifest: ${listed.length} files listed, ${sums.size} hashes, ${hashBad} bad`);
if (hashBad || !listed.length) failed = true;

// --- sensitive-pattern scan over the manifest ---
const scan = spawnSync('bash', [join(root, 'scripts/ci-scan.sh'), 'FILE-LIST.txt'],
  { cwd: root, stdio: 'inherit' });
console.log(`ci-scan: exit ${scan.status}`);
if (scan.status !== 0) failed = true;

// --- offline tests (complete suite, same as `npm test`) ---
const testEntries = [
  'test/run-tests.mjs',
  'test/int-f01-01.mjs',
  'test/must-fix.test.mjs',
  'test/qr-scan.test.mjs',
];
for (const rel of testEntries) {
  const entry = join(root, rel);
  if (!existsSync(entry)) {
    console.error(`verify ERROR: ${rel} missing`);
    process.exit(2);
  }
  const t = spawnSync(process.execPath, [entry], { cwd: root, stdio: 'inherit' });
  console.log(`tests ${rel}: exit ${t.status}`);
  if (t.status !== 0) failed = true;
}

console.log(failed ? 'verify FAIL'
  : 'verify PASS (offline shell + manifest + scan only; real QQ/systemd/carrier loop not proven here)');
process.exit(failed ? 1 : 0);
