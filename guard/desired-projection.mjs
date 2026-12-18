#!/usr/bin/env node
// joint closeout: desired-state PROJECTION builder
// (not a production release).
//
// Why this exists (dep02 residual R-1): install-unit-only.mjs
// consumes a read-only JSON desired-state file, but that file must
// never become a self-invented authority. The authoritative pause
// facts are, in order:
//   1. exchange/mrb.stop-requested       (persistent pause witness)
//   2. exchange/mrb.authorization-epoch.json with reason="pause"
//   3. the candidate authority gate as read through the formal
//      entry shape `launcher reconcile evaluate --unit <unit>
//      --config <config>` (desired / stop_requested / auth_epoch /
//      deadline_wall), a pure-read projection of those facts.
// Pre-migration subtlety (joint-drill evidence): on a pure legacy
// relation the candidate gate reports desired="hold" (authorization
// record absent, legacy-migration class) even though the operator
// pause witnesses 1+2 are landed and stop_requested=true. That
// hold is STRICTER than paused (never running), but evaluate does
// not expose the hold reasons, so hold alone cannot distinguish
// legacy-pending from corruption. Therefore desired="hold" is
// accepted ONLY together with a strict precheck pre-migration
// admission file (formal-strict, admission=true, legacy mapping
// pass) proving the pure-legacy shape; desired="paused" (the
// post-migration gate shape) needs no precheck file. In both cases
// the projection's desired="paused" names the OPERATOR desired
// state from witnesses 1+2, not gate eligibility.
// This tool only DERIVES the install job's snapshot file from
// 1+2+3 (+ precheck admission when hold) plus the continuity
// counters (generation, ledger anchor). It refuses (HOLD exit 4,
// writes nothing) unless the witnesses agree. The projection is a snapshot for byte-identity
// checking during the install job, not a new state source: the
// window procedure re-runs evaluate + this builder immediately
// before install and again after install/migration, and aborts on
// any drift. A stale or hand-written projection therefore cannot
// authorize an install by itself; at most it can fail the job.
//
// Usage:
//   desired-projection.mjs --exchange-dir <dir> --run-dir <dir>
//     --evaluate-file <launcher reconcile evaluate JSON output>
//     [--precheck-file <strict precheck JSON, required if hold>]
//     --out <renderDir/desired-state.projection.json>
// Exit codes: 0 ok, 2 usage, 4 HOLD.
import {
  readFileSync, writeFileSync, existsSync, renameSync, chmodSync,
  openSync, fsyncSync, closeSync, lstatSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';

const sha = (buf) => createHash('sha256').update(buf).digest('hex');
function hold(reason) {
  console.log(JSON.stringify({ ok: false, hold: true, reason }));
  console.error(`desired-projection HOLD: ${reason}`);
  process.exit(4);
}
const args = process.argv.slice(2);
const opt = {};
for (let i = 0; i < args.length; i += 2) {
  if (!args[i].startsWith('--') || args[i + 1] === undefined) {
    console.error('usage: desired-projection.mjs --exchange-dir <dir> --run-dir <dir> --evaluate-file <json> --out <path>');
    process.exit(2);
  }
  const k = args[i].slice(2);
  if (k in opt) { // duplicate never last-wins (carrier/config re-point guard)
    console.error(`desired-projection: duplicate argument --${k} refused`);
    process.exit(2);
  }
  opt[k] = args[i + 1];
}
for (const k of ['exchange-dir', 'run-dir', 'evaluate-file', 'out']) {
  if (!opt[k]) {
    console.error(`usage: --${k} required`);
    process.exit(2);
  }
}
const ex = resolve(opt['exchange-dir']);
const runDir = resolve(opt['run-dir']);
const out = resolve(opt.out);
if (join(runDir, 'exchange') !== ex) {
  hold(`exchange-dir ${ex} is not <run-dir>/exchange`);
}

function readJsonFile(path, what) {
  if (!existsSync(path)) hold(`${what} missing: ${path}`);
  if (lstatSync(path).isSymbolicLink()) hold(`${what} is a symlink: ${path}`);
  const raw = readFileSync(path);
  let parsed;
  try { parsed = JSON.parse(raw.toString('utf8')); }
  catch { hold(`${what} is not JSON: ${path}`); }
  return { raw, sha256: sha(raw), parsed };
}

// 1+2: authoritative pause witnesses.
const stopPath = join(ex, 'mrb.stop-requested');
if (!existsSync(stopPath)) {
  hold('mrb.stop-requested absent: no authoritative pause witness, refusing to project desired=paused');
}
if (lstatSync(stopPath).isSymbolicLink()) hold('mrb.stop-requested is a symlink');
const stopRaw = readFileSync(stopPath);
let stopParsed = null;
try { stopParsed = JSON.parse(stopRaw.toString('utf8')); } catch { /* witness presence is the fact; body is evidence */ }
const epochFile = readJsonFile(join(ex, 'mrb.authorization-epoch.json'), 'authorization-epoch');
if (epochFile.parsed.reason !== 'pause') {
  hold(`authorization epoch reason=${epochFile.parsed.reason} != pause`);
}
if (!Number.isInteger(epochFile.parsed.epoch)) hold('authorization epoch not an integer');

// 3: evaluate projection of the authority gate (formal entry shape).
const evFile = readJsonFile(resolve(opt['evaluate-file']), 'evaluate output');
const ev = evFile.parsed;
let precheckFile = null;
if (opt['precheck-file']) {
  precheckFile = readJsonFile(resolve(opt['precheck-file']), 'precheck output');
  const pc = precheckFile.parsed;
  const mapping = (pc.checks || []).find((c) => c.id === 'legacy-authorization-mapping');
  if (!(pc.decision === 'pass' && pc.mode === 'formal-strict'
      && pc.admission === true && mapping?.status === 'pass')) {
    hold('precheck file is not a formal-strict admission with legacy mapping pass');
  }
}
if (ev.desired === 'hold' && !precheckFile) {
  hold('evaluate desired=hold without strict precheck admission evidence: cannot distinguish legacy-migration-pending from corruption');
}
if (!['paused', 'hold'].includes(ev.desired)) {
  hold(`evaluate desired=${ev.desired} not in {paused, hold+precheck-admission}`);
}
if ((ev.divergences || []).some((d) => d.kind === 'host-stop')) {
  hold('evaluate reports host-stop divergence; host not reliably stopped');
}
if (ev.stop_requested !== true) hold('evaluate stop_requested != true');
if (ev.auth_epoch !== epochFile.parsed.epoch) {
  hold(`evaluate auth_epoch=${ev.auth_epoch} != epoch file ${epochFile.parsed.epoch}`);
}
if (!Number.isInteger(ev.deadline_wall)) hold('evaluate deadline_wall missing/not integer');
if (ev.expired === true) hold('evaluate expired=true; paused projection refused for an expired tenure');

// Continuity counters carried into the snapshot so the install
// job's byte-identity check covers more than the desired field.
const stateFile = readJsonFile(join(ex, 'mrb.reconcile-state.json'), 'reconcile-state');
if (!Number.isInteger(stateFile.parsed.generation)) hold('reconcile generation not an integer');
const anchorFile = readJsonFile(join(runDir, 'mrb.anchor.json'), 'ledger anchor');
if (!Number.isInteger(anchorFile.parsed.seq)
    || !/^[0-9a-f]{64}$/.test(anchorFile.parsed.hash || '')) {
  hold('ledger anchor seq/hash malformed');
}

const projection = {
  schema: 'mrb-desired-state-projection/1',
  desired: 'paused',
  stopRequested: true,
  epoch: epochFile.parsed.epoch,
  epochReason: 'pause',
  generation: stateFile.parsed.generation,
  ledgerSeq: anchorFile.parsed.seq,
  ledgerHash: anchorFile.parsed.hash,
  deadlineWall: ev.deadline_wall,
  authority: {
    kind: 'stop-requested+epoch+evaluate-projection',
    evaluateDesired: ev.desired,
    precheckSha256: precheckFile ? precheckFile.sha256 : null,
    stopRequestedSha256: sha(stopRaw),
    stopRequestedWall: Number.isInteger(stopParsed?.wall) ? stopParsed.wall : null,
    epochFileSha256: epochFile.sha256,
    evaluateSha256: evFile.sha256,
    evaluateStructuralHash: ev.structural_hash ?? null,
    note: 'derived snapshot only; authority is stop-requested + epoch(reason=pause) + authority gate via launcher reconcile evaluate',
  },
};
const bytes = Buffer.from(JSON.stringify(projection, null, 2) + '\n');
const tmp = `${out}.tmp-${process.pid}`;
writeFileSync(tmp, bytes, { mode: 0o600 });
chmodSync(tmp, 0o600);
const fd = openSync(tmp, 'r');
try { fsyncSync(fd); } finally { closeSync(fd); }
renameSync(tmp, out);
const dfd = openSync(dirname(out), 'r');
try { fsyncSync(dfd); } finally { closeSync(dfd); }
console.log(JSON.stringify({
  ok: true, out, sha256: sha(bytes), desired: 'paused',
  stopRequested: true, epoch: projection.epoch,
  generation: projection.generation,
  ledgerSeq: projection.ledgerSeq, deadlineWall: projection.deadlineWall,
}));
