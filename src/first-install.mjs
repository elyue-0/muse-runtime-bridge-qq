// Minimal first-install gate: automatic recovery (detector /
// bootstrap) must not perform the first systemd install by
// itself before the owner has approved it. A completion
// record in the exchange directory is written ONLY by an
// explicit management act that observed the unit ACTIVE
// (manage systemd-start/resume/restart, or an explicit
// bootstrap invocation flagged as such). While no valid
// record exists, a missing unit is report-only
// first-install-pending: the detector stays silent and
// bootstrap refuses. Instances predating the marker unlock
// by one explicit systemd-start (already-active counts).
import { readFileSync, writeFileSync, existsSync, mkdirSync,
  renameSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { join } from 'node:path';

export const FIRST_INSTALL_MARKER = 'mrb.first-install-complete.json';
export const FIRST_INSTALL_SOURCES = [
  'explicit-systemd-start', 'systemd-start',
  'systemd-start-already-active', 'systemd-resume',
  'systemd-restart', 'bootstrap-explicit',
];

export function firstInstallState(exchangeDir, { unit = null } = {}) {
  const path = join(exchangeDir, FIRST_INSTALL_MARKER);
  if (!existsSync(path)) return { complete: false, source: null, path };
  let rec;
  try { rec = JSON.parse(readFileSync(path, 'utf8')); }
  catch { return { complete: false, source: null, path, reason: 'marker-corrupt' }; }
  const ok = rec && rec.version === 1
    && FIRST_INSTALL_SOURCES.includes(rec.source)
    && Number.isFinite(rec.wall) && rec.wall > 0
    && typeof rec.unit === 'string' && rec.unit
    && (!unit || rec.unit === unit);
  return ok
    ? { complete: true, source: rec.source, unit: rec.unit,
        wall: rec.wall, path }
    : { complete: false, source: null, path, reason: 'marker-invalid' };
}

export function writeFirstInstallComplete(exchangeDir,
  { unit, source, now = Date.now() } = {}) {
  if (!unit || !FIRST_INSTALL_SOURCES.includes(source)) {
    return { written: false, reason: 'invalid-first-install-record' };
  }
  const cur = firstInstallState(exchangeDir, { unit });
  if (cur.complete) return { written: false, already: true, source: cur.source };
  mkdirSync(exchangeDir, { recursive: true });
  const path = join(exchangeDir, FIRST_INSTALL_MARKER);
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(
    { version: 1, unit, source, wall: now }, null, 2) + '\n',
    { mode: 0o600 });
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, path);
  try {
    const dfd = openSync(exchangeDir, 'r'); fsyncSync(dfd); closeSync(dfd);
  } catch { /* rename already done */ }
  return { written: true, source };
}
