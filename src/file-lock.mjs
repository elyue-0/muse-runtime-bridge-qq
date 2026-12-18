// Kernel flock: the ONE mutual-exclusion primitive (same mature
// primitive as tenure). The lock file is never unlinked (inode =
// lock identity); the holder opens it and a short-lived
// `flock -w` helper locks the inherited fd; closing the fd or
// process death (incl. SIGKILL) releases in-kernel. No owner
// files, no PID liveness judgment, no timeout reclaim of a live
// holder, no wall-clock mutual exclusion. flock unavailable
// fails closed. Nested acquisition of the SAME lock by one
// process is a programming error and times out loudly.
// Lock ordering (global, no inversion): deployment lock ->
// per-relation management lock -> termination lock -> epoch /
// allocation / claim locks. No path acquires in reverse.
import { mkdirSync, openSync, closeSync } from 'node:fs';
import { dirname } from 'node:path';
import { spawnSync } from 'node:child_process';

export function acquireFileLock(lock, waitSec = 10) {
  const lockPath = `${lock}.flock`;
  mkdirSync(dirname(lockPath), { recursive: true });
  const fd = openSync(lockPath, 'a+');
  const r = spawnSync('flock', ['-w', String(waitSec), '3'],
    { stdio: ['ignore', 'ignore', 'pipe', fd], encoding: 'utf8' });
  if (r.status !== 0) {
    try { closeSync(fd); } catch { /* not held */ }
    throw new Error(`MRB-E-FLOCK: ${lockPath} status=${r.status} ${r.stderr || ''}`);
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    try { closeSync(fd); } catch { /* released in-kernel */ }
  };
}
export function withFileLock(lock, fn, waitSec = 10) {
  const release = acquireFileLock(lock, waitSec);
  try { return fn(); } finally { release(); }
}
