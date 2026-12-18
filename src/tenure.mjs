// mrb-converged R5 · Tenure: ONE mature exclusive primitive.
//
// The target environment (this VM class) has util-linux flock, so
// tenure is flock and only flock. The lease backend, the guard
// coordination layer, the holder watchdog process, the sidecar
// token and the takeover logic are all deleted (R5 §3): there is
// no second tenure domain to fall back to, and if flock is
// unavailable the bridge refuses to start rather than switching
// to an unverified mechanism.
//
// Mechanism (verified experimentally, R5): the bridge process
// opens the lock file and a short-lived `flock -n 3` helper locks
// the INHERITED fd; the helper exits and the lock is held by the
// bridge's own open file description. Kernel release on fd close
// or process death (including SIGKILL) needs no watchdog.
// check() reads /proc/self/fdinfo/<fd>: the kernel's own lock
// line for this fd is the evidence; anything unverifiable is
// TENURE-LOST (safe refusal, R5 §2.2).
import { spawnSync } from 'node:child_process';
import {
  openSync, closeSync, readFileSync, writeFileSync, unlinkSync, fstatSync,
} from 'node:fs';
import { join } from 'node:path';

export class Tenure {
  static acquire(runDir) {
    const t = new Tenure(runDir);
    let ver = null;
    try { ver = spawnSync('flock', ['--version'], { stdio: 'ignore' }); } catch { /* absent */ }
    if (!ver || ver.status !== 0) throw new Error('MRB-E-FLOCK-UNAVAILABLE');
    t.fd = openSync(t.lockPath, 'a+'); // never unlinked: inode is the lock identity
    const r = spawnSync('flock', ['-n', '3'], { stdio: ['ignore', 'ignore', 'ignore', t.fd] });
    if (r.status !== 0) {
      try { closeSync(t.fd); } catch { /* already gone */ }
      t.fd = null;
      throw new Error(r.status === 1 ? 'MRB-E-TENURE-HELD' : 'MRB-E-FLOCK-UNAVAILABLE');
    }
    t.ino = fstatSync(t.fd).ino;
    return t;
  }

  constructor(runDir) {
    this.runDir = runDir;
    this.lockPath = join(runDir, 'mrb.tenure.lock');
    this.leasePath = join(runDir, 'mrb.tenure.json'); // observability only
    this.pid = process.pid;
    this.epoch = null;
    this.fd = null;
    this.ino = null;
    this.tookOver = false; // no takeover exists under flock
    this._checkedAt = 0;
  }

  bindEpoch(epoch) {
    this.epoch = epoch;
    writeFileSync(this.leasePath, JSON.stringify({
      pid: this.pid, epoch, backend: 'flock-fd', since: Date.now(),
    }));
  }

  check() {
    if (this.fd === null) throw new Error('MRB-E-TENURE-LOST');
    const now = Date.now();
    if (now - this._checkedAt <= 100) return; // bounded staleness
    let info;
    try { info = readFileSync(`/proc/self/fdinfo/${this.fd}`, 'utf8'); }
    catch { this._checkedAt = 0; throw new Error('MRB-E-TENURE-LOST'); }
    const held = info.split('\n').some((l) => {
      const m = l.match(/^lock:\s+\d+:\s+FLOCK\s+\S+\s+WRITE\s+\d+\s+\S+:(\d+)\s/);
      return m && Number(m[1]) === this.ino;
    });
    // R6 F02: the cache is updated ONLY on verified success; a
    // failure clears it so no later check is masked by the cache.
    if (!held) { this._checkedAt = 0; throw new Error('MRB-E-TENURE-LOST'); }
    this._checkedAt = now;
  }

  release() {
    // Kernel-synchronous: closing the fd releases the lock. No
    // holder to kill, no exit to confirm.
    if (this.fd !== null) {
      try { closeSync(this.fd); } catch { /* already gone */ }
      this.fd = null;
    }
    try {
      const cur = JSON.parse(readFileSync(this.leasePath, 'utf8'));
      if (cur.pid === this.pid) unlinkSync(this.leasePath);
    } catch { /* observability file already gone */ }
  }
}
