// Multi-process worker: claim (default) | pause | resume.
import * as A from '../src/authority.mjs';
import { FakeClock } from './fake-clock.mjs';
const argv = process.argv.slice(2);
const mode = ['pause', 'resume'].includes(argv[0]) ? argv.shift() : 'claim';
const [runDir, deadline, wall] = argv;
const clock = new FakeClock({ wallMs: Number(wall), bootId: 'boot-1',
  boottimeMs: 100000 });
const config = { runDir, deadlineWall: Number(deadline),
  authorizationId: 'auth-1', clock };
try {
  if (mode === 'pause') {
    const r = A.pauseRelation(runDir,
      { now: Number(wall), config, clock, waitSec: 30 });
    console.log(JSON.stringify({ ok: r.paused, reason: r.reason || null }));
  } else if (mode === 'resume') {
    const r = A.resumeRelation(runDir,
      { now: Number(wall), config, clock, waitSec: 30 });
    console.log(JSON.stringify({ ok: r.resumed, reason: r.reason || null }));
  } else {
    const r = A.claimRecovery(config, { key: 'k', generation: 1,
      leaseMs: 60000, now: Number(wall), clock });
    console.log(JSON.stringify({ claimed: r.claimed, reason: r.reason || null }));
  }
} catch (e) {
  console.log(JSON.stringify({ ok: false, claimed: false,
    error: String(e.message || e) }));
}
