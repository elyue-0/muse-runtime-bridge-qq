// MRB-X W1 candidate: durability-tiered write for DERIVED PROJECTIONS ONLY
// (watcher heartbeat / watcher-ready / presentation snapshot).
//
// Contract:
//  - Atomic visibility: tmp file + rename; a concurrent reader sees the
//    whole old or whole new JSON, never a torn write (same as before).
//  - NO file fsync, NO directory fsync. After power loss the projection
//    may be absent, zero-length, or rolled back to an older generation.
//    Every reader is proven fail-closed or bounded-liveness under all
//    three shapes (see READERS.md / tests/counterexamples.mjs), and the
//    writer refreshes at <=1s (heartbeat/ready) / <=200ms throttle
//    (presentation), so a live writer self-heals by overwrite.
//  - NEVER use for authoritative facts (ledger/anchor, termination/
//    clearance, O_EXCL claim/revoke, authorization epoch) or intermediate
//    contracts (spec/dispatch/results/eligibility/capabilities/
//    bridge-epoch/seen). Those keep tmp+file-fsync+rename+dir-fsync
//    (bridge.atomicWrite / watch.saveSeen / claim wx+fsync).
import { writeFileSync, renameSync, unlinkSync } from 'node:fs';
import { randomUUID } from 'node:crypto';

export function writeProjection(path, text) {
  const tmp = `${path}.tmp-${process.pid}-${randomUUID().slice(0, 8)}`;
  try {
    writeFileSync(tmp, text);
    renameSync(tmp, path);
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* tmp may not exist */ }
    throw e;
  }
}
export const writeProjectionJson = (path, obj) =>
  writeProjection(path, JSON.stringify(obj));
