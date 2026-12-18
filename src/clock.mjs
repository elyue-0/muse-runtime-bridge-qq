// Real clock adapter (F02 injection interface). boot_id from
// /proc/sys/kernel/random/boot_id (cacheable per boot),
// boottime from /proc/uptime first field (includes suspend).
// Read/parse failure returns illegal values so lease/deadline
// judgment fails closed; NEVER falls back to Date.now()-derived
// boottime or hrtime (CLOCK_MONOTONIC excludes suspend).
import { readFileSync } from 'node:fs';
let cachedBootId = null;
export const realClock = {
  nowWallMs: () => Date.now(),
  bootId: () => {
    if (cachedBootId) return cachedBootId;
    try {
      const v = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
      if (v) cachedBootId = v;
      return v || null;
    } catch { return null; }
  },
  boottimeMs: () => {
    try {
      const v = Number(readFileSync('/proc/uptime', 'utf8').split(/\s+/)[0]);
      return Number.isFinite(v) && v >= 0 ? v * 1000 : NaN;
    } catch { return NaN; }
  },
};
// Compatibility clock pinning wall to a caller-supplied `now`
// (existing call sites pass now explicitly); boot/boottime real.
export const clockAt = (now) => ({
  nowWallMs: () => now,
  bootId: () => realClock.bootId(),
  boottimeMs: () => realClock.boottimeMs(),
});
