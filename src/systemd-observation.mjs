// Single systemd observation semantics (candidate, 2026-12-12).
// Observation is NOT authorization. A unit is reliably STOPPED
// only on a complete, COHERENT observation proving it: systemctl
// exit 0, every field present and valid (MainPID included,
// integer >= 0), and one of the exact stopped combinations
// below. Contradictory combinations (not-found+auto-restart,
// error load, masked, inactive with a transitional substate)
// are unknown, never stopped by absence of a running match.
const LOAD = ['loaded', 'not-found', 'masked', 'error'];
const ACTIVE = ['active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'];

export function parseSystemdObservation(out, status) {
  const load = out.LoadState || 'unknown';
  const active = out.ActiveState || 'unknown';
  const sub = out.SubState || 'unknown';
  const pidRaw = out.MainPID;
  const pidValid = typeof pidRaw === 'string' && /^\d+$/.test(pidRaw);
  const main_pid = pidValid ? Number(pidRaw) : null;
  const complete = status === 0 && LOAD.includes(load) && ACTIVE.includes(active)
    && sub !== 'unknown' && sub !== '' && pidValid;
  // Exact coherent stopped combinations only.
  const stopped_reliable = complete && main_pid === 0 && (
    (load === 'loaded' && active === 'inactive' && sub === 'dead')
    || (load === 'loaded' && active === 'failed' && (sub === 'failed' || sub === 'dead'))
    || (load === 'not-found' && active === 'inactive' && sub === 'dead'));
  // Running only on coherent loaded observations; a nonzero PID
  // under a stopped-looking state is a contradiction (unknown,
  // fail-closed), not proof of either.
  const running = complete && load === 'loaded' && (
    (active === 'active' && sub !== 'dead')
    || active === 'activating' || active === 'reloading'
    || active === 'deactivating' || sub === 'auto-restart');
  const unknown = !complete || (!stopped_reliable && !running);
  return { load, active, sub, main_pid, systemctl_status: status,
    observation_complete: complete, stopped_reliable, running, unknown };
}
