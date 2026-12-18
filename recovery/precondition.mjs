#!/usr/bin/env node
// ExecCondition gate: same authority judgment as q1 Host start
// (src/authority.mjs authorizationGate). Exit 0 = may start;
// exit 1 = condition unmet (systemd skips, no failed loop).
// q1 re-runs the gate at start and at the window-opening
// boundary, so Supervisor-direct and systemd paths are
// equivalent and the check-to-act race is closed at opening.
import { readFileSync } from 'node:fs';
import * as authority from '../src/authority.mjs';
import { validateCarrierForConfig } from '../src/carrier.mjs';
const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
authority.observeAndPersistExpiry(config);
const gate = authority.authorizationGate(config);
if (!gate.allowed) {
  console.log(`precondition: desired=${gate.desired} termination=${gate.termination.category}; not starting`);
  process.exit(1);
}
const carrier = validateCarrierForConfig(config, process.argv[3] || null);
if (!carrier.ok) {
  console.log(`precondition: carrier ${carrier.reason}: ${carrier.detail}; not starting`);
  process.exit(1);
}
console.log(`precondition: ok termination=${gate.termination.category} carrier=ok`);
