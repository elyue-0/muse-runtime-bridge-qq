// REBASE · single record-type contract between Store and Bridge.
// The ledger is the sole authority; every consumer (rebuild, quota,
// recovery, quota-check tooling) reads kinds from here, never from
// string literals scattered across modules. The 'mrb.' prefix and
// 'mrb.tenure-acquired' spelling are Store's epoch-recovery contract.
export const KIND = Object.freeze({
  TENURE: 'mrb.tenure-acquired',
  RUN_STARTED: 'mrb.run-started',
  RUN_CLOSED: 'mrb.run-closed',
  ITEM: 'mrb.item-admitted',
  TURN_PRESENTED: 'mrb.turn-presented',
  TURN_CLAIMED: 'mrb.turn-claimed',
  TURN_SETTLED: 'mrb.turn-settled',
  TURN_INTERRUPTED: 'mrb.turn-interrupted',
  TURN_REQUEUED: 'mrb.turn-requeued',
  OP_INTENT: 'mrb.op-intent',
  OP_RESULT: 'mrb.op-result',
  OP_REFUSED: 'mrb.op-refused',
  DECIDED: 'mrb.interaction-decided',
  IX_REFUSED: 'mrb.interaction-refused',
  RECOVERY_NOTE: 'mrb.recovery-note',
  RECOVERY_NOTE_CONSUMED: 'mrb.recovery-note-consumed',
  WINDOW: 'mrb.window',
  AUTHORIZATION: 'mrb.authorization',
  AUTHORIZATION_CONFLICT: 'mrb.authorization-conflict',
  REFUSED: 'mrb.refused',
  DUPLICATE: 'mrb.duplicate',
  CONFLICT: 'mrb.conflict',
  DISPATCH_REFUSED: 'mrb.dispatch-refused',
  DISPATCH_QUARANTINED: 'mrb.dispatch-quarantined',
  ATTACHMENT_FETCH: 'mrb.attachment-fetch',
  FRIEND: 'mrb.friend-event',
  TURN_STALE: 'mrb.turn-stale',
});
export const ALL_KINDS = new Set(Object.values(KIND));
