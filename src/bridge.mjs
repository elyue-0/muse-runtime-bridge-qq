// REBASE Stage 1 · Bridge: durable queue + turn lifecycle + op pipeline.
//
// Reliability semantics are separated by consequence (DESIGN §2):
//  - Inbound admission/queue/presentation: at-least-once, dedup absorbs
//    repeats; never silently dropped (B-class liveness).
//  - A presented turn is NOT replayable: once the watcher ack proves
//    presentation, the model may already have run tools with native
//    side effects. Interruption yields 'interrupted-unknown' plus a
//    recovery note on the next batch — never a fresh replay.
//  - QQ external operations: intent durable before the request,
//    unknown never re-executed, quota occupied at intent (A-class).
// Lifecycles are distinct: watcher lease, worker session, model turn,
// native tools (invisible here), and each item's QQ passive-reply
// window. No fixed TTL: deadlines derive from the passive window.
import {
  writeFileSync, readFileSync, readdirSync, renameSync, mkdirSync,
  existsSync, openSync, fsyncSync, closeSync, unlinkSync, realpathSync, statSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { randomUUID, createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { Store, fsyncDir } from './store.mjs';
import { Tenure } from './tenure.mjs';
import { Policy, MANAGEMENT_KINDS } from './policy.mjs';
import { KIND } from './records.mjs';
import { relationOf } from './relation.mjs';
import { writeProjection } from './projection.mjs'; // W1: derived projection only
import * as authority from './authority.mjs';
import { validateDispatch, validateOp, KNOWN_KINDS, UNVERIFIED_KINDS } from './schema.mjs';

const hash = (s) => createHash('sha256').update(s).digest('hex').slice(0, 16);
export const PASSIVE_BUDGET = 4; // platform replies per inbound message
const SEQ_KINDS = new Set(['text', 'markdown', 'interaction', 'typing',
  'media-image', 'media-voice', 'media-video', 'media-file', 'quote', 'card', 'stream']);

function atomicWrite(path, text) {
  const tmp = `${path}.tmp-${process.pid}-${randomUUID().slice(0, 8)}`;
  writeFileSync(tmp, text);
  const fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, path);
  fsyncDir(join(path, '..'));
}

export function attachmentUrl(a) {
  return a?.kind === 'voice' ? (a.voice_wav_url || a.url) : a?.url;
}
// Intermediate-result reuse without ledger exposure: a later op
// in the same sequence may reference an earlier op's business
// result as {{opN.field}} (dotted paths allowed, e.g.
// {{op1.data.allow_proactive_msg}}) inside ANY string parameter
// — content, card url/pic_url/title, button url/data/label,
// target_ref, stream_msg_id, image_id, menu/panel bodies — not
// only content. Identity/secret fields are never substituted.
// Unresolved references refuse deterministically, never send
// literal template text to the owner.
const NO_SUBSTITUTE = new Set(['kind', 'request_id', 'source',
  'trigger_id', 'passphrase', 'unit_ids', 'unit_id']);
export function substituteRefs(op, prior) {
  let unresolved = null;
  const sub = (str) => str.replace(/\{\{op(\d+)\.([a-z0-9_.]+)\}\}/g, (m, n, path) => {
    let v = prior[Number(n) - 1];
    for (const seg of path.split('.')) v = v?.[seg];
    if (!['string', 'number', 'boolean'].includes(typeof v) || v === '') {
      unresolved = m; return m;
    }
    return String(v);
  });
  const walk = (v, key) => {
    if (typeof v === 'string') {
      return !NO_SUBSTITUTE.has(key) && v.includes('{{op') ? sub(v) : v;
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === 'object' && !Buffer.isBuffer(v)) {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
    }
    return v;
  };
  const out = walk(op, null);
  return unresolved ? { error: 'unresolved-reference' } : { op: out };
}
// One result-entry shape and one aggregate semantics for every
// entry (turn dispatch, standalone/proactive sequence, recovery
// republication): unknown dominates, then rejected/refused,
// all-sent is sent, anything else is turn-completed/not-sent as
// the caller labels it. Refusal halts a sequence exactly like
// rejection — later ops are skipped, never silently executed
// past a failed predecessor, on every entry.
// The ONE business-fact shape shared by normal return, sequence
// entries and recovery republication: material identity, stream
// identity, query data and the rich-media upload stage are facts
// of the operation, so a recovered result must carry exactly what
// a normal return would have. `upload` distinguishes "media
// already uploaded, message not sent / rejected / unknown" from
// "nothing happened" without exposing ledger internals.
export function businessFacts(r) {
  if (!r) return {};
  return {
    ...(r.image_id ? { image_id: r.image_id, material_ref: r.material_ref ?? null, ttl: r.ttl ?? null } : {}),
    ...(r.stream_msg_id ? { stream_msg_id: r.stream_msg_id } : {}),
    ...(Array.isArray(r.images) ? { images: r.images, total: r.total ?? null, next_cursor: r.next_cursor ?? null } : {}),
    ...(r.data ? { data: r.data } : {}),
    ...(r.upload ? { upload: r.upload } : {}),
  };
}
export function opResultEntry(n, kind, r) {
  return {
    n, kind,
    outcome: r.recordFailed ? 'unknown' : r.outcome,
    ref: r.ref || r.platform_ref || null, ref_idx: r.refIdx || r.ref_idx || null,
    ...businessFacts(r),
    ...(r.reason ? { reason: r.reason } : {}),
  };
}
export function aggregateOutcome(results) {
  if (!results.length) return 'turn-completed';
  if (results.some((x) => x.outcome === 'unknown')) return 'unknown';
  if (results.every((x) => x.outcome === 'not-sent')) return 'not-sent';
  if (results.some((x) => ['rejected', 'refused', 'skipped', 'not-sent'].includes(x.outcome))) return 'rejected';
  if (results.every((x) => x.outcome === 'sent')) return 'sent';
  return 'turn-completed';
}
export function collectElementAttachments(elements, out = []) {
  for (const el of elements || []) {
    for (const a of el?.attachments || []) out.push(a);
    collectElementAttachments(el?.elements, out);
  }
  return out;
}

export class Bridge {
  constructor({
    runDir, gateway, ownerOpenId,
    policy = new Policy(),
    passiveWindowMs = 60 * 60 * 1000, // platform passive-reply validity
    interruptMarginMs = 60 * 1000,    // act before the window closes
    autoTyping = true, typingRenewMs = 50000,
    claimStaleMs = 30000, dispatchStaleMs = 120000,
    capabilities = null, hooks = {}, mediaDirs = null,
    appId = null, identityAdoption = null, authorizationAdoption = null,
  }) {
    // Communication relation (bot AppID + owner OpenID under that
    // bot), bound into the durable authorization envelope. A
    // config-only identity change must never inherit this ledger's
    // queue/associations/callbacks/media credentials.
    this.relation = relationOf(appId, ownerOpenId);
    this.identityAdoption = identityAdoption;
    this.authorizationAdoption = authorizationAdoption;
    this.runDir = runDir;
    this.ex = join(runDir, 'exchange');
    this.gateway = gateway;
    this.ownerOpenId = ownerOpenId;
    this.policy = policy;
    this.passiveWindowMs = passiveWindowMs;
    this.interruptMarginMs = interruptMarginMs;
    this.autoTyping = autoTyping;
    this.typingRenewMs = typingRenewMs;
    // Reliable-presentation bounds: a presented-but-unclaimed turn
    // (watcher absent) and a claimed-but-undispatched turn (worker
    // stuck / output backgrounded) become ledgered, observable
    // facts instead of silent stalls. Neither is replayed.
    this.claimStaleMs = claimStaleMs;
    this.dispatchStaleMs = dispatchStaleMs;
    this._statusWall = 0;
    this.hooks = hooks;
    // Local media upload authorization boundary: file_path may only
    // resolve inside the run dir or explicitly configured asset dirs.
    this.mediaDirs = (mediaDirs && mediaDirs.length ? mediaDirs : [runDir]).map((d) => resolve(d));
    const gwCaps = gateway?.capabilities || [...KNOWN_KINDS];
    this.capabilities = new Set(capabilities
      || gwCaps.filter((k) => !UNVERIFIED_KINDS.has(k)));
    this.queue = [];            // admitted items awaiting presentation
    this.active = null;         // current turn or null
    this.registry = new Map();  // msgId -> {hash, state}
    this.seqByMsg = new Map();  // msgId -> highest allocated msg_seq
    this.sentRefs = new Set();
    // Q4 provenance: file_info credentials actually produced by an
    // upload in THIS run (hash -> actual expiry). Rebuilt from the
    // ledger on restart; historical credentials are never accepted.
    this.uploadedFileInfos = new Map();
    // Q5 proactive/ack sub-limit + Feed dedup facts, all derived
    // from durable op-intents (intent = occupation = settlement
    // for dedup, including unknown outcomes; never resent).
    this.proactiveByTrigger = new Map(); // trigger_id -> intents
    this.ackByCard = new Map();          // decision_op_id -> ack intents
    this.settledUnitIds = new Set();     // proactive unit_ids with intent
    // B3: request_ids with a committed intent (outer or upload
    // stage), rebuilt from the ledger. A request that reappears
    // in the inbox after a crash (claim rename not persisted)
    // is never re-executed: unknown stays unknown.
    this.committedRequestIds = new Set();
    this.committedRequestKeys = new Map(); // request_id:index -> op_id
    this.assocFacts = new Map(); // admitted msg/event id -> received_wall (ledger)
    this.allowProactive = null; // owner proactive-push state: true/false/null-unknown (ledger facts)
    this.outstanding = new Map(); // opId -> confirmation
    this.decidedOps = new Set();
    this.decidedEvents = new Set();
    this.recoveryNote = null;   // carried into the next presented batch
    this.windowOpen = false;
    this.admissionClosed = false; // inbound cap reached: no new admission, admitted work still settles
    this.stopped = false;
    this.hold = null;
    this.fatal = null;
    this.inflightOps = new Set();
    this.lastTyping = null;     // {msgId, wall, outcome}
    this.lastRecovered = null;  // last stale turn that settled (recovery proof)
    for (const d of ['spec', 'presented', 'dispatch', 'done', 'quarantine', 'results']) {
      mkdirSync(join(this.ex, d), { recursive: true });
    }
  }

  append(kind, fields) {
    try {
      if (this.hooks.failAppendsOfKinds?.[kind] > 0) {
        this.hooks.failAppendsOfKinds[kind] -= 1;
        throw new Error('MRB-E-INJECTED-PERSISTENCE');
      }
      return this.store.append(kind, fields);
    } catch (err) {
      // Commit knowledge uncertain: the record may already be
      // anchor-covered. Never continue on the pre-error projection;
      // HOLD until a restart rebuilds from ledger facts.
      this.fatal = 'commit-uncertain';
      try { this._revoke('hold'); } catch { /* halted fallback inside */ }
      throw err;
    }
  }

  async init() {
    const peek = Store.analyze(this.runDir);
    if (peek.status === 'rollback-detected' || peek.status === 'witness-missing') {
      this.hold = peek.status; return this;
    }
    this.tenure = Tenure.acquire(this.runDir);
    this.store = Store.analyze(this.runDir);
    if (this.store.status === 'rollback-detected' || this.store.status === 'witness-missing') {
      this.hold = this.store.status; this.tenure.release(); return this;
    }
    this.store.applyRecovery();
    const epoch = this.store.lastEpoch + 1;
    this.tenure.bindEpoch(epoch);
    this.epoch = epoch;
    atomicWrite(join(this.ex, 'mrb.bridge-epoch'), JSON.stringify({ epoch }));
    try { unlinkSync(join(this.ex, 'mrb.presentation-halted')); } catch { /* absent */ }
    atomicWrite(join(this.ex, 'mrb.capabilities.json'), JSON.stringify({
      kinds: [...this.capabilities].sort(),
      states: this.gateway.capabilityStates || null,
      qualification: this.gateway.qualification || null,
      policy: this.policy.snapshot(), epoch,
    }));
    this.store.fence = () => this.tenure.check();
    // Quota recovery BEFORE any external operation may run.
    const recovered = Policy.fromRecords(this.store.records, {
      scope: this.policy.scope ? [...this.policy.scope] : null,
      quota: Object.fromEntries(Object.entries(this.policy.quota)
        .map(([k, v]) => [k, v === Infinity ? undefined : v])),
      deadlineWall: this.policy.deadlineWall,
    });
    this.policy.usedByDay = recovered.usedByDay;
    this.policy._day = recovered._day;
    this.policy.used = recovered.used;
    this._rebuild();
    this._bindAuthorization();
    this._writeEligibility();
    // Stale spec files have no presentation eligibility: eligibility
    // comes from the ledger under the current tenure epoch. Quarantine
    // every pre-existing spec so no watcher session can present it.
    let staleSpecs = 0;
    try {
      for (const f of readdirSync(join(this.ex, 'spec')).filter((x) => x.endsWith('.json'))) {
        renameSync(join(this.ex, 'spec', f), join(this.ex, 'quarantine', `stale-${epoch}-${f}`));
        staleSpecs += 1;
      }
    } catch { /* spec dir race */ }
    this._staleSpecs = staleSpecs;
    this.append(KIND.TENURE, { epoch });
    const recovery = { ...this._recover(), stale_specs_quarantined: this._staleSpecs || 0 };
    this.append(KIND.RUN_STARTED, { epoch, store_status: this.store.status, recovery });
    return this;
  }

  _rebuild() {
    const terminalItems = new Set();
    const turns = new Map();
    for (const r of this.store.records) {
      const f = r.fields;
      if (r.kind === KIND.ITEM) {
        this.registry.set(f.msg_id, { hash: f.payload_hash, state: 'queued' });
        if (!f.internal && Number.isFinite(f.received_wall)) {
          this.assocFacts.set(f.msg_id, f.received_wall);
        }
        if (!f.internal) {
          this.queue.push({
            msgId: f.msg_id, content: f.content, refIdx: f.ref_idx || null,
            receivedWall: f.received_wall, internal: false,
            attachments: f.attachments || [], msgElements: f.msg_elements || [], stageCounts: f.stage_counts || null,
            ark: f.ark || null, author: f.author || null,
          });
        } else {
          this.queue.push({
            msgId: f.msg_id, content: f.content, refIdx: null,
            receivedWall: f.received_wall, internal: true,
            task: f.task || null, parentOp: f.parent_op || null,
          });
        }
      } else if (r.kind === KIND.TURN_PRESENTED) {
        turns.set(f.turn_id, { items: f.item_ids, claimed: false, settled: false });
      } else if (r.kind === KIND.TURN_CLAIMED) {
        const t = turns.get(f.turn_id); if (t) t.claimed = true;
      } else if (r.kind === KIND.TURN_REQUEUED) {
        // That turn id was atomically revoked and its items went
        // back to the queue; it must never be reprocessed (its
        // revoke token would otherwise look like claim evidence).
        const t = turns.get(f.turn_id); if (t) t.settled = true;
      } else if (r.kind === KIND.TURN_SETTLED || r.kind === KIND.TURN_INTERRUPTED) {
        const t = turns.get(f.turn_id); if (t) t.settled = true;
        for (const id of f.item_ids || []) terminalItems.add(id);
      } else if (r.kind === KIND.OP_INTENT) {
        if (f.category === 'proactive' && f.trigger_id) {
          this.proactiveByTrigger.set(f.trigger_id, (this.proactiveByTrigger.get(f.trigger_id) || 0) + 1);
        }
        if (f.kind === 'ack' && f.decision_op_id) {
          this.ackByCard.set(f.decision_op_id, (this.ackByCard.get(f.decision_op_id) || 0) + 1);
        }
        if (f.category === 'proactive') for (const u of f.unit_ids || []) this.settledUnitIds.add(u);
        if (f.request_id) {
          this.committedRequestIds.add(f.request_id);
          this.committedRequestKeys.set(`${f.request_id}:${f.request_index || 1}`, f.op_id || null);
        }
        if (f.msg_id && typeof f.msg_seq === 'number') {
          this.seqByMsg.set(f.msg_id, Math.max(this.seqByMsg.get(f.msg_id) || 0, f.msg_seq));
        }
      } else if (r.kind === KIND.OP_RESULT) {
        if (f.outcome === 'sent' && f.platform_ref) this.sentRefs.add(f.platform_ref);
        if (f.kind === 'user-info' && typeof f.data?.allow_proactive_msg === 'boolean') {
          this.allowProactive = f.data.allow_proactive_msg;
        }
        if (f.outcome === 'sent' && f.kind === 'upload' && f.file_info_hash) {
          this.uploadedFileInfos.set(f.file_info_hash, f.file_info_expires_at ?? null);
        }
        if (f.outcome === 'sent' && (f.kind === 'interaction' || (f.buttons || []).length) && f.op_id) {
          this.outstanding.set(f.op_id, {
            actions: f.actions || [], buttons: f.buttons || [], expires_at: f.expires_at || null,
            task: f.task || null, transport: f.transport || 'callback',
            passphrase: f.passphrase || null,
          });
        }
      } else if (r.kind === KIND.DECIDED) {
        if (f.op_id) { this.outstanding.delete(f.op_id); this.decidedOps.add(f.op_id); }
        if (f.ack_id || f.event_id) this.decidedEvents.add(f.ack_id || f.event_id);
        if (f.followup) {
          this.registry.set(f.followup.msg_id, { hash: hash(f.followup.content), state: 'queued' });
          this.queue.push({
            msgId: f.followup.msg_id, content: f.followup.content, refIdx: null,
            receivedWall: f.followup.received_wall, internal: true,
            task: f.task || null, parentOp: f.op_id || null,
            assoc: f.followup.assoc || null,
          });
        }
      } else if (r.kind === KIND.FRIEND) {
        if (typeof f.allow_proactive === 'boolean') this.allowProactive = f.allow_proactive;
      } else if (r.kind === KIND.RECOVERY_NOTE) {
        this.recoveryNote = f.note;
      } else if (r.kind === KIND.RECOVERY_NOTE_CONSUMED) {
        this.recoveryNote = null;
      } else if (r.kind === KIND.WINDOW) {
        // Historical fact only; openness is re-established explicitly
        // each run in _bindAuthorization/openWindow.
      }
    }
    this.queue = this.queue.filter((it) => !terminalItems.has(it.msgId));
    for (const id of terminalItems) {
      const e = this.registry.get(id); if (e) e.state = 'terminal';
    }
    this._recoveredTurns = turns;
  }

  _recover() {
    const summary = { requeued: this.queue.length, interrupted: 0, unknown_ops: 0 };
    // Ops intended but never resulted: unknown, never re-executed.
    const resulted = new Set(this.store.records
      .filter((r) => r.kind === KIND.OP_RESULT).map((r) => r.fields.op_id));
    for (const r of this.store.records) {
      if (r.kind === KIND.OP_INTENT && !resulted.has(r.fields.op_id)) {
        this.append(KIND.OP_RESULT, {
          op_id: r.fields.op_id, kind: r.fields.kind,
          outcome: 'unknown', source: 'recovery',
        });
        summary.unknown_ops += 1;
      }
    }
    // Presented/claimed turns without settlement: the model may have
    // run native tools. Mark interrupted-unknown; do NOT replay.
    for (const [turnId, t] of this._recoveredTurns || []) {
      if (t.settled) continue;
      const claimState = this._claimState(turnId);
      let ackEvidence = t.claimed || claimState === 'claimed';
      if (!ackEvidence && claimState !== 'revoked'
          && this._revokeTurn(turnId, 'restart-unclaimed') !== 'revoked') {
        // A late watcher won the claim race after our check: the
        // turn may have reached the model. Interrupted-unknown.
        ackEvidence = true;
      }
      if (!ackEvidence) {
        // Never reached the model: safe to requeue, order preserved.
        this.append(KIND.TURN_REQUEUED, {
          turn_id: turnId, item_ids: t.items, reason: 'restart-unclaimed',
        });
        summary.requeued = this.queue.length;
        continue;
      }
      this.append(KIND.TURN_INTERRUPTED, {
        turn_id: turnId, item_ids: t.items, claimed: t.claimed,
        reason: 'restart', disposition: 'not-replayed',
      });
      for (const id of t.items) {
        const e = this.registry.get(id); if (e) e.state = 'terminal';
      }
      this.queue = this.queue.filter((it) => !t.items.includes(it.msgId));
      this._setRecoveryNote(`上一回合（${turnId}）在处理中中断，是否已执行`
        + '原生工具未知；不要假定未执行，也不要自动重做，先核对现状再继续。');
      summary.interrupted += 1;
      summary.requeued = this.queue.length;
    }
    return summary;
  }

  hasCommittedRequest(requestId) {
    return Boolean(requestId) && this.committedRequestIds.has(requestId);
  }

  // B2: explicit renew writes a verifiable adoption fact
  // (exchange/mrb.authorization-adoption.json) binding the
  // relation, the new authorization_id + deadline (which must
  // match the authority tenure record newAuthorization wrote),
  // and the exact envelope. Bridge adopts the presented
  // envelope only when it matches that fact exactly -- an
  // arbitrary config edit (wider quota/scope, later deadline,
  // or a bare adoption token) never widens or narrows the
  // durable envelope.
  _verifiedAdoption(presented) {
    let fact;
    try {
      fact = JSON.parse(readFileSync(
        join(this.ex, 'mrb.authorization-adoption.json'), 'utf8'));
    } catch { return false; }
    if (!fact || fact.version !== 1) return false;
    const rec = authority.readAuthorizationRecord(this.runDir);
    if (rec.status !== 'present'
        || rec.authorization_id !== fact.authorization_id
        || rec.deadline_wall_ms !== fact.deadline_wall) return false;
    if (fact.deadline_wall !== presented.deadline_wall) return false;
    if (this.relation && fact.relation_id
        && fact.relation_id !== this.relation.relation_id) return false;
    const quotaEq = Object.keys(presented.quota).every((c) =>
      (fact.quotas?.[c] ?? null) === (presented.quota[c] ?? null));
    const scopeEq = Array.isArray(fact.scope) && Array.isArray(presented.scope)
      && fact.scope.length === presented.scope.length
      && fact.scope.every((k) => presented.scope.includes(k));
    const subEq = (fact.sub_limits?.proactivePerTrigger ?? null)
        === (presented.sub_limits?.proactivePerTrigger ?? null)
      && (fact.sub_limits?.ackPerCard ?? null)
        === (presented.sub_limits?.ackPerCard ?? null);
    return quotaEq && scopeEq && subEq;
  }

  _bindAuthorization() {
    // The authorization envelope (scope/quota/deadline) is a durable
    // fact, not constructor configuration. First run records it;
    // later runs inherit it. A restart presenting a wider envelope
    // (more quota, later deadline, wider scope) is refused and
    // recorded — widening requires a new explicit authorization,
    // never a config change (counterexample restart-authorization).
    const existing = [...this.store.records].reverse()
      .find((r) => r.kind === KIND.AUTHORIZATION);
    const presented = { ...this.policy.snapshot(),
      ...(this.relation ? { relation: this.relation } : {}) };
    if (!existing) {
      this.append(KIND.AUTHORIZATION, { envelope: presented, epoch: this.epoch });
      return;
    }
    const durable = existing.fields.envelope;
    // Identity binding: the envelope names the relation it was
    // authorized for. A different relation presented against this
    // ledger is refused before any window opens — old pending
    // work, passive associations, callbacks, media credentials
    // and proactive requests can never be sent to a new account
    // or through a new bot by editing config and restarting.
    // Legacy envelopes (pre-binding) adopt the current relation
    // only on explicit owner-confirmed adoption naming the exact
    // relation id; silent adoption would bless a config switch.
    if (this.relation) {
      const bound = durable.relation || null;
      if (!bound) {
        if (this.identityAdoption === this.relation.relation_id) {
          this.append(KIND.AUTHORIZATION, {
            envelope: { ...durable, relation: this.relation },
            epoch: this.epoch, identity_adoption: true,
          });
        } else {
          this.fatal = 'identity-unbound';
          try {
            this.append(KIND.AUTHORIZATION_CONFLICT, {
              reason: 'identity-unbound', presented_relation: this.relation,
              epoch: this.epoch, disposition: 'refused-pending-adoption',
            });
          } catch { /* fatal stands */ }
        }
      } else if (bound.relation_id !== this.relation.relation_id) {
        this.fatal = 'identity-mismatch';
        try {
          this.append(KIND.AUTHORIZATION_CONFLICT, {
            reason: 'identity-mismatch', durable_relation: bound,
            presented_relation: this.relation,
            epoch: this.epoch, disposition: 'refused',
          });
        } catch { /* fatal stands */ }
      }
    }
    const differs = Object.keys(durable.quota).some((c) =>
      (durable.quota[c] ?? null) !== (presented.quota[c] ?? null))
      || (durable.deadline_wall ?? null) !== (presented.deadline_wall ?? null)
      || JSON.stringify([...(durable.scope || [])].sort())
        !== JSON.stringify([...(presented.scope || [])].sort())
      || (durable.sub_limits?.proactivePerTrigger ?? null)
        !== (presented.sub_limits?.proactivePerTrigger ?? null)
      || (durable.sub_limits?.ackPerCard ?? null)
        !== (presented.sub_limits?.ackPerCard ?? null);
    if (differs) {
      // B2: an explicit renew (upgrade, downgrade, extension,
      // or post-expiry renewal) is adopted whole -- new
      // deadline, quotas, scope and sub-limits -- only on the
      // verifiable adoption fact renew wrote. Historical usage
      // (policy.used, recovered from ledger intents) is kept.
      // Without a matching fact the durable envelope is kept
      // in both directions (fail-closed).
      if (!this.fatal && this._verifiedAdoption(presented)) {
        const adopted = { ...presented,
          ...(durable.relation ? { relation: durable.relation } : {}) };
        this.append(KIND.AUTHORIZATION, {
          envelope: adopted, epoch: this.epoch,
          authorization_adoption: true,
        });
        this.policy.scope = adopted.scope ? new Set(adopted.scope) : null;
        for (const c of Object.keys(adopted.quota)) {
          this.policy.quota[c] = adopted.quota[c] === null ? Infinity : adopted.quota[c];
        }
        this.policy.subLimits = {
          proactivePerTrigger: adopted.sub_limits?.proactivePerTrigger ?? null,
          ackPerCard: adopted.sub_limits?.ackPerCard ?? null,
        };
        this.policy.deadlineWall = adopted.deadline_wall;
        this.policy.windowOpen = false;
        this.windowOpen = false;
        return;
      }
      try {
        this.append(KIND.AUTHORIZATION_CONFLICT, {
          durable, presented, epoch: this.epoch, disposition: 'durable-kept',
        });
      } catch { /* durable still kept in memory below */ }
    }
    // Envelopes recorded before the management category existed
    // never granted it: absent durable management quota = 0.
    if (!('management' in durable.quota)) this.policy.quota.management = 0;
    this.policy.scope = durable.scope ? new Set(durable.scope) : null;
    for (const c of Object.keys(durable.quota)) {
      this.policy.quota[c] = durable.quota[c] === null ? Infinity : durable.quota[c];
    }
    this.policy.subLimits = {
      proactivePerTrigger: durable.sub_limits?.proactivePerTrigger ?? null,
      ackPerCard: durable.sub_limits?.ackPerCard ?? null,
    };
    this.policy.deadlineWall = durable.deadline_wall;
    // Window openness is per-run eligibility, never auto-restored:
    // a restarted bridge starts closed until explicitly opened.
    this.policy.windowOpen = false;
    this.windowOpen = false;
  }

  _setRecoveryNote(note) {
    this.recoveryNote = note;
    try { this.append(KIND.RECOVERY_NOTE, { note }); } catch { /* in-memory copy stands */ }
  }

  start() {
    if (this.hold) return;
    this.gateway.onInbound?.((ev) => (ev?.type === 'interaction'
      ? this.handleInteraction(ev)
      : ev?.type === 'friend' ? this.handleFriend(ev) : this.admit(ev)));
    this.timer = setInterval(() => this.pump(), 25);
  }

  _writeEligibility() {
    // Derived projection for watcher execution-moment checks;
    // authority remains the ledger authorization envelope.
    atomicWrite(join(this.ex, 'mrb.eligibility.json'), JSON.stringify({
      epoch: this.epoch, generation: this.policy.generation,
      window_open: this.policy.windowOpen && !this.fatal && !this.stopped,
      deadline_wall: this.policy.deadlineWall, wall: Date.now(),
    }));
  }

  // Unified revocation: close / stop / hold / tenure-loss all pass
  // here. Generation bump invalidates every previously published
  // spec; projection failure falls back to quarantining specs and
  // halting presentation, so revocation never silently depends on
  // one file write succeeding.
  _revoke(reason) {
    this.policy.windowOpen = false;
    this.windowOpen = false;
    this.policy.generation += 1;
    try {
      this._writeEligibility();
    } catch {
      try {
        for (const f of readdirSync(join(this.ex, 'spec')).filter((x) => x.endsWith('.json'))) {
          renameSync(join(this.ex, 'spec', f),
            join(this.ex, 'quarantine', `revoked-${reason}-${f}`));
        }
        writeFileSync(join(this.ex, 'mrb.presentation-halted'), String(Date.now()));
      } catch { this.fatal = this.fatal || 'revocation-unpropagated'; }
    }
  }

  // Eligibility is bound to the generation in which the work was
  // authorized: close+reopen creates a new generation and does
  // not resurrect work authorized under the old one.
  _eligibleNow(gen = null) {
    if (!this.policy.windowOpen || this.stopped || this.fatal
      || (gen !== null && gen !== this.policy.generation)) return false;
    if (!this.policy.deadlineWall) return true;
    // Merged authority gate, fresh at every side-effect boundary
    // (never cached): sticky deadline terminal, classify HOLD,
    // pause/block all refuse even if the wall clock rolled back.
    const cfg = { runDir: this.runDir,
      deadlineWall: this.policy.deadlineWall };
    authority.observeAndPersistExpiry(cfg);
    return authority.authorizationGate(cfg).allowed;
  }

  openWindow() {
    if (this.fatal || this.hold || this.stopped) return; // identity/hold never opens
    this.windowOpen = true; this.policy.windowOpen = true;
    this.policy.generation += 1;
    this._writeEligibility();
    try { this.append(KIND.WINDOW, { state: 'open', epoch: this.epoch }); } catch { /* gate still in memory */ }
    this.pump();
  }
  // Inbound-cap boundary: admission closes, eligibility does not.
  // The last legally admitted message keeps its generation, its
  // presentation eligibility and its settlement opportunity; the
  // window itself closes only once admitted work has drained
  // (pump). Revoking here would strand that message.
  closeAdmission() {
    if (this.admissionClosed) return;
    this.admissionClosed = true;
    try { this.append(KIND.WINDOW, { state: 'admission-closed', epoch: this.epoch }); } catch { /* gate in memory */ }
    this.pump();
  }
  // Daily inbound reset (formal profile): a new Shanghai day
  // reopens admission closed only by the inbound cap.
  reopenAdmission() {
    if (!this.admissionClosed) return false;
    this.admissionClosed = false;
    try { this.append(KIND.WINDOW, { state: 'admission-reopened', epoch: this.epoch }); } catch { /* gate in memory */ }
    if (!this.windowOpen && !this.stopped && !this.hold && !this.fatal) this.openWindow();
    return true;
  }
  closeWindow() {
    this._revoke('close');
    try { this.append(KIND.WINDOW, { state: 'closed', epoch: this.epoch }); } catch { /* best effort */ }
  }

  handleFriend(ev) {
    // Friend add/remove is a relationship fact, not a turn: ledger
    // it (proactive-reachability evidence), never queue a reply.
    const owner = ev.authorOpenId === this.ownerOpenId;
    if (owner && typeof ev.allowProactive === 'boolean') {
      this.allowProactive = ev.allowProactive;
    } else if (owner && ev.event === 'FRIEND_DEL') {
      this.allowProactive = false; // no friend relation, no proactive reach
    }
    try { this.append(KIND.FRIEND, { event: ev.event, owner,
      ...(owner && typeof this.allowProactive === 'boolean'
          && (typeof ev.allowProactive === 'boolean' || ev.event === 'FRIEND_DEL')
        ? { allow_proactive: this.allowProactive } : {}) }); } catch { /* best effort */ }
    return 'friend-recorded';
  }
  admit(ev) {
    if (this.hold) return 'hold';
    if (this.fatal) return 'tenure-lost';
    if (this.stopped) return 'closed';
    if (!ev || typeof ev.platformEventId !== 'string' || !ev.platformEventId
        || typeof ev.content !== 'string'
        || (!ev.internal && ev.platformEventId.startsWith('INT:'))) {
      return 'invalid-event';
    }
    if (!ev.internal && !this.policy.windowOpen) {
      // No pre-open queueing: admission is part of the window.
      return 'refused-window-closed';
    }
    if (!ev.internal && this.admissionClosed) return 'refused-inbound-cap';
    if (!ev.internal && this.policy.deadlineWall
        && !this._eligibleNow()) {
      try { this.append(KIND.REFUSED, { reason: 'authorization-expired', msg_id: ev.platformEventId }); } catch { /* best effort */ }
      return 'refused-authorization-expired';
    }
    if (!ev.internal && ev.authorOpenId !== this.ownerOpenId) {
      try { this.append(KIND.REFUSED, { reason: 'non-owner', msg_id: ev.platformEventId }); } catch { /* best effort */ }
      return 'refused-non-owner';
    }
    // Text-passphrase decisions are authorization facts, never queued
    // as ordinary messages and never merged into a batch.
    if (!ev.internal) {
      const matches = [...this.outstanding.entries()]
        .filter(([, out]) => out.transport === 'text' && out.passphrase
          && verifyPassphrase(ev.content, out.passphrase));
      if (matches.length > 1) {
        try { this.append(KIND.IX_REFUSED, { reason: 'ambiguous-passphrase', event_id: ev.platformEventId }); } catch { /* best effort */ }
        return 'refused-ambiguous-passphrase';
      }
      for (const [opId, out] of matches) {
        if (out.expires_at && Date.now() > out.expires_at) {
          this.outstanding.delete(opId);
          try {
            this.append(KIND.IX_REFUSED, { reason: 'expired', op_id: opId, event_id: ev.platformEventId });
          } catch { /* best effort */ }
          break;
        }
        this._applyDecision(opId, 'approve', ev.platformEventId, 'text');
        return 'decided';
      }
    }
    // Dedup identity includes structured attachment facts: same text
    // with different attachments is a conflict, not a duplicate.
    const h = hash(JSON.stringify({
      content: ev.content,
      attachments: (Array.isArray(ev.attachments) ? ev.attachments : []).map((a) => ({
        url: a?.url || null, content_type: a?.content_type || null,
        filename: a?.filename || null, size: a?.size ?? null,
        asr_refer_text: a?.asr_refer_text || null,
      })),
      msg_elements: ev.msgElements || [],
    }));
    const seen = this.registry.get(ev.platformEventId);
    if (seen) {
      const kind = seen.hash === h ? 'duplicate' : 'conflict';
      try { this.append(kind === 'duplicate' ? KIND.DUPLICATE : KIND.CONFLICT, { msg_id: ev.platformEventId }); } catch { /* best effort */ }
      return kind;
    }
    const countParsed = (els) => Array.isArray(els)
      ? els.reduce((n, el) => n + 1 + countParsed(el?.elements), 0) : 0;
    const stageCounts = {
      ...(ev.stageCounts || { raw_elements: countParsed(ev.msgElements),
        raw_attachments: Array.isArray(ev.attachments) ? ev.attachments.length : 0,
        content_markers: (String(ev.content || '').match(/=== 消息 \d+ ===/g) || []).length }),
      parsed_elements: countParsed(ev.msgElements),
      parsed_attachments: Array.isArray(ev.attachments) ? ev.attachments.length : 0,
    };
    const item = {
      stageCounts,
      msgId: ev.platformEventId, content: ev.content,
      refIdx: ev.refIdx || null, receivedWall: Date.now(),
      internal: !!ev.internal, task: ev.task || null, parentOp: ev.parent_op || null,
      attachments: Array.isArray(ev.attachments) ? ev.attachments : [],
      msgElements: Array.isArray(ev.msgElements) ? ev.msgElements : [],
      ark: ev.ark || null, author: ev.author || null,
    };
    try {
      this.append(KIND.ITEM, {
        msg_id: item.msgId, payload_hash: h, content: item.content,
        ref_idx: item.refIdx, received_wall: item.receivedWall,
        internal: item.internal, task: item.task, parent_op: item.parentOp,
        attachments: item.attachments, msg_elements: item.msgElements,
        ark: item.ark, author: item.author,
        stage_counts: item.stageCounts,
      });
    } catch (err) {
      if (String(err.message).includes('TENURE')) this.fatal = 'tenure-lost';
      return 'persistence-failure';
    }
    this.registry.set(item.msgId, { hash: h, state: 'queued' });
    if (!item.internal) this.assocFacts.set(item.msgId, item.receivedWall);
    this.queue.push(item);
    if (this.autoTyping && !item.internal && this.windowOpen) {
      // Auxiliary external op: same A-class pipeline, fire-and-record.
      // Never retried on unknown (see _maybeRenewTyping).
      this._sendTyping(item).catch(() => {});
    }
    this.pump();
    return 'queued';
  }

  async _sendTyping(item) {
    const used = this.seqByMsg.get(item.msgId) || 0;
    if (used >= PASSIVE_BUDGET - 1) return; // reserve one seat for the reply
    const r = await this._executeOp({
      opId: `typing-${item.msgId}-${used + 1}`,
      op: { kind: 'typing', seconds: 60 },
      msgId: item.msgId, category: 'passive',
    });
    this.lastTyping = { msgId: item.msgId, wall: Date.now(), outcome: r.outcome };
  }

  _maybeRenewTyping() {
    if (!this.autoTyping || !this.active || this.active.state !== 'claimed') return;
    const lt = this.lastTyping;
    if (!lt || lt.outcome !== 'sent') return; // unknown typing is never retried
    if (Date.now() - lt.wall < this.typingRenewMs) return;
    const item = this.active.items[this.active.items.length - 1];
    if (item.internal) return;
    this._sendTyping(item).catch(() => {});
  }

  _itemAttachments(item) {
    return [...(item.attachments || []),
      ...collectElementAttachments(item.msgElements)];
  }

  // Observable presentation projection: backlog and active-turn
  // age are readable without opening the ledger. Authority stays
  // the ledger; this is a derived, throttled snapshot.
  _writePresentationStatus() {
    const now = Date.now();
    if (now - this._statusWall < 200) return;
    this._statusWall = now;
    const a = this.active;
    try {
      writeProjection(join(this.ex, 'mrb.presentation.json'), JSON.stringify({ // W1 rename-only
        wall: now, epoch: this.epoch, window_open: this.windowOpen,
        queue_len: this.queue.length,
        oldest_queued_age_ms: this.queue.length
          ? now - Math.min(...this.queue.map((i) => i.receivedWall || now)) : null,
        active: a ? {
          turn_id: a.turnId, state: a.state, items: a.items.length,
          presented_age_ms: now - a.presentedWall,
          claimed_age_ms: a.claimedWall ? now - a.claimedWall : null,
          stale: Boolean(a.staleNoted),
          represent_count: a.representCount || 0,
        } : null,
        last_recovered: this.lastRecovered,
      }));
    } catch { /* projection only */ }
  }

  _watcherAbsent() {
    // A live watcher refreshes its heartbeat every second while
    // waiting. Missing/stale heartbeat or a dead pid means no
    // watcher can claim the presented turn: the turn provably
    // never reached the model (no presented-ack), so safe
    // re-presentation is possible. A fresh heartbeat means a
    // watcher exists; unclaimed then is an eligibility/stall
    // fact to observe, never a reason to duplicate presentation.
    try {
      const hb = JSON.parse(readFileSync(
        join(this.ex, 'mrb.watcher-heartbeat.json'), 'utf8'));
      if (!Number.isFinite(hb.wall)
          || Date.now() - hb.wall > Math.max(this.claimStaleMs, 3000)) return true; // 3 missed 1s heartbeats
      try { process.kill(hb.pid, 0); return false; }
      catch { return true; }
    } catch { return true; }
  }

  // Atomic claim/revoke mutual exclusion. The watcher's claim and
  // the bridge's revocation compete for the SAME presented-ack
  // path with O_EXCL ('wx'): exactly one wins. If revocation
  // wins, a watcher that already read the spec still cannot
  // claim or output the old turn (its wx fails, it skips). If
  // the claim wins, revocation fails and the turn is never
  // requeued. Moving/deleting the spec is only hygiene; the
  // token is the authority, so a failed spec move cannot create
  // duplicate native execution. Outbound dedup is never used as
  // a substitute for this execution safety.
  _claimState(turnId) {
    let raw;
    try { raw = readFileSync(join(this.ex, 'presented', `${turnId}.json`), 'utf8'); }
    catch { return null; }
    try { return JSON.parse(raw).revoked ? 'revoked' : 'claimed'; }
    catch { return 'claimed'; } // existence alone proves a winner; content may be mid-write
  }
  _revokeTurn(turnId, reason) {
    try {
      const fd = openSync(join(this.ex, 'presented', `${turnId}.json`), 'wx');
      writeFileSync(fd, JSON.stringify({
        turn_id: turnId, revoked: true, reason, by: 'bridge', wall: Date.now(),
      }));
      fsyncSync(fd); closeSync(fd);
      return 'revoked';
    } catch (e) {
      // EEXIST: claim (or an earlier revoke) already won. Any
      // other error: mutual exclusion unproven. Either way the
      // caller must not requeue/re-present this turn's items.
      return e?.code === 'EEXIST' ? 'already' : 'error';
    }
  }

  // Passive-reply deadline of an item; internal items have none
  // (no equivalent cutoff path exists for internal turns — a
  // recorded native-recovery limitation, not silently invented).
  _passiveDeadline(item) {
    return !item.internal && Number.isFinite(item.receivedWall)
      ? item.receivedWall + this.passiveWindowMs : null;
  }
  _deadlineNear(items, now = Date.now()) {
    const ds = items.map((i) => this._passiveDeadline(i)).filter((d) => d !== null);
    return ds.length > 0 && now >= Math.min(...ds) - this.interruptMarginMs;
  }
  // Terminal disposition for never-claimed items whose passive
  // deadline is near/past: requeueing cannot extend the original
  // deadline, so re-presentation would only churn turns/ledger
  // and occupy the business slot. Expire once, ledgered, with a
  // recovery note so the next turn can tell the owner honestly.
  _expireUnclaimed(items, turnId, reason) {
    try {
      this.append(KIND.TURN_INTERRUPTED, {
        turn_id: turnId, item_ids: items.map((i) => i.msgId),
        claimed: false, reason, disposition: 'expired-unclaimed',
      });
    } catch { /* best effort; registry below still terminalizes */ }
    for (const it of items) {
      const e = this.registry.get(it.msgId); if (e) e.state = 'terminal';
    }
    const note = `有 ${items.length} 条主人消息在被动回复期限内未被处理、`
      + '已过期未执行（未认领，确定未运行原生工具）；请在回复中如实告知主人。';
    this._setRecoveryNote(this.recoveryNote ? `${this.recoveryNote} ${note}` : note);
  }
  // Queued (never presented, or requeued after a won revocation)
  // items expire in place instead of being presented into a
  // deadline that would immediately interrupt them.
  _expireQueued() {
    if (!this.windowOpen || !this.queue.length) return;
    const now = Date.now();
    const expired = this.queue.filter((i) => this._deadlineNear([i], now));
    if (!expired.length) return;
    this.queue = this.queue.filter((i) => !expired.includes(i));
    this._expireUnclaimed(expired, null, 'queued-passive-deadline-expired');
  }

  _checkStale() {
    const a = this.active;
    if (!a || a.settling) return;
    const now = Date.now();
    const unclaimed = a.state === 'presented' && now - a.presentedWall > this.claimStaleMs;
    const undispatched = a.state === 'claimed' && a.claimedWall
      && now - a.claimedWall > this.dispatchStaleMs;
    if (!unclaimed && !undispatched) return;
    if (unclaimed && (a.representCount || 0) < 2 && this._watcherAbsent()
        && !this._deadlineNear(a.items, now)
        && this._revokeTurn(a.turnId, 'presented-unclaimed-watcher-absent') === 'revoked') {
      // Business recovery, not just a stale mark: revocation won
      // the atomic claim race, so the old turn provably never
      // reached the model and no late watcher can output it.
      // Spec quarantine is hygiene only; its failure is harmless
      // because the revoke token blocks any late claim. Bounded
      // to 2 re-presentations so a permanently absent watcher does
      // not churn the ledger; after that it stays stale-observable.
      try {
        renameSync(join(this.ex, 'spec', `${a.turnId}.json`),
          join(this.ex, 'quarantine', `unclaimed-${a.turnId}.json`));
      } catch { /* token already blocks late claim */ }
      for (const it of a.items) it.representCount = (it.representCount || 0) + 1;
      try {
        this.append(KIND.TURN_REQUEUED, {
          turn_id: a.turnId, item_ids: a.items.map((i) => i.msgId),
          reason: 'presented-unclaimed-watcher-absent',
          represent_count: a.representCount + 1,
        });
      } catch { /* recovery on restart requeues unclaimed too */ }
      for (const it of a.items) {
        const e = this.registry.get(it.msgId); if (e) e.state = 'queued';
      }
      this.queue = [...a.items, ...this.queue];
      this.active = null;
      this._statusWall = 0;
      this.pump();
      return;
    }
    if (a.staleNoted) return;
    a.staleNoted = true;
    a.staleWall = now;
    try {
      this.append(KIND.TURN_STALE, {
        turn_id: a.turnId, state: a.state,
        age_ms: now - (a.claimedWall || a.presentedWall),
        reason: unclaimed ? 'presented-unclaimed' : 'claimed-undispatched',
      });
    } catch { /* status projection still flags it */ }
    this._statusWall = 0;
  }

  pump() {
    this._writePresentationStatus();
    if (this.stopped || this.hold || this.fatal) return;
    this._checkStale();
    this._expireQueued();
    this._maybeRenewTyping();
    if (this.active) {
      this._checkPresented();
      this._checkDispatch();
      this._checkPassiveDeadline();
      return;
    }
    if (this.admissionClosed && !this.active && this.queue.length === 0
        && this.windowOpen) {
      // Admitted work drained after the inbound cap: now close.
      this.closeWindow();
      return;
    }
    if (!this.windowOpen || this.queue.length === 0) return;
    if (this.policy.deadlineWall && !this._eligibleNow()) return;
    // Batch barrier: internal decision follow-ups form their own turn;
    // ordinary queued items batch together with identity/order intact.
    let batch;
    if (this.queue[0].internal) {
      batch = [this.queue.shift()];
    } else {
      batch = [];
      while (this.queue.length && !this.queue[0].internal) {
        batch.push(this.queue.shift());
      }
    }
    const turnId = `turn-${randomUUID()}`;
    const spec = {
      turn_id: turnId, epoch: this.epoch, eligibility_gen: this.policy.generation,
      recovery_note: this.recoveryNote,
      items: batch.map((it, i) => ({
        n: i + 1, msg_id: it.msgId, ref_idx: it.refIdx,
        content: it.content, received_wall: it.receivedWall,
        internal: it.internal, task: it.task,
        attachments: it.attachments || [], msg_elements: it.msgElements || [],
        ark: it.ark || null, author: it.author || null,
        stage_counts: { ...(it.stageCounts || {}),
          spec_elements: (function c(els){return Array.isArray(els)?els.reduce((n,el)=>n+1+c(el?.elements),0):0;})(it.msgElements) },
      })),
    };
    this.recoveryNote = null;
    // Durable presentation fact FIRST, spec publication second: a
    // watcher can never consume a turn the ledger does not know.
    try {
      this.append(KIND.TURN_PRESENTED, { turn_id: turnId, item_ids: batch.map((i) => i.msgId) });
    } catch {
      this.queue = [...batch, ...this.queue];
      return;
    }
    try {
      atomicWrite(join(this.ex, 'spec', `${turnId}.json`), JSON.stringify(spec));
      this.hooks.afterSpecPublish?.(turnId);
    } catch {
      // A publish exception does NOT prove the spec was never
      // published: atomicWrite renames first and fsyncs the
      // directory after, so a dir-fsync failure throws with the
      // spec already visible and claimable. Requeue therefore
      // obeys the same atomic claim/revoke contract as every
      // other requeue path: only a won revocation proves the
      // turn never reached the model. If the claim won (or
      // exclusion is unproven) the turn stays active and the
      // normal presented/stale/passive-deadline paths govern it;
      // its items are never re-presented as a fresh turn.
      if (this._revokeTurn(turnId, 'spec-publish-failure') === 'revoked') {
        try {
          this.append(KIND.TURN_REQUEUED, {
            turn_id: turnId, item_ids: batch.map((i) => i.msgId),
            reason: 'spec-publish-failure',
          });
        } catch { /* recovery interrupts it, still not replayed */ }
        if (spec.recovery_note && !this.recoveryNote) {
          this.recoveryNote = spec.recovery_note;
        }
        this.queue = [...batch, ...this.queue];
        return;
      }
    }
    for (const it of batch) {
      const e = this.registry.get(it.msgId); if (e) e.state = 'presented';
    }
    this.active = { turnId, items: batch, gen: this.policy.generation, state: 'presented', presentedWall: Date.now(), hadRecoveryNote: !!spec.recovery_note, representCount: Math.max(0, ...batch.map((i) => i.representCount || 0)) };
  }

  _checkPresented() {
    if (!this.active || this.active.state !== 'presented') return;
    if (this._claimState(this.active.turnId) !== 'claimed') return;
    this.active.state = 'claimed';
    this.active.claimedWall = Date.now();
    try { this.append(KIND.TURN_CLAIMED, { turn_id: this.active.turnId }); } catch { /* state stands */ }
    if (this.active.hadRecoveryNote) {
      try { this.append(KIND.RECOVERY_NOTE_CONSUMED, { turn_id: this.active.turnId }); } catch { /* note may repeat once, safe */ }
    }
  }

  _checkDispatch() {
    if (!this.active || this.active.settling) return;
    const dir = join(this.ex, 'dispatch');
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
      let d;
      try { d = JSON.parse(readFileSync(join(dir, f), 'utf8')); } catch {
        try { this.append(KIND.DISPATCH_QUARANTINED, { file: f, reason: 'malformed-json' }); } catch { /* best effort */ }
        renameSync(join(dir, f), join(this.ex, 'quarantine', f));
        continue;
      }
      if (d.turn_id !== this.active.turnId) {
        try { this.append(KIND.DISPATCH_QUARANTINED, { file: f, reason: 'stray-turn' }); } catch { /* best effort */ }
        renameSync(join(dir, f), join(this.ex, 'quarantine', f));
        continue;
      }
      renameSync(join(dir, f), join(this.ex, 'done', f));
      this.active.settling = this._processDispatch(d);
      return;
    }
  }

  _checkPassiveDeadline() {
    if (!this.active || this.active.settling) return;
    const now = Date.now();
    const deadlines = this.active.items.filter((i) => !i.internal)
      .map((i) => i.receivedWall + this.passiveWindowMs);
    if (!deadlines.length) return;
    if (now < Math.min(...deadlines) - this.interruptMarginMs) return;
    // Passive window closing with no dispatch. Claimed turns may have
    // run native tools: interrupted-unknown, never replayed. Unclaimed
    // turns never reached the model, but their deadline is spent:
    // terminal expire, never requeue into a dead window.
    const turn = this.active;
    this.active = null;
    // Same atomic race as stale requeue: expiry only if revocation
    // wins; a claim that landed first makes it claimed-unknown.
    const claimed = turn.state === 'claimed'
      || this._revokeTurn(turn.turnId, 'unclaimed-passive-deadline') !== 'revoked';
    if (claimed) {
      try {
        this.append(KIND.TURN_INTERRUPTED, {
          turn_id: turn.turnId, item_ids: turn.items.map((i) => i.msgId),
          claimed: turn.state === 'claimed', reason: 'passive-deadline', disposition: 'not-replayed',
        });
      } catch { /* best effort */ }
      for (const it of turn.items) {
        const e = this.registry.get(it.msgId); if (e) e.state = 'terminal';
      }
      this._setRecoveryNote(`上一回合（${turn.turnId}）超时中断，是否已执行`
        + '原生工具未知；不要假定未执行，也不要自动重做，先核对现状再继续。');
      const last = turn.items[turn.items.length - 1];
      if (!last.internal) {
        this._executeOp({
          opId: `notice-${turn.turnId}`,
          op: { kind: 'text', content: '这条处理超时中断了，结果未知；你再发一句我接着处理。' },
          msgId: last.msgId, category: 'passive',
        }).catch(() => {});
      }
    } else {
      // Revocation won: provably never reached the model. But the
      // original passive deadline does not move, so requeueing
      // would re-present into immediate re-interruption, churn
      // the ledger and block the business slot. Terminal expire.
      this._expireUnclaimed(turn.items, turn.turnId,
        'unclaimed-passive-deadline-expired');
    }
    try { unlinkSync(join(this.ex, 'spec', `${turn.turnId}.json`)); } catch { /* absent */ }
    this.pump();
  }

  _eligible(op, category) {
    if (this.hold) return 'hold';
    if (this.fatal) return 'tenure-lost';
    if (this.stopped) return 'stopping';
    const shapeErr = op.kind === 'ack' ? null : validateOp(op);
    if (shapeErr) return shapeErr;
    const needKind = op.kind === 'interaction' && op.transport === 'text' ? 'text' : op.kind;
    if (op.kind !== 'ack' && !this.capabilities.has(needKind)) return 'unsupported-kind';
    if (op.kind === 'recall' && !this.sentRefs.has(op.target_ref)) return 'unknown-target';
    return this.policy.authorize({ kind: op.kind, category });
  }

  _executeOp(args) {
    const work = this._executeOpRaw(args);
    this.inflightOps.add(work);
    work.finally(() => this.inflightOps.delete(work)).catch(() => {});
    return work;
  }

  // Synchronous pre-intent gates: eligibility/quota/scope/
  // deadline, proactive sub-limit + unit dedup, ack sub-limit,
  // and B3 committed-request dedup. Judged at first entry AND
  // re-judged synchronously immediately before the outer
  // intent commits (B4): the media-upload await in between
  // must not let a stale quota/sub-limit/dedup judgment spend
  // past the daily cap. No await may sit between the final
  // judgment, the intent append, and occupy().
  _preIntentGate(op, category, unitIds, trace, opId = null) {
    if (trace?.request_id) {
      const key = `${trace.request_id}:${trace.request_index || 1}`;
      // Own upload-stage intent is not a duplicate of itself;
      // any other committed intent for this request position is.
      if (this.committedRequestKeys.has(key)
          && this.committedRequestKeys.get(key) !== opId
          && this.committedRequestKeys.get(key) !== `${opId}:upload`) {
        return 'duplicate-request-already-committed';
      }
    }
    const ineligible = this._eligible(op, category);
    if (ineligible) return ineligible;
    if (category === 'proactive') {
      if (this.allowProactive === false) return 'proactive-receive-disabled';
      const cap = this.policy.subLimits?.proactivePerTrigger;
      if (cap !== null && cap !== undefined) {
        if (!op.trigger_id) return 'trigger-id-required';
        if ((this.proactiveByTrigger.get(op.trigger_id) || 0) >= cap) {
          return 'quota-proactive-per-trigger';
        }
      }
      if (unitIds.some((u) => this.settledUnitIds.has(u))) {
        return 'unit-already-settled';
      }
    }
    if (op.kind === 'ack') {
      const cap = this.policy.subLimits?.ackPerCard;
      const card = trace?.decision_op_id;
      if (cap !== null && cap !== undefined && card
          && (this.ackByCard.get(card) || 0) >= cap) {
        return 'quota-ack-per-card';
      }
    }
    return null;
  }

  async _executeOpRaw({ opId, op, msgId = null, eventId = null, category, gen = null, arrivalWall = null, trace = null }) {
    const refuse = (reason, extra = {}) => {
      try { this.append(KIND.OP_REFUSED, { op_id: opId, kind: op.kind, outcome: 'refused', reason, ...extra, ...(trace || {}) }); } catch { /* best effort */ }
      return { outcome: 'refused', reason, ...extra };
    };
    // Rich-media upload stage facts, carried into the outer op's
    // result/refusal and return so normal and recovery results
    // agree on "media uploaded" vs "message sent".
    let uploadFacts = null;
    const opGen = gen === null ? this.policy.generation : gen;
    if (opGen !== this.policy.generation) return refuse('stale-generation');
    // Q5 sub-limit / dedup gates: deterministic, pre-intent, zero
    // platform requests on refusal. Counts come from ledger
    // intents, so restart cannot reset them.
    const unitIds = op.unit_ids || (op.unit_id ? [op.unit_id] : []);
    const gateReason = this._preIntentGate(op, category, unitIds, trace, opId);
    if (gateReason === 'duplicate-request-already-committed') {
      // B3: already committed in a previous run; outcome stays
      // whatever the ledger settled (unknown stays unknown).
      // No new ledger fact, no quota, no gateway call.
      return { outcome: 'unknown', reason: gateReason, duplicate: true };
    }
    if (gateReason) return refuse(gateReason);
    // Q4 rich media two-stage: upload (own quota category, occupied
    // at intent, unknown never resent) then msg_type=7 send.
    if (op.kind.startsWith('media-')) {
      if (op.file_info) {
        // Provenance gate (pre-intent, deterministic): a directly
        // submitted file_info must trace to an upload op-result in
        // this run's ledger. Historical credentials are refused;
        // the normal path submits file_path/url and the bridge
        // uploads. Actual recorded expiry governs, never the
        // Worker's claimed expires_at.
        const key = createHash('sha256').update(String(op.file_info)).digest('hex');
        if (!this.uploadedFileInfos.has(key)) return refuse('file-info-not-from-this-run');
        op = { ...op, file_info_expires_at: this.uploadedFileInfos.get(key) };
        uploadFacts = { outcome: 'sent', source: 'prior-upload',
          file_info_expires_at: op.file_info_expires_at ?? null };
        if (op.file_info_expires_at && Date.now() > op.file_info_expires_at) {
          return refuse('file-info-expired', { upload: uploadFacts });
        }
      }
      if (!op.file_info) {
        const upErr = this.policy.authorize({ kind: op.kind, category: 'upload' });
        if (upErr) return refuse(upErr);
        let upOp = { ...op };
        if (op.file_path) {
          // Authorization boundary: realpath must stay inside an
          // allowed media dir (symlink/traversal safe); size is
          // checked by stat before reading the file into memory.
          let real;
          try { real = realpathSync(op.file_path); } catch { return refuse('media-file-unreadable'); }
          const allowed = this.mediaDirs.some((d) => {
            let rd; try { rd = realpathSync(d); } catch { rd = d; }
            return real === rd || real.startsWith(rd + sep);
          });
          if (!allowed) return refuse('media-path-not-authorized');
          let st;
          try { st = statSync(real); } catch { return refuse('media-file-unreadable'); }
          if (!st.isFile()) return refuse('media-file-unreadable');
          if (st.size > 200 * 1024 * 1024) return refuse('media-too-large');
          if (st.size > 5 * 1024 * 1024) {
            // Chunked upload path (official): gateway slices the
            // authorized real path; no whole-file memory load here.
            upOp = { ...op, chunked_file_path: real,
              file_name: op.file_name || op.file_path.split('/').pop() };
          } else {
            let buf;
            try { buf = readFileSync(real); } catch { return refuse('media-file-unreadable'); }
            upOp = { ...op, file_data: buf.toString('base64'),
              file_name: op.file_name || op.file_path.split('/').pop() };
          }
          delete upOp.file_path;
        }
        const upId = `${opId}:upload`;
        // The upload stage is part of THIS operation: its intent
        // and result carry the outer trace (request_id/index) and
        // parent identity, so recovery can attribute the stage to
        // its request and sequence position instead of seeing an
        // orphan upload with no outer settlement.
        const stageTrace = { ...(trace || {}), parent_op_id: opId, stage: 'upload' };
        try {
          this.append(KIND.OP_INTENT, { op_id: upId, kind: 'upload', category: 'upload',
            media_kind: op.kind, ...stageTrace,
            payload_hash: hash(JSON.stringify({ k: op.kind, u: op.url || op.file_name || '' })) });
        } catch { return { outcome: 'refused', reason: 'intent-persistence', intentFailed: true }; }
        if (trace?.request_id) {
          this.committedRequestIds.add(trace.request_id);
          this.committedRequestKeys.set(
            `${trace.request_id}:${trace.request_index || 1}`, upId);
        }
        this.policy.occupy('upload');
        let up = null;
        try {
          up = await this.gateway.uploadMedia(upOp, {
            deadlineWall: this.policy.deadlineWall,
            eligibilityCheck: () => this._eligibleNow(opGen),
          });
        } catch { up = { outcome: 'unknown', code: 'transport-error' }; }
        const upOutcome = up && ['sent', 'rejected', 'unknown'].includes(up.outcome) ? up.outcome : 'unknown';
        // Actual returned TTL governs send validity (official: ttl
        // seconds, 0 = long-lived). Completion wall + ttl is the
        // expiry; the Worker's own expires_at never substitutes.
        const uploadCompletedWall = Date.now();
        const actualTtl = typeof up?.ttl === 'number' ? up.ttl : null;
        const fileInfoExpiresAt = actualTtl !== null && actualTtl !== 0
          ? uploadCompletedWall + actualTtl * 1000 : null;
        uploadFacts = { outcome: upOutcome, ttl: actualTtl,
          file_info_expires_at: fileInfoExpiresAt };
        try {
          this.append(KIND.OP_RESULT, { op_id: upId, kind: 'upload', outcome: upOutcome,
            media_kind: op.kind, ...stageTrace,
            ttl: actualTtl, upload_completed_wall: uploadCompletedWall,
            file_info_expires_at: fileInfoExpiresAt,
            // Provenance anchor: hash only, never the credential.
            file_info_hash: upOutcome === 'sent' && up?.fileInfo
              ? createHash('sha256').update(String(up.fileInfo)).digest('hex') : null,
            error_code: upOutcome === 'rejected' ? (up?.code ?? null) : null });
        } catch {
          return { outcome: 'unknown', reason: 'upload-result-persistence', upload: uploadFacts };
        }
        if (upOutcome !== 'sent') {
          // Outer settlement fact: the send stage was never
          // attempted, but the operation IS settled (rejected) or
          // unknown — recovery must not reclassify it not-sent.
          try {
            this.append(KIND.OP_RESULT, { op_id: opId, kind: op.kind,
              outcome: upOutcome, reason: `upload-${upOutcome}`,
              upload: uploadFacts, ...(trace || {}) });
          } catch { /* upload stage fact above still attributes it */ }
          return { outcome: upOutcome, reason: `upload-${upOutcome}`, upload: uploadFacts };
        }
        if (up.fileInfo) {
          this.uploadedFileInfos.set(
            createHash('sha256').update(String(up.fileInfo)).digest('hex'), fileInfoExpiresAt);
        }
        if (fileInfoExpiresAt !== null && Date.now() > fileInfoExpiresAt) {
          // Media uploaded, message definitely not sent.
          return refuse('file-info-expired', { upload: uploadFacts });
        }
        op = { ...op, file_info: up.fileInfo, file_info_expires_at: fileInfoExpiresAt };
      }
    }
    if (op.kind === 'material-image') {
      let real;
      try { real = realpathSync(op.file_path); } catch { return refuse('media-file-unreadable'); }
      const allowed = this.mediaDirs.some((d) => {
        let rd; try { rd = realpathSync(d); } catch { rd = d; }
        return real === rd || real.startsWith(rd + sep);
      });
      if (!allowed) return refuse('media-path-not-authorized');
      let st; try { st = statSync(real); } catch { return refuse('media-file-unreadable'); }
      if (!st.isFile() || st.size > 10 * 1024 * 1024) return refuse('material-too-large');
      const ext = real.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1];
      const ct = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg',
        gif: 'image/gif', webp: 'image/webp' }[ext];
      if (!ct) return refuse('material-format-unsupported');
      let buf; try { buf = readFileSync(real); } catch { return refuse('media-file-unreadable'); }
      op = { ...op, buffer: buf, content_type: ct,
        file_name: op.file_name || real.split('/').pop() };
      delete op.file_path;
    }
    // B4: synchronous revalidation immediately before the
    // outer intent commits. Anything that changed during the
    // upload await (quota spent by a concurrent send, sub-
    // limit/dedup facts, generation, deadline, day rollover)
    // is judged on current facts; from here to occupy() there
    // is no await. Upload quota already occupied is never
    // refunded when the outer send is refused here.
    if (opGen !== this.policy.generation) {
      return refuse('stale-generation',
        uploadFacts ? { upload: uploadFacts } : {});
    }
    // Shape is judged on the submitted op: the upload stage
    // legitimately added file_info alongside the original
    // source, which is not a second submitted source.
    const gateOp = uploadFacts
      ? { ...op, file_info: undefined, file_info_expires_at: undefined }
      : op;
    const reGate = this._preIntentGate(gateOp, category, unitIds, trace, opId);
    if (reGate === 'duplicate-request-already-committed') {
      return { outcome: 'unknown', reason: reGate, duplicate: true,
        ...(uploadFacts ? { upload: uploadFacts } : {}) };
    }
    if (reGate) {
      return refuse(reGate, uploadFacts ? { upload: uploadFacts } : {});
    }
    let seq = null;
    if (msgId && category === 'passive' && SEQ_KINDS.has(op.kind)) {
      seq = (this.seqByMsg.get(msgId) || 0) + 1;
      if (seq > PASSIVE_BUDGET) {
        return refuse('passive-budget-exhausted',
          uploadFacts ? { upload: uploadFacts } : {});
      }
    }
    try {
      this.append(KIND.OP_INTENT, {
        op_id: opId, kind: op.kind, category,
        msg_id: msgId, event_id: eventId, msg_seq: seq,
        payload_hash: hash(JSON.stringify({ ...op, buffer: op.buffer ? op.buffer.length : undefined, file_data: op.file_data ? op.file_data.length : undefined })), ...(trace || {}),
        ...(category === 'proactive' && op.trigger_id ? { trigger_id: op.trigger_id } : {}),
        ...(category === 'proactive' && unitIds.length ? { unit_ids: unitIds } : {}),
      });
    } catch {
      return { outcome: 'refused', reason: 'intent-persistence', intentFailed: true };
    }
    if (trace?.request_id) {
      this.committedRequestIds.add(trace.request_id);
      this.committedRequestKeys.set(
        `${trace.request_id}:${trace.request_index || 1}`, opId);
    }
    this.policy.occupy(category); // occupied at intent, never refunded
    if (category === 'proactive') {
      if (op.trigger_id) this.proactiveByTrigger.set(op.trigger_id, (this.proactiveByTrigger.get(op.trigger_id) || 0) + 1);
      for (const u of unitIds) this.settledUnitIds.add(u);
    }
    if (op.kind === 'ack' && trace?.decision_op_id) {
      this.ackByCard.set(trace.decision_op_id, (this.ackByCard.get(trace.decision_op_id) || 0) + 1);
    }
    if (msgId && seq) this.seqByMsg.set(msgId, seq);
    // Execution-moment eligibility (existing mechanism, reused):
    // the durable intent commit above and the transport token wait
    // both happen after the pre-intent checks, so media validity is
    // rechecked at the actual HTTP request boundary. file_info
    // expiry derives from the upload's actually returned ttl
    // (op.file_info_expires_at set from it above); expiring during
    // commit/token wait means zero platform requests.
    let fileInfoExpiredAtBoundary = false;
    const eligibilityCheck = () => {
      if (!this._eligibleNow(opGen)) return false;
      // Owner disabled proactive push after the pre-intent check:
      // the actual request boundary still refuses (zero requests).
      if (category === 'proactive' && this.allowProactive === false) return false;
      if (op.kind.startsWith('media-') && op.file_info_expires_at
          && Date.now() > op.file_info_expires_at) {
        fileInfoExpiredAtBoundary = true;
        return false;
      }
      return true;
    };
    let ref = null; let threw = null;
    try {
      ref = op.kind === 'ack'
        ? await this.gateway.ackInteraction({ interactionId: eventId, code: op.code, deadlineWall: this.policy.deadlineWall, eligibilityCheck: () => this._eligibleNow(opGen) })
        : await this.gateway.sendOp(op, {
          openid: this.ownerOpenId, opId, msgId, eventId,
          msgSeq: seq, proactive: category === 'proactive',
          deadlineWall: this.policy.deadlineWall,
          eligibilityCheck,
        });
    } catch (err) { threw = err; }
    let outcome;
    if (threw) outcome = threw.definite ? 'rejected' : 'unknown';
    else if (ref && ['sent', 'rejected', 'unknown'].includes(ref.outcome)) outcome = ref.outcome;
    else outcome = 'unknown'; // no outcome field = no success claim
    const fields = {
      op_id: opId, kind: op.kind, outcome, ...(trace || {}),
      platform_ref: outcome === 'sent' ? (ref?.platformRef || op.target_ref || null) : null,
      ref_idx: ref?.refIdx || null,
      // Q2: ACK latency evidence (event arrival -> ACK settlement),
      // recorded to observe client prompts without presuming cause.
      ...(op.kind === 'ack' ? {
        ack_code: op.code,
        event_arrival_wall: arrivalWall,
        ack_latency_ms: arrivalWall ? Date.now() - arrivalWall : null,
      } : {}),
      error_code: outcome === 'rejected' ? (ref?.code ?? null) : null,
      // Boundary expiry is a definite local refusal (zero requests),
      // ledgered distinctly from platform/authorization rejection.
      ...(fileInfoExpiredAtBoundary && outcome === 'rejected'
        ? { reason: 'file-info-expired', file_info_expires_at: op.file_info_expires_at }
        : {}),
      // Callback association is uniform: ANY op carrying callback
      // buttons (markdown or interaction) registers its decision
      // surface; jump/command-only cards register nothing.
      ...(((op.buttons || []).some((b) => (b.action_type ?? 1) === 1)
        || op.transport === 'text') ? {
        actions: op.transport === 'text' ? ['approve']
          : op.buttons.filter((b) => (b.action_type ?? 1) === 1).map((b) => b.id),
        buttons: op.transport === 'text' ? []
          : op.buttons.filter((b) => (b.action_type ?? 1) === 1)
            .map((b) => ({ id: b.id, label: b.label || b.id })),
        expires_at: op.expires_at || null, task: op.task || null,
        transport: op.transport || 'callback',
        passphrase: op.passphrase ? hashPassphrase(op.passphrase) : null,
      } : {}),
      // Business facts ledgered whole (one shape, businessFacts)
      // so recovery republishes exactly the normal return:
      // material/stream identity, material list, query data
      // (menu/panel/user-info only — other data is not a query
      // result), and the rich-media upload stage outcome.
      ...businessFacts({
        ...ref,
        data: ref?.data && ['menu', 'panel', 'user-info'].includes(op.kind)
          ? ref.data : undefined,
        upload: uploadFacts || undefined,
      }),
    };
    let recordFailed = false;
    try { this.append(KIND.OP_RESULT, fields); } catch { recordFailed = true; }
    if (!recordFailed && outcome === 'sent') {
      // Proactive-receive state is ONE fact with three writers
      // (realtime event, user-info query, ledger rebuild) and one
      // reader (the execution gate): a query result updates the
      // live state immediately, exactly like an event.
      if (op.kind === 'user-info'
          && typeof fields.data?.allow_proactive_msg === 'boolean') {
        this.allowProactive = fields.data.allow_proactive_msg;
      }
      if (fields.platform_ref) this.sentRefs.add(fields.platform_ref);
      if (fields.actions?.length) {
        this.outstanding.set(opId, {
          actions: fields.actions, buttons: fields.buttons || [], expires_at: fields.expires_at,
          task: fields.task, transport: fields.transport,
          passphrase: fields.passphrase,
        });
      }
    }
    return {
      outcome, ref: fields.platform_ref, refIdx: fields.ref_idx, recordFailed,
      ...businessFacts(fields),
      ...(fields.reason ? { reason: fields.reason } : {}),
    };
  }

  // Unified sequence contract for turn dispatch and standalone/
  // proactive ops: shape is pre-validated whole (templates
  // allowed) so a malformed sequence executes nothing on either
  // entry; then per op: substitute prior results, strict
  // validation inside _executeOp, execute. unknown/rejected/
  // refused halt identically; the rest are skipped with reason.
  // Runner-generated settlements (shape refusal, unresolved
  // reference, skipped-after-halt) are ledger facts like every
  // other definite non-execution, so recovery republishes the
  // exact sequence instead of reclassifying them not-sent.
  // Executed ops ledger their own intent/result/refusal inside
  // _executeOp and are never double-recorded here.
  _recordSequenceFact(entry, traceFields) {
    if (!traceFields) return;
    try {
      this.append(KIND.OP_REFUSED, {
        op_id: traceFields.request_id
          ? `${traceFields.request_id}:${entry.n}`
          : `${traceFields.turn_id}:${entry.n}`,
        kind: entry.kind, outcome: entry.outcome,
        reason: entry.reason, ...traceFields,
      });
    } catch { /* best effort; normal return still exact */ }
  }

  async _runSequence(ops, executeOne, factTrace = null) {
    const shapeErrAt = ops.findIndex((op) => validateOp(op, { templates: true }));
    if (shapeErrAt >= 0) {
      const reason = validateOp(ops[shapeErrAt], { templates: true });
      const results = ops.map((op, i) => (i === shapeErrAt
        ? { n: i + 1, kind: op?.kind || null, outcome: 'refused', reason }
        : { n: i + 1, kind: op?.kind || null, outcome: 'skipped', reason: 'predecessor-refused' }));
      results.forEach((entry, i) => this._recordSequenceFact(entry, factTrace?.(ops[i], i)));
      return { shapeError: reason, results };
    }
    const results = []; let halted = null;
    for (let i = 0; i < ops.length; i += 1) {
      const raw = ops[i];
      if (halted) {
        const entry = { n: i + 1, kind: raw.kind, outcome: 'skipped', reason: `predecessor-${halted}` };
        this._recordSequenceFact(entry, factTrace?.(raw, i));
        results.push(entry);
        continue;
      }
      const sub = substituteRefs(raw, results);
      if (sub.error) {
        const entry = { n: i + 1, kind: raw.kind, outcome: 'refused', reason: sub.error };
        this._recordSequenceFact(entry, factTrace?.(raw, i));
        results.push(entry);
        halted = 'rejected'; continue;
      }
      const r = await executeOne(sub.op, i);
      results.push(opResultEntry(i + 1, raw.kind, r));
      const o = results[i].outcome;
      if (o === 'unknown') halted = 'unknown';
      else if (o === 'rejected' || o === 'refused') halted = 'rejected';
    }
    return { results };
  }

  async _processDispatch(d) {
    const turn = this.active;
    const v = validateDispatch(d);
    const results = [];
    if (v.error) {
      try { this.append(KIND.DISPATCH_REFUSED, { turn_id: turn.turnId, reason: v.error }); } catch { /* best effort */ }
      results.push({ n: 1, outcome: 'refused', reason: v.error });
    } else {
      const seq = await this._runSequence(v.ops, async (op, i) => {
        const item = op.reply_to_item
          ? turn.items[op.reply_to_item - 1]
          : turn.items[turn.items.length - 1];
        if (!item) {
          this._recordSequenceFact(
            { n: i + 1, kind: op.kind, outcome: 'refused', reason: 'reply-to-item-missing' },
            { turn_id: turn.turnId, request_index: i + 1, request_total: v.ops.length });
          return { outcome: 'refused', reason: 'reply-to-item-missing' };
        }
        const isInternal = item.internal;
        // Async/long-task return prefers an effective passive
        // reply: an internal item carrying a passive association
        // (msg/event) never spends proactive quota, even if the
        // dispatch marked it proactive.
        const hasAssoc = isInternal && (item.assoc?.msgId || item.assoc?.eventId);
        const category = MANAGEMENT_KINDS.has(op.kind)
          ? 'management' : op.proactive && !hasAssoc ? 'proactive' : 'passive';
        return this._executeOp({
          opId: `${turn.turnId}:${op.n}`, op,
          msgId: isInternal ? (item.assoc?.msgId || null) : item.msgId,
          eventId: isInternal ? (item.assoc?.eventId || null) : null,
          category, gen: turn.gen,
          trace: { turn_id: turn.turnId, request_index: i + 1, request_total: v.ops.length },
        });
      }, (op, i) => ({ turn_id: turn.turnId, request_index: i + 1, request_total: v.ops.length }));
      if (seq.shapeError) {
        try { this.append(KIND.DISPATCH_REFUSED, { turn_id: turn.turnId, reason: seq.shapeError }); } catch { /* best effort */ }
      }
      results.push(...seq.results);
    }
    const aggregate = aggregateOutcome(results);
    try {
      this.append(KIND.TURN_SETTLED, {
        turn_id: turn.turnId, item_ids: turn.items.map((i) => i.msgId),
        outcome: aggregate, ops: results,
        // Recovery proof: a turn once marked stale that settles is
        // a recovered business fact, distinguishable from a turn
        // still stalled. Claimed turns are never replayed; this
        // only records that the original dispatch arrived.
        ...(turn.staleNoted ? { recovered_after_stale: true,
          stale_age_ms: Date.now() - (turn.claimedWall || turn.presentedWall) } : {}),
      });
      if (turn.staleNoted) {
        this.lastRecovered = { turn_id: turn.turnId, wall: Date.now(), outcome: aggregate };
        this._statusWall = 0;
      }
    } catch { /* recovery reconciles from op facts */ }
    for (const it of turn.items) {
      const e = this.registry.get(it.msgId); if (e) e.state = 'terminal';
    }
    atomicWrite(join(this.ex, 'results', `${turn.turnId}.json`),
      JSON.stringify({ turn_id: turn.turnId, outcome: aggregate, ops: results }));
    try { unlinkSync(join(this.ex, 'spec', `${turn.turnId}.json`)); } catch { /* absent */ }
    if (this.active === turn) this.active = null;
    this.pump();
    return aggregate;
  }

  async standaloneOp(op) {
    // Unified composition: proactive/async/passive callers may
    // submit an ops sequence (same contract as a turn dispatch);
    // intermediate results feed later ops via {{opN.field}} and
    // the full per-op results return to the caller. Halt on
    // unknown/rejected exactly like dispatch processing.
    if (Array.isArray(op?.ops)) {
      if (!op.ops.length || op.ops.length > 8) {
        // Whole-request definite refusal is a recoverable fact
        // per position, same shape normal and recovered.
        const total = Math.max(1, op.ops.length);
        const results = Array.from({ length: total }, (_, i) => (i === 0
          ? { n: 1, kind: op.ops[0]?.kind || null, outcome: 'refused', reason: 'ops-count-invalid' }
          : { n: i + 1, kind: op.ops[i]?.kind || null, outcome: 'skipped', reason: 'predecessor-refused' }));
        if (op.request_id) {
          results.forEach((entry) => this._recordSequenceFact(entry, {
            request_id: op.request_id, source: op.source || null,
            request_index: entry.n, request_total: total }));
        }
        return { outcome: 'refused', reason: 'ops-count-invalid', ops: results };
      }
      const prepared = op.ops.map((rawOp, i) => ({ ...rawOp,
        ...(op.proactive !== undefined && rawOp.proactive === undefined
          ? { proactive: op.proactive } : {}),
        ...(op.trigger_id && !rawOp.trigger_id
          ? { trigger_id: op.trigger_id } : {}),
        ...(op.unit_ids && i === 0 ? { unit_ids: op.unit_ids } : {}),
        ...(op.msg_id ? { msg_id: op.msg_id } : {}),
        ...(op.event_id ? { event_id: op.event_id } : {}),
        ...(op.request_id ? { request_id: op.request_id } : {}),
        ...(op.source ? { source: op.source } : {}),
        // Sequence position is a ledger fact (trace), so recovery
        // can republish the COMPLETE sequence with intermediate
        // results, not only the first op's outcome.
        request_index: i + 1, request_total: op.ops.length }));
      const seq = await this._runSequence(prepared,
        (subOp) => this.standaloneOp(subOp),
        (subOp, i) => (subOp.request_id ? {
          request_id: subOp.request_id, source: subOp.source || null,
          request_index: i + 1, request_total: prepared.length } : null));
      return { outcome: aggregateOutcome(seq.results), ops: seq.results,
        ...(seq.shapeError ? { reason: seq.shapeError } : {}) };
    }
    // Async native-task return: a fresh passive association
    // (original QQ msg/event within the official passive window)
    // deterministically returns via passive category and never
    // spends proactive quota. A stale association is not a valid
    // passive reply basis, so it falls back to proactive rules
    // (trigger/sub-limit/dedup gates apply).
    // Association authority is the ledger admission fact, never the
    // caller's claimed identity/time: unknown or stale association
    // is not a passive basis (assoc_wall is ignored entirely).
    const assoc = op.msg_id || op.event_id || null;
    const assocWall = assoc ? this.assocFacts.get(assoc) : undefined;
    const assocFresh = Number.isFinite(assocWall)
      && Date.now() - assocWall <= this.passiveWindowMs;
    const category = MANAGEMENT_KINDS.has(op.kind)
      ? 'management'
      : op.kind === 'recall' || assocFresh ? 'passive'
      : op.proactive ? 'proactive' : 'passive';
    return this._executeOp({
      opId: `op-${randomUUID()}`, op,
      msgId: assocFresh ? (op.msg_id || null) : null,
      eventId: assocFresh ? (op.event_id || null) : null,
      category,
      trace: {
        ...(op.request_id ? { request_id: op.request_id } : {}),
        ...(op.source ? { source: op.source } : {}),
        ...(op.request_index ? { request_index: op.request_index,
          request_total: op.request_total || null } : {}),
      },
    });
  }

  _applyDecision(opId, action, eventId, transport, ackId = null) {
    const out = this.outstanding.get(opId) || {};
    const followup = {
      msgId: `INT:${transport === 'text' ? 'TX' : 'CB'}:${ackId || eventId}`,
      assoc: transport === 'text'
        ? { msgId: eventId } : { eventId },
      content: (() => { const b = (out.buttons || []).find((x) => x.id === action);
        const t = out.task ? `（任务 ${out.task.action}/${out.task.target}）` : '';
        return `主人已作出选择：${b ? `${b.label}（${action}）` : action}${t}`; })(),
      refIdx: null, receivedWall: Date.now(), internal: true,
      task: out.task || null, parentOp: opId,
    };
    // ONE atomic record: decision + follow-up admission. A crash
    // cannot leave a decided task whose follow-up was never admitted;
    // rebuild derives the queue item from this same record.
    this.append(KIND.DECIDED, {
      op_id: opId, action, event_id: eventId, task: out.task || null,
      transport, ack_id: ackId, event_id: eventId, followup: {
        msg_id: followup.msgId, content: followup.content,
        received_wall: followup.receivedWall, assoc: followup.assoc,
      },
    });
    this.outstanding.delete(opId);
    this.decidedOps.add(opId);
    this.decidedEvents.add(ackId || eventId);
    this.registry.set(followup.msgId, { hash: hash(followup.content), state: 'queued' });
    this.queue.push(followup);
    this.pump();
  }

  async handleInteraction(ev) {
    const arrivalWall = ev?.receivedWall || Date.now();
    if (this.hold) return 'hold';
    if (this.stopped) return 'closed';
    const ix = ev?.interaction || {};
    const ackId = ev.ackId || ev.platformEventId;
    const refuse = async (reason, code) => {
      try {
        this.append(KIND.IX_REFUSED, { reason, op_id: ix.op_id || null, event_id: ev.eventId || null, ack_id: ackId });
      } catch { /* best effort */ }
      if (ackId) await this._ack(ackId, code, arrivalWall, ix.op_id || null);
      return `refused-${reason}`;
    };
    if (!ackId) return 'refused-invalid-event';
    // Decision admission shares the unified eligibility boundary:
    // after closeWindow / authorization expiry a callback must not
    // register a decision or enqueue a followup. The refusal is
    // ledgered; the ACK attempt itself is refused by the same gate.
    if (!this._eligibleNow()) {
      const expired = this.policy.deadlineWall && Date.now() > this.policy.deadlineWall;
      return refuse(expired ? 'authorization-expired' : 'window-closed', 1);
    }
    if (this.decidedEvents.has(ackId)) return refuse('duplicate-callback', 3);
    if (ev.authorOpenId !== this.ownerOpenId) return refuse('non-owner', 4);
    const out = ix.op_id ? this.outstanding.get(ix.op_id) : null;
    if (!out) return refuse(this.decidedOps.has(ix.op_id) ? 'already-decided' : 'no-outstanding', this.decidedOps.has(ix.op_id) ? 3 : 1);
    if (out.transport !== 'callback') return refuse('transport-mismatch', 1);
    if (out.expires_at && Date.now() > out.expires_at) {
      this.outstanding.delete(ix.op_id);
      return refuse('expired', 1);
    }
    if (!out.actions.includes(ix.action)) return refuse('unknown-action', 1);
    try { this._applyDecision(ix.op_id, ix.action, ev.eventId || null, 'callback', ackId); }
    catch { return 'persistence-failure'; }
    await this._ack(ackId, 0, arrivalWall, ix.op_id);
    return 'decided';
  }

  async _ack(eventId, code, arrivalWall = null, decisionOpId = null) {
    // ACK shares the unified external-op lifecycle: same gate,
    // intent-before-request, quota occupation, inflight tracking,
    // settlement, never auto-retried. Identity semantics: callback
    // identity = ack_id, decision identity = card op_id, and every
    // actual ACK attempt gets its own unique op_id (a duplicate
    // callback's code=3 attempt is a distinct operation from the
    // first code=0 attempt), traceable via ack_id/decision_op_id.
    const r = await this._executeOp({
      opId: `ack-${randomUUID()}`, op: { kind: 'ack', code },
      eventId, category: 'ack', arrivalWall,
      trace: { ack_id: eventId, decision_op_id: decisionOpId, ack_code: code },
    });
    return r.outcome;
  }

  async stop({ drainMs = 30000 } = {}) {
    this.stopped = true;
    this._revoke('stop');
    // Presentation eligibility ends with the run: invalidate the
    // epoch file and halt presentation so no later watcher session
    // can output this run's requests (counterexample watch-after-stop).
    try {
      atomicWrite(join(this.ex, 'mrb.bridge-epoch'), JSON.stringify({ epoch: null }));
      writeFileSync(join(this.ex, 'mrb.presentation-halted'), String(Date.now()));
    } catch { /* watcher epoch check still guards */ }
    if (this.timer) clearInterval(this.timer);
    const pending = [...this.inflightOps];
    if (this.active?.settling) pending.push(this.active.settling);
    let drained = true;
    if (pending.length) {
      drained = await Promise.race([
        Promise.allSettled(pending).then(() => true),
        new Promise((r) => setTimeout(() => r(false), drainMs)),
      ]);
    }
    if (!drained) {
      // External operations still in flight: releasing tenure would
      // let a successor send concurrently. Keep tenure, mark fatal.
      this.fatal = 'stop-drain-timeout';
      return { drained: false };
    }
    try {
      this.append(KIND.RUN_CLOSED, {
        queued: this.queue.length,
        active_turn: this.active?.turnId || null,
        policy: this.policy.snapshot(),
      });
    } catch { /* fenced */ }
    this.tenure?.release();
    return { drained: true };
  }
}

// Salted slow hash for text-confirmation passphrases; the ledger
// never holds a fast unsalted digest of a guessable phrase.
export function hashPassphrase(phrase) {
  const salt = randomBytes(16).toString('hex');
  const digest = scryptSync(phrase, salt, 32).toString('hex');
  return `scrypt:${salt}:${digest}`;
}
export function verifyPassphrase(phrase, stored) {
  try {
    const [, salt, digest] = stored.split(':');
    const calc = scryptSync(phrase, salt, 32);
    return timingSafeEqual(calc, Buffer.from(digest, 'hex'));
  } catch { return false; }
}
