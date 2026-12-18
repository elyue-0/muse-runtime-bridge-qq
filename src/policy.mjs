// REBASE Stage 1 · deterministic policy: authorization scope,
// per-category durable quota, unified deadline.
// Quota semantics (three distinct facts, never conflated):
//   intent    = attempt occupation, recorded BEFORE the external
//               request starts; this is what quota counts.
//   attempt   = the external request itself (may or may not land).
//   settlement= result knowledge recorded afterwards.
// Counts are derived from the ledger, so a restart recovers consumed
// quota before any new external operation is allowed. If the ledger
// cannot be read, construction throws and nothing external may run.
import { KIND } from './records.mjs';
export const CATEGORIES = ['passive', 'proactive', 'ack', 'upload', 'management'];
// Formal profile (owner ruling 2026-12-16): quota is a DAILY
// guardrail, reset every Asia/Shanghai calendar day, not a
// cumulative authorization-period budget. Buckets are derived
// from ledger intent wall times, so restart recovery and day
// rollover share one counting contract; historical records
// bucket by their own date and simply expire out of today.
const DAY_FMT = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit',
});
export function dayKey(wall) { return DAY_FMT.format(new Date(wall)); }
const emptyUsed = () => ({ passive: 0, proactive: 0, ack: 0, upload: 0, management: 0 });
// Management kinds (material/menu/panel/user-info) change or read
// bot-level configuration, not owner communication: they require
// explicit scope listing + their own quota category. A null
// (unrestricted communication) scope never grants management.
export const MANAGEMENT_KINDS = new Set(['material-image', 'material-list',
  'material-delete', 'menu', 'panel', 'user-info']);

export class Policy {
  constructor({ scope = null, quota = {}, deadlineWall = null, subLimits = {} } = {}) {
    // Q5 deterministic sub-limits (F2-L pause root cause: these
    // existed only as instructions, not program constraints).
    this.subLimits = {
      proactivePerTrigger: subLimits.proactivePerTrigger ?? null,
      ackPerCard: subLimits.ackPerCard ?? null,
    };
    this.scope = scope ? new Set(scope) : null;
    this.quota = {};
    for (const c of CATEGORIES) {
      this.quota[c] = quota[c] === undefined ? Infinity : quota[c];
    }
    this.deadlineWall = deadlineWall;
    this.windowOpen = false;
    this.generation = 0; // eligibility generation, bumped on every grant/revoke
    this.usedByDay = new Map();
    this._day = dayKey(Date.now());
    this.used = this._bucket(this._day);
  }

  _bucket(day) {
    if (!this.usedByDay.has(day)) this.usedByDay.set(day, emptyUsed());
    return this.usedByDay.get(day);
  }
  // Roll to the bucket for `now`; returns true on day change.
  rollDay(now = Date.now()) {
    const day = dayKey(now);
    if (day === this._day) return false;
    this._day = day;
    this.used = this._bucket(day);
    return true;
  }
  // Rebuild consumed quota from durable intent records, bucketed
  // by each record's Shanghai calendar date. Records without a
  // usable wall (legacy) count toward today: never under-count.
  static fromRecords(records, opts) {
    const p = new Policy(opts);
    for (const r of records) {
      if (r.kind === KIND.OP_INTENT && CATEGORIES.includes(r.fields.category)) {
        const day = Number.isFinite(r.wall) ? dayKey(r.wall) : p._day;
        p._bucket(day)[r.fields.category] += 1;
      }
    }
    p.used = p._bucket(p._day);
    return p;
  }

  // ACK authorization (ported from fix series, owner ruling
  // 2026-12-15; old-base field failure 2026-12-16: ack op refused
  // 'outside-scope', client showed 第三方操作失败): the interaction
  // ACK is the necessary protocol confirmation of an already
  // authorized interaction, not an independent capability. Derived
  // from 'interaction' in scope; profiles list interaction + ack
  // quota/sub-limit, never a separate 'ack' scope kind. A legacy
  // envelope explicitly listing 'ack' keeps working. Ack category
  // quota and ackPerCard sub-limit remain independent bounds;
  // callback identity/dedup stay in Bridge. Grants nothing else.
  inScope(kind) {
    if (!kind || !this.scope) return true;
    if (kind === 'ack') {
      return this.scope.has('interaction') || this.scope.has('ack');
    }
    return this.scope.has(kind);
  }

  // Single authorization gate for EVERY external operation (send,
  // typing, ack, recall, upload): original scope, absolute deadline,
  // window eligibility and per-category quota are one decision.
  // Returns null when the attempt may proceed, else a refusal reason.
  // Does NOT occupy; occupation happens when the intent is durable,
  // which is also the HTTP-attempt authorization boundary: no intent,
  // no request; intent without result = unknown, never re-executed.
  authorize({ kind, category }, now = Date.now()) {
    this.rollDay(now);
    if (!this.windowOpen) return 'window-closed';
    if (category === 'management'
        && !(this.scope && kind && this.scope.has(kind))) {
      return 'management-not-authorized';
    }
    if (!this.inScope(kind)) return 'outside-scope';
    if (this.deadlineWall && now > this.deadlineWall) return 'window-deadline';
    if (this.used[category] >= this.quota[category]) return `quota-${category}`;
    return null;
  }
  check(category, now = Date.now()) {
    return this.authorize({ kind: null, category }, now);
  }

  occupy(category, now = Date.now()) { this.rollDay(now); this.used[category] += 1; }

  snapshot() {
    return {
      scope: this.scope ? [...this.scope] : null,
      quota: Object.fromEntries(CATEGORIES.map((c) => [
        c, this.quota[c] === Infinity ? null : this.quota[c],
      ])),
      used: { ...this.used }, quota_day: this._day, quota_reset: 'daily-asia-shanghai',
      sub_limits: { ...this.subLimits },
      deadline_wall: this.deadlineWall,
    };
  }
}
