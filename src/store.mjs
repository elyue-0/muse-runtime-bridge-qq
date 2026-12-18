// mrb-converged R1 · Store: single authoritative fact source.
// Hash-chained append-only JSONL plus an independent anchor witness;
// a record counts as COMMITTED only once the anchor covers it.
//
// R1 change (A3/A4): opening is TWO-PHASE. analyze() classifies
// without mutating anything; applyRecovery() performs the quarantine
// and truncation, and the Bridge calls it only AFTER tenure is held —
// no authority-store mutation may precede lawful ownership.
// Classifications: fresh | ok | tail-quarantined | rollback-detected
// (committed region diverges from the anchor, or the anchor itself is
// corrupt/unreadable: HOLD, store read-only).
import {
  openSync, writeSync, fsyncSync, closeSync, readFileSync, existsSync,
  writeFileSync, renameSync, appendFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const hashOf = (seq, prev, kind, fields) =>
  createHash('sha256').update(`${seq}|${prev}|${kind}|${JSON.stringify(fields)}`).digest('hex');

export function fsyncDir(dir) {
  const fd = openSync(dir, 'r');
  fsyncSync(fd);
  closeSync(fd);
}

export class Store {
  static analyze(runDir) {
    const s = new Store(runDir);
    s._analyze();
    return s;
  }

  // Compatibility: analyze + apply in one call (callers that already
  // hold tenure, and tests of the store in isolation).
  static open(runDir) {
    const s = Store.analyze(runDir);
    s.applyRecovery();
    return s;
  }

  constructor(runDir) {
    this.runDir = runDir;
    this.ledgerPath = join(runDir, 'mrb.ledger.jsonl');
    this.anchorPath = join(runDir, 'mrb.anchor.json');
    this.quarantinePath = join(runDir, 'mrb.quarantine.jsonl');
    this.status = 'fresh';
    this.records = [];
    this.lastSeq = 0;
    this.lastHash = 'GENESIS';
    this.lastEpoch = 0;
    this.readOnly = false;
    this.fence = null;
    this._pendingQuarantine = null; // lines awaiting applyRecovery()
    this._pendingTruncateTo = null; // records to keep, once applied
  }

  _analyze() {
    const hasLedger = existsSync(this.ledgerPath);
    const hasAnchor = existsSync(this.anchorPath);
    if (!hasLedger && !hasAnchor) { this.status = 'fresh'; return; }
    let anchor = null;
    if (hasAnchor) {
      try {
        anchor = JSON.parse(readFileSync(this.anchorPath, 'utf8'));
        if (typeof anchor.seq !== 'number' || typeof anchor.hash !== 'string') throw new Error('shape');
      } catch {
        // A corrupt anchor is a failed witness: treat like divergence.
        this.status = 'rollback-detected';
        this.readOnly = true;
        return;
      }
    }
    const lines = hasLedger
      ? readFileSync(this.ledgerPath, 'utf8').split('\n').filter(Boolean) : [];
    const valid = [];
    let prev = 'GENESIS';
    for (let i = 0; i < lines.length; i++) {
      let r;
      try { r = JSON.parse(lines[i]); } catch { break; }
      if (r.seq !== i + 1 || r.prev !== prev || r.hash !== hashOf(r.seq, r.prev, r.kind, r.fields)) break;
      valid.push(r);
      prev = r.hash;
    }
    const chainBroken = valid.length < lines.length;
    if (!anchor) {
      // R2 (F03): a missing witness over a NON-EMPTY ledger is not a
      // license to abandon committed history (the dedup registry and
      // settlement knowledge live there; discarding them would let a
      // redelivery resend). HOLD as 'witness-missing'; only an empty
      // ledger is genuinely fresh.
      if (lines.length) {
        this.status = 'witness-missing';
        this.readOnly = true;
        this.records = valid;
        this._syncTail();
        return;
      }
      this.records = [];
      this.status = 'fresh';
      return;
    }
    if (valid.length < anchor.seq) {
      this.status = 'rollback-detected';
      this.readOnly = true;
      this.records = valid;
      this._syncTail();
      return;
    }
    const atAnchor = valid[anchor.seq - 1];
    if (!atAnchor || atAnchor.hash !== anchor.hash) {
      this.status = 'rollback-detected';
      this.readOnly = true;
      this.records = valid;
      this._syncTail();
      return;
    }
    if (valid.length > anchor.seq || chainBroken) {
      this._pendingQuarantine = lines.slice(anchor.seq);
      this._pendingTruncateTo = valid.slice(0, anchor.seq);
      this.records = valid.slice(0, anchor.seq);
      this.status = 'tail-quarantined';
      this._syncTail();
      return;
    }
    this.records = valid;
    this.status = 'ok';
    this._syncTail();
  }

  // Perform the mutations analyze() identified. Must be called under
  // tenure (the Bridge guarantees this); idempotent.
  applyRecovery() {
    if (this._pendingQuarantine) {
      for (const l of this._pendingQuarantine) appendFileSync(this.quarantinePath, l + '\n');
      const qfd = openSync(this.quarantinePath, 'a');
      fsyncSync(qfd);
      closeSync(qfd);
      this._pendingQuarantine = null;
    }
    if (this._pendingTruncateTo) {
      const kept = this._pendingTruncateTo.map((r) => JSON.stringify(r));
      writeFileSync(this.ledgerPath, kept.join('\n') + (kept.length ? '\n' : ''));
      const fd = openSync(this.ledgerPath, 'r');
      fsyncSync(fd);
      closeSync(fd);
      fsyncDir(this.runDir);
      this._pendingTruncateTo = null;
    }
  }

  _syncTail() {
    const last = this.records[this.records.length - 1];
    this.lastSeq = last ? last.seq : 0;
    this.lastHash = last ? last.hash : 'GENESIS';
    this.lastEpoch = 0;
    for (const r of this.records) {
      if (r.kind === 'mrb.tenure-acquired' && r.fields.epoch > this.lastEpoch) {
        this.lastEpoch = r.fields.epoch;
      }
    }
  }

  append(kind, fields) {
    if (this.readOnly) throw new Error('MRB-E-STORE-READONLY');
    if (this.fence) this.fence();
    const seq = this.lastSeq + 1;
    const rec = { seq, prev: this.lastHash, kind, fields, wall: Date.now() };
    rec.hash = hashOf(rec.seq, rec.prev, rec.kind, rec.fields);
    const fd = openSync(this.ledgerPath, 'a');
    writeSync(fd, JSON.stringify(rec) + '\n');
    fsyncSync(fd);
    closeSync(fd);
    const tmp = `${this.anchorPath}.tmp`;
    writeFileSync(tmp, JSON.stringify({ seq: rec.seq, hash: rec.hash }));
    const tfd = openSync(tmp, 'r');
    fsyncSync(tfd); // R2 (F03): the witness content must be durable
    closeSync(tfd); // BEFORE the rename publishes it.
    renameSync(tmp, this.anchorPath);
    fsyncDir(this.runDir);
    this.records.push(rec);
    this.lastSeq = rec.seq;
    this.lastHash = rec.hash;
    if (kind === 'mrb.tenure-acquired') this.lastEpoch = fields.epoch;
    return rec;
  }
}
