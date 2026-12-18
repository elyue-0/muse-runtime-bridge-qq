// REBASE Stage 1 · mock gateway. Capability surface is derived from
// the SAME matrix as the real QQ adapter (single source of truth),
// so offline tests cannot pass on capabilities the real path lacks.
import { appendFileSync, readFileSync, existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { CAPABILITY_MATRIX } from '../adapter/gateway-qq.mjs';

export class MockGateway {
  constructor({ runDir, latencyMs = 0, behavior = 'accept' }) {
    this.runDir = runDir;
    this.latencyMs = latencyMs;
    this.behavior = behavior;
    this.handler = null;
    this.seq = 0;
    this.sends = [];
    this.capabilities = Object.entries(CAPABILITY_MATRIX)
      .filter(([, s]) => s === 'implemented')
      .map(([k]) => k)
      .filter((k) => k !== 'proactive');
    this.capabilityStates = CAPABILITY_MATRIX;
  }
  onInbound(fn) {
    this.handler = fn;
    // Candidate v2 validation seam: when runDir is set, poll
    // mock-inbound.jsonl for simulated owner events appended by
    // the validation driver (the systemd host is a separate
    // process, so in-process inject() cannot reach it). Each
    // line is consumed once by byte offset; restart re-reads
    // from the persisted offset file so events are not replayed
    // (bridge dedup is the second line of defence).
    if (this.runDir && !this._inboundTimer) {
      const file = join(this.runDir, 'mock-inbound.jsonl');
      const offFile = join(this.runDir, 'mock-inbound.offset');
      let offset = 0;
      try { offset = Number(readFileSync(offFile, 'utf8')) || 0; } catch { /* fresh */ }
      this._inboundTimer = setInterval(() => {
        try {
          if (!existsSync(file)) return;
          const buf = readFileSync(file);
          if (buf.length <= offset) return;
          const chunk = buf.subarray(offset).toString('utf8');
          const lines = chunk.split('\n');
          const complete = chunk.endsWith('\n') ? lines : lines.slice(0, -1);
          for (const line of complete) {
            if (!line.trim()) continue;
            offset += Buffer.byteLength(line) + 1;
            try { this.handler(JSON.parse(line)); } catch { /* driver error */ }
          }
          writeFileSync(offFile, String(offset));
        } catch { /* poll again */ }
      }, 100);
      this._inboundTimer.unref?.();
    }
  }
  inject(ev) { if (this.handler) this.handler(ev); }
  async _latency() {
    if (this.latencyMs) await new Promise((r) => setTimeout(r, this.latencyMs));
  }
  async sendOp(op, ctx = {}) {
    if (op.kind.startsWith('material-')) return this.materialOp(op);
    this.seq += 1;
    const rec = { seq: this.seq, kind: op.kind, content: op.content || '', ctx, wall: Date.now() };
    this.sends.push(rec);
    if (this.runDir) {
      appendFileSync(join(this.runDir, 'gateway-sends.jsonl'), JSON.stringify(rec) + '\n');
    }
    await this._latency();
    if (typeof op.content === 'string' && op.content.includes('MRB-FAIL')) {
      return { outcome: 'unknown', code: 'mock-timeout' };
    }
    if (typeof op.content === 'string' && op.content.includes('MRB-REJECT')) {
      return { outcome: 'rejected', code: 40034006 };
    }
    if (this.behavior === 'throw') throw new Error('MOCK_SEND_TIMEOUT');
    if (this.behavior === 'no-ref') return { outcome: 'unknown' };
    if (op.kind === 'menu') return { outcome: 'sent', platformRef: null,
      data: op.menu ? { menu: op.menu } : { menu: { items: [] } } };
    if (op.kind === 'panel') return { outcome: 'sent', platformRef: op.panel_id || 'MOCK-PANEL-1',
      data: op.action === 'list' ? { panels: [] } : { id: op.panel_id || 'MOCK-PANEL-1', panel: op.panel || {} } };
    if (op.kind === 'user-info') return { outcome: 'sent', platformRef: null,
      data: { username: 'mock-owner', avatar: null, allow_proactive_msg: true } };
    if (op.kind === 'typing' || op.kind === 'recall') {
      return { outcome: 'sent', platformRef: op.target_ref || null };
    }
    return {
      outcome: 'sent',
      platformRef: `MOCK-REF-${this.seq}`,
      refIdx: `REFIDX_${this.seq}`,
      ...(op.kind === 'stream' ? { stream_msg_id: op.stream_msg_id || `MOCK-STREAM-${this.seq}` } : {}),
    };
  }
  async uploadMedia(op) {
    this.seq += 1;
    this.sends.push({ seq: this.seq, kind: 'upload', content: op.kind, wall: Date.now() });
    await this._latency();
    if (this.behavior === 'throw') throw new Error('MOCK_UPLOAD_TIMEOUT');
    if (typeof op.url === 'string' && op.url.includes('MRB-REJECT')) return { outcome: 'rejected', code: 850026 };
    if (typeof op.url === 'string' && op.url.includes('MRB-FAIL')) return { outcome: 'unknown', code: 'mock-timeout' };
    return { outcome: 'sent', fileInfo: `MOCK-FILE-INFO-${this.seq}`, ttl: 300 };
  }
  async materialOp(op) {
    this.seq += 1;
    this.sends.push({ seq: this.seq, kind: op.kind, content: op.file_name || op.image_id || '', wall: Date.now() });
    await this._latency();
    if (this.behavior === 'throw') throw new Error('MOCK_MATERIAL_TIMEOUT');
    if (op.kind === 'material-list') return { outcome: 'sent', images: [], total: 0, next_cursor: '' };
    if (op.kind === 'material-delete') return { outcome: 'sent', platformRef: op.image_id };
    return { outcome: 'sent', image_id: `MOCK-IMG-${this.seq}`,
      material_ref: `qqbot-media://image/v1/mock-${this.seq}`, ttl: 7776000 };
  }
  async ackInteraction({ interactionId, code }) {
    this.seq += 1;
    this.sends.push({ seq: this.seq, kind: 'ack', content: `${interactionId}:${code}`, wall: Date.now() });
    await this._latency();
    if (this.behavior === 'throw') throw new Error('MOCK_ACK_TIMEOUT');
    return { outcome: 'sent', platformRef: interactionId };
  }
}
