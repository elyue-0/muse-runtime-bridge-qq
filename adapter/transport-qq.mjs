// MRB-X X9-R9 track B · real QQ transport assembly.
//
// Implements the official QQ Open Platform access path (docs archive
// 2026-12-03, live send-page re-verified 2026-12-10):
//   POST https://api.bot.qq.com/app/getAppAccessToken {appId, clientSecret}
//   REST https://api.bot.qq.com<path>  Authorization: QQBot <token>
//   WSS gateway: Hello(op10) -> Identify(op2, intents) -> READY,
//   Heartbeat(op1)/ACK(op11), Resume(op6) on reconnect.
//
// Credentials are loaded ONLY from an injected env file path and are
// never logged, returned, or written anywhere. Socket and fetch are
// injectable so the whole lifecycle is testable offline; constructing
// this module performs no network I/O.
import { readFileSync } from 'node:fs';
import { parseCredentialEnv, requireCredentialAlias }
  from '../src/credentials.mjs';

export const INTENTS = (1 << 25) | (1 << 26); // GROUP_AND_C2C_EVENT | INTERACTION
export const API_BASE = 'https://api.bot.qq.com';

export function loadCredentials(envPath) {
  // Empty, duplicate, and placeholder values refuse; a
  // placeholder canonical value is never skipped for an alias.
  let env;
  try { env = parseCredentialEnv(readFileSync(envPath, 'utf8')); }
  catch (e) {
    if (e.kind) throw new Error(`MRB-E-CREDENTIALS-${e.kind}:${e.variable}`);
    throw e;
  }
  // Historical key names remain compatible.
  try {
    const appId = requireCredentialAlias(env,
      ['QQ_BOT_APP_ID', 'QQ_APP_ID', 'APP_ID', 'QQBOT_APP_ID', 'QQ_TESTBOT_APPID']);
    const secret = requireCredentialAlias(env,
      ['QQ_BOT_APP_SECRET', 'QQ_APP_SECRET', 'APP_SECRET', 'QQBOT_APP_SECRET',
        'QQ_BOT_CLIENT_SECRET', 'QQ_TESTBOT_APPSECRET']);
    return { appId, secret };
  } catch (e) {
    throw new Error(`MRB-E-CREDENTIALS-${e.kind || 'MISSING'}:${e.variable || ''}`);
  }
}

// Official WS close codes (archive websocket.md): 4006 invalid
// session / 4007 bad seq -> re-identify; 4008 rate / 4009 expired
// -> resume; 4900-4913 internal -> identify; 4001/4002/4010-4014/
// 4914/4915 are not retryable (config/qualification/ban) and must
// surface as fatal instead of a silent reconnect loop.
export function classifyCloseCode(code) {
  if (code === 4008 || code === 4009) return 'resume';
  if (code === 4006 || code === 4007 || (code >= 4900 && code <= 4913)) return 'identify';
  if ([4001, 4002, 4010, 4011, 4012, 4013, 4014, 4914, 4915].includes(code)) return 'fatal';
  return 'resume'; // unknown/network close: resume first, op9 falls back
}

export class QqTransport {
  constructor({ credentials, fetchFn = fetch, socketFactory = null, onEvent = null, onReady = null, onState = null, onFatal = null, log = () => {}, timeoutMs = 15000, reconnectBaseMs = 1000, connectTimeoutMs = 30000 }) {
    this.timeoutMs = timeoutMs;
    this.credentials = credentials;
    this.fetchFn = fetchFn;
    this.socketFactory = socketFactory;
    this.onEvent = onEvent;
    this.onReady = onReady;
    this.onState = onState; // observable liveness projection
    this.onFatal = onFatal; // fatal close: host must not keep running blind
    this.connectTimeoutMs = connectTimeoutMs;
    this.fatal = false;
    this._connectTimer = null;
    this.reconnectBaseMs = reconnectBaseMs;
    this.log = log; // receives redacted lifecycle lines only
    this.token = null;
    this.tokenExpiresAt = 0;
    this.ws = null;
    this.sessionId = null;
    this.lastSeq = null;
    this.heartbeatTimer = null;
    this.closed = false;
    this.reconnects = 0;
    this.state = 'idle'; // idle|connecting|ready|resumed|reconnecting|fatal|closed
    this.lastFrameAt = null;
    this.lastAckAt = null;
    this.lastEventAt = null;
    this._gen = 0; // socket generation: stale socket events ignored
    this._reconnectTimer = null;
  }

  _setState(state, detail = {}) {
    this.state = state;
    try {
      this.onState?.({ state, wall: Date.now(), reconnects: this.reconnects,
        session_present: Boolean(this.sessionId), last_seq: this.lastSeq,
        last_frame_wall: this.lastFrameAt, last_ack_wall: this.lastAckAt,
        last_event_wall: this.lastEventAt, ...detail });
    } catch { /* observability never breaks transport */ }
  }

  async _fetch(url, opts) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    try { return await this.fetchFn(url, { ...opts, signal: ctl.signal }); }
    finally { clearTimeout(timer); }
  }

  async accessToken() {
    if (this.token && Date.now() < this.tokenExpiresAt - 60000) return this.token;
    if (this._tokenFlight) return this._tokenFlight; // single-flight
    this._tokenFlight = (async () => {
      const res = await this._fetch(`${API_BASE}/app/getAppAccessToken`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appId: this.credentials.appId, clientSecret: this.credentials.secret }),
      });
      const body = await res.json();
      if (!body.access_token) throw new Error(`MRB-E-TOKEN:${body.code ?? res.status}`);
      this.token = body.access_token;
      this.tokenExpiresAt = Date.now() + (body.expires_in || 7200) * 1000;
      return this.token;
    })();
    try { return await this._tokenFlight; }
    finally { this._tokenFlight = null; }
  }

  // REST transport matching QqGateway's injected-transport contract.
  async rest({ method, path, body, deadlineWall = null, eligibilityCheck = null }) {
    const token = await this.accessToken();
    // Execution-moment eligibility: authorization may expire while
    // waiting for the token; the platform request must not start.
    if (deadlineWall && Date.now() > deadlineWall) {
      return { status: 0, body: { code: 'authorization-expired' } };
    }
    // Live revocation check at the request boundary: close/stop/
    // hold/tenure-loss during the token wait must stop the request.
    if (eligibilityCheck && !eligibilityCheck()) {
      return { status: 0, body: { code: 'authorization-revoked' } };
    }
    const res = await this._fetch(`${API_BASE}${path}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `QQBot ${token}`,
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    let parsed = {};
    try { parsed = await res.json(); } catch { /* empty body is valid (ACK) */ }
    // One intent = one HTTP attempt (quota/authorization semantics).
    // A 401 is a definite rejection for THIS attempt; the token is
    // invalidated for the next separately-authorized operation.
    // Automatic retry would create a second platform request under
    // one durable quota occupation (counterexample retry-attempt).
    if (res.status === 401) { this.token = null; this.tokenExpiresAt = 0; }
    return { status: res.status, body: parsed };
  }

  // Presigned-URL binary PUT (material/chunked upload). No QQBot
  // auth header: the signature in the URL is the credential.
  async rawPut(url, buffer, contentType, { deadlineWall = null, eligibilityCheck = null } = {}) {
    // Same execution-moment authorization boundary as REST: a
    // presigned PUT is an external request; revocation/expiry
    // before it starts means zero requests, definite refusal.
    if (deadlineWall && Date.now() > deadlineWall) {
      return { status: 0, code: 'authorization-expired' };
    }
    if (eligibilityCheck && !eligibilityCheck()) {
      return { status: 0, code: 'authorization-revoked' };
    }
    const res = await this._fetch(url, { method: 'PUT',
      headers: { 'Content-Type': contentType }, body: buffer });
    return { status: res.status };
  }
  async gatewayUrl() {
    const { status, body } = await this.rest({ method: 'GET', path: '/gateway' });
    if (status !== 200 || !body.url) throw new Error(`MRB-E-GATEWAY-URL:${status}`);
    return body.url;
  }

  async connect() {
    if (!this.socketFactory) throw new Error('MRB-E-NO-SOCKET-FACTORY');
    if (this.fatal) throw new Error('MRB-E-GATEWAY-FATAL');
    const gen = ++this._gen;
    this._setState('connecting');
    // Connect-ready deadline: heartbeat watchdog only exists after
    // Hello, so a socket that never sends Hello, or an Identify/
    // Resume that never reaches READY/RESUMED, would stall silently
    // forever (initial start had a ready timeout; reconnect did
    // not). One deadline covers the whole connect->ready phase.
    clearTimeout(this._connectTimer);
    this._connectTimer = setTimeout(() => {
      if (gen !== this._gen || this.closed || this.fatal) return;
      this.log('gateway connect-ready timeout; forcing reconnect');
      this._forceReconnect(gen, 'connect-ready-timeout');
    }, this.connectTimeoutMs);
    this._connectTimer.unref?.();
    const url = await this.gatewayUrl();
    const token = await this.accessToken();
    if (this.closed || gen !== this._gen) return null;
    const ws = this.socketFactory(url);
    this.ws = ws;
    ws.onmessage = (msg) => {
      if (gen !== this._gen) return;
      let frame;
      try { frame = JSON.parse(msg.data ?? msg); } catch { this.log('gateway malformed frame ignored'); return; }
      try { this._onFrame(frame, token, gen); }
      catch (err) {
        // A handler failure must never kill the host silently, and
        // the seq is not committed (see _onFrame), so resume
        // redelivers the event; bridge dedup absorbs repeats.
        this.log(`gateway event handler error: ${err.message || err}; forcing resume`);
        this._forceReconnect(gen, 'handler-error');
      }
    };
    ws.onerror = () => { if (gen === this._gen) this.log('gateway socket error'); };
    ws.onclose = (ev) => {
      if (gen !== this._gen) return;
      this._onClose(ev?.code ?? null, gen);
    };
    return ws;
  }

  _send(frame) { if (this.ws) this.ws.send(JSON.stringify(frame)); }

  _onFrame(frame, token, gen) {
    this.lastFrameAt = Date.now();
    switch (frame.op) {
      case 10: { // Hello -> Identify or Resume
        const interval = frame.d?.heartbeat_interval || 45000;
        clearInterval(this.heartbeatTimer);
        this.lastAckAt = Date.now();
        // Heartbeat + watchdog in one timer ticking at half the
        // interval: ACK overdue by >2 intervals means a half-open
        // socket (the Trial 02 silent stall). Force reconnect
        // directly; never wait for an onclose that may not fire.
        this.heartbeatTimer = setInterval(() => {
          if (gen !== this._gen || this.closed) return;
          if (Date.now() - this.lastAckAt > interval * 2) {
            this.log('gateway heartbeat ACK overdue; forcing resume');
            this._forceReconnect(gen, 'heartbeat-ack-overdue');
            return;
          }
          try { this._send({ op: 1, d: this.lastSeq }); }
          catch { this._forceReconnect(gen, 'heartbeat-send-failed'); }
        }, Math.max(50, Math.floor(interval / 2)));
        if (this.sessionId) {
          this._send({ op: 6, d: { token: `QQBot ${token}`, session_id: this.sessionId, seq: this.lastSeq } });
        } else {
          this._send({
            op: 2,
            d: {
              token: `QQBot ${token}`, intents: INTENTS, shard: [0, 1],
              properties: { $os: 'linux', $browser: 'mrb', $device: 'mrb' },
            },
          });
        }
        break;
      }
      case 0: // Dispatch
        if (frame.t === 'READY') {
          if (typeof frame.s === 'number') this.lastSeq = frame.s;
          this.reconnects = 0;
          this.sessionId = frame.d?.session_id || null;
          clearTimeout(this._connectTimer);
          this.log('gateway ready');
          this._setState('ready');
          if (this.onReady) this.onReady();
        } else if (frame.t === 'RESUMED') {
          if (typeof frame.s === 'number') this.lastSeq = frame.s;
          this.reconnects = 0;
          clearTimeout(this._connectTimer);
          this.log('gateway resumed');
          this._setState('resumed');
          if (this.onReady) this.onReady();
        } else if (this.onEvent) {
          this.onEvent(frame); // throws -> seq uncommitted, resume redelivers
          if (typeof frame.s === 'number') this.lastSeq = frame.s;
          this.lastEventAt = Date.now();
        }
        break;
      case 11: // Heartbeat ACK
        this.lastAckAt = Date.now();
        break;
      case 1: // Server heartbeat request: reply immediately
        this._send({ op: 1, d: this.lastSeq });
        break;
      case 7: // Reconnect requested: resume on a fresh socket
        this.log('gateway reconnect requested');
        this._forceReconnect(gen, 'server-reconnect');
        break;
      case 9: // Invalid session: drop session, re-identify
        this.log('gateway invalid session; re-identify');
        this.sessionId = null; this.lastSeq = null;
        this._forceReconnect(gen, 'invalid-session');
        break;
      default:
        break;
    }
  }

  // Idempotent per generation: exactly one reconnect is scheduled
  // however the failure surfaces (watchdog, op7/op9, close, error).
  _forceReconnect(gen, reason) {
    if (this.closed || gen !== this._gen) return;
    this._gen += 1; // invalidate the dead socket's handlers
    clearInterval(this.heartbeatTimer);
    clearTimeout(this._connectTimer);
    const ws = this.ws; this.ws = null;
    try { ws?.close(); } catch { /* already dead */ }
    this._scheduleReconnect(reason);
  }

  _scheduleReconnect(reason) {
    if (this.closed || this.fatal || this._reconnectTimer) return;
    this.reconnects += 1;
    const backoff = Math.min(
      this.reconnectBaseMs * 2 ** Math.min(this.reconnects - 1, 5), 30000);
    this.log(`gateway ${reason}; reconnect #${this.reconnects} in ${backoff}ms`);
    this._setState('reconnecting', { reason, backoff_ms: backoff });
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this.closed) return;
      this.connect().catch((err) => {
        this.log(`gateway reconnect failed: ${err.message || err}`);
        this._scheduleReconnect('connect-failed');
      });
    }, backoff);
  }

  _onClose(code, gen) {
    clearInterval(this.heartbeatTimer);
    if (this.closed) return;
    const action = classifyCloseCode(code);
    this.log(`gateway closed code=${code ?? 'none'} action=${action}`);
    if (action === 'fatal') {
      // Fatal is a host-level fact, not just a socket state: a host
      // that keeps running with a dead gateway looks alive while
      // business is down. Mark fatal (no reconnect ever), project
      // it, and notify the host so it revokes eligibility and exits
      // not-reopenable for the supervisor.
      this.fatal = true;
      clearTimeout(this._connectTimer);
      this._gen += 1;
      this.ws = null;
      this._setState('fatal', { close_code: code });
      try { this.onFatal?.({ close_code: code }); } catch { /* host callback */ }
      return;
    }
    if (action === 'identify') { this.sessionId = null; this.lastSeq = null; }
    this._gen += 1;
    this.ws = null;
    this._scheduleReconnect(`close-${code ?? 'none'}`);
  }

  close() {
    this.closed = true;
    this._gen += 1;
    clearInterval(this.heartbeatTimer);
    clearTimeout(this._connectTimer);
    if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
    this._reconnectTimer = null;
    try { this.ws?.close(); } catch { /* dead */ }
    this.ws = null;
    this._setState('closed');
  }
}
