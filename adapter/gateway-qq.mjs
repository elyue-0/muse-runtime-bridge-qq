import { createHash } from 'node:crypto';
import { readFileSync, statSync, openSync, readSync, closeSync } from 'node:fs';
// MRB-X X9-R7 track C · QQ official-platform gateway adapter.
//
// Translates MRB operations into QQ Open Platform API v2 request
// shapes (per the local official-docs archive, fetched 2026-12-03;
// re-verify against live docs before enabling). The transport is
// injected: this module performs NO network I/O by itself and holds
// NO credentials. Muse chooses expression intent; this adapter owns
// platform protocol detail.
//
// Capability states (R7 §C): implemented / enablable /
// no-qualification / unverified. Streaming is implemented nowhere
// here and must stay disabled until fully verified (R7 A5).
export const CAPABILITY_MATRIX = {
  text: 'implemented',        // msg_type=0; real-device verified (Muse-Test)
  markdown: 'implemented',    // msg_type=2; template fields deprecated upstream
  interaction: 'implemented', // keyboard content.rows; account qualification unverified
  typing: 'implemented',      // msg_type=6 input_notify; budget accounting unverified
  quote: 'implemented',       // message_reference.message_id (ref_idx namespace)
  'media-image': 'implemented', // msg_type=7 + file_info; two-stage upload adapted Q4, real-device unverified
  'media-voice': 'implemented',
  'media-video': 'implemented',
  'media-file': 'implemented',
  recall: 'implemented',      // DELETE /v2/users/{openid}/messages/{message_id}
  proactive: 'implemented',   // no msg_id/event_id; platform rate limits apply
  stream: 'implemented',      // stream_messages chunks; scope-gated, offline only
  card: 'implemented',        // Q7 msg_type=8 tuwen; offline only, not in trial scope
  'material-image': 'implemented', 'material-list': 'implemented', 'material-delete': 'implemented',
  menu: 'implemented', panel: 'implemented', // official APIs; scope-gated, offline only
  'user-info': 'implemented', // GET /v2/users/{openid}/info incl. allow_proactive_msg
};

// Button callback payload: binds the platform callback to exactly
// one MRB confirmation operation (R6 F04). Format mrb1:<op_id>:<action>.
export const encodeButtonData = (opId, action) => `mrb1:${opId}:${action}`;
export function decodeButtonData(data) {
  if (typeof data !== 'string') return null;
  const m = data.match(/^mrb1:(.+):([A-Za-z0-9_-]+)$/);
  return m ? { op_id: m[1], action: m[2] } : null;
}

function keyboardFor(op, opId) {
  // C2C evidence (Q2-B): permission.type=0 + specify_user_ids is not
  // recognized in C2C and the client blocks clicks as no-permission.
  // type=2 (everyone) is the C2C-working shape; authorization stays
  // server-side (owner check on the callback), never client-side.
  // Rows follow Muse's layout choice (button.row); default single
  // row preserves the historical verified shape exactly.
  const byRow = new Map();
  for (const b of op.buttons || []) {
    const r = Number.isInteger(b.row) ? b.row : 0;
    if (!byRow.has(r)) byRow.set(r, []);
    byRow.get(r).push(b);
  }
  return {
    content: {
      rows: [...byRow.keys()].sort((a, b) => a - b).map((r) => ({
        buttons: byRow.get(r).map((b) => {
          const at = b.action_type === undefined ? 1 : b.action_type;
          const action = {
            type: at,
            data: at === 0 ? b.url : at === 2 ? b.data : encodeButtonData(opId, b.id),
            permission: { type: 2 },
            unsupport_tips: '当前版本不支持该操作', // historical verified shape
          };
          if (at === 2) {
            if (b.enter !== undefined) action.enter = !!b.enter;
            if (b.reply !== undefined) action.reply = !!b.reply;
            if (b.anchor !== undefined) action.anchor = b.anchor;
          }
          if (b.modal) action.modal = b.modal;
          const btn = {
            id: b.id,
            render_data: {
              label: String(b.label || b.id).slice(0, 10),
              visited_label: String(b.visited_label || b.label || b.id).slice(0, 10),
              style: b.style === undefined ? 1 : b.style,
            },
            action,
          };
          if (b.group_id !== undefined) btn.group_id = b.group_id;
          return btn;
        }),
      })),
    },
  };
}

// op: MRB operation; ctx: { openid, opId, msgId, eventId, msgSeq, proactive }
export function buildSendRequest(op, ctx) {
  const body = {};
  switch (op.kind) {
    case 'text':
    case 'quote':
      body.msg_type = 0;
      body.content = op.content || '';
      break;
    case 'markdown':
      body.msg_type = 2;
      body.markdown = { content: op.content || '' };
      if (op.force_verify_image_resource) body.markdown.force_verify_image_resource = true;
      if (Array.isArray(op.buttons) && op.buttons.length) {
        body.keyboard = keyboardFor(op, ctx.opId);
      }
      break;
    case 'interaction':
      if (op.transport === 'text') {
        // R9 A1: text-confirmation degradation is plain text —
        // no keyboard is ever attached.
        body.msg_type = 0;
        body.content = op.content || '';
        break;
      }
      // Keyboard only renders mounted on Markdown (official docs +
      // Q2 evidence: msg_type=0+keyboard accepted but not displayed).
      body.msg_type = 2;
      body.markdown = { content: op.content || '' };
      body.keyboard = keyboardFor(op, ctx.opId);
      break;
    case 'typing':
      body.msg_type = 6;
      body.input_notify = { input_type: 1, input_second: Math.min(op.seconds || 10, 60) };
      break;
    case 'media-image':
    case 'media-voice':
    case 'media-video':
    case 'media-file':
      body.msg_type = 7;
      body.media = { file_info: op.file_info || null };
      break;
    case 'card':
      body.msg_type = 8;
      body.card = { type: 'tuwen', content: { title: op.card.title,
        description: op.card.description, url: op.card.url, pic_url: op.card.pic_url } };
      break;
    default:
      throw new Error(`MRB-E-ADAPTER-UNSUPPORTED-KIND:${op.kind}`);
  }
  if (op.target_ref && op.kind !== 'recall') {
    body.message_reference = { message_id: op.target_ref };
  }
  if (op.is_wakeup) body.is_wakeup = true; // interactive recall declaration
  // Passive-reply association: msg_id (+ bridge-allocated msg_seq)
  // or event_id, never both; proactive sends carry neither.
  if (!ctx.proactive) {
    if (ctx.msgId) { body.msg_id = ctx.msgId; body.msg_seq = ctx.msgSeq; }
    else if (ctx.eventId) { body.event_id = ctx.eventId; }
  }
  return { method: 'POST', path: `/v2/users/${ctx.openid}/messages`, body };
}

export const MEDIA_FILE_TYPE = { 'media-image': 1, 'media-video': 2, 'media-voice': 3, 'media-file': 4 };
// Official two-stage rich media (rich-media.md / files.post.md,
// archive 2026-12-03): POST /v2/users/{openid}/files -> file_info
// (+ttl seconds, 0=long-lived), then msg_type=7 media.file_info.
// srv_send_msg stays false: upload never becomes a proactive send.
export function buildUploadRequest(op, openid) {
  const body = { file_type: MEDIA_FILE_TYPE[op.kind], srv_send_msg: false };
  if (op.url) body.url = op.url;
  if (op.file_data) { body.file_data = op.file_data; body.file_name = op.file_name || 'file'; }
  if (op.upload_id) { body.upload_id = op.upload_id; body.file_name = op.file_name || 'file'; }
  return { method: 'POST', path: `/v2/users/${openid}/files`, body };
}
// Q7 qqbot-media material management (material-management.md):
// prepare -> PUT presigned -> complete; 10MB, png/jpeg/gif/webp,
// 100 images/bot, 90-day sliding expiry. Builders only; quota
// wiring awaits authorization to open the capability.
export function buildMaterialPrepareRequest({ file_name, file_size, content_type, md5, sha1 }) {
  return { method: 'POST', path: '/v2/media-images/prepare',
    body: { file_name, file_size, content_type, md5, sha1 } };
}
export function buildMaterialCompleteRequest({ upload_id, md5 }) {
  return { method: 'POST', path: '/v2/media-images/complete', body: { upload_id, md5 } };
}
export function buildMaterialListRequest(cursor) {
  return { method: 'GET', path: `/v2/media-images${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`, body: null };
}
export function buildMaterialDeleteRequest(imageId) {
  return { method: 'DELETE', path: `/v2/media-images/${encodeURIComponent(imageId)}/delete`, body: null };
}
export const QQBOT_MEDIA_REF = /^qqbot-media:\/\/image\/v1\/[A-Za-z0-9_\-\.]+$/;
// Chunked upload (rich-media.md): prepare (md5_10m = first
// 10002432 bytes MD5, instant-upload probe) -> part PUTs ->
// part_finish -> POST files {upload_id}. Builders only.
export function buildChunkPrepareRequest(openid, body) {
  return { method: 'POST', path: `/v2/users/${openid}/upload_prepare`, body };
}
export function buildChunkPartFinishRequest(openid, body) {
  return { method: 'POST', path: `/v2/users/${openid}/upload_part_finish`, body };
}
export function classifyUploadResponse(status, body) {
  if (status >= 200 && status < 300 && body && body.file_info) {
    return { outcome: 'sent', fileInfo: body.file_info, fileUuid: body.file_uuid || null,
      ttl: typeof body.ttl === 'number' ? body.ttl : null };
  }
  const code = body && (body.code ?? body.err_code);
  if (status >= 400 && status < 500) return { outcome: 'rejected', code: code ?? status };
  return { outcome: 'unknown', code: code ?? status };
}

export function buildStreamRequest(op, ctx) {
  const body = { input_mode: op.input_mode || 'append', input_state: op.input_state,
    index: op.index, content_type: op.content_type || 'markdown', content_raw: op.content };
  if (op.stream_msg_id) body.stream_msg_id = op.stream_msg_id;
  if (op.is_wakeup) body.is_wakeup = true;
  if (!ctx.proactive) {
    if (ctx.msgId) { body.msg_id = ctx.msgId; body.msg_seq = ctx.msgSeq; }
    else if (ctx.eventId) body.event_id = ctx.eventId;
  }
  return { method: 'POST', path: `/v2/users/${ctx.openid}/stream_messages`, body };
}
export function buildMenuRequest(op) {
  return op.menu ? { method: 'PUT', path: '/v2/menu', body: { menu: op.menu } }
    : { method: 'GET', path: '/v2/menu', body: null };
}
export function buildPanelRequest(op) {
  const id = encodeURIComponent(op.panel_id || '');
  switch (op.action) {
    case 'create': return { method: 'POST', path: '/v2/panels', body: op.panel };
    case 'list': return { method: 'GET', path: `/v2/panels?scope=${encodeURIComponent(op.scope || 'c2c')}&limit=50`, body: null };
    case 'get': return { method: 'GET', path: `/v2/panels/${id}`, body: null };
    case 'update': return { method: 'PUT', path: `/v2/panels/${id}`, body: op.panel };
    case 'delete': return { method: 'DELETE', path: `/v2/panels/${id}`, body: null };
    case 'target': return { method: 'PUT', path: `/v2/panels/${id}/target`, body: op.panel };
    default: throw new Error(`MRB-E-PANEL-ACTION:${op.action}`);
  }
}
export function buildAckRequest(interactionId, code) {
  return { method: 'PUT', path: `/interactions/${interactionId}`, body: { code } };
}

export function buildRecallRequest(openid, messageId) {
  return { method: 'DELETE', path: `/v2/users/${openid}/messages/${messageId}`, body: null };
}

// Response classification: definite platform rejection vs unknown.
// A duplicate msg_id+msg_seq failure is platform dedup evidence for
// THIS operation identity only (contract R3 §3); it is classified
// rejected/duplicate-seq and never evaded by changing the sequence.
export function classifySendResponse(status, body, kind = null) {
  // R9 A4: per-operation response contracts — typing and recall
  // have no message identity; a 2xx is their definite success.
  if ((kind === 'typing' || kind === 'recall') && status >= 200 && status < 300) {
    return { outcome: 'sent', platformRef: (body && body.id) || null };
  }
  if (status >= 200 && status < 300 && body && body.id) {
    return { outcome: 'sent', platformRef: body.id, refIdx: body.ext_info?.ref_idx || null };
  }
  const code = body && (body.code ?? body.err_code);
  if (code === 'authorization-expired' || code === 'authorization-revoked') {
    return { outcome: 'rejected', code, error_class: code };
  }
  // 40054005 消息被去重 (live docs re-verified 2026-12-10): the
  // platform already accepted THIS msg_id+msg_seq identity — dedup
  // evidence bound to this operation, never evaded by renumbering.
  if (code === 40054005) return { outcome: 'sent', dedup: true, platformRef: null, code };
  if (status === 401 || code === 401) {
    return { outcome: 'rejected', code: code ?? status, error_class: 'auth-expired' };
  }
  if (status === 429 || code === 429) {
    return { outcome: 'rejected', code: code ?? status, error_class: 'rate-limited' };
  }
  if (status >= 400 && status < 500) {
    return { outcome: 'rejected', code: code ?? status, error_class: 'definite' };
  }
  return { outcome: 'unknown', code: code ?? status };
}

// Historical M5-3 S2 shape restored: full structured attachment
// facts incl. platform ASR; bounded recursive msg_elements.
export function parseAttachment(a, source = 'top-level') {
  const x = a && typeof a === 'object' ? a : {};
  const kind = x.content_type === 'voice' ? 'voice'
    : typeof x.content_type === 'string' && x.content_type.startsWith('image/') ? 'image'
    : x.content_type === 'video/mp4' ? 'video' : 'file';
  const asr = kind === 'voice' && typeof x.asr_refer_text === 'string' && x.asr_refer_text
    ? x.asr_refer_text : null;
  return {
    // Unified perception contract: where the attachment sits and
    // whether the platform actually gave us a way to fetch it.
    source, accessibility: (x.url || x.voice_wav_url) ? 'accessible' : 'unavailable',
    kind, url: x.url || null, content_type: x.content_type || null,
    filename: x.filename || null, size: x.size ?? null,
    width: x.width ?? null, height: x.height ?? null,
    voice_wav_url: kind === 'voice' ? (x.voice_wav_url || null) : null,
    asr_refer_text: asr, asr_present: asr !== null,
  };
}
export function parseMsgElements(elements, depth = 0, state = { nodes: 0 }) {
  if (!Array.isArray(elements) || depth > 8) return [];
  const out = [];
  for (const el of elements) {
    if (++state.nodes > 200) { out.push({ truncated: true, reason: 'node-budget' }); break; }
    if (!el || typeof el !== 'object') continue;
    out.push({
      msg_idx: el.msg_idx ?? null, message_type: el.message_type ?? null,
      author: el.author?.user_openid || el.author?.id || el.sender?.user_openid || null,
      content: typeof el.content === 'string' ? el.content : null,
      attachments: (Array.isArray(el.attachments) ? el.attachments : []).map((a) => parseAttachment(a, 'composite')),
      ark: el.ark_data || null,
      elements: parseMsgElements(el.msg_elements, depth + 1, state),
    });
  }
  return out;
}

export function countRawElements(elements, depth = 0) {
  if (!Array.isArray(elements) || depth > 16) return 0;
  return elements.reduce((n, el) => n + 1
    + countRawElements(el?.msg_elements, depth + 1), 0);
}
export function countParsedElements(elements) {
  if (!Array.isArray(elements)) return 0;
  return elements.reduce((n, el) => n + 1 + countParsedElements(el?.elements), 0);
}

// Inbound normalization: platform event -> MRB event shape.
// Returns null for events outside the personal C2C product scope.
export function normalizeEvent(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const d = raw.d || raw;
  if (raw.t === 'C2C_MESSAGE_CREATE') {
    const ext = d.message_scene?.ext || [];
    const refIdx = ext.find((x) => typeof x === 'string' && x.startsWith('msg_idx='))?.slice(8) || null;
    return {
      type: 'message',
      authorOpenId: d.author?.user_openid || d.author?.id || null,
      author: { nickname: d.author?.nickname || d.author?.username || null,
        avatar: d.author?.avatar || null },
      ark: d.ark_data ? { ark_type: d.ark_data.ark_type || null,
        ark_name: d.ark_data.ark_name || null, fields: d.ark_data.fields || null } : null,
      content: d.content || '',
      platformEventId: d.id,
      refIdx,
      messageType: d.message_type ?? 0,
      attachments: (Array.isArray(d.attachments) ? d.attachments : []).map((a) => parseAttachment(a, 'top-level')),
      msgElements: parseMsgElements(d.msg_elements),
      // Stage counts for duplication forensics: raw platform facts
      // vs parsed facts, preserved through ledger and spec.
      stageCounts: {
        raw_elements: countRawElements(d.msg_elements),
        raw_attachments: Array.isArray(d.attachments) ? d.attachments.length : 0,
        content_markers: (String(d.content || '').match(/=== 消息 \d+ ===/g) || []).length,
      },
      nativeTs: d.timestamp || null,
    };
  }
  if (raw.t === 'FRIEND_ADD' || raw.t === 'FRIEND_DEL'
      || raw.t === 'C2C_MSG_RECEIVE' || raw.t === 'C2C_MSG_REJECT') {
    // Relationship + proactive-reachability facts (official
    // events): FRIEND_ADD/DEL, C2C_MSG_RECEIVE/REJECT (owner
    // toggled proactive push in the bot profile card).
    return { type: 'friend', event: raw.t,
      allowProactive: raw.t === 'C2C_MSG_RECEIVE' ? true
        : raw.t === 'C2C_MSG_REJECT' ? false : null,
      authorOpenId: d.openid || d.user_openid || null, platformEventId: raw.id || null };
  }
  if (raw.t === 'INTERACTION_CREATE' || d.type === 11) {
    if (d.scene && d.scene !== 'c2c') return null; // personal scope only
    const decoded = decodeButtonData(d.data?.resolved?.button_data);
    // Three identities, never conflated (historical evidence:
    // using d.id as passive event_id -> platform 40034025):
    //   eventId  = outer frame id, passive-reply association only
    //   ackId    = d.id, PUT /interactions/{ackId} + dedup identity
    //   op_id    = bridge operation identity from button_data
    // Missing outer id stays null; never backfilled from d.id.
    return {
      type: 'interaction',
      authorOpenId: d.user_openid || null,
      platformEventId: raw.id || null,
      eventId: raw.id || null,
      ackId: d.id || null,
      interaction: decoded
        ? {
            op_id: decoded.op_id,
            claim_id: decoded.op_id.match(/^(clm-[^:]+):\d+$/)?.[1] || null,
            action: decoded.action,
          }
        : { op_id: null, claim_id: null, action: null },
    };
  }
  return null;
}

export class QqGateway {
  constructor({ transport, openid }) {
    // transport: rest function, or {rest, rawPut} for presigned PUTs.
    const rest = typeof transport === 'function' ? transport : transport?.rest;
    if (typeof rest !== 'function') throw new Error('MRB-E-ADAPTER-NO-TRANSPORT');
    this.transport = rest;
    this.rawPut = typeof transport === 'object' ? transport.rawPut : null;
    this.openid = openid;
    this.capabilities = Object.entries(CAPABILITY_MATRIX)
      .filter(([, state]) => state === 'implemented')
      .map(([kind]) => kind)
      .filter((k) => k !== 'proactive'); // recall is a real capability
  }

  async send(op, ctx = {}) {
    const req = buildSendRequest(op, { openid: this.openid, ...ctx });
    if (ctx.deadlineWall) req.deadlineWall = ctx.deadlineWall;
    if (ctx.eligibilityCheck) req.eligibilityCheck = ctx.eligibilityCheck;
    let res;
    try { res = await this.transport(req); }
    catch { return { outcome: 'unknown', code: 'transport-error' }; }
    return classifySendResponse(res.status, res.body, op.kind);
  }

  // R8 C unified semantic interface (same contract as the mock):
  // sendOp(op, ctx) -> { outcome: sent|rejected|unknown, ... }.
  // Missing passive association is an explicit rejection — a turn
  // reply NEVER silently becomes a proactive message.
  async _rest(req, ctx = {}) {
    if (ctx.deadlineWall) req.deadlineWall = ctx.deadlineWall;
    if (ctx.eligibilityCheck) req.eligibilityCheck = ctx.eligibilityCheck;
    try { return await this.transport(req); }
    catch { return null; }
  }
  _classifyGeneric(res, required = null) {
    if (!res) return { outcome: 'unknown', code: 'transport-error' };
    if (res.status === 0 && typeof res.body?.code === 'string'
        && res.body.code.startsWith('authorization-')) {
      return { outcome: 'rejected', code: res.body.code };
    }
    if (res.status >= 200 && res.status < 300) {
      // Request success is not business completion: a 2xx missing
      // the fields the next step/caller needs is unknown (the
      // platform may have applied it), never a success claim.
      if (required && !required(res.body || {})) {
        return { outcome: 'unknown', code: 'missing-business-fields' };
      }
      return { outcome: 'sent', platformRef: res.body?.id || null, data: res.body || {} };
    }
    const code = res.body?.code ?? res.status;
    if (res.status === 429 || code === 429) {
      return { outcome: 'rejected', code, error_class: 'rate-limited' };
    }
    if (res.status >= 400 && res.status < 500) return { outcome: 'rejected', code };
    return { outcome: 'unknown', code };
  }
  // Multi-step stage guard: every stage (prepare/PUT/complete,
  // parts/merge) rechecks live authorization before its request;
  // revocation mid-lifecycle stops further stages deterministically.
  _stageGuard(ctx = {}) {
    if (ctx.deadlineWall && Date.now() > ctx.deadlineWall) {
      return { outcome: 'rejected', code: 'authorization-expired' };
    }
    if (ctx.eligibilityCheck && !ctx.eligibilityCheck()) {
      return { outcome: 'rejected', code: 'authorization-revoked' };
    }
    return null;
  }
  _putResult(put) {
    if (put?.status === 0 && typeof put.code === 'string'
        && put.code.startsWith('authorization-')) {
      return { outcome: 'rejected', code: put.code };
    }
    if (!put || put.status < 200 || put.status >= 300) {
      return { outcome: put && put.status >= 400 && put.status < 500 ? 'rejected' : 'unknown', code: put?.status ?? null };
    }
    return null;
  }
  // qqbot-media material lifecycle: prepare -> presigned PUT ->
  // complete. One bridge op = one lifecycle; any stage failure is
  // definite-rejected or unknown, never silently retried.
  async materialOp(op, ctx = {}) {
    if (op.kind === 'material-list') {
      const r = this._classifyGeneric(await this._rest(buildMaterialListRequest(op.cursor), ctx),
        (b) => Array.isArray(b.images));
      if (r.outcome === 'sent') {
        // preview_url is short-lived; never persisted or presented.
        r.images = (r.data.images || []).map(({ preview_url, ...rest }) => rest);
        r.total = r.data.total ?? null; r.next_cursor = r.data.next_cursor || '';
        delete r.data;
      }
      return r;
    }
    if (op.kind === 'material-delete') {
      return this._classifyGeneric(await this._rest(buildMaterialDeleteRequest(op.image_id), ctx));
    }
    const buf = op.buffer;
    const md5 = createHash('md5').update(buf).digest('hex');
    const sha1 = createHash('sha1').update(buf).digest('hex');
    let guard = this._stageGuard(ctx); if (guard) return guard;
    const prep = await this._rest(buildMaterialPrepareRequest({
      file_name: op.file_name, file_size: buf.length,
      content_type: op.content_type, md5, sha1 }), ctx);
    if (!prep || prep.status < 200 || prep.status >= 300
        || !prep.body?.presigned_url || !prep.body?.upload_id) {
      return this._classifyGeneric(prep,
        (b) => Boolean(b.presigned_url && b.upload_id));
    }
    if (!this.rawPut) return { outcome: 'unknown', code: 'raw-put-unavailable' };
    guard = this._stageGuard(ctx); if (guard) return guard;
    let put;
    try { put = await this.rawPut(prep.body.presigned_url, buf, op.content_type,
      { deadlineWall: ctx.deadlineWall, eligibilityCheck: ctx.eligibilityCheck }); }
    catch { return { outcome: 'unknown', code: 'material-put-error' }; }
    const putBad = this._putResult(put); if (putBad) return putBad;
    guard = this._stageGuard(ctx); if (guard) return guard;
    const done = await this._rest(buildMaterialCompleteRequest(
      { upload_id: prep.body.upload_id, md5 }), ctx);
    const r = this._classifyGeneric(done,
      (b) => Boolean(b.image_id && QQBOT_MEDIA_REF.test(b.url || '')));
    if (r.outcome === 'sent') {
      r.image_id = done.body.image_id || null;
      r.material_ref = done.body.url || null;
      r.ttl = done.body.ttl ?? null;
      delete r.data;
    }
    return r;
  }
  // Chunked rich-media upload: prepare (md5/sha1/md5_10m) -> part
  // PUTs + part_finish -> POST files {upload_id} = file_info.
  // Instant-upload (sec-transfer): prepare may return no parts when
  // the platform already holds the content; then merge directly.
  async uploadChunked(op, ctx = {}) {
    const path = op.chunked_file_path;
    const size = statSync(path).size;
    const fd = openSync(path, 'r');
    const readAt = (off, len) => { const b = Buffer.alloc(len);
      const n = readSync(fd, b, 0, len, off); return b.subarray(0, n); };
    try {
      const md5h = createHash('md5'); const sha1h = createHash('sha1');
      const head = readAt(0, Math.min(size, 10002432));
      const md5_10m = createHash('md5').update(head).digest('hex');
      for (let off = 0; off < size; off += 5 * 1024 * 1024) {
        const chunk = readAt(off, Math.min(5 * 1024 * 1024, size - off));
        md5h.update(chunk); sha1h.update(chunk);
      }
      let guard = this._stageGuard(ctx); if (guard) return guard;
      const prep = await this._rest(buildChunkPrepareRequest(this.openid, {
        file_type: MEDIA_FILE_TYPE[op.kind], file_size: String(size),
        file_name: op.file_name, md5: md5h.digest('hex'),
        sha1: sha1h.digest('hex'), md5_10m }), ctx);
      if (!prep || prep.status < 200 || prep.status >= 300 || !prep.body?.upload_id) {
        return this._classifyGeneric(prep, (b) => Boolean(b.upload_id));
      }
      const parts = prep.body.parts || [];
      if (!Array.isArray(parts) || parts.some((p) => !Number.isInteger(p?.index)
          || !p.presigned_url)) {
        return { outcome: 'unknown', code: 'missing-business-fields' };
      }
      if (parts.length && !this.rawPut) return { outcome: 'unknown', code: 'raw-put-unavailable' };
      for (const part of parts) {
        const block = Number(part.block_size || prep.body.block_size);
        const data = readAt(part.index * block, Math.min(block, size - part.index * block));
        guard = this._stageGuard(ctx); if (guard) return guard;
        let put;
        try { put = await this.rawPut(part.presigned_url, data, 'application/octet-stream',
          { deadlineWall: ctx.deadlineWall, eligibilityCheck: ctx.eligibilityCheck }); }
        catch { return { outcome: 'unknown', code: 'chunk-put-error' }; }
        const putBad = this._putResult(put); if (putBad) return putBad;
        guard = this._stageGuard(ctx); if (guard) return guard;
        const fin = await this._rest(buildChunkPartFinishRequest(this.openid,
          { upload_id: prep.body.upload_id, part_index: part.index }), ctx);
        if (!fin || fin.status < 200 || fin.status >= 300) return this._classifyGeneric(fin);
      }
      guard = this._stageGuard(ctx); if (guard) return guard;
      const merged = await this._rest(buildUploadRequest(
        { kind: op.kind, upload_id: prep.body.upload_id, file_name: op.file_name }, this.openid), ctx);
      if (!merged) return { outcome: 'unknown', code: 'transport-error' };
      return classifyUploadResponse(merged.status, merged.body);
    } finally { closeSync(fd); }
  }
  async sendOp(op, ctx = {}) {
    if (op.kind.startsWith('material-')) return this.materialOp(op, ctx);
    if (op.kind === 'menu') {
      return this._classifyGeneric(await this._rest(buildMenuRequest(op), ctx),
        op.menu ? null : (b) => Boolean(b.menu || Array.isArray(b.items)));
    }
    if (op.kind === 'panel') {
      const required = op.action === 'list'
        ? (b) => Array.isArray(b.records || b.panels || b.items)
        : op.action === 'delete' ? null
        : (b) => Boolean(b.id || b.panel_id || b.panel);
      return this._classifyGeneric(await this._rest(buildPanelRequest(op), ctx), required);
    }
    if (op.kind === 'user-info') {
      // Official GET /v2/users/{openid}/info (10 QPS): username,
      // avatar, allow_proactive_msg. Query result returns whole.
      const r = this._classifyGeneric(await this._rest(
        { method: 'GET', path: `/v2/users/${this.openid}/info`, body: null }, ctx),
        (b) => typeof b.allow_proactive_msg === 'boolean');
      if (r.outcome === 'sent') {
        r.data = { username: r.data.username || null,
          avatar: r.data.avatar || null,
          allow_proactive_msg: r.data.allow_proactive_msg };
      }
      return r;
    }
    if (op.kind === 'stream') {
      const req = buildStreamRequest(op, { openid: this.openid, ...ctx });
      const res = await this._rest(req, ctx);
      if (!res) return { outcome: 'unknown', code: 'transport-error' };
      let r = classifySendResponse(res.status, res.body, 'stream');
      // Stream identity may arrive as stream_msg_id alone; a 2xx
      // with neither identity is missing business fields, unknown.
      if (r.outcome !== 'sent' && res.status >= 200 && res.status < 300
          && res.body?.stream_msg_id) {
        r = { outcome: 'sent', platformRef: res.body.stream_msg_id };
      } else if (r.outcome !== 'sent' && res.status >= 200 && res.status < 300) {
        r = { outcome: 'unknown', code: 'missing-business-fields' };
      }
      if (r.outcome === 'sent') r.stream_msg_id = res.body?.stream_msg_id || res.body?.id || null;
      return r;
    }
    if (op.kind === 'recall') return this.recall({ messageId: op.target_ref, deadlineWall: ctx.deadlineWall, eligibilityCheck: ctx.eligibilityCheck });
    if (!ctx.proactive && !ctx.msgId && !ctx.eventId) {
      return { outcome: 'rejected', code: 'missing-passive-association' };
    }
    return this.send(op, ctx);
  }

  // Inbound seam: the transport layer (WebSocket client) feeds raw
  // platform events here; normalization happens once, at the edge.
  onInbound(fn) { this.inboundHandler = fn; }
  injectRaw(raw) {
    const ev = normalizeEvent(raw);
    if (ev && this.inboundHandler) this.inboundHandler(ev);
    return ev;
  }

  get capabilityStates() { return CAPABILITY_MATRIX; }
  get qualification() {
    return {
      interaction: 'unverified', // custom-button account qualification
      markdown_template: 'deprecated-upstream',
      stream: 'unverified-disabled',
    };
  }

  async uploadMedia(op, ctx = {}) {
    if (op.chunked_file_path) return this.uploadChunked(op, ctx);
    const req = buildUploadRequest(op, this.openid);
    if (ctx.deadlineWall) req.deadlineWall = ctx.deadlineWall;
    if (ctx.eligibilityCheck) req.eligibilityCheck = ctx.eligibilityCheck;
    try {
      const res = await this.transport(req);
      return classifyUploadResponse(res.status, res.body);
    } catch { return { outcome: 'unknown', code: 'transport-error' }; }
  }

  async ackInteraction({ interactionId, code, deadlineWall = null, eligibilityCheck = null }) {
    // Unified result contract: every gateway method returns
    // {outcome: sent|rejected|unknown}. HTTP 400 is a definite
    // rejection, never a success (dynamic counterexample ack-http400).
    const req = buildAckRequest(interactionId, code);
    if (deadlineWall) req.deadlineWall = deadlineWall;
    if (eligibilityCheck) req.eligibilityCheck = eligibilityCheck;
    try {
      const res = await this.transport(req);
      if (res.status >= 200 && res.status < 300) {
        return { outcome: 'sent', platformRef: interactionId };
      }
      if (res.body?.code === 'authorization-expired'
          || res.body?.code === 'authorization-revoked') {
        return { outcome: 'rejected', code: res.body.code };
      }
      if (res.status >= 400 && res.status < 500) {
        return { outcome: 'rejected', code: res.body?.code ?? res.status };
      }
      return { outcome: 'unknown', code: res.status };
    } catch { return { outcome: 'unknown', code: 'transport-error' }; }
  }

  async recall({ messageId, deadlineWall = null, eligibilityCheck = null }) {
    const req = buildRecallRequest(this.openid, messageId);
    if (deadlineWall) req.deadlineWall = deadlineWall;
    if (eligibilityCheck) req.eligibilityCheck = eligibilityCheck;
    try {
      const res = await this.transport(req);
      return classifySendResponse(res.status, res.body || {}, 'recall');
    } catch { return { outcome: 'unknown', code: 'transport-error' }; }
  }
}
