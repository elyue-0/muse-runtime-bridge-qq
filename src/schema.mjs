// REBASE Stage 1 · dispatch/op schema validation.
// Worker output is untrusted input: anything malformed is refused
// deterministically BEFORE any intent is written, so a shape error
// can never be misclassified as an unknown external outcome.
export const KNOWN_KINDS = new Set([
  'text', 'markdown', 'interaction', 'typing',
  'media-image', 'media-voice', 'media-video', 'media-file',
  'quote', 'recall', 'card',
  'material-image', 'material-list', 'material-delete',
  'menu', 'panel', 'stream', 'user-info',
]);
export const UNVERIFIED_KINDS = new Set([]);
const MAX_CONTENT = 20000;
const MAX_OPS = 8;
const MAX_BUTTONS = 25;
// Official keyboard constraints (msg-btn.md, archive 2026-12-03):
// at most 5 rows, at most 5 buttons per row.
const MAX_BUTTON_ROWS = 5;
const MAX_BUTTONS_PER_ROW = 5;

// templates: sequence ops may carry {{opN.field}} references in
// string parameters; shape checks that depend on the resolved
// value (URL scheme, file extension) are deferred to the strict
// post-substitution validation at execution. Structural checks
// still apply, so a malformed sequence is refused whole, before
// any op executes — identical for dispatch and standalone.
export function validateOp(op, { templates = false } = {}) {
  const tpl = (v) => templates && typeof v === 'string' && v.includes('{{op');
  if (!op || typeof op !== 'object' || Array.isArray(op)) return 'op-not-object';
  if (typeof op.kind !== 'string') return 'kind-missing';
  if (UNVERIFIED_KINDS.has(op.kind)) return 'unverified-kind';
  if (!KNOWN_KINDS.has(op.kind)) return 'unknown-kind';
  if (op.content !== undefined && typeof op.content !== 'string') return 'content-not-string';
  if (typeof op.content === 'string' && op.content.length > MAX_CONTENT) return 'content-too-long';
  if (['text', 'markdown', 'quote'].includes(op.kind)
      && (typeof op.content !== 'string' || op.content.length === 0)) return 'content-empty';
  if (op.buttons !== undefined && !['markdown', 'interaction'].includes(op.kind)) {
    return 'buttons-markdown-only'; // keyboard renders only on Markdown (official+Q2)
  }
  if (op.buttons !== undefined) {
    if (!Array.isArray(op.buttons) || op.buttons.length > MAX_BUTTONS) return 'buttons-invalid';
    const seen = new Set();
    const perRow = new Map();
    for (const b of op.buttons) {
      if (!b || typeof b.id !== 'string' || !b.id) return 'button-id-invalid';
      if (seen.has(b.id)) return 'button-id-duplicate';
      seen.add(b.id);
      if (b.label !== undefined && typeof b.label !== 'string') return 'button-label-invalid';
      // Q7 official button surface (autogen send page): action
      // type 0 jump / 1 callback / 2 command; style 0/1/3/4;
      // modal second-confirm; group_id mutual exclusion is
      // callback-only; enter/reply/anchor are command-only.
      const at = b.action_type === undefined ? 1 : b.action_type;
      if (![0,1,2].includes(at)) return 'button-action-type-invalid';
      if (b.style !== undefined && ![0,1,3,4].includes(b.style)) return 'button-style-invalid';
      if (b.visited_label !== undefined && typeof b.visited_label !== 'string') return 'button-visited-label-invalid';
      if (at === 0 && !tpl(b.url) && !(typeof b.url === 'string' && /^https:\/\//.test(b.url))) return 'button-jump-url-invalid';
      if (at === 2 && !(typeof b.data === 'string' && b.data)) return 'button-command-data-missing';
      if (b.group_id !== undefined && at !== 1) return 'button-group-callback-only';
      if ((b.enter !== undefined || b.reply !== undefined || b.anchor !== undefined) && at !== 2) return 'button-command-fields-only';
      if (b.anchor !== undefined && b.anchor !== 1) return 'button-anchor-invalid';
      if (b.modal !== undefined) {
        const m = b.modal;
        if (!m || typeof m.content !== 'string' || !m.content || m.content.length > 40 || /https?:\/\//.test(m.content)) return 'button-modal-invalid';
        if ((m.confirm_text && m.confirm_text.length > 4) || (m.cancel_text && m.cancel_text.length > 4)) return 'button-modal-invalid';
      }
      // Layout is Muse's choice: optional row groups buttons into
      // keyboard rows; absent row = first row (historical shape).
      if (b.row !== undefined && (!Number.isInteger(b.row) || b.row < 0 || b.row >= MAX_BUTTON_ROWS)) return 'button-row-invalid';
      const row = b.row === undefined ? 0 : b.row;
      perRow.set(row, (perRow.get(row) || 0) + 1);
      if (perRow.get(row) > MAX_BUTTONS_PER_ROW) return 'button-row-capacity-exceeded';
    }
  }
  if (op.kind === 'interaction') {
    // Task binding is optional metadata, never a precondition:
    // pure jump/command buttons and plain choice cards carry no
    // task. Only the text-passphrase confirmation needs semantics.
    if (op.task !== undefined && (!op.task || typeof op.task.action !== 'string'
        || typeof op.task.target !== 'string')) return 'task-binding-invalid';
    if (op.transport === 'text' && (typeof op.passphrase !== 'string' || !op.passphrase)) {
      return 'missing-passphrase';
    }
    if (op.transport !== 'text' && (!Array.isArray(op.buttons) || op.buttons.length === 0)) {
      return 'buttons-missing';
    }
  }
  if (op.kind === 'quote' && (typeof op.target_ref !== 'string' || !op.target_ref)) {
    return 'missing-target-ref';
  }
  if (op.kind.startsWith('media-')) {
    const srcs = ['file_info', 'url', 'file_path', 'file_data'].filter((k) => op[k]);
    if (srcs.length !== 1) return 'media-source-invalid';
    if (op.url && !tpl(op.url) && !/^https?:\/\//.test(op.url)) return 'media-url-invalid';
    if (op.size_bytes !== undefined && (!Number.isFinite(op.size_bytes) || op.size_bytes < 0)) return 'media-size-invalid';
    if (op.size_bytes > 200 * 1024 * 1024) return 'media-too-large'; // official hard limit
    if (op.file_data && op.file_data.length > 5 * 1024 * 1024) return 'media-direct-too-large'; // binary direct <=5M
    const name = String(op.file_name || op.url || op.file_path || '').toLowerCase();
    const ext = name.match(/\.([a-z0-9]+)(?:\?|$)/)?.[1] || null;
    // rich-media.md overview formats (its file_type table is
    // narrower: png/jpg, silk only — documented inconsistency;
    // overview set accepted, platform rejection stays definite).
    const allowed = { 'media-image': ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'],
      'media-video': ['mp4'],
      'media-voice': ['silk', 'mp3', 'wav', 'ogg'], 'media-file': null }[op.kind];
    // Official soft limits degrade to file type; require explicit
    // acknowledgement so degradation is never silent.
    const soft = { 'media-image': 20, 'media-video': 30, 'media-voice': 20 }[op.kind];
    if (soft && op.size_bytes > soft * 1024 * 1024 && op.allow_degrade !== true) {
      return 'media-soft-limit-degrade-unacknowledged';
    }
    if (allowed && ext && !allowed.includes(ext) && !tpl(op.url) && !tpl(op.file_path)) return 'media-format-unsupported';
    if (op.file_info_expires_at !== undefined && typeof op.file_info_expires_at !== 'number') return 'media-ttl-invalid';
  }
  if (op.kind === 'card') {
    const c = op.card;
    if (!c || typeof c.title !== 'string' || c.title.length < 1 || c.title.length > 50) return 'card-title-invalid';
    if (typeof c.description !== 'string' || c.description.length < 1 || c.description.length > 200) return 'card-description-invalid';
    if (!tpl(c.url) && (!/^https:\/\//.test(c.url || '') || c.url.length > 1024)) return 'card-url-invalid';
    if (!tpl(c.pic_url) && (!/^https:\/\//.test(c.pic_url || '') || c.pic_url.length > 1024)) return 'card-pic-url-invalid';
  }
  if (op.kind === 'recall' && (typeof op.target_ref !== 'string' || !op.target_ref)) {
    return 'missing-target-ref';
  }
  if (op.kind === 'material-image') {
    if (typeof op.file_path !== 'string' || !op.file_path) return 'material-file-path-missing';
    const ext = op.file_path.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1];
    if (!tpl(op.file_path) && !['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext)) return 'material-format-unsupported';
  }
  if (op.kind === 'material-delete' && (typeof op.image_id !== 'string' || !op.image_id)) return 'material-image-id-missing';
  if (op.kind === 'material-list' && op.cursor !== undefined && typeof op.cursor !== 'string') return 'material-cursor-invalid';
  if (op.kind === 'menu' && op.menu !== undefined) {
    const items = op.menu?.items;
    if (!Array.isArray(items) || items.length > 10) return 'menu-items-invalid';
    for (const it of items) {
      if (!['switch', 'send_message', 'link', 'menu'].includes(it?.type)) return 'menu-item-type-invalid';
      if (it.type === 'link' && !tpl(it.link) && !/^https:\/\//.test(it.link || '')) return 'menu-link-invalid';
      if (it.type === 'menu' && (!Array.isArray(it.sub_menu_items) || it.sub_menu_items.length > 5)) return 'menu-sub-items-invalid';
    }
  }
  if (op.kind === 'panel') {
    if (!['create', 'list', 'get', 'update', 'delete', 'target'].includes(op.action)) return 'panel-action-invalid';
    if (['get', 'update', 'delete', 'target'].includes(op.action)
        && (typeof op.panel_id !== 'string' || !op.panel_id)) return 'panel-id-missing';
    if (['create', 'update', 'target'].includes(op.action)
        && (!op.panel || typeof op.panel !== 'object')) return 'panel-body-invalid';
  }
  if (op.kind === 'stream') {
    if (typeof op.content !== 'string' || !op.content) return 'stream-content-empty';
    if (!Number.isInteger(op.index) || op.index < 0) return 'stream-index-invalid';
    if (![1, 10].includes(op.input_state)) return 'stream-input-state-invalid';
    if (op.content_type !== undefined && !['text', 'markdown'].includes(op.content_type)) return 'stream-content-type-invalid';
    if (op.input_mode !== undefined && !['append', 'replace'].includes(op.input_mode)) return 'stream-input-mode-invalid';
  }
  if (op.is_wakeup !== undefined && typeof op.is_wakeup !== 'boolean') return 'is-wakeup-invalid';
  if (op.reply_to_item !== undefined
      && (!Number.isInteger(op.reply_to_item) || op.reply_to_item < 1)) return 'reply-to-item-invalid';
  if (op.expires_at !== undefined && typeof op.expires_at !== 'number') return 'expires-at-invalid';
  return null;
}

// Normalize a dispatch artifact into an ops list, or a refusal.
// Default form: {content} or {markdown} — one plain reply.
// Exception form: {ops:[...]} for interaction/media/quote/recall.
export function validateDispatch(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return { error: 'dispatch-not-object' };
  if (typeof d.turn_id !== 'string' || !d.turn_id) return { error: 'turn-id-missing' };
  let ops;
  if (Array.isArray(d.ops)) {
    if (d.ops.length === 0 || d.ops.length > MAX_OPS) return { error: 'ops-count-invalid' };
    ops = d.ops;
  } else if (typeof d.content === 'string') {
    ops = [{ kind: d.markdown ? 'markdown' : 'text', content: d.content }];
  } else {
    return { error: 'dispatch-empty' };
  }
  // Per-op shape validation lives in the unified sequence
  // runner (whole-sequence pre-check, templates allowed), so
  // dispatch and standalone refuse malformed sequences with
  // identical results and zero execution.
  return { ops: ops.map((op, i) => ({ ...op, n: i + 1 })) };
}
