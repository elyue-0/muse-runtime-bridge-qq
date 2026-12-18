// Native proactive entry (Q5). Any genuine Muse native turn —
// main chat, heartbeat, cron run, task completion, Feed review —
// that autonomously decides to reach the owner on QQ invokes this
// synchronously. MRB does not monitor the main chat, mirror native
// messages, or run its own scheduler: the native turn IS the
// trigger. trigger_id is a turn-context trigger identifier:
// the native event identity when the turn carries one (native
// message / cron run / task id), otherwise a unique identifier
// formed from source + turn context, honestly labeled via
// --source. It is NOT a native authoritative identity and NOT
// a strict idempotency guarantee; sub-limits/dedup are ledger-
// enforced consequences, not identity authentication.
// Async native-task return: pass the original QQ association
// (--assoc-msg-id/--assoc-event-id + --assoc-wall); while that
// association is inside the official passive window the bridge
// deterministically returns via passive category, otherwise the
// proactive gates (trigger/sub-limit/dedup) apply.
// Usage: node proactive.mjs --exchange-dir <dir> --trigger-id <id>
//   --source <native-turn|cron|task|feed>
//   (--content <text> | --markdown <text> | --ops-file <json>)
//   [--unit-ids a,b] [--assoc-msg-id id] [--assoc-event-id id]
//   [--assoc-wall <ms>] [--timeout-ms 30000]
// Prints one JSON line. Timeout semantics are exact: if the
// request is still unclaimed it is withdrawn and the result is
// outcome=not-sent (definite); if already claimed, the result is
// outcome=unknown and the ledger/recovery path owns the truth —
// the caller must not retry blindly.
import { writeFileSync, readFileSync, existsSync, mkdirSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

const args = process.argv.slice(2); const opt = {};
for (let i = 0; i < args.length; i += 2) opt[args[i].replace(/^--/, '')] = args[i + 1];
const fail = (obj) => { console.log(JSON.stringify({ ok: false, ...obj })); process.exit(1); };
const hasAssoc = Boolean(opt['assoc-msg-id'] || opt['assoc-event-id']);
if (!opt['exchange-dir'] || (!opt['trigger-id'] && !hasAssoc)) {
  fail({ error: 'usage: --exchange-dir and --trigger-id (or --assoc-*) required' });
}
let op;
if (opt['ops-file']) {
  const parsed = JSON.parse(readFileSync(opt['ops-file'], 'utf8'));
  // Single op, ops array, or {ops:[...]} sequence: later ops may
  // reuse earlier business results via {{opN.material_ref}} etc.
  op = Array.isArray(parsed) ? { ops: parsed } : parsed;
}
else {
  const ops = [];
  if (opt.markdown) ops.push({ kind: 'markdown', content: opt.markdown });
  else if (opt.content) ops.push({ kind: 'text', content: opt.content });
  if (opt.image) ops.push({ kind: 'media-image', file_path: opt.image });
  if (opt.file) ops.push({ kind: 'media-file', file_path: opt.file });
  if (opt.voice) ops.push({ kind: 'media-voice', file_path: opt.voice });
  if (opt.video) ops.push({ kind: 'media-video', file_path: opt.video });
  if (!ops.length) fail({ error: 'one of --content/--markdown/--ops-file/--image required' });
  op = ops.length === 1 ? ops[0] : { ops };
}
const KNOWN = new Set(['exchange-dir','trigger-id','source','content','markdown','ops-file','image','file','voice','video','unit-ids','assoc-msg-id','assoc-event-id','assoc-wall','timeout-ms']);
for (const k of Object.keys(opt)) if (!KNOWN.has(k)) fail({ error: `unknown argument --${k}` });
op = { ...op, proactive: true,
  ...(opt['trigger-id'] ? { trigger_id: opt['trigger-id'] } : {}),
  ...(opt['unit-ids'] ? { unit_ids: opt['unit-ids'].split(',').filter(Boolean) } : {}),
  ...(opt['assoc-msg-id'] ? { msg_id: opt['assoc-msg-id'] } : {}),
  ...(opt['assoc-event-id'] ? { event_id: opt['assoc-event-id'] } : {}),
  ...(opt['assoc-wall'] ? { assoc_wall: Number(opt['assoc-wall']) } : {}) };
const id = randomUUID();
const inbox = join(opt['exchange-dir'], 'proactive', 'inbox');
const results = join(opt['exchange-dir'], 'proactive', 'results');
mkdirSync(inbox, { recursive: true }); mkdirSync(results, { recursive: true });
const tmp = join(inbox, `.${id}.tmp`);
writeFileSync(tmp, JSON.stringify({ id, source: opt.source || 'native-turn',
  trigger_id: opt['trigger-id'] || null, wall: Date.now(), op }));
renameSync(tmp, join(inbox, `${id}.json`)); // atomic publish
const deadline = Date.now() + Number(opt['timeout-ms'] || 30000);
for (;;) {
  const rf = join(results, `${id}.json`);
  if (existsSync(rf)) {
    console.log(readFileSync(rf, 'utf8'));
    process.exit(0);
  }
  if (Date.now() > deadline) {
    // Withdrawal races the runtime claim rename; exactly one wins.
    try {
      renameSync(join(inbox, `${id}.json`), join(results, `${id}.json.withdrawn`));
      fail({ outcome: 'not-sent', reason: 'withdrawn-before-claim', id });
    } catch { /* claimed or already settled */ }
    if (existsSync(rf)) { console.log(readFileSync(rf, 'utf8')); process.exit(0); }
    fail({ outcome: 'unknown', reason: 'proactive-entry-timeout-claimed', id });
  }
  await new Promise((r) => setTimeout(r, 50));
}
