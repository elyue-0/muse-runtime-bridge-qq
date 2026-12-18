// REBASE Stage 1 · worker submit: one action, plain by default.
//   node respond.mjs --exchange-dir <dir> --turn-id <id> --content <reply>
//   node respond.mjs --exchange-dir <dir> --turn-id <id> --content-file <path> [--markdown]
//   node respond.mjs --exchange-dir <dir> --turn-id <id> --content <reply> --markdown
//   node respond.mjs --exchange-dir <dir> --turn-id <id> --content <reply> --quote <ref_idx>
//   node respond.mjs --exchange-dir <dir> --turn-id <id> [--content <reply>] --image <path> | --file <path> | --voice <path>
//   node respond.mjs --exchange-dir <dir> --turn-id <id> --ops-file <path>
//     ops examples: [{"kind":"interaction","content":"**选一个**","task":{"action":"choose","target":"x"},
//                     "buttons":[{"id":"go-out","label":"出门走走"},{"id":"stay","label":"宅家休息"}]}]
//                   [{"kind":"markdown","content":"**要点**\n- a"},{"kind":"media-image","file_path":"/tmp/a.png"}]
import {
  writeFileSync, readFileSync, openSync, fsyncSync, closeSync, renameSync,
} from 'node:fs';
import { join, dirname } from 'node:path';

const args = process.argv.slice(2);
const opt = {};
for (let i = 0; i < args.length; i += 2) {
  if (args[i] === '--markdown') { opt.markdown = true; i -= 1; continue; }
  opt[args[i].replace(/^--/, '')] = args[i + 1];
}
const exDir = opt['exchange-dir'];
const turnId = opt['turn-id'];
if (!exDir || !turnId) { console.error('missing --exchange-dir/--turn-id'); process.exit(2); }

function atomicPublish(path, text) {
  const tmp = `${path}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(tmp, text);
  let fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, path);
  fd = openSync(dirname(path), 'r'); fsyncSync(fd); closeSync(fd);
}

let dispatch;
if (opt['ops-file']) {
  dispatch = { turn_id: turnId, ops: JSON.parse(readFileSync(opt['ops-file'], 'utf8')) };
} else if (opt.quote || opt.image || opt.file || opt.voice || opt.video) {
  const ops = [];
  if (opt.quote) ops.push({ kind: 'quote', content: opt.content || '', target_ref: opt.quote });
  else if (opt.content !== undefined) ops.push({ kind: opt.markdown ? 'markdown' : 'text', content: opt.content });
  if (opt.image) ops.push({ kind: 'media-image', file_path: opt.image });
  if (opt.file) ops.push({ kind: 'media-file', file_path: opt.file });
  if (opt.voice) ops.push({ kind: 'media-voice', file_path: opt.voice });
  if (opt.video) ops.push({ kind: 'media-video', file_path: opt.video });
  dispatch = { turn_id: turnId, ops };
} else {
  const content = opt.content !== undefined
    ? opt.content : readFileSync(opt['content-file'], 'utf8');
  dispatch = { turn_id: turnId, content, markdown: !!opt.markdown };
}
atomicPublish(join(exDir, 'dispatch', `${turnId}.json`), JSON.stringify(dispatch));
console.log(JSON.stringify({ ok: true, turn_id: turnId, wall: Date.now() }));
