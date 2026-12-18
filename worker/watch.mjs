// REBASE Stage 1 · worker watcher (Worker's own background task).
// Presents one batch turn: items keep identity, order and boundaries;
// authorization follow-ups arrive as their own turn (bridge barrier).
// Writing the presented-ack BEFORE output is deliberate: once acked,
// the turn may reach the model and run native tools, so the bridge
// must treat interruption as unknown, never as replayable.
// node watch.mjs --exchange-dir <dir> --log <log> [--session-id <id>]
//   [--inline-max 4000] [--timeout-ms 240000] [--window-id <id> --worker-id <id>]
import {
  existsSync, readdirSync, readFileSync, writeFileSync, appendFileSync,
  openSync, fsyncSync, closeSync, renameSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { writeProjection } from '../src/projection.mjs'; // W1: derived projection only
import * as authority from '../src/authority.mjs';
const authorityAllowed = (deadlineWall) => {
  if (!deadlineWall) return true;
  const cfg = { runDir: dirname(exchangeDir), deadlineWall };
  authority.observeAndPersistExpiry(cfg);
  return authority.authorizationGate(cfg).allowed;
};

const args = process.argv.slice(2);
const opt = {};
for (let i = 0; i < args.length; i += 2) opt[args[i].replace(/^--/, '')] = args[i + 1];
const exchangeDir = opt['exchange-dir'];
const sessionId = opt['session-id'] || 'default';
const inlineMax = Number(opt['inline-max'] || 4000);
const timeoutMs = Number(opt['timeout-ms'] || 240000);
const windowId = opt['window-id'] || null;
const workerId = opt['worker-id'] || null;
const specDir = join(exchangeDir, 'spec');
const seenPath = join(exchangeDir, '.mrb-seen.json');
const started = Date.now();

const loadSeen = () => {
  try { return JSON.parse(readFileSync(seenPath, 'utf8')).entries || []; }
  catch { return []; }
};
const saveSeen = (entries) => {
  const tmp = `${seenPath}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(tmp, JSON.stringify({ entries }));
  let fd = openSync(tmp, 'r'); fsyncSync(fd); closeSync(fd);
  renameSync(tmp, seenPath);
  fd = openSync(dirname(seenPath), 'r'); fsyncSync(fd); closeSync(fd);
};
// W1: heartbeat/ready are derived projections -> writeProjection
// (rename-only, no fsync). seen/claim below keep full fsync.

// Liveness heartbeat: ready/heartbeat files refresh while waiting
// so host restart can distinguish a live watcher from a stale file
// (continuous-trial recovery) and backlog stalls are observable.
let lastHeartbeat = 0;
function heartbeat(state) {
  const now = Date.now();
  if (now - lastHeartbeat < 1000) return;
  lastHeartbeat = now;
  try {
    writeProjection(join(exchangeDir, 'mrb.watcher-heartbeat.json'), JSON.stringify({
      window_id: windowId, worker_id: workerId, session_id: sessionId,
      pid: process.pid, wall: now, state,
    }));
    if (windowId && workerId) {
      writeProjection(join(exchangeDir, 'mrb.watcher-ready'), JSON.stringify({
        window_id: windowId, worker_id: workerId, session_id: sessionId,
        pid: process.pid, wall: now,
      }));
    }
  } catch { /* exchange race */ }
}
heartbeat('waiting');

function renderBatch(spec) {
  const lines = [];
  // Actual watcher-output counts (fourth forensic layer): what the
  // model really receives, distinct from raw/parsed/spec counts.
  const counts = { watcher_output_elements: 0, watcher_output_attachments: 0 };
  if (spec.recovery_note) lines.push(`[恢复说明] ${spec.recovery_note}`);
  for (const it of spec.items) {
    lines.push(`[主人消息 ${it.n}/${spec.items.length} · ref_idx=${it.ref_idx || '无'}]`);
    lines.push(`[实际读取内容] ${it.content}`);
    if (it.author?.nickname || it.author?.avatar) lines.push(`[发送者] ${it.author.nickname || ''}${it.author.avatar ? ` 头像=${it.author.avatar}` : ''}`);
    if (it.ark) lines.push(`[程序解析·ARK卡片 ${it.ark.ark_name || it.ark.ark_type || ''}] ${JSON.stringify(it.ark.fields || {})}`);
    const renderAtt = (a) => {
      counts.watcher_output_attachments += 1;
      const srcLabel = a.source === 'composite'
        ? '复合消息附件·可访问' : '顶层附件';
      const where = (a.accessibility === 'unavailable' || !a.url)
        ? '[平台未提供下载地址·不可访问]'
        : `${a.url}（未下载；确需查看时用 fetch-media.mjs 有界获取，勿猜测内容）`;
      lines.push(`[媒体元数据·${srcLabel} ${a.kind || a.content_type || 'unknown'}${a.filename ? ` ${a.filename}` : ''}${a.width ? ` ${a.width}x${a.height}` : ''}] ${where}`);
      if (a.asr_present) lines.push(`[平台语音转写 ASR] ${a.asr_refer_text}`);
      else if (a.kind === 'voice') lines.push('[平台语音转写 ASR] 无');
    };
    for (const a of it.attachments || []) renderAtt(a);
    const renderEl = (el, d = 0) => {
      counts.watcher_output_elements += 1;
      if (el.truncated) { lines.push('[引用要素截断]'); return; }
      if (el.content) lines.push(`${'  '.repeat(d)}[程序解析·引用要素${el.author ? ` 发送者=${el.author}` : ' 发送者=[平台未提供]'}] ${el.content}`);
      if (el.ark) lines.push(`${'  '.repeat(d)}[程序解析·ARK卡片·复合] ${JSON.stringify(el.ark)}`);
      for (const a of el.attachments || []) renderAtt(a);
      for (const c of el.elements || []) renderEl(c, d + 1);
    };
    for (const el of it.msg_elements || []) renderEl(el);
  }
  // Expression capability card: present every open form neutrally
  // each turn; no default-form hint. Scope comes from the bridge
  // capability snapshot, so closed forms never appear as options.
  try {
    const caps = JSON.parse(readFileSync(join(exchangeDir, 'mrb.capabilities.json'), 'utf8'));
    const scope = caps.policy?.scope || caps.kinds || [];
    const hints = {
      text: 'text 纯文本', markdown: 'markdown 结构化排版',
      quote: 'quote 引用回复', interaction: 'interaction 按钮选择',
      'media-image': 'media-image 图片', 'media-voice': 'media-voice 语音', card: 'card 图文卡片',
      'media-video': 'media-video 视频', 'media-file': 'media-file 文件',
      'material-image': 'material-image 素材图上传(返回qqbot-media引用供Markdown内嵌)',
      'material-list': 'material-list 素材查询', 'material-delete': 'material-delete 素材删除',
      menu: 'menu 自定义菜单', panel: 'panel 指令面板', stream: 'stream 流式分片',
      'user-info': 'user-info 主人信息/主动接收状态',
      typing: 'typing 输入中', recall: 'recall 撤回',
    };
    const forms = scope.filter((k) => hints[k]).map((k) => hints[k]);
    if (forms.length) lines.push(`[可用表达形式] ${forms.join(' · ')}（按内容与意图自主选择，可组合）`);
  } catch { /* capability snapshot absent: present nothing */ }
  counts.watcher_output_lines = lines.length;
  return { text: lines.join('\n'), counts };
}

function tick() {
  heartbeat('waiting');
  if (existsSync(join(exchangeDir, 'mrb.presentation-halted'))) process.exit(4);
  const entries = loadSeen();
  const mine = new Set(entries.filter((e) => e.session === sessionId).map((e) => e.turn_id));
  let ready = [];
  try {
    ready = readdirSync(specDir).filter((f) => f.endsWith('.json'))
      .map((f) => f.replace(/\.json$/, '')).filter((id) => !mine.has(id));
  } catch { /* dir race */ }
  if (ready.length) {
    const turnId = ready.sort()[0];
    const spec = JSON.parse(readFileSync(join(specDir, `${turnId}.json`), 'utf8'));
    // Presentation eligibility: spec must belong to the bridge's
    // current tenure epoch. Stale specs from a previous run are
    // never presented, whatever session sees them.
    let epoch = null;
    try { epoch = JSON.parse(readFileSync(join(exchangeDir, 'mrb.bridge-epoch'), 'utf8')).epoch; } catch { /* no bridge */ }
    // Execution-moment eligibility: window/deadline may have ended
    // after spec publication; presentation must not proceed.
    let elig = null;
    try { elig = JSON.parse(readFileSync(join(exchangeDir, 'mrb.eligibility.json'), 'utf8')); } catch { /* ineligible */ }
    const lockPath = join(dirname(exchangeDir), 'mrb.tenure.lock');
    const probe = existsSync(lockPath)
      ? spawnSync('flock', ['-n', lockPath, 'true'], { stdio: 'ignore' })
      : null;
    const bridgeAlive = probe !== null && probe.status === 1;
    const eligible = bridgeAlive && elig && elig.epoch === epoch && elig.window_open
      && elig.generation === spec.eligibility_gen
      && authorityAllowed(elig.deadline_wall);
    if (spec.epoch !== epoch || !eligible) {
      entries.push({ turn_id: turnId, session: sessionId });
      saveSeen(entries);
      setTimeout(tick, 100);
      return;
    }
    // Exclusive cross-session claim: first watcher to create the
    // presented-ack wins; every other session must skip this turn.
    // The bridge's revocation competes for this same path with
    // the same O_EXCL primitive: if the bridge revoked first
    // (stale requeue), this claim fails even though we already
    // read the spec, and the old turn is never output.
    try {
      const fd = openSync(join(exchangeDir, 'presented', `${turnId}.json`), 'wx');
      writeFileSync(fd, JSON.stringify({ turn_id: turnId, session: sessionId, pid: process.pid, wall: Date.now() }));
      fsyncSync(fd); closeSync(fd);
    } catch {
      entries.push({ turn_id: turnId, session: sessionId });
      saveSeen(entries);
      setTimeout(tick, 100);
      return;
    }
    entries.push({ turn_id: turnId, session: sessionId });
    saveSeen(entries);
    // Recheck at the consumption boundary: revocation between the
    // first check and the claim must not produce output. The claim
    // stands (turn is claimed-unknown to the bridge), but the
    // native turn has not started.
    let elig2 = null;
    try { elig2 = JSON.parse(readFileSync(join(exchangeDir, 'mrb.eligibility.json'), 'utf8')); } catch { /* ineligible */ }
    const probe2 = spawnSync('flock', ['-n', join(dirname(exchangeDir), 'mrb.tenure.lock'), 'true'], { stdio: 'ignore' });
    if (probe2.status !== 1 || !elig2 || elig2.epoch !== spec.epoch || elig2.generation !== spec.eligibility_gen || !elig2.window_open
        || !authorityAllowed(elig2.deadline_wall)
        || existsSync(join(exchangeDir, 'mrb.presentation-halted'))) {
      process.exit(5);
    }
    lastHeartbeat = 0; heartbeat('presenting');
    const { text: content, counts } = renderBatch(spec);
    if (opt.log) {
      appendFileSync(opt.log, JSON.stringify({
        event: 'present', turn_id: turnId, session: sessionId, wall: Date.now(),
        ...counts,
      }) + '\n');
    }
    const sha8 = createHash('sha256').update(content).digest('hex').slice(0, 8);
    const out = content.length <= inlineMax
      ? { turn_id: turnId, content, len: content.length, sha8, counts }
      : { turn_id: turnId, content: null, via: 'file', len: content.length, sha8, counts };
    console.log(JSON.stringify(out) + `\nWATCH-END ${turnId}`);
    process.exit(0);
  }
  if (Date.now() - started > timeoutMs) process.exit(2);
  setTimeout(tick, 100);
}
tick();
