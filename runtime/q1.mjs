// Q1-READY runtime assembly (offline-prepared; real QQ window
// requires separate owner authorization). Single finite window:
// one process, one tenure flock, one authorization envelope,
// consumed once. No supervisor daemon: process death releases
// flock and all eligibility; restart reconciles from the ledger
// and never reopens a consumed window.
import { readFileSync, existsSync, writeFileSync, appendFileSync, statSync, readdirSync, mkdirSync, renameSync, unlinkSync, openSync, closeSync, writeSync, fsyncSync } from 'node:fs';
import { join } from 'node:path';
import { Bridge, aggregateOutcome, businessFacts, opResultEntry } from '../src/bridge.mjs';
import { Policy, CATEGORIES, dayKey } from '../src/policy.mjs';
import { QqGateway } from '../adapter/gateway-qq.mjs';
import { QqTransport } from '../adapter/transport-qq.mjs';
import { readTermination, BLOCKING, cleanupTerminationResidue, withTerminationLock, fsyncDir } from '../src/termination.mjs';
import * as authority from '../src/authority.mjs';
import { parseCredentialEnv, requireCredential }
  from '../src/credentials.mjs';
import { validateCarrierForConfig } from '../src/carrier.mjs';

export function validateConfig(config) {
  const bad = (m) => { throw new Error(`MRB-E-Q1-CONFIG: ${m}`); };
  if (!config.runDir) bad('runDir required');
  if (!config.ownerOpenId) bad('ownerOpenId required');
  if (!Number.isFinite(config.deadlineWall)) bad('finite deadlineWall required');
  if (config.deadlineWall <= Date.now()) bad('deadlineWall already passed');
  for (const c of CATEGORIES) {
    // management quota is optional in config: absent = 0 granted
    // (management authorization is never implicit).
    if (c === 'management' && config.quotas?.[c] === undefined) continue;
    if (!Number.isFinite(config.quotas?.[c]) || config.quotas[c] < 0) {
      bad(`finite quotas.${c} required`);
    }
  }
  if (!Array.isArray(config.scope) || !config.scope.length) bad('scope required');
  for (const k of ['proactivePerTrigger', 'ackPerCard']) {
    const v = config.subLimits?.[k];
    if (v !== undefined && (!Number.isFinite(v) || v < 0)) bad(`finite subLimits.${k} required`);
  }
  if (!Number.isFinite(config.maxInbound) || config.maxInbound <= 0) {
    bad('finite maxInbound required');
  }
  return config;
}

export function precheckCredentials(path) {
  if (!path || !existsSync(path)) throw new Error('MRB-E-Q1-CREDENTIALS-MISSING');
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) throw new Error('MRB-E-Q1-CREDENTIALS-PERMISSIONS');
  // Empty, duplicate, and placeholder (<FILL_ME> template)
  // values refuse: an unfilled skeleton is not credentials.
  let env;
  try { env = parseCredentialEnv(readFileSync(path, 'utf8')); }
  catch (e) {
    throw new Error(`MRB-E-Q1-CREDENTIALS-${e.kind || 'INVALID'}:${e.variable || ''}`);
  }
  try {
    return { appId: requireCredential(env, 'QQ_APP_ID'),
      secret: requireCredential(env, 'QQ_APP_SECRET') };
  } catch (e) {
    throw new Error(`MRB-E-Q1-CREDENTIALS-${e.kind || 'INCOMPLETE'}:${e.variable || ''}`
      + (e.kind === 'PLACEHOLDER'
        ? ' is still a placeholder; fill the credentials file first' : ''));
  }
}

export { fetchAttachmentBounded } from '../worker/fetch-media.mjs';

export async function assemble(config, deps = {}) {
  validateConfig(config);
  // Carrier placeholder/mismatch refuses start (same judgment
  // as precondition ExecCondition and manage precheck).
  const carrier = validateCarrierForConfig(config);
  if (!carrier.ok) {
    throw new Error(`MRB-E-CARRIER:${carrier.reason}: ${carrier.detail}`);
  }
  const { runDir, ownerOpenId } = config;
  let transport = deps.transport || null;
  let gateway = deps.gateway || null;
  let readyResolve; let readyReject;
  const ready = new Promise((r, rej) => { readyResolve = r; readyReject = rej; });
  ready.catch(() => { /* fatal before start awaited it */ });
  let bridgeRef = null;
  let gatewayFatal = null;
  const onGatewayFatal = (detail) => {
    // Fatal gateway (qualification/config close): business is down
    // while the process looks alive. Revoke eligibility at once
    // and notify the host entry to exit not-reopenable; the
    // supervisor must not restart-loop a fatal qualification.
    gatewayFatal = detail || {};
    readyReject(new Error(`MRB-E-GATEWAY-FATAL:${gatewayFatal.close_code ?? ''}`));
    try { bridgeRef?.closeWindow(); } catch { /* already closed */ }
    try { deps.onGatewayFatal?.(gatewayFatal); } catch { /* host callback */ }
  };
  if (!gateway) {
    const credentials = precheckCredentials(config.credentialsEnvPath);
    // Gateway liveness is wired to durable, redacted logs and a
    // status projection: a silent disconnect (Trial 02) must be
    // observable after the fact, never swallowed by a noop log.
    const gwLog = (line) => {
      try { appendFileSync(join(runDir, 'gateway.log'),
        `${new Date().toISOString()} ${line}\n`); } catch { /* best effort */ }
    };
    transport = new QqTransport({
      credentials,
      socketFactory: deps.socketFactory || ((url) => new WebSocket(url)),
      fetchFn: deps.fetchFn || fetch,
      onEvent: (raw) => gateway.injectRaw(raw),
      onReady: () => readyResolve(true),
      onFatal: onGatewayFatal,
      connectTimeoutMs: config.connectTimeoutMs || 30000,
      log: gwLog,
      onState: (st) => {
        gwLog(`gateway state=${st.state} reconnects=${st.reconnects}`
          + `${st.reason ? ` reason=${st.reason}` : ''}`
          + `${st.close_code ? ` close_code=${st.close_code}` : ''}`);
        try {
          mkdirSync(join(runDir, 'exchange'), { recursive: true });
          writeFileSync(join(runDir, 'exchange', 'mrb.gateway.json'),
            JSON.stringify(st));
        } catch { /* projection only */ }
      },
    });
    gateway = new QqGateway({
      transport: { rest: (req) => transport.rest(req), rawPut: (u, b, c, o) => transport.rawPut(u, b, c, o) }, openid: ownerOpenId,
    });
  } else if (deps.offline) {
    readyResolve(true);
  }
  const policy = new Policy({
    scope: config.scope,
    quota: { management: 0, ...config.quotas },
    deadlineWall: config.deadlineWall,
    subLimits: config.subLimits || {},
  });
  // Relation identity comes from the actual bot credentials
  // (AppID only; the secret never enters the bridge or ledger),
  // or explicit config.appId for offline assembly. Editing
  // ownerOpenId/credentials and restarting cannot rebind a
  // ledger: the bridge refuses identity mismatch/unbound.
  let appId = config.appId || null;
  if (!appId && config.credentialsEnvPath && existsSync(config.credentialsEnvPath)) {
    try { appId = precheckCredentials(config.credentialsEnvPath).appId; } catch { /* real path rechecks */ }
  }
  const bridge = await new Bridge({
    runDir, gateway, ownerOpenId, policy, appId,
    identityAdoption: config.identityAdoption || null,
    authorizationAdoption: config.authorizationAdoption || null,
    autoTyping: config.autoTyping !== false,
    mediaDirs: Array.isArray(config.mediaDirs) ? config.mediaDirs : null,
  }).init();
  bridgeRef = bridge;
  if (transport && !transport.onFatal) transport.onFatal = onGatewayFatal;
  const consumedMarker = join(runDir, 'q1-window-consumed');
  // Q5 native proactive entry: genuine Muse native turns publish
  // requests to exchange/proactive/inbox (worker/proactive.mjs);
  // the runtime executes them through the same quota/dedup/ledger
  // path as every op. No main-chat monitoring, no scheduler here:
  // trigger identity comes from the native trigger itself.
  const proInbox = join(runDir, 'exchange', 'proactive', 'inbox');
  const proProcessing = join(runDir, 'exchange', 'proactive', 'processing');
  const proResults = join(runDir, 'exchange', 'proactive', 'results');
  let proTimer = null; let proDrain = null;
  const publishResult = (name, obj) => {
    // Atomic publish: the waiting tool never reads a partial result.
    const tmp = join(proResults, `.${name}.tmp-${process.pid}`);
    writeFileSync(tmp, JSON.stringify(obj));
    renameSync(tmp, join(proResults, name));
  };
  // ONE result-payload contract for normal settlement and
  // recovery republication: a single op carries its business
  // facts at top level (material/stream/query/upload stage),
  // a sequence carries the complete per-op entries. Recovery
  // must never publish less than the normal path would have.
  const resultPayload = (req, { outcome, reason = null, entry = null, ops = null, recovered = false }) => ({
    id: req.id, source: req.source || null,
    trigger_id: req.trigger_id || null, outcome,
    ...(recovered ? { recovered: true } : {}),
    ...(reason ? { reason } : {}),
    ref: entry?.ref || null,
    ref_idx: entry?.refIdx || entry?.ref_idx || null,
    ...(entry ? businessFacts(entry) : {}),
    ...(ops ? { ops } : {}),
  });
  // Recovery of claimed-but-unfinished requests (crash/stop between
  // claim and result publish): the ledger is authoritative and the
  // request is NEVER re-executed. Intent+result -> that outcome;
  // intent only -> unknown; refused -> refused; no ledger fact ->
  // definitely not sent (claim precedes any platform request).
  let proactiveRecovered = false;
  function recoverProactive() {
    // Reconciliation, not a new operation: it publishes settlement
    // knowledge for already-claimed requests and never sends. It
    // therefore runs on every start path (including a consumed
    // window or failed readiness), not only on successful open —
    // but only under tenure, so a live owner's claims are never
    // touched, and only once per runtime.
    if (proactiveRecovered || bridge.hold || !bridge.tenure?.fd) return;
    proactiveRecovered = true;
    mkdirSync(proProcessing, { recursive: true });
    mkdirSync(proResults, { recursive: true });
    const leftovers = readdirSync(proProcessing).filter((n) => n.endsWith('.json'));
    if (!leftovers.length) return;
    for (const name of leftovers) recoverOneProactive(name);
  }
  // Publish settlement for ONE claimed request from ledger
  // facts only; never executes. Shared by startup recovery
  // and B3 inbox-reappearance handling in drainProactive.
  function recoverOneProactive(name) {
    // Authoritative facts are the Store's committed records
    // (hash-chain + anchor validated, tail quarantined), never a
    // direct JSONL re-read: an uncommitted/corrupt tail must not
    // manufacture or erase settlement knowledge. A read-only /
    // held store means facts are unavailable, and absence of
    // facts is unknown, never not-sent.
    const ledger = bridge.store?.records || [];
    const ledgerReadable = Boolean(bridge.store) && !bridge.store.readOnly;
    {
      const file = join(proProcessing, name);
      let req; try { req = JSON.parse(readFileSync(file, 'utf8')); } catch { return; }
      const facts = ledger.filter((r) => r.fields?.request_id === req.id);
      // Complete-sequence recovery: facts carry request_index/
      // request_total trace, so every op's settlement (including
      // intermediate business results) is republished, not only
      // the first. Missing indices are knowledge, not guesses:
      // after a halt outcome they are skipped; with no intent
      // fact and a readable ledger they definitely never sent;
      // an unreadable ledger makes them unknown.
      const total = Math.max(
        Array.isArray(req.op?.ops) ? req.op.ops.length : 1,
        ...facts.map((r) => r.fields.request_total || 0),
        ...facts.map((r) => r.fields.request_index || 0), 1);
      const byIndex = new Map();
      for (const r of facts) {
        const idx = r.fields.request_index || 1;
        if (!byIndex.has(idx)) byIndex.set(idx, {});
        const slot = byIndex.get(idx);
        // Rich-media upload is a stage of the outer op, not the
        // op itself: its facts attribute by parent/index and
        // never overwrite the outer settlement slot.
        if (r.fields.stage === 'upload') {
          if (r.kind === 'mrb.op-result') slot.uploadResult = r;
          else if (r.kind === 'mrb.op-intent') slot.uploadIntent = r;
        } else if (r.kind === 'mrb.op-result') slot.result = r;
        else if (r.kind === 'mrb.op-refused') slot.refused = r;
        else if (r.kind === 'mrb.op-intent') slot.intent = r;
      }
      const ops = []; let halted = null;
      for (let i = 1; i <= total; i += 1) {
        const slot = byIndex.get(i) || {};
        const kind = slot.result?.fields.kind || slot.refused?.fields.kind
          || slot.intent?.fields.kind
          || slot.uploadResult?.fields.media_kind
          || slot.uploadIntent?.fields.media_kind
          || req.op?.ops?.[i - 1]?.kind
          || req.op?.kind || null;
        const upload = slot.result?.fields.upload
          || slot.refused?.fields.upload
          || (slot.uploadResult ? { outcome: slot.uploadResult.fields.outcome,
              ttl: slot.uploadResult.fields.ttl ?? null,
              file_info_expires_at: slot.uploadResult.fields.file_info_expires_at ?? null }
            : slot.uploadIntent ? { outcome: 'unknown' } : null);
        const up = upload ? { upload } : {};
        let entry;
        if (slot.result) {
          // Same entry shape as the normal path, business facts
          // whole (material/query/stream/upload stage).
          entry = opResultEntry(i, kind, { ...slot.result.fields, ...up });
        } else if (slot.refused) {
          entry = { n: i, kind,
            outcome: slot.refused.fields.outcome || 'refused',
            ref: null, ref_idx: null, ...up,
            reason: slot.refused.fields.reason };
        } else if (slot.intent) {
          entry = { n: i, kind, outcome: 'unknown', ref: null, ref_idx: null,
            ...up, reason: 'intent-without-result' };
        } else if (slot.uploadResult || slot.uploadIntent) {
          // No outer intent fact: the send stage was never
          // attempted (intent precedes every request). Upload
          // sent => media uploaded, message definitely not
          // sent; upload rejected => definite rejection; upload
          // unknown/intent-only => unknown, never not-sent.
          const uo = slot.uploadResult?.fields.outcome || 'unknown';
          entry = { n: i, kind, ref: null, ref_idx: null, ...up,
            outcome: uo === 'sent' ? 'not-sent' : uo,
            reason: uo === 'sent' ? 'media-uploaded-send-not-attempted'
              : `upload-${uo}` };
        } else if (!ledgerReadable) {
          entry = { n: i, kind, outcome: 'unknown', ref: null, ref_idx: null, reason: 'ledger-unreadable' };
        } else if (halted) {
          entry = { n: i, kind, outcome: 'skipped', ref: null, ref_idx: null, reason: `predecessor-${halted}` };
        } else {
          entry = { n: i, kind, outcome: 'not-sent', ref: null, ref_idx: null, reason: 'interrupted-before-intent' };
        }
        ops.push(entry);
        if (!halted && entry.outcome === 'unknown') halted = 'unknown';
        else if (!halted && ['rejected', 'refused'].includes(entry.outcome)) halted = 'rejected';
      }
      const outcome = aggregateOutcome(ops);
      const isSeq = Array.isArray(req.op?.ops);
      let published = false;
      try {
        publishResult(name, resultPayload(req, {
          outcome, recovered: true,
          reason: !isSeq ? ops[0]?.reason || null
            : ops[0]?.reason === 'ops-count-invalid' ? 'ops-count-invalid' : null,
          entry: isSeq ? null : ops[0],
          ops: isSeq ? ops : null,
        }));
        published = true;
      } catch { /* keep claim for next recovery; never re-execute */ }
      if (published) {
        try { renameSync(file, join(proResults, `${name}.done`)); } catch { /* gone */ }
      }
    }
  }
  async function drainProactive() {
    if (proDrain) return proDrain;
    proDrain = (async () => {
      mkdirSync(proInbox, { recursive: true });
      mkdirSync(proProcessing, { recursive: true });
      mkdirSync(proResults, { recursive: true });
      for (const name of readdirSync(proInbox).filter((n) => n.endsWith('.json')).sort()) {
        // Atomic claim: rename inbox->processing is the single
        // ownership transition. A tool-side timeout withdrawal
        // races this rename; exactly one side wins, so a request
        // is executed at most once and withdrawal success proves
        // not-sent.
        const claimed = join(proProcessing, name);
        try { renameSync(join(proInbox, name), claimed); } catch { continue; }
        // B3: persist the claim rename on BOTH directories
        // before any external side effect, so a crash cannot
        // resurrect the request in the inbox after its intent
        // committed. (Ledger dedup below is the second line.)
        fsyncDir(proInbox); fsyncDir(proProcessing);
        let req; try { req = JSON.parse(readFileSync(claimed, 'utf8')); } catch {
          try { renameSync(claimed, join(proResults, `${name}.done`)); } catch { /* gone */ }
          continue;
        }
        if (bridge.hasCommittedRequest(req.id)) {
          // Already committed in a previous run (claim rename
          // was lost): republish the ledger settlement, never
          // re-execute. Unknown stays unknown.
          recoverOneProactive(name);
          continue;
        }
        const r = await bridge.standaloneOp({ ...req.op,
          proactive: req.op?.proactive !== false,
          trigger_id: req.trigger_id, request_id: req.id,
          source: req.source || null });
        let published = false;
        try {
          publishResult(name, resultPayload(req, {
            outcome: r.recordFailed ? 'unknown' : r.outcome,
            reason: r.reason || null,
            entry: Array.isArray(r.ops) ? null : r,
            ops: Array.isArray(r.ops) ? r.ops : null,
          }));
          published = true;
        } catch { /* publish failure: never re-execute; claim stays
                     in processing so recovery republishes from ledger */ }
        if (published) {
          try { renameSync(claimed, join(proResults, `${name}.done`)); } catch { /* gone */ }
        }
      }
    })().catch(() => { /* ledger is authoritative */ })
      .finally(() => { proDrain = null; });
    return proDrain;
  }
  // Inbound cap is DAILY (formal profile, Asia/Shanghai): recover
  // today's count from ledger item facts bucketed by record date;
  // restart never resets it, a new calendar day does.
  let inboundDay = dayKey(Date.now());
  const countInbound = (day) => (bridge.store?.records || [])
    .filter((r) => r.kind === 'mrb.item-admitted' && !r.fields?.internal
      && (!Number.isFinite(r.wall) || dayKey(r.wall) === day)).length;
  let inbound = countInbound(inboundDay);
  const rollInboundDay = () => {
    const day = dayKey(Date.now());
    if (day === inboundDay) return;
    inboundDay = day;
    inbound = countInbound(day);
    if (inbound < config.maxInbound) bridge.reopenAdmission();
  };
  let deadlineTimer = null;
  const continuous = config.mode === 'continuous';
  const stopFile = join(runDir, 'exchange', 'mrb.stop-requested');
  let stopTimer = null;
  const rt = {
    bridge, gateway, transport, ready,
    get gatewayFatal() { return gatewayFatal; },
    async start() {
      const startWall = Date.now();
      // Authorization finality built into the Host start path
      // itself (same authority as ExecCondition): Supervisor
      // direct start and systemd start refuse identically under
      // fatal/consumed/corrupt. Re-checked at opening below.
      authority.observeAndPersistExpiry(config);
      const gate0 = authority.authorizationGate(config);
      if (gate0.desired === 'blocked' || gate0.desired === 'hold'
        || gate0.desired === 'expired') {
        return { opened: false, reason: `termination-blocked:${gate0.termination.category}` };
      }
      // Owner pause is a live execution boundary, not only a
      // startup check: creating the stop file while running
      // revokes eligibility and stops the host (notified so the
      // entry can exit not-reopenable). Startup races are covered
      // by rechecks before openWindow below.
      if (!stopTimer) {
        stopTimer = setInterval(() => {
          if (!rt._opened || rt._stopping) return;
          if (existsSync(stopFile)) {
            rt._stopping = true;
            Promise.resolve(deps.onStopRequested?.())
              .catch(() => {})
              .finally(() => { rt.stop().catch(() => {}); });
          }
        }, config.stopPollMs || 250);
        stopTimer.unref?.();
      }
      recoverProactive();
      if (bridge.fatal?.startsWith('identity-')) {
        await rt.stop();
        return { opened: false, reason: bridge.fatal };
      }
      bridge.start();
      // Inbound cap wraps the seam bridge.start() wired.
      const inner = gateway.inboundHandler || gateway.handler;
      if (inner && !rt._countingWired) {
        rt._countingWired = true;
        gateway.onInbound((ev) => {
          rollInboundDay();
          if (ev?.type === 'interaction' || ev?.internal) return inner(ev);
          // One counting contract, realtime == ledger recovery:
          // only admitted non-internal items count (the ledger's
          // mrb.item-admitted facts). Friend events, duplicates,
          // non-owner and refused events never consume the cap,
          // before or after a restart.
          if (inbound >= config.maxInbound) { bridge.closeAdmission(); return null; }
          const r = inner(ev);
          if (r === 'queued') {
            inbound += 1;
            if (inbound >= config.maxInbound) bridge.closeAdmission();
          }
          return r;
        });
      }
      try {
        if (existsSync(stopFile)) {
          await rt.stop();
          return { opened: false, reason: 'stop-requested' };
        }
        // Window mode: consumed once, never reopened. Continuous
        // mode (authorized trial): the marker records first open;
        // restart inside the same deadline/envelope resumes from
        // the ledger (quota/dedup/inbound recovered, envelope
        // widening refused by the bridge). Owner pause = stop file.
        if (!continuous && existsSync(consumedMarker)) {
          await rt.stop();
          return { opened: false, reason: 'window-consumed' };
        }
        if (transport && !deps.offline) {
          await transport.connect();
          await Promise.race([
            ready,
            new Promise((_, rej) => setTimeout(
              () => rej(new Error('MRB-E-Q1-READY-TIMEOUT')),
              config.readyTimeoutMs || 30000)),
          ]);
        }
        if (config.requireWorkerReady) {
          const readyFile = join(runDir, 'exchange', 'mrb.watcher-ready');
          const waitDeadline = Math.min(
            Date.now() + (config.readyTimeoutMs || 30000),
            config.deadlineWall);
          for (;;) {
            // Fresh readiness only: a stale file from a previous
            // run must not open this window.
            let fresh = false;
            try {
              const r = JSON.parse(readFileSync(readyFile, 'utf8'));
              const want = config.workerIdentity || {};
              let pidAlive = false;
              try { process.kill(r.pid, 0); pidAlive = true; } catch { /* dead */ }
              fresh = Number.isFinite(r.wall)
                && r.wall >= (continuous ? startWall - 120000 : startWall)
                && r.window_id === want.window_id
                && r.worker_id === want.worker_id
                && r.session_id === want.session_id
                && pidAlive;
            } catch { /* not ready */ }
            if (fresh) break;
            if (Date.now() > waitDeadline) {
              throw new Error(Date.now() > config.deadlineWall
                ? 'MRB-E-Q1-DEADLINE-DURING-READINESS'
                : 'MRB-E-Q1-WORKER-NOT-READY');
            }
            await new Promise((r) => setTimeout(r, 50));
          }
        }
        // Authorization rechecked at the opening boundary.
        if (Date.now() > config.deadlineWall) {
          throw new Error('MRB-E-Q1-DEADLINE-DURING-READINESS');
        }
      } catch (err) {
        // Startup failure uses the same cleanup as stop: window
        // revoked, transport closed, timers cleared, tenure
        // released. No consumption marker is written.
        try { await rt.stop(); } catch { /* original error stands */ }
        throw err;
      }
      if (gatewayFatal) {
        await rt.stop();
        return { opened: false, reason: 'gateway-fatal' };
      }
      if (existsSync(stopFile)) {
        await rt.stop();
        return { opened: false, reason: 'stop-requested' };
      }
      // Execution-boundary recheck: a blocking fact that
      // appeared during readiness/connect still refuses opening.
      authority.observeAndPersistExpiry(config);
      const gate1 = authority.authorizationGate(config);
      if (!gate1.allowed) {
        await rt.stop();
        return { opened: false, reason: gate1.desired === 'blocked'
          ? `termination-blocked:${gate1.termination.category}`
          : gate1.desired === 'paused' ? 'stop-requested' : 'deadline' };
      }
      if (!existsSync(consumedMarker)) {
        writeFileSync(consumedMarker, JSON.stringify({
          mode: continuous ? 'continuous' : 'window',
          first_open_wall: Date.now(), deadline_wall: config.deadlineWall,
        }), { flag: 'wx' });
      }
      bridge.openWindow();
      // Candidate v3: opening clears only NON-blocking termination
      // (signal-stop/paused). Fatal/consumed/corrupt are cleared
      // solely by explicit authorization (manage clear-fatal);
      // a successful start must never be the clearance path
      // (circular lock) and epoch advance clears nothing.
      try {
        const t = readTermination(join(runDir, 'exchange'));
        if (!BLOCKING.includes(t.category) && t.category !== 'unknown') {
          // Identity-matched cleanup only: cleared residue and
          // non-blocking facts; a blocking fact that raced in
          // after the gate check is never deleted here.
          cleanupTerminationResidue(join(runDir, 'exchange'), { nonBlocking: true });
        }
      } catch { /* corrupt stays blocking */ }
      // Management contract: host publishes its own pid (systemd
      // MainPID is the other source); no supervisor intermediary.
      try { writeFileSync(join(runDir, 'host.pid'), String(process.pid)); } catch { /* projection */ }
      // Cap already reached in a previous run: admission stays
      // closed, but recovered admitted work still drains/settles.
      if (inbound >= config.maxInbound) bridge.closeAdmission();
      rt._opened = true;
      proTimer = setInterval(() => { drainProactive(); }, 100);
      proTimer.unref?.();
      const armDeadline = () => {
        const remain = config.deadlineWall - Date.now();
        if (remain <= 0) { rt.stop().catch(() => {}); return; }
        deadlineTimer = setTimeout(armDeadline, Math.min(remain, 2147483647));
        deadlineTimer.unref?.();
      };
      armDeadline();
      deadlineTimer.unref?.();
      return { opened: true };
    },
    stop() {
      // Idempotent: stop-file poll, fatal callback, signal handler
      // and deadline may race; exactly one bounded drain runs.
      if (!rt._stopPromise) rt._stopPromise = rt._stopOnce();
      return rt._stopPromise;
    },
    async _stopOnce() {
      // Revoke new-operation eligibility FIRST, then bounded-settle
      // in-flight work within ONE drain budget: awaiting the
      // proactive drain unbounded would let a hung gateway call
      // block stop past the bridge's own bounded drain, degrading
      // stop semantics. On budget expiry the bridge stop still
      // runs (zero remaining budget), keeps tenure, and marks the
      // drain timeout fatal — in-flight outcome stays unknown,
      // never resent.
      const budgetMs = config.drainMs || 10000;
      const stopStart = Date.now();
      const remaining = () => Math.max(0, budgetMs - (Date.now() - stopStart));
      const bounded = async (p) => Promise.race([
        p.then(() => true, () => true),
        new Promise((r) => setTimeout(() => r(false), remaining())),
      ]);
      rt._opened = false;
      bridge.closeWindow();
      if (stopTimer) { clearInterval(stopTimer); stopTimer = null; }
      if (deadlineTimer) clearTimeout(deadlineTimer);
      if (proTimer) clearInterval(proTimer);
      let drained = true;
      if (proDrain) drained = await bounded(proDrain);
      if (drained) {
        // Final sweep after revocation: queued requests get a
        // deterministic refused result (ledgered, zero platform
        // requests) instead of hanging until tool timeout.
        drained = await bounded(drainProactive());
      }
      if (transport && transport.close) transport.close();
      return bridge.stop({ drainMs: remaining() });
    },
  };
  return rt;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  // Candidate v2: termination fact, bound to the tenure epoch,
  // written before exit so recovery never infers semantics from
  // the exit code. Categories: paused / fatal / deadline /
  // consumed / signal-stop (restartable). SIGKILL and VM
  // replacement write nothing: unknown termination, handled
  // conservatively by recovery/reconcile.mjs.
  let rtRef = null;
  const writeTermination = (category, reason) => {
    try {
      const dir = join(config.runDir, 'exchange');
      mkdirSync(dir, { recursive: true });
      // Marker before a candidate-bound deadline fact (best
      // effort: the terminal fact itself is the witness rollback
      // admission scans for; marker failure never blocks it).
      if (category === 'deadline') {
        try { authority.ensureFormatMarker(config.runDir); } catch { /* fact stands */ }
      }
      const authRec = authority.readAuthorizationRecord(config.runDir);
      const fact = {
        category, reason: reason || null,
        epoch: rtRef?.bridge?.epoch ?? null, pid: process.pid, wall: Date.now(),
        // Deadline facts bind tenure identity; other categories
        // carry it as provenance only.
        ...(category === 'deadline' ? {
          authorization_id: authRec.authorization_id
            || config.authorizationId || null,
          deadline_wall_ms: config.deadlineWall } : {}),
      };
      // Write-ahead intent (append-only) BEFORE main rename: if
      // the main write fails, recovery reads the intent fact and
      // still fail-closes across unit loss / VM replacement.
      // Under the termination lock shared with clear-fatal, so a
      // new fact can never interleave with clearance cleanup.
      return withTerminationLock(dir, () => {
        // D6: content fsync for BOTH intent and main before the
        // rename/dir-sync; directory sync alone does not prove
        // file contents reached storage. Dir-sync refusal is a
        // recorded degradation, not a silent guarantee.
        const ifd = openSync(join(dir, 'mrb.termination-intent.jsonl'), 'a');
        try { writeSync(ifd, JSON.stringify(fact) + '\n'); fsyncSync(ifd); }
        finally { closeSync(ifd); }
        const tmp = join(dir, `.mrb.termination.tmp-${process.pid}`);
        const tfd = openSync(tmp, 'w');
        try { writeSync(tfd, JSON.stringify(fact)); fsyncSync(tfd); }
        finally { closeSync(tfd); }
        renameSync(tmp, join(dir, 'mrb.termination.json'));
        if (!fsyncDir(dir)) {
          try { appendFileSync(join(config.runDir, 'gateway.log'),
            `${new Date().toISOString()} termination dir fsync degraded category=${category}\n`); }
          catch { /* log */ }
        }
        return true;
      });
    } catch (e) {
      // Termination write failure is fail-closed: caller exits in
      // the fatal class (3) and the old record is never cleared.
      try { appendFileSync(join(config.runDir, 'gateway.log'),
        `${new Date().toISOString()} termination write failed category=${category}: ${e.message}\n`); } catch { /* log */ }
      return false;
    }
  };
  const exitCodeFor = (category) =>
    category === 'deadline' || category === 'consumed' ? 4 : 3;
  let exiting = false;
  const exitNotReopenable = async (category, reason) => {
    if (exiting) return; exiting = true;
    const wrote = writeTermination(category, reason);
    try { await rt.stop(); } catch { /* exit code stands */ }
    // 3=fatal/paused, 4=deadline/consumed final; write failure
    // degrades to fatal class 3 (fail-closed, never restartable).
    process.exit(wrote ? exitCodeFor(category) : 3);
  };
  // Candidate v2 validation seam: config.offlineMock swaps ONLY
  // the gateway transport for the mock (zero QQ, no credentials);
  // entry flow, requireWorkerReady, ledger and exit contract are
  // the formal ones. Production configs never set this flag.
  const deps = {
    onGatewayFatal: (d) => { exitNotReopenable('fatal', `gateway-fatal:${d?.close_code ?? ''}`); },
    onStopRequested: () => { exitNotReopenable('paused', 'stop-requested'); },
  };
  if (config.offlineMock === true) {
    const { MockGateway } = await import('../src/gateway-mock.mjs');
    mkdirSync(join(config.runDir, 'exchange'), { recursive: true });
    deps.gateway = new MockGateway({ runDir: config.runDir });
    deps.offline = true;
  }
  if (config.deadlineWall <= Date.now()) {
    // Expired at startup is authorization finality (exit 4),
    // never a restartable config error (v2 counterexample 1).
    const wrote = writeTermination('deadline', 'deadline-passed-at-startup');
    process.exit(wrote ? 4 : 3);
  }
  const rt = await assemble(config, deps); rtRef = rt;
  const shutdown = async () => {
    writeTermination('signal-stop', 'SIGTERM');
    await rt.stop(); process.exit(0);
  };
  process.on('SIGHUP', () => {}); // detached host survives terminal hangup
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  // A stray rejection/exception is logged and exits nonzero so the
  // supervisor restarts from ledger facts; it never vanishes.
  const crash = (err) => {
    try {
      appendFileSync(join(config.runDir, 'gateway.log'),
        `${new Date().toISOString()} host crash: ${err?.stack || err}\n`);
    } catch { /* best effort */ }
    process.exit(1);
  };
  process.on('unhandledRejection', crash);
  process.on('uncaughtException', crash);
  let r;
  try { r = await rt.start(); } catch (e) {
    if (/DEADLINE/.test(e.message)) {
      const wrote = writeTermination('deadline', e.message);
      process.exit(wrote ? 4 : 3);
    }
    throw e;
  }
  console.log('Q1 start', r, 'deadline', config.deadlineWall);
  if (!r.opened && r.reason?.startsWith('termination-blocked')) {
    // Preserve the blocking fact exactly (incl. corrupt);
    // explicit clear-fatal is the only clearance path.
    process.exit(3);
  }
  if (!r.opened) {
    const category = r.reason === 'stop-requested' ? 'paused'
      : r.reason === 'deadline' ? 'deadline'
      : r.reason === 'window-consumed' ? 'consumed' : 'fatal';
    const wrote = writeTermination(category, r.reason);
    process.exit(wrote ? exitCodeFor(category) : 3);
  }
  // Keepalive: host lifetime is the authorization deadline, not
  // whichever socket/timer happens to hold the event loop.
  while (Date.now() < config.deadlineWall + 2000) {
    await new Promise((res) => setTimeout(res,
      Math.min(2147483647, Math.max(0, config.deadlineWall - Date.now()) + 2000)));
  }
  const wrote = writeTermination('deadline', 'deadline-reached');
  await rt.stop();
  process.exit(wrote ? 4 : 3); // authorization finality: never restart
}
