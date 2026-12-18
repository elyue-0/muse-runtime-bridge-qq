// MRB-X F02 时间语义正确性 — 独立隔离候选（不集成、不部署，生产 NO-GO）
//
// 三分类，禁止一把时钟全包：
//   1. 时长语义（租约 / cooldown / 滑动窗预算）：同 boot 用 boottime
//      （含 suspend）；跨 boot 的持久记录用 effective-now 保守修正。
//   2. 绝对墙钟语义（授权截止）：只能由墙钟判定；已观测到的过期以
//      termination 终态事实粘性落盘（复用既有 WAL，候选不新增存储、
//      不新增时间守护服务），回拨不复活。未观测窗口不可检出，明示，
//      不冒领绝对保证。不采用墙钟高水位作为完整方案。
//   3. 逻辑时间（代际 / epoch / seq）：只比较逻辑序，与墙钟无关。
//
// 全部为纯函数 + 注入时钟接口；持久化由调用方既有写路径承担。
//
// 注入时钟接口（Clock）：
//   nowWallMs()   -> number  墙钟毫秒（可回拨/前跳，可非法）
//   bootId()      -> string  本次启动标识（跨 boot 必变）
//   boottimeMs()  -> number  自 boot 起毫秒，含 suspend（/proc/uptime 语义）

export const TIME_CLASSES = Object.freeze({
  DURATION: 'duration',
  ABSOLUTE_WALL: 'absolute-wall',
  LOGICAL: 'logical',
});

// 时间使用登记表：每处时间判断必须先归类，再选原语。
export const TIME_USE_REGISTRY = Object.freeze([
  { use: 'claim-lease', class: 'duration', primitive: 'boot_id+boottime' },
  { use: 'wake-cooldown', class: 'duration', primitive: 'effective-now(wake_walls)' },
  { use: 'wake-budget-window', class: 'duration', primitive: 'effective-now(wake_walls)' },
  { use: 'authorization-deadline', class: 'absolute-wall', primitive: 'wall+termination-terminal-fact' },
  { use: 'generation', class: 'logical', primitive: 'monotonic-counter' },
  { use: 'authorization-epoch', class: 'logical', primitive: 'monotonic-counter' },
  { use: 'ledger-seq', class: 'logical', primitive: 'monotonic-counter' },
]);

const isFiniteNumber = (v) => typeof v === 'number' && Number.isFinite(v);

// ---------------------------------------------------------------- 时长：租约

export function issueLease(clock, { durationMs, holder = null } = {}) {
  const bootId = clock.bootId();
  const bootMs = clock.boottimeMs();
  if (typeof bootId !== 'string' || bootId.length === 0) {
    return { ok: false, reason: 'illegal-boot-id' };
  }
  if (!isFiniteNumber(bootMs) || bootMs < 0) {
    return { ok: false, reason: 'illegal-boottime' };
  }
  if (!isFiniteNumber(durationMs) || durationMs <= 0) {
    return { ok: false, reason: 'illegal-duration' };
  }
  // 输入各自有限不保证派生到期值有限/可表示：1e308+1e308=Infinity，
  // 此前仍返回 ok:true，而 verifyLease 对非有限 expires 判
  // malformed-lease——签发成功却永不可验的契约不一致。另有 ULP 舍入
  // 形态（claimed=1e16、duration=1 时 expires===claimed），签发即
  // 过期。两者都在签发侧 fail-closed 拒绝，绝不产出此类租约；
  // 不做饱和钳制（钳到 MAX_VALUE 会伪造一个并非所请的到期值）。
  const expiresBoottimeMs = bootMs + durationMs;
  if (!Number.isFinite(expiresBoottimeMs)) {
    return { ok: false, reason: 'lease-expiry-overflow' };
  }
  if (expiresBoottimeMs <= bootMs) {
    return { ok: false, reason: 'lease-expiry-not-representable' };
  }
  const issuedWallMs = clock.nowWallMs();
  return {
    ok: true,
    lease: Object.freeze({
      kind: 'lease',
      holder,
      boot_id: bootId,
      claimed_boottime_ms: bootMs,
      duration_ms: durationMs,
      expires_boottime_ms: expiresBoottimeMs,
      // 墙钟仅作诊断记录，verify 永不读取它。
      issued_wall_ms: isFiniteNumber(issuedWallMs) ? issuedWallMs : null,
    }),
  };
}

// verify 只看 boot_id + boottime。墙钟回拨/前跳对结果零影响。
// 暂停恢复：boottime 含 suspend，VM 暂停期间租约继续流逝（保守失效）。
export function verifyLease(lease, clock) {
  if (!lease || typeof lease !== 'object' || lease.kind !== 'lease') {
    return { valid: false, reason: 'malformed-lease' };
  }
  const { boot_id, claimed_boottime_ms, duration_ms, expires_boottime_ms } = lease;
  if (typeof boot_id !== 'string' || boot_id.length === 0 ||
      !isFiniteNumber(claimed_boottime_ms) || claimed_boottime_ms < 0 ||
      !isFiniteNumber(duration_ms) || duration_ms <= 0 ||
      !isFiniteNumber(expires_boottime_ms) ||
      expires_boottime_ms !== claimed_boottime_ms + duration_ms) {
    return { valid: false, reason: 'malformed-lease' };
  }
  const bootId = clock.bootId();
  if (typeof bootId !== 'string' || bootId.length === 0) {
    return { valid: false, reason: 'illegal-boot-id' };
  }
  // 跨 boot：持有进程不可能存活，呈递者必非持有者。直接无效，不看时长。
  if (bootId !== boot_id) {
    return { valid: false, reason: 'cross-boot' };
  }
  const bootMs = clock.boottimeMs();
  if (!isFiniteNumber(bootMs) || bootMs < 0) {
    return { valid: false, reason: 'illegal-boottime' };
  }
  // 同 boot boottime 倒退在物理上不可能：出现即时钟/数据非法，fail-closed，
  // 绝不把负 elapsed 当作「刚认领」放行。
  if (bootMs < claimed_boottime_ms) {
    return { valid: false, reason: 'illegal-boottime-regression' };
  }
  if (bootMs >= expires_boottime_ms) {
    return { valid: false, reason: 'expired', elapsed_ms: bootMs - claimed_boottime_ms };
  }
  return {
    valid: true,
    reason: 'ok',
    elapsed_ms: bootMs - claimed_boottime_ms,
    remaining_ms: expires_boottime_ms - bootMs,
  };
}

// ---------------------------------------------------------- 绝对墙钟：授权截止
//
// 判定分四态，刻意不合并：
//   expired-terminal  已有 termination 终态事实（已观测并落盘）→ 粘性过期，
//                     墙钟回拨到截止前也不复活。这是唯一可保证的「不复活」。
//   expired-observed  本次观测 now>=deadline，尚无终态事实 → 调用方应立即
//                     经既有 termination WAL 落盘 observeExpiry() 产出的事实；
//                     落盘前若崩溃+回拨，仍属未观测窗口（见下）。
//   active-observed   本次观测 now<deadline 且无终态事实 → 仅「已观测」意义
//                     上有效。assurance 明示 unobserved-rollback-undetectable：
//                     若真实时间曾越过截止、但没有任何观测/落盘、随后墙钟被
//                     回拨，本地无任何机制能检出——不冒领绝对保证。
//   unknown           可信时间不可取得（墙钟非法/低于合理下限）→ fail-closed，
//                     不得当作 active。
//
// 终态事实绑定 authorization_id + deadline：显式延期=新 authorization_id
// （新任期），旧终态不阻断新任期；同 id 改 deadline = 事实冲突，fail-closed。

export const DEADLINE_STATES = Object.freeze({
  EXPIRED_TERMINAL: 'expired-terminal',
  EXPIRED_OBSERVED: 'expired-observed',
  ACTIVE_OBSERVED: 'active-observed',
  UNKNOWN: 'unknown-trusted-time-unavailable',
});

const DEFAULT_SANITY_FLOOR_MS = Date.UTC(2020, 0, 1);

function validateTerminationFact(fact) {
  if (fact === null || fact === undefined) return { present: false };
  if (typeof fact !== 'object' || fact.kind !== 'deadline-expired' ||
      typeof fact.authorization_id !== 'string' || fact.authorization_id.length === 0 ||
      !isFiniteNumber(fact.deadline_wall_ms) ||
      !isFiniteNumber(fact.observed_wall_ms) ||
      fact.observed_wall_ms < fact.deadline_wall_ms) {
    return { present: true, malformed: true };
  }
  return { present: true, malformed: false, fact };
}

export function evaluateDeadline({
  authorizationId,
  deadlineWallMs,
  terminationFact = null,
  clock,
  sanityFloorMs = DEFAULT_SANITY_FLOOR_MS,
} = {}) {
  if (typeof authorizationId !== 'string' || authorizationId.length === 0 ||
      !isFiniteNumber(deadlineWallMs)) {
    return { state: DEADLINE_STATES.UNKNOWN, reason: 'malformed-authorization', admissible: false };
  }
  const checked = validateTerminationFact(terminationFact);
  if (checked.present && checked.malformed) {
    return { state: DEADLINE_STATES.UNKNOWN, reason: 'malformed-termination-fact', admissible: false };
  }
  if (checked.present && checked.fact.authorization_id === authorizationId) {
    if (checked.fact.deadline_wall_ms !== deadlineWallMs) {
      return { state: DEADLINE_STATES.UNKNOWN, reason: 'termination-fact-deadline-conflict', admissible: false };
    }
    // 已成立终态优先于当前墙钟读数：回拨、非法墙钟都不能复活。
    return {
      state: DEADLINE_STATES.EXPIRED_TERMINAL,
      reason: 'termination-terminal-fact',
      admissible: false,
      assurance: 'terminal-fact-sticky',
    };
  }
  const now = clock.nowWallMs();
  if (!isFiniteNumber(now) || now < sanityFloorMs) {
    return {
      state: DEADLINE_STATES.UNKNOWN,
      reason: 'trusted-time-unavailable',
      admissible: false,
      assurance: 'none',
    };
  }
  if (now >= deadlineWallMs) {
    return {
      state: DEADLINE_STATES.EXPIRED_OBSERVED,
      reason: 'wall-at-or-past-deadline',
      admissible: false,
      assurance: 'observed-only-until-terminal-fact-persisted',
      observed_wall_ms: now,
    };
  }
  return {
    state: DEADLINE_STATES.ACTIVE_OBSERVED,
    reason: 'wall-before-deadline',
    admissible: true,
    // 明示残差：未观测的越界+回拨不可检出，这不是绝对保证。
    assurance: 'observed-only',
    unobserved_rollback: 'undetectable',
    remaining_wall_ms: deadlineWallMs - now,
  };
}

// 观测到过期时产出应经既有 termination WAL 落盘的终态事实（纯函数，不做 IO）。
// 幂等：已有同任期终态事实则原样返回，不重复产出。
export function observeExpiry(args) {
  const verdict = evaluateDeadline(args);
  if (verdict.state === DEADLINE_STATES.EXPIRED_TERMINAL) {
    return { verdict, factToPersist: null, alreadyTerminal: true };
  }
  if (verdict.state !== DEADLINE_STATES.EXPIRED_OBSERVED) {
    return { verdict, factToPersist: null, alreadyTerminal: false };
  }
  return {
    verdict,
    alreadyTerminal: false,
    factToPersist: Object.freeze({
      kind: 'deadline-expired',
      authorization_id: args.authorizationId,
      deadline_wall_ms: args.deadlineWallMs,
      observed_wall_ms: verdict.observed_wall_ms,
    }),
  };
}

// ------------------------------------------- 时长（跨 boot 持久）：wake 窗口
//
// wake_walls 是跨 boot 持久的墙钟记录，boottime 不可用（跨 boot 重置）。
// effective-now = max(now, max(wake_walls))，语义不止「负 elapsed 消失」：
//   cooldown：回拨后 elapsed 按 effective-now 重算为 0 起点，remaining 回到
//     完整 cooldown——回拨延长冷却（保守），绝不提前放行；墙钟追赶回
//     last_wake 后才重新计时。
//   预算滑动窗：窗内计数按 effective-now 判定，未来（相对墙钟）的 wake
//     仍计入窗内；回拨不能释放预算，恢复只能等墙钟追赶 + 窗口流逝，
//     边界为 (effectiveNow-window, effectiveNow] 左开右闭。
//   前跳：effective-now 随墙钟前跳，cooldown/预算按墙钟语义提前恢复——
//     这是墙钟时长代理的固有方向，明示登记，不假装消除。
//   非法记录（非有限/负数）不静默丢弃：预算历史不可信 → fail-closed。

export function evaluateWakeAdmission({
  wakeWalls,
  clock,
  cooldownMs,
  windowMs,
  budget,
} = {}) {
  if (!Array.isArray(wakeWalls) ||
      !isFiniteNumber(cooldownMs) || cooldownMs < 0 ||
      !isFiniteNumber(windowMs) || windowMs <= 0 ||
      !Number.isInteger(budget) || budget <= 0) {
    return { admissible: false, reason: 'malformed-parameters' };
  }
  if (wakeWalls.some((w) => !isFiniteNumber(w) || w < 0)) {
    return { admissible: false, reason: 'malformed-wake-history' };
  }
  const now = clock.nowWallMs();
  if (!isFiniteNumber(now) || now < 0) {
    return { admissible: false, reason: 'trusted-time-unavailable' };
  }
  const sorted = [...wakeWalls].sort((a, b) => a - b);
  const lastWake = sorted.length ? sorted[sorted.length - 1] : null;
  const effectiveNow = lastWake === null ? now : Math.max(now, lastWake);
  const rolledBack = lastWake !== null && now < lastWake;

  const inWindow = sorted.filter((w) => w > effectiveNow - windowMs && w <= effectiveNow);
  const budgetUsed = inWindow.length;
  const budgetRemaining = Math.max(0, budget - budgetUsed);
  // 预算恢复时刻（墙钟语义）：窗内最早一条滑出窗口的时刻；回拨期间
  // effective-now 冻结，恢复被推迟到墙钟追赶之后，不因回拨提前。
  const budgetRecoversAtWallMs = budgetUsed >= budget && inWindow.length
    ? inWindow[0] + windowMs
    : null;

  let cooldownElapsedMs = null;
  let cooldownRemainingMs = 0;
  if (lastWake !== null) {
    cooldownElapsedMs = effectiveNow - lastWake; // >=0 由构造保证
    cooldownRemainingMs = Math.max(0, cooldownMs - cooldownElapsedMs);
  }

  const base = {
    effective_now_ms: effectiveNow,
    wall_now_ms: now,
    rolled_back: rolledBack,
    last_wake_wall_ms: lastWake,
    cooldown_elapsed_ms: cooldownElapsedMs,
    cooldown_remaining_ms: cooldownRemainingMs,
    budget_used: budgetUsed,
    budget_remaining: budgetRemaining,
    budget_recovers_at_wall_ms: budgetRecoversAtWallMs,
  };
  if (cooldownRemainingMs > 0) {
    return { ...base, admissible: false, reason: 'cooldown' };
  }
  if (budgetUsed >= budget) {
    return { ...base, admissible: false, reason: 'budget-exhausted' };
  }
  return { ...base, admissible: true, reason: 'ok' };
}

// ------------------------------------------------------------------ 逻辑时间
// 代际/epoch/seq：只认逻辑序。墙钟回拨/前跳/跨 boot 均不参与判定；
// 逻辑值倒退是事实冲突而非「时间问题」，fail-closed。

export function compareLogical(a, b) {
  if (!Number.isInteger(a) || a < 0 || !Number.isInteger(b) || b < 0) {
    return { ok: false, reason: 'malformed-logical-time' };
  }
  return { ok: true, order: a < b ? -1 : a > b ? 1 : 0 };
}

export function admitLogical({ presented, currentHighWater } = {}) {
  const cmp = compareLogical(presented, currentHighWater);
  if (!cmp.ok) return { admissible: false, reason: cmp.reason };
  if (cmp.order < 0) return { admissible: false, reason: 'logical-regression-fenced' };
  return { admissible: true, reason: cmp.order === 0 ? 'current' : 'advances' };
}
