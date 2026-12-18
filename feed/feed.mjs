// REBASE Stage 1 · Feed rendering + durable sync state.
// Buttons ride a markdown+keyboard message (adapter wire shape is
// contract-tested); dedup/dislike state serializes for ledger/file
// persistence instead of living only in memory.
export const SYNC_CATEGORIES = [
  '科技', 'AI', '开源', '游戏', '公共资讯', '知识', '重要日期', '截止',
];
const SENSITIVE_MARKERS = [
  '账号安全', '登录', '密码', '验证码', '订阅到期', '账单', '余额',
  '体检', '医疗', '身份证', '银行卡',
];
export function proactiveEligible(unit) {
  const cat = unit.category || '';
  if (!SYNC_CATEGORIES.some((c) => cat.includes(c))) return false;
  const text = `${unit.title || ''} ${unit.kicker || ''} ${unit.body_md || ''}`;
  return !SENSITIVE_MARKERS.some((m) => text.includes(m));
}
export function renderUnitOp(unit, { maxBody = 1200 } = {}) {
  const body = (unit.body_md || '').trim();
  const trimmed = body.length > maxBody ? `${body.slice(0, maxBody)}…` : body;
  const content = [
    unit.kicker ? `> ${unit.kicker}` : null,
    `**${unit.title}**`, trimmed,
  ].filter(Boolean).join('\n\n');
  return {
    kind: 'markdown', content, unit_id: unit.unit_id,
    buttons: [
      { id: `feed:${unit.unit_id}:like`, label: '喜欢' },
      { id: `feed:${unit.unit_id}:dislike`, label: '不感兴趣' },
      { id: `feed:${unit.unit_id}:start`, label: '立即开始' },
    ],
  };
}
export class FeedSyncState {
  constructor({ settled = [], disliked = [] } = {}) {
    this.settled = new Set(settled);
    this.disliked = new Set(disliked);
  }
  filterNew(units) {
    return units.filter((u) => !this.settled.has(u.unit_id)
      && !this.disliked.has(u.unit_id) && proactiveEligible(u));
  }
  settle(id) { this.settled.add(id); }
  dislike(id) { this.disliked.add(id); }
  serialize() {
    return { settled: [...this.settled], disliked: [...this.disliked] };
  }
  static deserialize(obj) { return new FeedSyncState(obj || {}); }
}
