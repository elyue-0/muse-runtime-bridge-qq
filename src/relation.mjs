// Communication relation identity: one QQ bot (AppID) + one owner
// account as seen BY THAT BOT (OpenID is per-bot; a QQ number is
// never an OpenID and another bot's OpenID is never reusable).
// Muse is the sole agent; the bot is only a communication shell,
// so changing relation never touches native memory/persona — but
// platform facts (queue, passive association, callbacks, media
// credentials, proactive requests) belong to the relation and
// must never cross to a different one. The relation id is a hash:
// ledgers and status output never carry the raw OpenID or secret.
import { createHash } from 'node:crypto';

export function relationId(appId, ownerOpenId) {
  if (!ownerOpenId) return null;
  return createHash('sha256')
    .update(`mrb-relation-v1|${appId || ''}|${ownerOpenId}`).digest('hex');
}

export function relationOf(appId, ownerOpenId) {
  const id = relationId(appId, ownerOpenId);
  return id ? { app_id: appId || null, relation_id: id } : null;
}

export function maskOpenId(openId) {
  if (!openId) return null;
  const s = String(openId);
  return s.length <= 8 ? '****' : `${s.slice(0, 4)}…${s.slice(-4)}`;
}

// Three distinct operations, never conflated:
//  rotate-credentials: same AppID, new secret — same relation,
//    same ledger/quota/dedup, no re-pairing.
//  change-owner: same AppID, different owner account — new
//    relation, new runDir/envelope, old platform facts stay behind.
//  change-bot: different AppID — new relation AND the owner
//    OpenID must be re-obtained under the new bot by pairing.
export function classifyChange(from, to) {
  if (!from || !to) return 'initial';
  if (from.app_id === to.app_id && from.relation_id === to.relation_id) {
    return 'rotate-credentials';
  }
  if (from.app_id === to.app_id) return 'change-owner';
  return 'change-bot';
}
