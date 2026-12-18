// Minimal worker-carrier validation: the carrier file
// (worker-carrier.json) addresses the genuine native Worker
// session (native_chat.chat_id + bridge_worker_identity).
// An empty/placeholder chat_id or a bridge identity that does
// not match the relation's workerIdentity refuses BEFORE
// start. The chat_id value is never echoed into output.
// A deployment with no carrier configured and no carrier file
// at the standard location is not judged here (worker-ready
// gating still applies); an explicitly configured carrier
// that is missing/placeholder/mismatched always refuses.
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createHash } from 'node:crypto';

export const carrierPlaceholder = (v) => typeof v !== 'string'
  || /[<>]/.test(v) || /SET_ME|FILL_ME|YOUR_|placeholder/i.test(v);

export function validateCarrierFile(carrierPath, workerIdentity = null) {
  const fail = (reason, detail) => ({
    ok: false, reason, detail, path: carrierPath || null,
    chat_id_present: false, content_sha256: null });
  if (!carrierPath || !existsSync(carrierPath)) {
    return fail('carrier-missing',
      'worker-carrier.json absent; set the real native chat id before start');
  }
  let raw;
  try { raw = readFileSync(carrierPath); }
  catch { return fail('carrier-corrupt', 'worker-carrier.json unreadable'); }
  const contentSha256 = createHash('sha256').update(raw).digest('hex');
  let carrier;
  try { carrier = JSON.parse(raw.toString('utf8')); }
  catch {
    return fail('carrier-corrupt',
      'worker-carrier.json unparseable (content not echoed)');
  }
  if (!carrier || typeof carrier !== 'object' || Array.isArray(carrier)) {
    return { ...fail('carrier-corrupt', 'worker-carrier.json is not a JSON object'), content_sha256: contentSha256 };
  }
  const chatId = carrier.native_chat?.chat_id;
  if (typeof chatId !== 'string' || !chatId.trim()) {
    return { ...fail('carrier-empty',
      'native_chat.chat_id missing/empty; set the dedicated Worker chat id before start'),
      content_sha256: contentSha256 };
  }
  if (carrierPlaceholder(chatId.trim())) {
    return { ...fail('carrier-placeholder',
      'native_chat.chat_id is still a placeholder; set the real dedicated Worker chat id before start'),
      content_sha256: contentSha256 };
  }
  const bridge = carrier.bridge_worker_identity;
  const fields = ['session_id', 'window_id', 'worker_id'];
  if (!bridge || typeof bridge !== 'object'
      || fields.some((f) => typeof bridge[f] !== 'string'
        || !bridge[f].trim() || carrierPlaceholder(bridge[f]))) {
    return { ...fail('carrier-identity-mismatch',
      'bridge_worker_identity missing/placeholder'),
      chat_id_present: true, content_sha256: contentSha256 };
  }
  if (workerIdentity
      && fields.some((f) => bridge[f] !== workerIdentity[f])) {
    return { ...fail('carrier-identity-mismatch',
      'bridge_worker_identity does not match the relation workerIdentity'),
      chat_id_present: true, content_sha256: contentSha256 };
  }
  return { ok: true, reason: null,
    detail: 'chat_id set; bridge identity matches relation',
    path: carrierPath, chat_id_present: true,
    content_sha256: contentSha256 };
}

export function carrierPathForConfig(config, explicit = null) {
  if (explicit) return explicit;
  if (config?.carrierFile) return config.carrierFile;
  if (config?.carrier_path) return config.carrier_path;
  if (!config?.runDir) return null;
  return join(dirname(dirname(resolve(config.runDir))),
    'worker-carrier.json');
}

// Start-boundary judgment: explicit carrier config (or an
// explicit path argument) is always validated; otherwise a
// carrier file present at the standard location is validated
// (a placeholder left by provisioning refuses), and absence
// is reported as not-configured, not as a carrier failure.
export function validateCarrierForConfig(config, explicit = null) {
  const configured = Boolean(explicit || config?.carrierFile
    || config?.carrier_path);
  const path = carrierPathForConfig(config, explicit);
  if (!configured && (!path || !existsSync(path))) {
    return { ok: true, reason: null, configured: false,
      detail: 'no carrier configured', path, chat_id_present: false };
  }
  return { ...validateCarrierFile(path, config?.workerIdentity || null),
    configured: true };
}
