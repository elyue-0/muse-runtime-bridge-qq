// DEP-03: verifiable legacy authorization identity mapping.
//
// A pre-record (legacy) relation has no authorizationId anywhere in
// its durable facts: its tenure identity is the seq-1
// mrb.authorization envelope (relation_id + deadline_wall + scope /
// quota / sub_limits), exactly as recorded when the tenure began.
// The candidate tenure record (exchange/mrb.authorization.json)
// nevertheless needs a stable authorization_id string, and the
// formal strict precheck requires config.authorizationId to name
// it. Inventing a fresh id at migration time would be an
// unverifiable new identity (and a different operator could invent
// a different one); rotating to a new tenure would be a new
// authorization. Neither is allowed for stock migration.
//
// Instead the authorization_id is DERIVED, deterministically and
// publicly, from the existing facts alone:
//
//   authorization_id = "legacy-" + sha256(
//     "mrb-legacy-authorization-v1|<relation_id>|<deadline_wall_ms>"
//     + "|<seq1_seq>|<seq1_hash>")
//
// Anyone holding the ledger can recompute it from seq 1 and check
// the mapping; no secret, no operator choice, no new tenure, no
// deadline/scope/quota change. The derivation binds the FULL
// relation_id (never the 12-char relation key), the ORIGINAL
// deadline in milliseconds, and the seq-1 record identity
// (seq + hash, which itself hash-binds the whole envelope).
// Two different legacy tenures therefore map to different ids
// unless their seq-1 facts are identical, in which case they are
// the same tenure fact.
//
// verifyLegacyAuthorizationEvidence() is the single evidence
// judgment shared by the migrate-stock entry and (mirrored,
// self-contained) by the strict precheck: every required field
// must be present and mutually consistent, otherwise the result
// is HOLD with a named reason and the caller must not write
// anything. Missing evidence is never filled by guessing.
import { createHash } from 'node:crypto';

export const LEGACY_AUTHORIZATION_KIND = 'legacy-authorization-mapping';
const RELATION_ID_RE = /^[0-9a-f]{64}$/;
const HASH_RE = /^[0-9a-f]{64}$/;

export function deriveLegacyAuthorizationId({
  relationId, deadlineWallMs, seq1Seq, seq1Hash,
} = {}) {
  if (!RELATION_ID_RE.test(relationId || ''))
    throw new Error('legacy mapping: full relation_id (64 hex) required');
  if (!Number.isInteger(deadlineWallMs) || deadlineWallMs <= 0)
    throw new Error('legacy mapping: original deadline_wall_ms required');
  if (seq1Seq !== 1 || !HASH_RE.test(seq1Hash || ''))
    throw new Error('legacy mapping: seq1 seq/hash evidence required');
  const digest = createHash('sha256').update(
    `mrb-legacy-authorization-v1|${relationId}|${deadlineWallMs}`
    + `|${seq1Seq}|${seq1Hash}`).digest('hex');
  return `legacy-${digest}`;
}

const isPlainObject = (v) => !!v && typeof v === 'object'
  && !Array.isArray(v);

// records: Store.analyze(runDir).records (hash chain already
// validated by the caller; status must be 'ok').
// configDeadlineWallMs: the deadline the deployment config
// presents; it must equal the seq-1 envelope deadline exactly --
// migration never extends, shortens, or re-dates the tenure.
export function verifyLegacyAuthorizationEvidence({
  relationId, configDeadlineWallMs, records,
} = {}) {
  const hold = (reason, detail = null) => ({
    ok: false, reason, detail, authorization_id: null, proof: null });
  if (!RELATION_ID_RE.test(relationId || ''))
    return hold('relation-id-not-full',
      'full 64-hex relation_id required; the 12-char relation key '
      + 'is a directory/unit key, never an identity confirmation');
  if (!Array.isArray(records) || !records.length)
    return hold('ledger-records-absent');
  const seq1 = records[0];
  if (!seq1 || seq1.seq !== 1 || seq1.kind !== 'mrb.authorization'
      || !HASH_RE.test(seq1.hash || ''))
    return hold('seq1-authorization-fact-absent',
      'ledger seq 1 must be the mrb.authorization tenure fact');
  const authRecords = records.filter(
    (r) => r.kind === 'mrb.authorization');
  if (authRecords.length !== 1)
    return hold('authorization-fact-not-unique',
      `${authRecords.length} mrb.authorization records; stock `
      + 'migration mapping is defined only for the single seq-1 '
      + 'tenure fact (later envelope rewrites need manual裁定)');
  const envelope = seq1.fields?.envelope;
  if (!isPlainObject(envelope))
    return hold('seq1-envelope-absent');
  if ('authorization_id' in envelope || 'authorizationId' in envelope)
    return hold('seq1-envelope-already-has-authorization-id',
      'not a legacy no-id tenure; use the recorded identity, '
      + 'never derive a second one');
  const boundRelation = envelope.relation?.relation_id;
  if (boundRelation !== relationId)
    return hold('seq1-relation-mismatch',
      `envelope relation_id ${boundRelation ?? '(absent)'} != `
      + `deployment relation_id ${relationId}`);
  const deadlineWallMs = envelope.deadline_wall;
  if (!Number.isInteger(deadlineWallMs) || deadlineWallMs <= 0)
    return hold('seq1-deadline-absent');
  if (configDeadlineWallMs !== deadlineWallMs)
    return hold('config-deadline-mismatch',
      `config deadlineWall ${configDeadlineWallMs ?? '(absent)'} `
      + `!= seq1 deadline_wall ${deadlineWallMs}; migration must `
      + 'not move the deadline');
  if (!Array.isArray(envelope.scope) || !envelope.scope.length
      || envelope.scope.some((s) => typeof s !== 'string' || !s))
    return hold('seq1-scope-absent');
  if (!isPlainObject(envelope.quota)
      || !Object.keys(envelope.quota).length)
    return hold('seq1-quota-absent');
  if (!isPlainObject(envelope.sub_limits))
    return hold('seq1-sub-limits-absent');
  if (!isPlainObject(envelope.used))
    return hold('seq1-used-absent');
  const authorizationId = deriveLegacyAuthorizationId({
    relationId, deadlineWallMs, seq1Seq: seq1.seq,
    seq1Hash: seq1.hash });
  const proof = {
    version: 1,
    kind: LEGACY_AUTHORIZATION_KIND,
    relation_id: relationId,
    deadline_wall_ms: deadlineWallMs,
    seq1_seq: seq1.seq,
    seq1_hash: seq1.hash,
    authorization_id: authorizationId,
  };
  return {
    ok: true,
    reason: null,
    authorization_id: authorizationId,
    deadline_wall_ms: deadlineWallMs,
    seq1: { seq: seq1.seq, hash: seq1.hash },
    envelope: {
      scope: envelope.scope,
      quota: envelope.quota,
      sub_limits: envelope.sub_limits,
      used: envelope.used,
    },
    proof,
  };
}

// A mapping proof carried in config/deployment records is only
// ever a claim: it verifies iff every field equals the evidence
// recomputed from the ledger. Any missing/extra-mismatching field
// is HOLD, never a partial pass.
export function verifyLegacyAuthorizationProof(proof, evidence) {
  if (!evidence?.ok) return { ok: false, reason: 'evidence-unproven' };
  if (!isPlainObject(proof))
    return { ok: false, reason: 'mapping-proof-absent' };
  const want = evidence.proof;
  for (const k of Object.keys(want)) {
    if (proof[k] !== want[k])
      return { ok: false, reason: `mapping-proof-mismatch:${k}`,
        detail: `proof ${k}=${proof[k] ?? '(absent)'} != `
          + `recomputed ${want[k]}` };
  }
  return { ok: true, reason: null };
}
