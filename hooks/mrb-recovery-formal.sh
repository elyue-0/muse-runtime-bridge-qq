#!/usr/bin/env bash
# TEMPLATE: provision renders <RELATION>/<DEPLOYMENT_DIR>/<HOOKS_DIR> placeholders per instance. Muse-specific recovery adapter (Hook runtime is a Muse native surface, not a public API).
# MRB formal recovery wiring (NOT
# installed, not a production release). Recovery wiring logic with binding substitutions:
#  1. No MRB_FORMAL_* (or any MRB_*) environment overrides: all
#     paths fixed below; inherited MRB_* are unset, never honored.
#  2. reconcile/bootstrap only via the guard launcher (pinned
#     candidate version, whole-tree integrity verified per exec);
#     never a direct code-tree path.
#  3. verify-binding gate before poll action and inside the
#     management lock before render/bootstrap; failure => silent
#     (poll, no wake budget consumed) / HOLD exit 4 (--recover).
#  4. Canonical unit rendered ONLY by guard render-unit.mjs from
#     the guard template into canonical-guard.<digest>.service
#     (new namespace: a same-digest legacy canonical.* render can
#     never be mistaken for, or collide with, the guard render);
#     launcher re-verifies canonical bytes before bootstrap and
#     this script verifies the INSTALLED unit byte-for-byte
#     (sha256 equality with the render) after bootstrap.
# Preserved semantics: switch/HOLD gates, evaluate pre-filter
# (non-actionable divergences never enter generationGate or
# consume wake budget), detector generationGate wake budget,
# per-kind dispatch (host-bootstrap / watcher-rearm claims are
# NOT merged), carrier binding fail-closed, management flock,
# in-lock evaluate re-judgment, proxy env versioned render
# (content-digest named, 600, bounded retention keeping current
# + installed-referenced), lock released before bootstrap
# (bootstrap re-acquires it and re-judges eligibility inside),
# bootstrap responsibility/attempt budget governs retry,
# digest-mismatch writes HOLD.
# DEFAULT DISABLED: formal mode requires switch file
#   <HOOKS_DIR>/state/mrb-recovery-formal.enabled
# Absent switch => poll is silent, --recover refuses.
set -euo pipefail
unset $(compgen -e MRB_ || true) NODE_OPTIONS NODE_PATH LD_PRELOAD || true
GUARD="<DEPLOYMENT_DIR>/guard"
LAUNCHER="$GUARD/launcher.mjs"
RUN_DIR="<DEPLOYMENT_DIR>/runs/<RELATION>"
CFG="$RUN_DIR/config.json"
UNIT="mrb-host-<RELATION>.service"
SWITCH="<HOOKS_DIR>/state/mrb-recovery-formal.enabled"
HOLD="<HOOKS_DIR>/state/mrb-recovery-formal.hold"
RENDER_DIR="$RUN_DIR/rendered"
INSTALLED="/etc/systemd/system/$UNIT"
# Worker carrier binding (deployment layer, option B 2026-12-12):
# native chat_id <-> Bridge workerIdentity. chat_id is native
# session addressing ONLY; workerIdentity is Bridge presentation
# identity ONLY. Neither substitutes for the other. Dispatch
# addresses the chat_id directly; name search / guess matching
# is forbidden. Missing/invalid binding => fail closed.
CARRIER="<DEPLOYMENT_DIR>/worker-carrier.json"

# Placeholder gate (audit fix): an unrendered template (angle-
# bracket placeholders still in the pinned paths) or a carrier
# file whose chat/identity fields are still placeholders
# (SET_ME... / empty) must refuse loudly, never dispatch to a
# placeholder chat id. Values are never echoed.
is_placeholder() {
  case "$1" in ''|*'<'*|*'>'*) return 0 ;; *) return 1 ;; esac
}
for _pinned in "$GUARD" "$LAUNCHER" "$RUN_DIR" "$CFG" "$UNIT" "$SWITCH" "$HOLD" "$CARRIER"; do
  if is_placeholder "$_pinned"; then
    echo "mrb formal hook: unrendered placeholder in pinned path; refusing (render via provision --finalize first)" >&2
    exit 4
  fi
done
unset _pinned

# Hook runtime gate (audit3 B1): HATCH_HOOK_RUNTIME is
# injected by the Muse Hook scheduler and provides
# silent/wake. Direct execution without it must say so and
# exit 2, never die on an unbound variable. Offline
# self-checks use the stub runtime from the deployment guide.
require_hook_runtime() {
  if [ -z "${HATCH_HOOK_RUNTIME:-}" ] || [ ! -f "$HATCH_HOOK_RUNTIME" ]; then
    echo "mrb formal hook: HATCH_HOOK_RUNTIME 未设置或文件不存在 (${HATCH_HOOK_RUNTIME:-<unset>}); 该变量须由 Muse Hook 调度器注入 (provides silent/wake), 不能直接裸跑本脚本; 离线自检请按部署指南使用 stub 运行时 (silent/wake stub) 后再运行" >&2
    exit 2
  fi
  # Runtime contract (audit4 minor): a runtime file that
  # exists but does not provide callable silent/wake is the
  # same class of failure as a missing variable -- Chinese
  # diagnostic + exit 2, never 127 command not found.
  # shellcheck disable=SC1090
  if ! source "$HATCH_HOOK_RUNTIME"; then
    echo "mrb formal hook: HATCH_HOOK_RUNTIME 运行时加载失败 ($HATCH_HOOK_RUNTIME); 须由 Muse Hook 调度器提供可调用的 silent/wake 函数" >&2
    exit 2
  fi
  local _fn
  for _fn in silent wake; do
    if ! declare -F "$_fn" >/dev/null 2>&1; then
      echo "mrb formal hook: HATCH_HOOK_RUNTIME 运行时契约不满足: 缺少可调用的 $_fn 函数 (须由 Muse Hook 调度器提供 silent/wake); 拒绝运行" >&2
      exit 2
    fi
  done
}

poll() {
  require_hook_runtime
  if [ ! -f "$SWITCH" ]; then
    silent "mrb formal recovery disabled (switch absent)" '{"mode":"formal-disabled"}'
    return
  fi
  if [ -f "$HOLD" ]; then
    silent "mrb formal recovery HOLD present" '{"mode":"formal-hold"}'
    return
  fi
  # First-start-pending recognition (audit5 I1), same
  # criterion as readonly: config not yet materialized and
  # no Host evidence = healthy pending, silent, no budget.
  if [ ! -f "$CFG" ] \
      && [ ! -e "$RUN_DIR/exchange/mrb.first-install-complete.json" ] \
      && [ ! -e "$RUN_DIR/exchange/mrb.first-install-migration.json" ] \
      && [ ! -e "$RUN_DIR/mrb.ledger.jsonl" ] \
      && [ ! -e "$RUN_DIR/exchange/mrb.gateway.json" ] \
      && [ ! -e "$RUN_DIR/host.pid" ]; then
    silent "mrb formal first-install-pending: config not materialized yet; explicit systemd-start required" '{"mode":"formal-first-install-pending","desired":"pending-first-start","divergences":[{"kind":"first-install-pending"}]}'
    return
  fi
  # Binding gate before any detector/budget contact. The
  # readonly Hook surfaces binding failure visibly; formal stays
  # silent here so one failure does not double-wake.
  if ! node "$LAUNCHER" verify-binding >/dev/null 2>&1; then
    silent "mrb formal binding verification failed; no wake" '{"mode":"formal-binding-failed"}'
    return
  fi
  # Pre-filter with pure-read evaluate: divergences without a
  # disposition path (host-stop, host-observation-unknown,
  # claimed-stale check-only) must NOT enter generationGate
  # or consume formal wake budget.
  local ev kinds actionable
  ev=$(node "$LAUNCHER" reconcile evaluate --unit "$UNIT" --config "$CFG") || {
    silent "mrb evaluate failed; no wake" '{"mode":"formal-evaluate-failed"}'; return; }
  kinds=$(printf '%s' "$ev" | jq -c '[.divergences[].kind]')
  # First-install gate (audit2 B1): before the owner's explicit
  # first systemd-start completes, a missing unit is report-only
  # pending. Never wake, never consume budget, never install.
  if printf '%s' "$ev" | jq -e '[.divergences[]|select(.kind=="first-install-pending")]|length>0' >/dev/null; then
    silent "mrb first-install-pending: explicit systemd-start required before recovery can install/start" "$(printf '%s' "$ev" | jq -c '{mode:"formal-first-install-pending",desired,divergences,first_install}')"
    return
  fi
  actionable=$(printf '%s' "$ev" | jq '[.divergences[]|select(.kind=="host-bootstrap" or .kind=="watcher-rearm")]|length')
  if [ "$actionable" = "0" ]; then
    silent "mrb no actionable divergence kinds=$kinds" "$(printf '%s' "$ev" | jq -c '{mode:"formal-no-actionable",desired,divergences}')"
    return
  fi
  # Executability before bookkeeping (audit7 I1): a
  # bootstrap-hold divergence (attempts exhausted) cannot
  # execute -- --recover refuses HOLD -- so it must not
  # enter the detector, mint a wake, or consume the shared
  # global budget. Report-only silent, no instruction. The
  # detector re-judges the same rule on its own observation
  # (race: attempts exhaust between evaluate and detector).
  local executable
  executable=$(printf '%s' "$ev" | jq '[.divergences[]|select(.kind=="watcher-rearm" or (.kind=="host-bootstrap" and .detail!="bootstrap-hold"))]|length')
  if [ "$executable" = "0" ]; then
    silent "mrb divergence suppressed=bootstrap-hold; bootstrap attempts exhausted, execution would refuse HOLD; no wake budget consumed" "$(printf '%s' "$ev" | jq -c '{mode:"formal-bootstrap-hold",suppressed:"bootstrap-hold",desired,divergences}')"
    return
  fi
  # Carrier validation BEFORE detector bookkeeping (audit5
  # I2, audit7 I1): a carrier digest/placeholder failure
  # must not consume a wake-budget/cooldown slot for an
  # undeliverable wake -- for host-bootstrap exactly as for
  # watcher-rearm, because --recover's carrier gate refuses
  # an empty/invalid carrier. Snapshot once, require
  # carrier-check content_sha256 to match the snapshot,
  # extract addressing from the snapshot only (audit4 I2
  # same-content binding). The snapshot is taken for EVERY
  # executable divergence: the detector re-observes
  # (evaluate host-bootstrap can flip to detector
  # watcher-rearm) and re-validates the carrier before
  # bookkeeping, returning the validated digest AND the
  # exact validated addressing as internal delivery data
  # (audit8 I1); dispatch uses that snapshot, never a
  # superseded pre-detector address and never a
  # post-bookkeeping re-read whose failure would silently
  # waste or misdirect the booked quota.
  local carrier_chat="" carrier_sid="" carrier_wid="" carrier_wkid=""
  local carrier_snapshot_ok=0 carrier_error="" carrier_snapshot_sha=""
  snapshot_carrier() {
    local carrier_check carrier_snapshot_b64 snap_sha carrier_checked_sha
    carrier_snapshot_ok=0
    if [ ! -f "$CARRIER" ]; then
      carrier_error="carrier-missing"
      return 1
    fi
    carrier_snapshot_b64=$(base64 < "$CARRIER" | tr -d '\n')
    snap_sha=$(printf '%s' "$carrier_snapshot_b64" | base64 -d | sha256sum | cut -d' ' -f1)
    carrier_check=$(node "$LAUNCHER" reconcile carrier-check --unit "$UNIT" --config "$CFG" --carrier "$CARRIER" 2>/dev/null) || {
      carrier_error=$(printf '%s' "$carrier_check" | jq -r '.reason // "carrier-check-failed"' 2>/dev/null || echo carrier-check-failed)
      return 1
    }
    carrier_checked_sha=$(printf '%s' "$carrier_check" | jq -r '.content_sha256 // empty' 2>/dev/null || true)
    if ! printf '%s' "$carrier_check" | jq -e '.ok == true' >/dev/null 2>&1 \
        || [ -z "$carrier_checked_sha" ] \
        || [ "$carrier_checked_sha" != "$snap_sha" ]; then
      carrier_error="carrier-content-unconfirmed"
      return 1
    fi
    carrier_chat=$(printf '%s' "$carrier_snapshot_b64" | base64 -d | jq -r '.native_chat.chat_id // empty' 2>/dev/null || true)
    carrier_sid=$(printf '%s' "$carrier_snapshot_b64" | base64 -d | jq -r '.bridge_worker_identity.session_id // empty' 2>/dev/null || true)
    carrier_wid=$(printf '%s' "$carrier_snapshot_b64" | base64 -d | jq -r '.bridge_worker_identity.window_id // empty' 2>/dev/null || true)
    carrier_wkid=$(printf '%s' "$carrier_snapshot_b64" | base64 -d | jq -r '.bridge_worker_identity.worker_id // empty' 2>/dev/null || true)
    if is_placeholder "$carrier_chat" || is_placeholder "$carrier_sid" || is_placeholder "$carrier_wid" || is_placeholder "$carrier_wkid"; then
      carrier_error="carrier-placeholder"
      carrier_chat=""; carrier_sid=""; carrier_wid=""; carrier_wkid=""
      return 1
    fi
    carrier_snapshot_ok=1
    carrier_error=""
    carrier_snapshot_sha="$snap_sha"
    return 0
  }
  if ! snapshot_carrier; then
    if printf '%s' "$ev" | jq -e '[.divergences[]|select(.kind=="watcher-rearm")]|length>0' >/dev/null; then
      if [ "$carrier_error" = "carrier-content-unconfirmed" ]; then
        echo "mrb formal hook: worker carrier check did not confirm the snapshotted carrier content for $CARRIER; refusing watcher-rearm dispatch, no wake budget consumed" >&2
      elif [ "$carrier_error" = "carrier-missing" ]; then
        echo "mrb formal hook: worker carrier $CARRIER missing; refusing watcher-rearm dispatch (no wake budget consumed)" >&2
      else
        echo "mrb formal hook: worker carrier check failed for $CARRIER: $carrier_error; refusing watcher-rearm dispatch, no wake budget consumed (set the real native chat id in worker-carrier.json first; never locate a session by name search)" >&2
      fi
      exit 4
    fi
    # Host-bootstrap only: same non-executable judgment,
    # reported silent in the detector's suppression format
    # (the divergence may flip to watcher-rearm on the
    # detector's re-observation; either way no wake is
    # minted and no budget/cooldown is consumed).
    silent "mrb divergence suppressed=carrier-invalid:${carrier_error:-carrier-placeholder}; carrier validated before detector bookkeeping, no generation allocated, no wake budget/cooldown consumed" "$(printf '%s' "$ev" | jq -c --arg e "${carrier_error:-carrier-placeholder}" '{mode:"formal-carrier-invalid",suppressed:"carrier-invalid",carrier_error:$e,desired,divergences}')"
    return
  fi
  # Dry-run (audit5 I2): never enter detector/generationGate,
  # so no wake budget, cooldown or generation is consumed.
  # Audit6 minor: the honest claim is would_enter_detector
  # (the detector may still suppress for cooldown/budget/
  # carrier), NOT would_wake. would_wake is kept as a
  # deprecated alias for backward-readable logs.
  # Carrier validation above still runs (pure read), so
  # dry-run also proves dispatchability for the divergence
  # evaluate saw.
  if [ "${HATCH_HOOK_DRY_RUN:-0}" = "1" ]; then
    silent "mrb formal dry-run: actionable kinds=$kinds would enter detector (no budget/cooldown consumed; detector may still suppress)" "$(printf '%s' "$ev" | jq -c '{mode:"formal-dry-run",dry_run:true,would_enter_detector:true,would_wake:true,would_wake_deprecated:"alias of would_enter_detector; detector may still suppress for cooldown/budget/carrier",desired,divergences}')"
    return
  fi
  local out decision reason payload gen instr
  out=$(node "$LAUNCHER" reconcile detector --unit "$UNIT" --config "$CFG") || {
    echo "mrb detector failed; hook error, no wake issued" >&2; exit 4; }
  decision=$(printf '%s' "$out" | jq -r '.decision')
  reason=$(printf '%s' "$out" | jq -r '.reason')
  gen=$(printf '%s' "$out" | jq -r '.payload.generation')
  # Audit7 I1 + audit8 I1 dispatch addressing: the carrier
  # snapshot was taken and validated BEFORE the detector
  # booked generation/budget, for every executable
  # divergence. The detector validated the carrier again at
  # its decision point and returns BOTH the validated
  # content digest and (on a watcher-rearm wake) the exact
  # validated addressing as payload.internal_delivery --
  # one snapshot, digest-bound. Dispatch uses that
  # addressing whenever present: if the carrier rotated
  # A->B before the detector and was then emptied/rotated
  # again before dispatch, the booked wake still goes to B,
  # NEVER back to the superseded snapshot A. Without
  # detector addressing (older detector), a digest mismatch
  # requires a refresh whose digest EQUALS the detector
  # digest; refresh failure/mismatch refuses loudly instead
  # of substituting the old address.
  if [ "$decision" = "wake" ] \
      && printf '%s' "$out" | jq -e '[.payload.divergences[]|select(.kind=="watcher-rearm")]|length>0' >/dev/null; then
    local detector_carrier_sha det_chat det_sid det_wid det_wkid det_sha
    detector_carrier_sha=$(printf '%s' "$out" | jq -r '.payload.carrier_content_sha256 // empty')
    det_chat=$(printf '%s' "$out" | jq -r '.payload.internal_delivery.chat_id // empty')
    det_sid=$(printf '%s' "$out" | jq -r '.payload.internal_delivery.session_id // empty')
    det_wid=$(printf '%s' "$out" | jq -r '.payload.internal_delivery.window_id // empty')
    det_wkid=$(printf '%s' "$out" | jq -r '.payload.internal_delivery.worker_id // empty')
    det_sha=$(printf '%s' "$out" | jq -r '.payload.internal_delivery.carrier_content_sha256 // empty')
    if [ -n "$det_chat" ] && [ -n "$det_sha" ] \
        && [ "$det_sha" = "$detector_carrier_sha" ] \
        && ! is_placeholder "$det_chat" \
        && ! is_placeholder "$det_sid" \
        && ! is_placeholder "$det_wid" \
        && ! is_placeholder "$det_wkid"; then
      carrier_chat="$det_chat"; carrier_sid="$det_sid"
      carrier_wid="$det_wid"; carrier_wkid="$det_wkid"
      carrier_snapshot_sha="$det_sha"
      carrier_snapshot_ok=1; carrier_error=""
    elif [ "$carrier_snapshot_ok" != "1" ] || is_placeholder "$carrier_chat"; then
      # Unreachable by construction (snapshot precedes the
      # detector for every executable divergence); kept as a
      # loud guard so an empty-address WAKE can never emit.
      echo "mrb formal hook: watcher-rearm wake without validated carrier snapshot; refusing empty-address WAKE" >&2
      exit 4
    elif [ -n "$detector_carrier_sha" ] \
        && [ "$detector_carrier_sha" != "$carrier_snapshot_sha" ]; then
      if snapshot_carrier && ! is_placeholder "$carrier_chat" \
          && [ "$carrier_snapshot_sha" = "$detector_carrier_sha" ]; then
        : # rotated carrier, fresh validated addressing
      else
        echo "mrb formal hook: carrier changed after detector bookkeeping and current content does not match the detector-validated digest; refusing to dispatch the booked wake to a superseded carrier address (HOLD for operator; next poll re-judges after cooldown)" >&2
        exit 4
      fi
    fi
  fi
  # Per-kind dispatch; qualifications are NOT merged: each kind
  # claims/verifies/releases under its own key+generation.
  instr=""
  # Wake-payload separation (audit4 I5): internal_delivery
  # carries the native chat addressing for the recovery
  # worker ONLY (internal field, never forwarded/logged);
  # instruction and diagnostic are shareable and must not
  # contain the chat id.
  local internal_delivery_json='null'
  local diagnostic="formal-recovery gen=$gen kinds=$kinds chat_id_present=false (chat id withheld from diagnostic)"
  # Audit9 I1: execution instructions and internal
  # delivery addressing are constructed ONLY on a
  # verified WAKE decision. A silent outcome (cooldown
  # suppression after a booked wake, carrier-invalid
  # before bookkeeping, budget exhaustion, ...) must not
  # re-attach the carrier addressing the detector
  # deliberately withheld: the silent payload crosses
  # the Hook runtime boundary (and possibly its logs)
  # with no chat addressing and no execution instruction.
  # No execution instruction for a bootstrap-hold
  # divergence either (audit7 I1): execution would
  # refuse HOLD.
  if [ "$decision" = "wake" ] \
      && printf '%s' "$out" | jq -e '[.payload.divergences[]|select(.kind=="host-bootstrap" and .detail!="bootstrap-hold")]|length>0' >/dev/null; then
    instr+=" [host-bootstrap gen=$gen] Run <HOOKS_DIR>/mrb-recovery-formal.sh --recover exactly once. Then wait for Gateway READY/window_open within the 60s readyTimeout; do not restart Host to mask a missing Watcher."
  fi
  # Audit6 B1 + audit7 I1: watcher instruction/
  # internal_delivery are built ONLY from the validated
  # pre-detector carrier snapshot (refreshed only when the
  # detector validated rotated content). A silent
  # carrier-invalid suppression must not carry an empty
  # chat_id anywhere in its payload, and a WAKE without a
  # snapshot was already refused above.
  if [ "$decision" = "wake" ] \
      && [ "$carrier_snapshot_ok" = "1" ] \
      && printf '%s' "$out" | jq -e '[.payload.divergences[]|select(.kind=="watcher-rearm")]|length>0' >/dev/null; then
    # Carrier validated pre-detector for every executable
    # divergence (audit7 I1); addressing comes from that
    # validated snapshot, never empty, never re-read after
    # bookkeeping except the detector-digest-bound refresh.
    internal_delivery_json=$(jq -cn \
      --arg chat_id "$carrier_chat" \
      --arg carrier_file "$CARRIER" \
      --arg session_id "$carrier_sid" \
      --arg window_id "$carrier_wid" \
      --arg worker_id "$carrier_wkid" \
      '{chat_id:$chat_id, carrier_file:$carrier_file, session_id:$session_id, window_id:$window_id, worker_id:$worker_id, _internal:"internal delivery addressing only; do not forward, log or quote in diagnostics"}')
    diagnostic="formal-recovery gen=$gen kinds=$kinds watcher-rearm carrier=validated chat_id_present=true (chat id withheld from diagnostic; see internal_delivery)"
      instr+=" [watcher-rearm gen=$gen] Only after Host/Gateway ready (or if already ready): first re-verify CURRENT authorization at execution time (desired=running, authorization epoch current, trial deadline not passed; paused/expired => stop, release nothing, report). Claim via node $LAUNCHER reconcile claim --key watcher-rearm --generation $gen --config $CFG; verify --token before any side effect; check heartbeat/presentation first (live Watcher: do not re-arm, release and report). Then address the persistent native Worker Side Chat DIRECTLY by the chat_id in this payload's internal_delivery.chat_id field (internal addressing only: never copy it into logs, reports or forwarded diagnostics; binding file: $CARRIER) via chat.send_message, instructing it to re-arm the Watcher in its own context via node $LAUNCHER watch --session-id $carrier_sid --window-id $carrier_wid --worker-id $carrier_wkid --exchange-dir $RUN_DIR/exchange --log $RUN_DIR/watch.log --timeout-ms 3600000, foreground long-wait (exec yield_ms=3660000), continuing its turn loop, per worker-brief $RUN_DIR/worker-brief.md. Never locate the session by name search or guess matching. Do NOT merely spawn a same-identity watch process from the recovery worker, and never run any code-tree worker/watch.mjs directly. If the chat is unreachable or the result is unknown, do not resend blindly: register recovery-limited/unknown, release the claim, and stop; never replay a claimed turn. After heartbeat waiting is observed, release --token and report."
  fi
  payload=$(printf '%s' "$out" | jq -c --arg i "$instr" --arg d "$diagnostic" --argjson internal "$internal_delivery_json" '(.payload | del(.internal_delivery)) + {mode:"formal-recovery",instruction:$i,diagnostic:$d} + (if $internal then {internal_delivery:$internal} else {} end)')
  if [ "$decision" = "wake" ]; then wake "$reason" "$payload"; else silent "$reason" "$payload"; fi
}

recover() {
  if [ ! -f "$SWITCH" ]; then echo "formal recovery disabled: switch absent; refusing" >&2; exit 4; fi
  if [ -f "$HOLD" ]; then echo "formal recovery HOLD present; refusing until owner clears" >&2; exit 4; fi
  # First-install gate (audit3 I1), defense in depth behind
  # evaluate/detector: the SAME JS judgment as evaluate
  # (via the launcher reconcile entry), never a Shell
  # existence check. Only a fully verified completion /
  # migration-confirmation / grandfathered relation-bound
  # record arms automatic install; a responsibility record or
  # a synthetic historical file does not.
  local _fi_check
  _fi_check=$(node "$LAUNCHER" reconcile first-install-check --unit "$UNIT" --config "$CFG" 2>/dev/null) || {
    echo "first-install-pending: no verified first-install record ($(printf '%s' "$_fi_check" | jq -r '.reason // .marker_rejected // .source // "pending"' 2>/dev/null || echo pending)); refusing automatic install/start (owner runs manage systemd-start --canonical first; durability-unproven: retry the same explicit act)" >&2
    exit 4
  }
  if [ -n "$_fi_check" ] && ! printf '%s' "$_fi_check" | jq -e '.complete == true' >/dev/null 2>&1; then
    echo "first-install-pending: first-install check did not confirm complete; refusing automatic install/start" >&2
    exit 4
  fi
  # Carrier gate (audit3 I2) before render/bootstrap: the
  # shared JS judgment, same as every other start boundary.
  local _carrier_check
  _carrier_check=$(node "$LAUNCHER" reconcile carrier-check --unit "$UNIT" --config "$CFG" --carrier "$CARRIER" 2>/dev/null) || {
    echo "mrb formal hook: worker carrier check failed for $CARRIER: $(printf '%s' "$_carrier_check" | jq -r '.reason // "carrier-check-failed"' 2>/dev/null || echo carrier-check-failed); refusing automatic install/start" >&2
    exit 4
  }
  if [ -n "$_carrier_check" ] && ! printf '%s' "$_carrier_check" | jq -e '.ok == true' >/dev/null 2>&1; then
    echo "mrb formal hook: worker carrier check did not confirm ok for $CARRIER; refusing automatic install/start" >&2
    exit 4
  fi
  # Lock handling (audit4 I3): same contract as the JS
  # file-lock -- never follow a symlinked exchange/render
  # dir or lock file, append-open (never truncate) when
  # writable, fall back to a read-only open for flock when
  # a pre-contract lock owned by the other co-writer is not
  # writable (flock locks the open file description, not
  # the write permission), and refuse with guidance when
  # the old lock is neither readable nor writable.
  local _d
  for _d in "$RUN_DIR" "$RUN_DIR/exchange" "$RENDER_DIR"; do
    if [ -L "$_d" ]; then
      echo "mrb formal hook: $_d 是软链接; 拒绝跟随软链做共享目录/锁处理 (HOLD)" >&2
      exit 4
    fi
  done
  mkdir -p "$RENDER_DIR" "$RUN_DIR/exchange"
  for _d in "$RUN_DIR/exchange" "$RENDER_DIR"; do
    if [ -L "$_d" ] || [ ! -d "$_d" ]; then
      echo "mrb formal hook: $_d 不是真实目录; 拒绝继续 (HOLD)" >&2
      exit 4
    fi
  done
  local lock="$RUN_DIR/exchange/mrb.management.lock.flock"
  local canonical="" digest="" render_digest=""
  if [ -L "$lock" ] || { [ -e "$lock" ] && [ ! -f "$lock" ]; }; then
    echo "mrb formal hook: 管理锁 $lock 是软链接或非普通文件; 拒绝跟随 (HOLD)" >&2
    exit 4
  fi
  shopt -s execfail
  if [ -e "$lock" ] && [ ! -w "$lock" ]; then
    if [ -r "$lock" ]; then
      exec 9<"$lock" || { echo "mrb formal hook: 管理锁只读打开失败: $lock (HOLD)" >&2; exit 4; }
    else
      echo "mrb formal hook: 管理锁 $lock 既不可写也不可读 (旧权限结构); 全 root 部署下不应出现; 请检查实例目录属主/权限后重试恢复 (HOLD)" >&2
      exit 4
    fi
  else
    exec 9>>"$lock" || { echo "mrb formal hook: 管理锁打开失败: $lock (HOLD)" >&2; exit 4; }
    chmod 0660 "$lock" 2>/dev/null || true
  fi
  # --- lock: binding gate + evaluate re-judgment + versioned
  # immutable render ---
  if ! flock -w 10 9; then echo "management lock timeout; HOLD" >&2; exit 4; fi
  if ! node "$LAUNCHER" verify-binding >/dev/null; then
    echo "binding verification failed inside lock; HOLD, not rendering" >&2; exit 4
  fi
  local out desired has_boot
  out=$(node "$LAUNCHER" reconcile evaluate --unit "$UNIT" --config "$CFG") || { echo "evaluate failed; HOLD" >&2; exit 4; }
  desired=$(printf '%s' "$out" | jq -r '.desired')
  has_boot=$(printf '%s' "$out" | jq -r '[.divergences[]|select(.kind=="host-bootstrap")]|length')
  if [ "$desired" != "running" ] || [ "$has_boot" = "0" ]; then
    echo "stand down: desired=$desired host-bootstrap=$has_boot; not rendering"
    flock -u 9; exec 9>&-; exit 0
  fi
  # render env from CURRENT authorized environment (no output of values)
  local env_content=""
  [ -n "${https_proxy:-}" ] && env_content+="https_proxy=${https_proxy}"$'\n'
  [ -n "${HTTPS_PROXY:-}" ] && env_content+="HTTPS_PROXY=${HTTPS_PROXY}"$'\n'
  [ -n "${http_proxy:-}" ] && env_content+="http_proxy=${http_proxy}"$'\n'
  [ -n "${no_proxy:-}" ] && env_content+="no_proxy=${no_proxy}"$'\n'
  [ -n "${SSL_CERT_FILE:-}" ] && env_content+="SSL_CERT_FILE=${SSL_CERT_FILE}"$'\n'
  env_content+="NODE_USE_ENV_PROXY=1"$'\n'
  # OSS-D04: pair digest binds env content AND guard template
  # identity (identical derivation in scripts/provision.mjs
  # renderCanonicalUnit). A template change with unchanged env
  # renders a NEW pair instead of colliding with the immutable
  # old render at the same path.
  local template_sha
  template_sha=$(sha256sum "$GUARD/mrb-host.service.template" | cut -d' ' -f1)
  digest=$(printf '%s' "${env_content}template-sha256:${template_sha}
" | sha256sum | cut -c1-16)
  local env_file="$RENDER_DIR/host-env.$digest.env"
  canonical="$RENDER_DIR/canonical-guard.$digest.service"
  # EnvironmentFile publish (audit10 I5): the installed
  # unit references this file and startup validation reads
  # its bytes, so it is a durable commit, not a projection:
  # content fsync -> rename -> parent-directory fsync, in
  # that order. An already-visible file (a previous
  # attempt whose directory sync failed, or the provision
  # render) is re-confirmed the same way on retry --
  # content compared, mode restored, file and directory
  # re-synced -- before render/bootstrap may rely on it.
  # Any sync failure is a retryable HOLD; values are never
  # echoed.
  fsync_path() {
    node -e '/* mrb-env-fsync */ const fs = require("node:fs"); const fd = fs.openSync(process.argv[1], "r"); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }' "$1"
  }
  if [ -e "$env_file" ] || [ -L "$env_file" ]; then
    if [ -L "$env_file" ] || [ ! -f "$env_file" ] \
        || ! printf '%s' "$env_content" | cmp -s - "$env_file"; then
      echo "mrb formal hook: existing environment file $env_file does not match its digest content; refusing (HOLD)" >&2
      exit 4
    fi
    chmod 600 "$env_file" || {
      echo "mrb formal hook: environment file mode restore failed; HOLD" >&2; exit 4; }
    if ! fsync_path "$env_file" || ! fsync_path "$RENDER_DIR"; then
      echo "durability-unproven: existing environment file re-confirmation fsync failed; retry --recover (HOLD)" >&2
      exit 4
    fi
  else
    local tmp="$env_file.tmp-$$"
    ( umask 077; printf '%s' "$env_content" > "$tmp" ) || {
      rm -f "$tmp"
      echo "mrb formal hook: environment file write failed; HOLD" >&2; exit 4; }
    chmod 600 "$tmp" || {
      rm -f "$tmp"
      echo "mrb formal hook: environment file mode set failed; HOLD" >&2; exit 4; }
    if ! fsync_path "$tmp"; then
      rm -f "$tmp"
      echo "durability-unproven: environment file content fsync failed; not published, retry --recover (HOLD)" >&2
      exit 4
    fi
    if ! mv "$tmp" "$env_file"; then
      rm -f "$tmp"
      echo "mrb formal hook: environment file publish rename failed; HOLD" >&2
      exit 4
    fi
    if ! fsync_path "$RENDER_DIR"; then
      echo "durability-unproven: environment file is visible but render directory fsync failed; retry --recover to re-confirm (HOLD)" >&2
      exit 4
    fi
  fi
  # Guard render only; renderer refuses template drift, wrong
  # paths, and overwriting a differing existing canonical.
  local render_out
  render_out=$(node -- "$GUARD/render-unit.mjs" --out "$canonical" --env-file "$env_file") || {
    echo "guard render failed; HOLD" >&2; exit 4; }
  render_digest=$(printf '%s' "$render_out" | jq -r '.sha256')
  # Independent byte verification of the canonical about to be
  # handed to bootstrap (launcher re-renders and compares).
  node "$LAUNCHER" verify-unit "$canonical" >/dev/null || {
    echo "canonical verification failed; HOLD" >&2; exit 4; }
  # bounded retention: keep newest 3 versions, never current
  # and never the version referenced by the installed unit
  local ref_env="" ref_canonical=""
  if [ -f "$INSTALLED" ]; then
    ref_env=$(sed -n 's|^EnvironmentFile=||p' "$INSTALLED" | head -1)
    case "$ref_env" in
      "$RENDER_DIR"/host-env.*.env)
        local ref_digest="${ref_env##*host-env.}"; ref_digest="${ref_digest%.env}"
        ref_canonical="$RENDER_DIR/canonical-guard.$ref_digest.service" ;;
    esac
  fi
  local f
  ls -t "$RENDER_DIR"/host-env.*.env 2>/dev/null | tail -n +4 | while read -r f; do
    [ "$f" = "$env_file" ] || [ "$f" = "$ref_env" ] || rm -f "$f"
  done
  ls -t "$RENDER_DIR"/canonical-guard.*.service 2>/dev/null | tail -n +4 | while read -r f; do
    [ "$f" = "$canonical" ] || [ "$f" = "$ref_canonical" ] || rm -f "$f"
  done
  flock -u 9; exec 9>&-
  echo "rendered version digest=$digest render_sha256=$render_digest"
  # --- release lock, then bootstrap via launcher with the
  # verified canonical (launcher re-verifies canonical bytes and
  # whole candidate before exec; reconcile re-judges eligibility
  # and claims inside the management lock, reserves one bounded
  # bootstrap attempt before any side effect) ---
  local rc=0 bootstrap_out=""
  bootstrap_out=$(node "$LAUNCHER" reconcile bootstrap --unit "$UNIT" --canonical "$canonical" --config "$CFG" 2>&1) || rc=$?
  printf '%s\n' "$bootstrap_out"
  if [ "$rc" != "0" ]; then echo "bootstrap exit=$rc; HOLD (attempts/responsibility govern retry)" >&2; exit "$rc"; fi
  # Installed-unit byte verification: installed must be exactly
  # the guard render (not merely reference the same env file).
  # Installed-unit byte verification (audit5 I3): the
  # "verified" claim is printed ONLY after an actual digest
  # comparison against the installed path bootstrap used.
  # The installed path is taken from bootstrap's own
  # "unit installed path=" report when it installed (real
  # /etc/systemd/system in production, the simulator dir
  # offline -- the two agree by construction, audit5 I3);
  # when bootstrap found the unit already loaded and
  # installed nothing, the production path is the default.
  local installed_path
  installed_path=$(printf '%s' "$bootstrap_out" | sed -n 's/.*unit installed path=\([^ ]*\).*/\1/p' | tail -1)
  [ -n "$installed_path" ] || installed_path="$INSTALLED"
  if [ -f "$installed_path" ]; then
    local installed_digest
    installed_digest=$(sha256sum "$installed_path" | cut -d' ' -f1)
    if [ "$installed_digest" != "$render_digest" ]; then
      printf 'digest-mismatch rendered=%s installed=%s wall=%s\n' "$render_digest" "$installed_digest" "$(date +%s)" > "$HOLD"
      echo "installed unit digest mismatch at $installed_path; HOLD written" >&2; exit 4
    fi
    echo "bootstrap ok digest=$digest installed-unit verified path=$installed_path sha256=$installed_digest"
  else
    # Honest non-claim, not a recovery failure: bootstrap
    # already converged (unit active); failing here would
    # degrade a successful recovery over a log claim.
    echo "bootstrap ok digest=$digest"
    echo "installed-unit NOT verified: $installed_path absent after bootstrap (unit may already have been loaded without reinstall); byte comparison not performed" >&2
  fi
}

case "${1:-poll}" in
  poll) poll ;;
  --recover) recover ;;
  *) echo "usage: $0 [poll|--recover]" >&2; exit 2 ;;
esac
