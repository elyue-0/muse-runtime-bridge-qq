#!/usr/bin/env bash
# TEMPLATE: provision renders <RELATION>/<DEPLOYMENT_DIR>/<HOOKS_DIR> placeholders per instance. Muse-specific recovery adapter (Hook runtime is a Muse native surface, not a public API).
# MRB READ-ONLY observation detector (deployment-final
# candidate, not a production release). Read-only detector logic with binding substitutions:
#  1. evaluate via the guard launcher reconcile (pinned version,
#     whole-tree integrity), never a hard-coded code-tree path.
#  2. No MRB_READONLY_STATE / MRB_* environment overrides; state
#     path fixed below, inherited MRB_* unset.
#  3. evaluate/binding failure is a VISIBLE wake once per
#     failure fingerprint (30 min suppression, same state file
#     with a distinct fail fingerprint), not silent
#     inconclusive: the observation surface must not disappear
#     quietly on downgrade/tamper. Formal Hook stays silent on
#     binding failure, so this is the single visible surface.
# Preserved semantics: pure-read evaluate (no generation
# allocation, no wake-budget consumption, no instance state
# writes), divergence fingerprint suppression (same fingerprint
# within 30 min => silent; change => wake at once; converged
# clears suppression state), dry-run writes nothing, state in
# <HOOKS_DIR>/state/ separate from formal recovery budget, and the
# read-only instruction (bootstrap/proxy re-render/config
# changes forbidden; report only).
set -euo pipefail
unset $(compgen -e MRB_ || true) NODE_OPTIONS NODE_PATH LD_PRELOAD || true
GUARD="<DEPLOYMENT_DIR>/guard"
LAUNCHER="$GUARD/launcher.mjs"
CFG="<DEPLOYMENT_DIR>/runs/<RELATION>/config.json"
STATE="<HOOKS_DIR>/state/mrb-recovery-readonly.suppress.json"
UNIT="mrb-host-<RELATION>.service"
# Placeholder gate (audit fix): refuse an unrendered template
# loudly instead of polling placeholder paths.
for _pinned in "$GUARD" "$LAUNCHER" "$CFG" "$STATE" "$UNIT"; do
  case "$_pinned" in
    ''|*'<'*|*'>'*)
      echo "mrb readonly hook: unrendered placeholder in pinned path; refusing (render via provision --finalize first)" >&2
      exit 4 ;;
  esac
done
unset _pinned
# Hook runtime gate (audit3 B1): HATCH_HOOK_RUNTIME is
# injected by the Muse Hook scheduler and provides
# silent/wake. Direct execution without it must say so and
# exit 2, never die on an unbound variable. Offline
# self-checks use the stub runtime from the deployment guide.
if [ -z "${HATCH_HOOK_RUNTIME:-}" ] || [ ! -f "$HATCH_HOOK_RUNTIME" ]; then
  echo "mrb readonly hook: HATCH_HOOK_RUNTIME 未设置或文件不存在 (${HATCH_HOOK_RUNTIME:-<unset>}); 该变量须由 Muse Hook 调度器注入 (provides silent/wake), 不能直接裸跑本脚本; 离线自检请按部署指南使用 stub 运行时 (silent/wake stub) 后再运行" >&2
  exit 2
fi
# Runtime contract (audit4 minor): a runtime file that
# exists but does not provide callable silent/wake is the
# same class of failure as a missing variable -- Chinese
# diagnostic + exit 2, never 127 command not found.
# shellcheck disable=SC1090
if ! source "$HATCH_HOOK_RUNTIME"; then
  echo "mrb readonly hook: HATCH_HOOK_RUNTIME 运行时加载失败 ($HATCH_HOOK_RUNTIME); 须由 Muse Hook 调度器提供可调用的 silent/wake 函数" >&2
  exit 2
fi
for _fn in silent wake; do
  if ! declare -F "$_fn" >/dev/null 2>&1; then
    echo "mrb readonly hook: HATCH_HOOK_RUNTIME 运行时契约不满足: 缺少可调用的 $_fn 函数 (须由 Muse Hook 调度器提供 silent/wake); 拒绝运行" >&2
    exit 2
  fi
done
unset _fn

suppress_or_wake() {
  # $1 = fingerprint, $2 = wake reason, $3 = payload
  local fp="$1" reason="$2" payload="$3" now prev_fp prev_wall
  now=$(date +%s)
  if [ -f "$STATE" ]; then
    prev_fp=$(jq -r '.fp // ""' "$STATE" 2>/dev/null || echo "")
    prev_wall=$(jq -r '.wall // 0' "$STATE" 2>/dev/null || echo 0)
    if [ "$prev_fp" = "$fp" ] && [ $((now - prev_wall)) -lt 1800 ]; then
      silent "mrb readonly suppressed same-fingerprint cooldown fp=$fp" "$payload"
      return
    fi
  fi
  if [ "${HATCH_HOOK_DRY_RUN:-0}" != "1" ]; then
    mkdir -p "$(dirname "$STATE")"
    printf '{"fp":"%s","wall":%s}\n' "$fp" "$now" > "$STATE.tmp-$$" && mv "$STATE.tmp-$$" "$STATE"
  fi
  wake "$reason" "$payload"
}

# First-start-pending recognition (audit5 I1): between
# finalize and the owner's explicit first systemd-start,
# runs/<relation>/config.json does not exist yet (it is
# materialized by the start act). That is the HEALTHY
# pending state, not an observation failure: report it as
# its own silent mode, no wake, no state writes. The
# criterion is independent and side-effect-free: config
# absent AND no evidence a Host ever ran (no first-install
# marker/migration, ledger, gateway state or host pid).
# Config absent WITH such evidence is a real loss and
# falls through to the visible evaluate-failed wake.
RUN_DIR="$(dirname "$CFG")"
if [ ! -f "$CFG" ] \
    && [ ! -e "$RUN_DIR/exchange/mrb.first-install-complete.json" ] \
    && [ ! -e "$RUN_DIR/exchange/mrb.first-install-migration.json" ] \
    && [ ! -e "$RUN_DIR/mrb.ledger.jsonl" ] \
    && [ ! -e "$RUN_DIR/exchange/mrb.gateway.json" ] \
    && [ ! -e "$RUN_DIR/host.pid" ]; then
  silent "mrb readonly first-install-pending: config not materialized yet; explicit systemd-start required (healthy pre-first-start state)" '{"mode":"readonly-first-install-pending","desired":"pending-first-start","converged":false,"divergences":[{"kind":"first-install-pending"}],"instruction":"READ-ONLY: healthy pre-first-start state. The owner has not yet approved the first systemd-start; report only, never install/start."}'
  exit 0
fi

OUT=$(node "$LAUNCHER" reconcile evaluate --unit "$UNIT" --config "$CFG" 2>/dev/null) || {
  suppress_or_wake "evaluate-failed" \
    "mrb readonly evaluate FAILED (observation surface degraded; report only, no recovery action authorized)" \
    '{"mode":"readonly-observation","instruction":"READ-ONLY observation only. Evaluate/binding failed via the guard launcher; report the degraded observation surface only. Bootstrap, proxy re-render and config changes are FORBIDDEN.","evaluate_failed":true}'
  exit 0
}
CONV=$(printf '%s' "$OUT" | jq -r '.converged')
DESIRED=$(printf '%s' "$OUT" | jq -r '.desired')
KEY=$(printf '%s' "$OUT" | jq -r '.key // "none"')
PAYLOAD=$(printf '%s' "$OUT" | jq -c '{mode:"readonly-observation",instruction:"READ-ONLY observation only. Bootstrap, proxy re-render and config changes are FORBIDDEN in this phase; report the divergence only. A first-install-pending divergence means the owner has not yet approved the first systemd-start; report it, never install/start.",desired,converged,divergences,first_install,termination,unit,watcher}')
if [ "$CONV" = "true" ]; then
  [ "${HATCH_HOOK_DRY_RUN:-0}" = "1" ] || rm -f "$STATE"
  silent "mrb converged desired=$DESIRED" "$PAYLOAD"
  exit 0
fi
FP=$(printf '%s' "$OUT" | jq -c '{desired,kinds:[.divergences[].kind]|sort,term:.termination.category}' | sha256sum | cut -c1-16)
suppress_or_wake "$FP" \
  "mrb readonly divergence $KEY desired=$DESIRED (report only, no recovery action authorized)" \
  "$PAYLOAD"
