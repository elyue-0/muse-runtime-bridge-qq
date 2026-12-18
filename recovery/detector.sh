#!/usr/bin/env bash
# Candidate v2 hook detector: thin wrapper over reconcile.mjs.
# Env: MRB_UNIT, MRB_CONFIG, MRB_STATE_FILE (+ threshold overrides
# documented in reconcile.mjs). Exactly one silent/wake per run.
set -euo pipefail
source "$HATCH_HOOK_RUNTIME"
DIR="$(cd "$(dirname "$0")" && pwd)"
OUT=$(node "$DIR/reconcile.mjs" detector --unit "${MRB_UNIT:-mrb-host.service}" --config "${MRB_CONFIG:?MRB_CONFIG required}")
DECISION=$(printf '%s' "$OUT" | jq -r '.decision')
REASON=$(printf '%s' "$OUT" | jq -r '.reason')
PAYLOAD=$(printf '%s' "$OUT" | jq -c '.payload')
if [ "$DECISION" = "wake" ]; then
  wake "$REASON" "$PAYLOAD"
else
  silent "$REASON" "$PAYLOAD"
fi
