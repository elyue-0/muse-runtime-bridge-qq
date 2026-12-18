#!/usr/bin/env bash
# Candidate v2: thin wrapper over the reconciliation core.
# Usage: bootstrap.sh <unit-name> <canonical-unit-file> <config.json>
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
exec node "$DIR/reconcile.mjs" bootstrap --unit "$1" --canonical "$2" --config "$3"
