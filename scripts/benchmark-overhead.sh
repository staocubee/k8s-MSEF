#!/usr/bin/env bash
# One admission-latency trial for the current cluster state; prefer benchmark-ablation.sh, which verifies the state first.
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/bench_admission.py"  "$@"
