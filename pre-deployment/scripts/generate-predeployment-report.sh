#!/usr/bin/env bash
#############################################################
# MSEF Layer 1 - render the comparison report
#
# usage: generate-predeployment-report.sh --run-dir DIR  (or LAYER1_RUN_DIR)
#
# Thin wrapper: recomputes the comparison from the raw scans, then renders
# <run-dir>/comparison/report.md from it. The report contains no literal
# values; every number comes from comparison.json.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup existing "$@"

"$LAYER1_PY" "$LAYER1_COMPARATOR" compare --run-dir "$LAYER1_RUN_DIR" --tools "$LAYER1_TOOLS"
exec "$LAYER1_PY" "$LAYER1_COMPARATOR" report --run-dir "$LAYER1_RUN_DIR" --tools "$LAYER1_TOOLS"
