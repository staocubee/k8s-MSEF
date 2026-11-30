#!/usr/bin/env bash
#############################################################
# MSEF Layer 1 - build the unified comparison document
#
# usage: build-result-json.sh --run-dir DIR  (or env LAYER1_RUN_DIR)
#
# Thin wrapper around compare_findings.py compare. Writes
# <run-dir>/comparison/comparison.json and comparison/metrics/*.json.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup existing "$@"

exec "$LAYER1_PY" "$LAYER1_COMPARATOR" compare --run-dir "$LAYER1_RUN_DIR" \
    --tools "$LAYER1_TOOLS"
