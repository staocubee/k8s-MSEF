#!/usr/bin/env bash
#############################################################
# MSEF Layer 1 - Manifest Misconfiguration Detection Rate (MMDR)
#
# usage: measure-mmdr.sh --run-dir DIR      (or env LAYER1_RUN_DIR)
#
# Thin wrapper: the value is computed by compare_findings.py from the raw
# scanner output in <run-dir>/scans (finding IDs matched against
# pre-deployment/ground-truth; scan times read from the scan sidecars).
# Nothing is counted, defaulted or estimated in this script.
# Writes <run-dir>/comparison/metrics/mmdr.json and prints it.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup existing "$@"

exec "$LAYER1_PY" "$LAYER1_COMPARATOR" compare --run-dir "$LAYER1_RUN_DIR" \
    --tools "$LAYER1_TOOLS" --print-metric mmdr
