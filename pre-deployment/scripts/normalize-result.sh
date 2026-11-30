#!/usr/bin/env bash
#############################################################
# MSEF Layer 1 - dump the finding keys extracted from each raw scan
#
# usage: normalize-result.sh --run-dir DIR   (or env LAYER1_RUN_DIR)
#
# Thin wrapper around compare_findings.py normalize. Writes
# <run-dir>/comparison/normalized/<tool>.json. A missing, empty, {} or
# invalid raw scan is an error; nothing is substituted for it.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup existing "$@"

exec "$LAYER1_PY" "$LAYER1_COMPARATOR" normalize --run-dir "$LAYER1_RUN_DIR" \
    --tools "$LAYER1_TOOLS"
