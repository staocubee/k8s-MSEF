#!/usr/bin/env bash
# Alias of measure-mbr.sh (kept for the runbook).
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/measure_admission.py" mbr "$@"
