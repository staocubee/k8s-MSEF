#!/usr/bin/env bash
# SMER: secrets-management policies, attributed oracle. Usage: measure-smer.sh --config C5
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/measure_admission.py" smer "$@"
