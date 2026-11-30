#!/usr/bin/env bash
# IES is defined as SPR; this runs the SPR measurement, which also writes ies.json.
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/measure_admission.py" spr "$@"
