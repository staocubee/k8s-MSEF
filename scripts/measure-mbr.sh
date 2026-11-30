#!/usr/bin/env bash
# MBR: seeded mutation corpus + attributed admission oracle. Usage: measure-mbr.sh --config C5 --seed N --count N
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/measure_admission.py" mbr "$@"
