#!/usr/bin/env bash
# NPER: NetworkPolicy enforcement with paired controls. Usage: measure-nper.sh --config C5 --repeats N
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/measure_network.py"  "$@"
