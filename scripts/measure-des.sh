#!/usr/bin/env bash
# DES composite from one runtime run's RDR, RRSR, OFPR, MTTD (fails if any is missing).
# All counts and seeds are explicit flags (recorded in run.json); there are no defaults.
set -euo pipefail
exec "${MSEF_PYTHON:-python3}" "$(dirname "$0")/compute_composites.py" des "$@"
