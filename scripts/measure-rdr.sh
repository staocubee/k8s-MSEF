#!/usr/bin/env bash
# Runs the Layer 4 runtime suite ONCE. It produces RDR, MTTD, RRSR, MTTC and OFPR
# together from the same events; measure-mttd/-fpr/-rrsr.sh only print them.
# Usage: measure-rdr.sh --config-label C5 --repeats N --bootstrap-seed N [...]
set -euo pipefail
exec "$(dirname "$0")/run-runtime-suite.sh" "$@"
