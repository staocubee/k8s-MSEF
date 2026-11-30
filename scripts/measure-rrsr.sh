#!/usr/bin/env bash
# RRSR is produced by the runtime suite (measure-rdr.sh); this only prints it.
set -euo pipefail
source "$(dirname "$0")/lib/report_metric.sh"
report_metric "RRSR" "rrsr.json"
