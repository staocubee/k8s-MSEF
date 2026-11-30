#!/usr/bin/env bash
# OFPR is produced by the runtime suite (measure-rdr.sh); this only prints it.
set -euo pipefail
source "$(dirname "$0")/lib/report_metric.sh"
report_metric "OFPR" "fpr.json"
