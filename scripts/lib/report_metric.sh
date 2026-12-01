#!/usr/bin/env bash
# Print a metric already produced by its harness; never re-measure, never impute.
report_metric() {
  local name="$1" root file
  root="${MSEF_RESULTS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/results$([[ "${MSEF_PUBLICATION:-}" == 1 ]] || echo /rehearsal)}"
  file="$root/json/$2"
  [[ -f "$file" ]] || { echo "[!] $name: $file not found - run its harness first" >&2; exit 1; }
  jq -e '.run_id and .git_commit' "$file" >/dev/null || { echo "[!] $name: $file carries no run_id/git_commit; not an MSEFv2 result" >&2; exit 1; }
  echo "[i] $name from run $(jq -r '.run_id' "$file")"
  jq . "$file"
}
