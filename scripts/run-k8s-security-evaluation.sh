#!/usr/bin/env bash
# =============================================================================
# One-shot C5 evaluation (everything on). For the ablation study use
# benchmark-ablation.sh per configuration instead; this driver exists for the
# CI workflow and for a single full pass.
#
# Every sample size and seed is a required flag. Any failing or INVALID step
# stops the run: partial results are never turned into a report.
#
# Usage: run-k8s-security-evaluation.sh --psa restricted --fuzz-seed N --fuzz-count N \
#          --spr-repeats N --nper-repeats N --runtime-repeats N --bootstrap-seed N
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${MSEF_PYTHON:-python3}"
PSA=""; FUZZ_SEED=""; FUZZ_COUNT=""; SPR_REPEATS=""; NPER_REPEATS=""; RT_REPEATS=""; BOOT_SEED=""
while [[ $# -gt 0 ]]; do case "$1" in
  --psa) PSA="$2"; shift 2;; --fuzz-seed) FUZZ_SEED="$2"; shift 2;; --fuzz-count) FUZZ_COUNT="$2"; shift 2;;
  --spr-repeats) SPR_REPEATS="$2"; shift 2;; --nper-repeats) NPER_REPEATS="$2"; shift 2;;
  --runtime-repeats) RT_REPEATS="$2"; shift 2;; --bootstrap-seed) BOOT_SEED="$2"; shift 2;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done
for v in PSA FUZZ_SEED FUZZ_COUNT SPR_REPEATS NPER_REPEATS RT_REPEATS BOOT_SEED; do
  [[ -n "${!v}" ]] || { echo "missing required flag for $v (see header)" >&2; exit 2; }
done
RESULTS_ROOT="${MSEF_RESULTS_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)/results$([[ "${MSEF_PUBLICATION:-}" == 1 ]] || echo /rehearsal)}"
step() { echo; echo "=== $1 ==="; shift; "$@"; }

step "Preflight" "$SCRIPT_DIR/preflight-cluster.sh"
VERIFY="$("$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA")" || { echo "$VERIFY" | jq '.mismatches, .error'; echo "[!] cluster is not in configuration C5" >&2; exit 1; }
MSEF_ABLATION_JSON="$(jq -c '{config, verified, forced: false, mismatches, psa_expected, block: null, checked_at}' <<<"$VERIFY")"
export MSEF_ABLATION_JSON
step "MBR"  "$PY" "$SCRIPT_DIR/measure_admission.py" mbr --config C5 --seed "$FUZZ_SEED" --count "$FUZZ_COUNT"
step "NPER" "$PY" "$SCRIPT_DIR/measure_network.py" --config C5 --repeats "$NPER_REPEATS"
step "SMER" "$PY" "$SCRIPT_DIR/measure_admission.py" smer --config C5
step "PES"  "$PY" "$SCRIPT_DIR/compute_composites.py" pes
step "SPR / IES" "$PY" "$SCRIPT_DIR/measure_admission.py" spr --config C5 --repeats "$SPR_REPEATS"
step "Runtime suite (RDR, MTTD, RRSR, MTTC, OFPR)" "$SCRIPT_DIR/run-runtime-suite.sh" --config-label C5 --repeats "$RT_REPEATS" --bootstrap-seed "$BOOT_SEED"
step "DES"  "$PY" "$SCRIPT_DIR/compute_composites.py" des
step "Tables" "$PY" "$SCRIPT_DIR/export_results_tables.py" --out "$RESULTS_ROOT/manuscript-tables.md"
echo; echo "[+] evaluation complete: $RESULTS_ROOT/manuscript-tables.md"
