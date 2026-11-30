#!/usr/bin/env bash
# =============================================================================
# MSEFv2 component ablation, one configuration per invocation.
#
# This script does NOT reconfigure the cluster (removing admission webhooks or
# Falco is disruptive and must be done deliberately by the operator). It:
#   1. verifies the live cluster against the requested configuration with
#      scripts/verify_config.py and REFUSES to run on any mismatch
#      (--force overrides; the mismatch is then written into every child
#      run.json and analyze_latency.py / export_results_tables.py reject it)
#   2. runs the measurement harnesses that apply to that configuration
#   3. writes an index run (ablation-<CFG>-<ts>/run.json) listing the child runs
# Any failing or INVALID child run makes this script exit non-zero.
#
# Every count is a flag and is recorded; there are no built-in defaults for
# sample sizes or seeds.
#
# Usage:
#   scripts/benchmark-ablation.sh C5 --psa restricted --client-location bench-vm \
#       --block 1 --requests N --warmup N --trials N \
#       --fuzz-seed N --fuzz-count N --spr-repeats N \
#       --runtime-repeats N --bootstrap-seed N [--benign-repeats N] [--force]
# Run the configurations in the order given by scripts/ablation_schedule.py.
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${MSEF_PYTHON:-python3}"
USAGE="usage: benchmark-ablation.sh C0|C1|C2|C3|C4|C5 --psa LEVEL --client-location LOC --block N --requests N --warmup N --trials N [--fuzz-seed N --fuzz-count N --spr-repeats N] [--runtime-repeats N --bootstrap-seed N] [--benign-repeats N] [--force]"
CFG="${1:?$USAGE}"; shift
PSA=""; LOC=""; BLOCK=""; REQUESTS=""; WARMUP=""; TRIALS=""; FUZZ_SEED=""; FUZZ_COUNT=""; SPR_REPEATS=""
RT_REPEATS=""; BOOT_SEED=""; BENIGN_REPEATS=1; FORCE=0
while [[ $# -gt 0 ]]; do case "$1" in
  --psa) PSA="$2"; shift 2;; --client-location) LOC="$2"; shift 2;; --block) BLOCK="$2"; shift 2;;
  --requests) REQUESTS="$2"; shift 2;; --warmup) WARMUP="$2"; shift 2;; --trials) TRIALS="$2"; shift 2;;
  --fuzz-seed) FUZZ_SEED="$2"; shift 2;; --fuzz-count) FUZZ_COUNT="$2"; shift 2;; --spr-repeats) SPR_REPEATS="$2"; shift 2;;
  --runtime-repeats) RT_REPEATS="$2"; shift 2;; --bootstrap-seed) BOOT_SEED="$2"; shift 2;;
  --benign-repeats) BENIGN_REPEATS="$2"; shift 2;; --force) FORCE=1; shift;;
  *) echo "unknown arg $1" >&2; echo "$USAGE" >&2; exit 2;; esac; done
req() { [[ -n "$2" ]] || { echo "missing $1" >&2; echo "$USAGE" >&2; exit 2; }; }
req --psa "$PSA"; req --client-location "$LOC"; req --block "$BLOCK"; req --requests "$REQUESTS"; req --warmup "$WARMUP"; req --trials "$TRIALS"
case "$CFG" in C0|C1) ADMISSION=0; RUNTIME=0;; C2) ADMISSION=1; RUNTIME=0;; C3) ADMISSION=0; RUNTIME=1;;
  C4|C5) ADMISSION=1; RUNTIME=1;; *) echo "unknown config $CFG" >&2; exit 2;; esac
if [[ "$ADMISSION" == 1 ]]; then req --fuzz-seed "$FUZZ_SEED"; req --fuzz-count "$FUZZ_COUNT"; req --spr-repeats "$SPR_REPEATS"; fi
if [[ "$RUNTIME" == 1 ]]; then req --runtime-repeats "$RT_REPEATS"; req --bootstrap-seed "$BOOT_SEED"; fi

RESULTS_ROOT="${MSEF_RESULTS_ROOT:-$ROOT/results}"; mkdir -p "$RESULTS_ROOT/runs"
VERIFY_RC=0
VERIFY="$("$PY" "$SCRIPT_DIR/verify_config.py" "$CFG" --psa "$PSA")" || VERIFY_RC=$?
echo "$VERIFY" | jq '{config, verified, mismatches, error}'
if [[ "$VERIFY_RC" == 2 ]]; then echo "[!] cluster state could not be determined; refusing to run" >&2; exit 1; fi
if [[ "$VERIFY_RC" != 0 ]]; then
  echo "[!] cluster does not match $CFG (see mismatches above)" >&2
  [[ "$FORCE" == 1 ]] || { echo "    reconfigure the cluster, or pass --force (recorded; forced runs are rejected by the analysis)" >&2; exit 1; }
fi
MSEF_ABLATION_JSON="$(jq -c --argjson forced "$FORCE" --argjson block "$BLOCK" \
  '{config, verified, forced: ($forced == 1), mismatches, psa_expected, block: $block, checked_at}' <<<"$VERIFY")"
export MSEF_ABLATION_JSON

IDX_ID="ablation-$CFG-$(date -u +%Y%m%dT%H%M%SZ)"; IDX_DIR="$RESULTS_ROOT/runs/$IDX_ID"; mkdir "$IDX_DIR"
echo "$VERIFY" > "$IDX_DIR/verify_config.json"
BEFORE="$(ls "$RESULTS_ROOT/runs")"
FAILED=()
step() { local name="$1"; shift; echo "[*] $CFG: $name"; if ! "$@"; then echo "[!] $name FAILED" >&2; FAILED+=("$name"); fi; }

for i in $(seq 1 "$TRIALS"); do
  step "latency trial $i/$TRIALS" "$PY" "$SCRIPT_DIR/bench_admission.py" --config "$CFG" --requests "$REQUESTS" --warmup "$WARMUP" \
    --client-location "$LOC" --trial "$i" --block "$BLOCK"
  sleep 1   # run ids have one-second resolution
done
if [[ "$ADMISSION" == 1 ]]; then
  step "MBR" "$PY" "$SCRIPT_DIR/measure_admission.py" mbr --config "$CFG" --seed "$FUZZ_SEED" --count "$FUZZ_COUNT"
  step "SPR" "$PY" "$SCRIPT_DIR/measure_admission.py" spr --config "$CFG" --repeats "$SPR_REPEATS"
fi
if [[ "$RUNTIME" == 1 ]]; then
  step "runtime suite" "$SCRIPT_DIR/run-runtime-suite.sh" --config-label "$CFG" --repeats "$RT_REPEATS" \
    --bootstrap-seed "$BOOT_SEED" --benign-repeats "$BENIGN_REPEATS"
fi

CHILDREN="$(comm -13 <(echo "$BEFORE" | sort) <(ls "$RESULTS_ROOT/runs" | sort) | jq -R . | jq -s .)"
jq -n --arg id "$IDX_ID" --arg cfg "$CFG" --argjson abl "$MSEF_ABLATION_JSON" --argjson children "$CHILDREN" \
  --arg failed "$(IFS=';'; echo "${FAILED[*]:-}")" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg argv "psa=$PSA client_location=$LOC block=$BLOCK requests=$REQUESTS warmup=$WARMUP trials=$TRIALS fuzz_seed=$FUZZ_SEED fuzz_count=$FUZZ_COUNT spr_repeats=$SPR_REPEATS runtime_repeats=$RT_REPEATS bootstrap_seed=$BOOT_SEED benign_repeats=$BENIGN_REPEATS force=$FORCE" \
  '{kind:"ablation-index", run_id:$id, config:$cfg, ablation:$abl, arguments:$argv, child_runs:$children,
    failed_steps:($failed | split(";") | map(select(. != ""))), finished:$finished}' > "$IDX_DIR/run.json"
if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "[!] $CFG finished with failed steps: ${FAILED[*]} (index: $IDX_DIR/run.json)" >&2; exit 1
fi
echo "[+] $CFG complete. Index: $IDX_DIR/run.json"
