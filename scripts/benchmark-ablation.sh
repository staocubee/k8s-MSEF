#!/usr/bin/env bash
# =============================================================================
# MSEFv2 component ablation, one configuration per invocation.
#
# This script does NOT reconfigure the cluster (removing admission webhooks or
# Falco is disruptive and must be done deliberately by the operator, with
# scripts/switch-ablation-config.sh; scripts/run-ablation-batch.sh does both in
# the randomised block order). It:
#   1. verifies the live cluster against the requested configuration with
#      scripts/verify_config.py and REFUSES to run on any mismatch
#      (--force overrides; the mismatch is then written into every child
#      run.json and analyze_latency.py / check_batch.py reject it)
#   2. runs the measurement harnesses
#        latency   every configuration; the first trial waits --settle-seconds
#                  (default 120) and every trial warms up until the latency is
#                  stable (bench_admission.py)
#        MBR, SPR, SMER, NPER
#                  EVERY configuration, C0 and C3 included: without the
#                  admission layer their values are the baseline (PSA and the
#                  CNI are not ablated), and the marginal contribution of the
#                  MSEF policies is the difference to that baseline
#        runtime   C3, C4, C5 only: C0, C1 and C2 have no runtime sensor, so
#                  there is nothing that could detect and no run is made
#      --latency-only skips everything but the latency trials (blocks 2..B)
#   3. writes an index run (ablation-<CFG>-<ts>/run.json) listing the child runs
# Any failing or INVALID child run makes this script exit non-zero.
#
# Sample sizes and seeds are flags and are recorded; only the settle time and
# the number of trials have defaults.
#
# Usage:
#   scripts/benchmark-ablation.sh C5 --psa restricted --client-location bench-vm \
#       --block 1 --requests N --warmup N [--trials 1] [--settle-seconds 120] \
#       --fuzz-seed N --fuzz-count N --spr-repeats N --nper-repeats N \
#       --runtime-repeats N --bootstrap-seed N [--benign-repeats N] \
#       [--extra-fuzz SEED:COUNT:SET ...] [--no-runtime] [--latency-only] [--force]
# --extra-fuzz adds one more MBR run per value (another seed, count and fuzzer
# operator set, see scripts/fuzz_manifests.py); the first MBR run, from
# --fuzz-seed with operator set v1, stays the one the composites use.
# --no-runtime skips the runtime suite (admission-only re-tests).
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${MSEF_PYTHON:-python3}"
USAGE="usage: benchmark-ablation.sh C0|C1|C2|C3|C4|C5 --psa LEVEL --client-location LOC --block N --requests N --warmup N [--trials N] [--settle-seconds S] [--fuzz-seed N --fuzz-count N --spr-repeats N --nper-repeats N] [--runtime-repeats N --bootstrap-seed N] [--benign-repeats N] [--latency-only] [--force]"
CFG="${1:?$USAGE}"; shift
PSA=""; LOC=""; BLOCK=""; REQUESTS=""; WARMUP=""; TRIALS=1; SETTLE=120; FUZZ_SEED=""; FUZZ_COUNT=""; SPR_REPEATS=""; NPER_REPEATS=""
RT_REPEATS=""; BOOT_SEED=""; BENIGN_REPEATS=1; FORCE=0; LATENCY_ONLY=0; EXTRA_FUZZ=(); NO_RUNTIME=0
while [[ $# -gt 0 ]]; do case "$1" in
  --psa) PSA="$2"; shift 2;; --client-location) LOC="$2"; shift 2;; --block) BLOCK="$2"; shift 2;;
  --requests) REQUESTS="$2"; shift 2;; --warmup) WARMUP="$2"; shift 2;; --trials) TRIALS="$2"; shift 2;;
  --settle-seconds) SETTLE="$2"; shift 2;;
  --fuzz-seed) FUZZ_SEED="$2"; shift 2;; --fuzz-count) FUZZ_COUNT="$2"; shift 2;; --spr-repeats) SPR_REPEATS="$2"; shift 2;;
  --nper-repeats) NPER_REPEATS="$2"; shift 2;;
  --runtime-repeats) RT_REPEATS="$2"; shift 2;; --bootstrap-seed) BOOT_SEED="$2"; shift 2;;
  --benign-repeats) BENIGN_REPEATS="$2"; shift 2;; --latency-only) LATENCY_ONLY=1; shift;; --force) FORCE=1; shift;;
  --extra-fuzz) EXTRA_FUZZ+=("$2"); shift 2;; --no-runtime) NO_RUNTIME=1; shift;;
  *) echo "unknown arg $1" >&2; echo "$USAGE" >&2; exit 2;; esac; done
req() { [[ -n "$2" ]] || { echo "missing $1" >&2; echo "$USAGE" >&2; exit 2; }; }
req --psa "$PSA"; req --client-location "$LOC"; req --block "$BLOCK"; req --requests "$REQUESTS"; req --warmup "$WARMUP"
case "$CFG" in C0|C1|C2) RUNTIME=0;; C3|C4|C5) RUNTIME=1;; *) echo "unknown config $CFG" >&2; exit 2;; esac
[[ "$NO_RUNTIME" == 1 ]] && RUNTIME=0
if [[ "$LATENCY_ONLY" == 0 ]]; then
  req --fuzz-seed "$FUZZ_SEED"; req --fuzz-count "$FUZZ_COUNT"; req --spr-repeats "$SPR_REPEATS"; req --nper-repeats "$NPER_REPEATS"
  if [[ "$RUNTIME" == 1 ]]; then req --runtime-repeats "$RT_REPEATS"; req --bootstrap-seed "$BOOT_SEED"; fi
fi

RESULTS_ROOT="$("$PY" "$SCRIPT_DIR/lib/msef_common.py" results-root)"; mkdir -p "$RESULTS_ROOT/runs"
export MSEF_RESULTS_ROOT="$RESULTS_ROOT"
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
step() { local name="$1"; shift; echo "[*] $CFG: $name"; if ! "$@"; then echo "[!] $name FAILED" >&2; FAILED+=("$name"); fi; sleep 1; }  # run ids have one-second resolution

for i in $(seq 1 "$TRIALS"); do
  S=0; [[ "$i" == 1 ]] && S="$SETTLE"
  step "latency trial $i/$TRIALS" "$PY" "$SCRIPT_DIR/bench_admission.py" --config "$CFG" --requests "$REQUESTS" --warmup "$WARMUP" \
    --client-location "$LOC" --trial "$i" --block "$BLOCK" --settle-seconds "$S"
done
if [[ "$LATENCY_ONLY" == 0 ]]; then
  step "MBR" "$PY" "$SCRIPT_DIR/measure_admission.py" mbr --config "$CFG" --seed "$FUZZ_SEED" --count "$FUZZ_COUNT"
  for X in ${EXTRA_FUZZ[@]+"${EXTRA_FUZZ[@]}"}; do
    IFS=: read -r XS XC XO <<<"$X"
    [[ -n "$XS" && -n "$XC" && ( "$XO" == v1 || "$XO" == v2 ) ]] || { echo "bad --extra-fuzz '$X' (SEED:COUNT:v1|v2)" >&2; exit 2; }
    step "MBR seed $XS ($XO, $XC mutants)" "$PY" "$SCRIPT_DIR/measure_admission.py" mbr --config "$CFG" --seed "$XS" --count "$XC" --operator-set "$XO"
  done
  step "SPR" "$PY" "$SCRIPT_DIR/measure_admission.py" spr --config "$CFG" --repeats "$SPR_REPEATS"
  step "SMER" "$PY" "$SCRIPT_DIR/measure_admission.py" smer --config "$CFG"
  step "NPER" "$PY" "$SCRIPT_DIR/measure_network.py" --config "$CFG" --repeats "$NPER_REPEATS"
  if [[ "$RUNTIME" == 1 ]]; then
    step "runtime suite" "$SCRIPT_DIR/run-runtime-suite.sh" --config-label "$CFG" --repeats "$RT_REPEATS" \
      --bootstrap-seed "$BOOT_SEED" --benign-repeats "$BENIGN_REPEATS"
  fi
fi

CHILDREN="$(comm -13 <(echo "$BEFORE" | sort) <(ls "$RESULTS_ROOT/runs" | sort) | jq -R . | jq -s .)"
GIT_COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
GIT_DIRTY="$(git -C "$ROOT" status --porcelain -- . ':(exclude)results' | wc -l | tr -d ' ')"
NFP="$("$PY" "$SCRIPT_DIR/lib/msef_common.py" is-rehearsal)"
jq -n --arg id "$IDX_ID" --arg cfg "$CFG" --argjson abl "$MSEF_ABLATION_JSON" --argjson children "$CHILDREN" \
  --arg failed "$(IFS=';'; echo "${FAILED[*]:-}")" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commit "$GIT_COMMIT" --argjson dirty "$GIT_DIRTY" --arg batch "${MSEF_BATCH_ID:-}" \
  --argjson latency_only "$LATENCY_ONLY" --arg root "$RESULTS_ROOT" --argjson nfp "$NFP" \
  --arg argv "psa=$PSA client_location=$LOC block=$BLOCK requests=$REQUESTS warmup=$WARMUP trials=$TRIALS settle_seconds=$SETTLE fuzz_seed=$FUZZ_SEED fuzz_count=$FUZZ_COUNT spr_repeats=$SPR_REPEATS nper_repeats=$NPER_REPEATS runtime_repeats=$RT_REPEATS bootstrap_seed=$BOOT_SEED benign_repeats=$BENIGN_REPEATS latency_only=$LATENCY_ONLY no_runtime=$NO_RUNTIME extra_fuzz=${EXTRA_FUZZ[*]:-} force=$FORCE" \
  '{kind:"ablation-index", run_id:$id, config:$cfg, block:$abl.block, latency_only:($latency_only == 1), ablation:$abl, arguments:$argv,
    child_runs:$children, failed_steps:($failed | split(";") | map(select(. != ""))), finished:$finished,
    git:{commit:$commit, uncommitted_files:$dirty}, batch:(if $batch == "" then null else $batch end),
    not_for_publication:$nfp, results_root:$root}' > "$IDX_DIR/run.json"
if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "[!] $CFG finished with failed steps: ${FAILED[*]} (index: $IDX_DIR/run.json)" >&2; exit 1
fi
echo "[+] $CFG complete. Index: $IDX_DIR/run.json"
