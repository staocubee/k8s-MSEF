#!/usr/bin/env bash
# =============================================================================
# Offline rehearsal of the whole harness against tests/fake_kubectl.py.
#
# NOT A CLUSTER REHEARSAL. Docker and kind were not available where this was
# written, so this only proves that the scripts run, parse each other's files
# and enforce their validity gates. Every observation is fabricated; all output
# goes to results/rehearsal/ (gitignored) and is marked not_for_publication.
#
# Not covered here (needs a real API server): bench_admission.py,
# stress_runtime.py, Falco rule loading, real admission messages, Calico.
#
# Usage: tests/rehearse_offline.sh [--with-isolation]   (adds about 5 minutes)
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v cygpath >/dev/null 2>&1 && ROOT="$(cygpath -m "$ROOT")"   # Git Bash on Windows: native path for Python
export MSEF_PYTHON="${MSEF_PYTHON:-python3}"
export MSEF_RESULTS_ROOT="$ROOT/results/rehearsal"
export MSEF_FAKE_STATE="$MSEF_RESULTS_ROOT/.fake-state"
export MSEF_KUBECTL="$MSEF_PYTHON $ROOT/tests/fake_kubectl.py"
rm -rf "$MSEF_RESULTS_ROOT"; mkdir -p "$MSEF_FAKE_STATE"
printf '%s\n' "# REHEARSAL OUTPUT - NOT FOR PUBLICATION" "" \
  "Produced by tests/rehearse_offline.sh against a scripted fake kubectl." \
  "Every number in this directory is fabricated test data." > "$MSEF_RESULTS_ROOT/README.md"
S="$ROOT/scripts"; P="$MSEF_PYTHON"
say() { echo; echo "##### $*"; }
expect_fail() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then echo "[REHEARSAL FAIL] expected failure: $what"; exit 1; else echo "[ok] refused as expected: $what"; fi; }

# Every harness run below records this batch id, so the batch tools can be exercised too.
export MSEF_BATCH_ID="batch-OFFLINE"; BATCH_DIR="$MSEF_RESULTS_ROOT/runs/$MSEF_BATCH_ID"; mkdir -p "$BATCH_DIR"
"$P" - "$BATCH_DIR" "$ROOT" <<'PY'
import json, subprocess, sys
commit = subprocess.run(["git", "-C", sys.argv[2], "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
json.dump({"kind": "batch", "batch_id": "batch-OFFLINE", "git_commit": commit, "publication": False, "not_for_publication": True,
           "allow_dirty": True, "configs": ["C5"], "excluded_runs": []}, open(sys.argv[1] + "/batch.json", "w"), indent=2)
PY
say "batch preflight (offline: no cluster, dirty tree allowed)"
"$P" "$S/check_batch.py" preflight --skip-cluster --allow-dirty | jq -c '{passed, checks: [.checks[] | {check, passed}]}' || true
expect_fail "preflight refuses a publication batch from a rehearsal root" "$P" "$S/check_batch.py" preflight --skip-cluster --publication
say "verify_config C5"; "$P" "$S/verify_config.py" C5 --psa restricted | jq '{config, verified, mismatches}'
expect_fail "verify_config C2 on a C5 cluster" "$P" "$S/verify_config.py" C2 --psa restricted
expect_fail "verify_config C5 with wrong PSA" "$P" "$S/verify_config.py" C5 --psa none
expect_fail "benchmark-ablation refuses on mismatch" "$S/benchmark-ablation.sh" C0 --psa none --client-location remote --block 1 --requests 5 --warmup 1 --trials 1 --latency-only
say "schedule"; "$P" "$S/ablation_schedule.py" --seed 1 --blocks 2
say "MBR, strict error gate (must be INVALID: one injected TLS error)"
expect_fail "MBR with an ERROR outcome at --max-error-rate 0" "$P" "$S/measure_admission.py" mbr --config C5 --seed 1 --count 40
[[ ! -e "$MSEF_RESULTS_ROOT/json/mbr.json" ]] || { echo "[REHEARSAL FAIL] invalid MBR was published"; exit 1; }
sleep 1
say "MBR"; "$P" "$S/measure_admission.py" mbr --config C5 --seed 1 --count 40 --max-error-rate 0.05 | jq '{valid, blocked_by_intended_policy, blocked_by_unintended_policy, bypassed, errors, evaluated, blocked_by}'
say "SPR"; "$P" "$S/measure_admission.py" spr --config C5 --repeats 2 | jq '{valid, rejected_by_signature_policy, evaluated, out_of_scope_admitted}'
say "SMER"; "$P" "$S/measure_admission.py" smer --config C5 | jq '{valid, blocked_by_intended_policy, evaluated, positive_controls, by_set}'
say "NPER"; "$P" "$S/measure_network.py" --config C5 --repeats 2 --settle 0 | jq '{valid, enforced, block_tests, positive_controls}'
say "PES"; "$P" "$S/compute_composites.py" pes | jq '{metric, score}'
say "quarantine probe"; "$P" "$S/probe_quarantine.py" --config C5 --attempts 2 --settle 0 | head -14
say "runtime suite"; "$S/run-runtime-suite.sh" --config-label C5 --repeats 2 --observe 2 --benign-sec 1 --bootstrap-seed 7 --bootstrap-B 500
say "DES"; "$P" "$S/compute_composites.py" des | jq '{metric, score}'
for m in mttd fpr rrsr; do "$S/measure-$m.sh" >/dev/null; done; echo "[ok] report wrappers"
if [[ "${1:-}" == "--with-isolation" ]]; then
  say "isolation-probe run (KRE hold)"
  MSEF_FAKE_BEHAVIOUR="$ROOT/tests/fake_behaviour_hold.json" "$S/run-runtime-suite.sh" --config-label C5 --repeats 1 --observe 28 \
    --no-benign --isolation-probe --min-hold 8 --bootstrap-seed 7 --bootstrap-B 500
  jq '{isolated, conclusive, score, verdicts}' "$MSEF_RESULTS_ROOT/json/isolation.json"
fi
say "synthetic latency trials -> analysis"; "$P" "$ROOT/tests/make_synthetic_bench.py"
"$P" "$S/analyze_latency.py" --baseline-config C0 --bootstrap-B 500 --bootstrap-seed 7 "$MSEF_RESULTS_ROOT"/runs/bench-* > /dev/null
expect_fail "analysis refuses when no explicit input is named" "$P" "$S/analyze_latency.py" --baseline-config C0 --bootstrap-B 500 --bootstrap-seed 7
say "stability gate of the latency warm-up (pure function)"
"$P" - "$S" <<'PY'
import random, sys
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[1] + "/lib")
from bench_admission import is_stable
random.seed(1)
bimodal = [random.choice([4.0, 150.0]) for _ in range(200)]; flat = [4 + random.random() * 0.3 for _ in range(60)]
assert not is_stable(bimodal, 20, 0.10) and is_stable(flat, 20, 0.10) and is_stable(bimodal + flat, 20, 0.10) and not is_stable(flat[:30], 20, 0.10)
print("[ok] bimodal warm-up is not stable; flat warm-up is; too few samples are not")
PY
say "batch: composites, audit, tables"
"$P" "$S/compute_composites.py" batch "$BATCH_DIR"
"$P" "$S/check_batch.py" audit "$BATCH_DIR" --require C5 > /dev/null || echo "[ok] audit reports problems for the fabricated batch (no ablation index, injected failures)"
jq -c '{passed, n_problems: (.problems | length)}' "$BATCH_DIR/audit.json"
expect_fail "exporter refuses a batch whose audit failed" "$P" "$S/export_results_tables.py" --batch "$BATCH_DIR" --out "$MSEF_RESULTS_ROOT/manuscript-tables-batch.md"
"$P" "$S/export_results_tables.py" --batch "$BATCH_DIR" --out "$MSEF_RESULTS_ROOT/manuscript-tables-batch.md" --allow-failed-audit
say "tables"
expect_fail "exporter refuses to write rehearsal data outside results/rehearsal" "$P" "$S/export_results_tables.py" --all-runs --out "$ROOT/results/manuscript-tables.md" --allow-mixed-commits
expect_fail "exporter refuses runs from more than one commit" "$P" "$S/export_results_tables.py" --all-runs --out "$MSEF_RESULTS_ROOT/manuscript-tables.md"
"$P" "$S/export_results_tables.py" --all-runs --out "$MSEF_RESULTS_ROOT/manuscript-tables.md" --allow-mixed-commits
echo; echo "[+] offline rehearsal finished: $MSEF_RESULTS_ROOT (not for publication)"
