#!/usr/bin/env bash
# =============================================================================
# One complete measurement batch at ONE git commit: preflight, Layer 1, every
# ablation configuration in randomised complete blocks, quarantine probes,
# stress runs, composites, latency analysis, audit and the manuscript tables.
#
#   scripts/run-ablation-batch.sh --profile scripts/profiles/rehearsal.env
#   MSEF_PUBLICATION=1 scripts/run-ablation-batch.sh --profile scripts/profiles/publication.env
#   scripts/run-ablation-batch.sh --profile ... --resume <results_root>/runs/batch-<ts>
#
# What it does, in order:
#   1. check_batch.py preflight: clean tree, HEAD == upstream, Argo CD synced to
#      HEAD, results root matches the profile (publication or rehearsal). A
#      publication batch is refused on any failure; --allow-dirty is accepted
#      for rehearsals only and is recorded.
#   2. writes runs/batch-<ts>/batch.json (commit, profile, block order) and
#      exports MSEF_BATCH_ID, which every harness records in its run.json.
#   3. Layer 1 (pre-deployment scanners), at the same commit.
#   4. for every block, every configuration in the block's random order:
#        switch-ablation-config.sh <cfg>, then benchmark-ablation.sh <cfg>.
#      Block FUNCTIONAL_BLOCK also runs MBR, SPR, SMER, NPER, the runtime suite
#      (C3-C5), the standalone quarantine probe, and in C5 the KRE-driven
#      isolation probe and the stress runs. The other blocks are latency only.
#      A failed step is repeated once; the failed attempt is taken out of the
#      batch (kept on disk, listed in batch.json excluded_runs).
#   5. back to C5, composites, latency analysis (trials of this batch only),
#      check_batch.py audit, export_results_tables.py --batch.
# Before every step it checks that HEAD and the tree are unchanged.
#
# The profile is a shell file of KEY=value lines (see scripts/profiles/).
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${MSEF_PYTHON:-python3}"
PROFILE=""; ALLOW_DIRTY=0; RESUME=""; SKIP_CLUSTER_PREFLIGHT=0
while [[ $# -gt 0 ]]; do case "$1" in
  --profile) PROFILE="$2"; shift 2;; --allow-dirty) ALLOW_DIRTY=1; shift;; --resume) RESUME="$2"; shift 2;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done
[[ -f "$PROFILE" ]] || { echo "usage: run-ablation-batch.sh --profile FILE [--allow-dirty] [--resume BATCH_DIR]" >&2; exit 2; }
# shellcheck disable=SC1090
set -a; . "$PROFILE"; set +a
for v in PUBLICATION CONFIGS BLOCKS SCHEDULE_SEED FUNCTIONAL_BLOCK PSA CLIENT_LOCATION REQUESTS WARMUP SETTLE_SECONDS FUZZ_SEED FUZZ_COUNT \
         SPR_REPEATS NPER_REPEATS RUNTIME_REPEATS BENIGN_REPEATS BOOTSTRAP_SEED BOOTSTRAP_B PROBE_ATTEMPTS ISOLATION_REPEATS \
         ISOLATION_HOLD_SEC STRESS STRESS_DURATION STRESS_POD_TTL LAYER1 BASELINE_CONFIG; do
  [[ -n "${!v+x}" ]] || { echo "[!] profile $PROFILE does not set $v" >&2; exit 2; }
done
if [[ "$PUBLICATION" == 1 ]]; then
  [[ "${MSEF_PUBLICATION:-}" == 1 ]] || { echo "[!] a publication profile needs MSEF_PUBLICATION=1 in the environment" >&2; exit 2; }
  [[ "$ALLOW_DIRTY" == 0 ]] || { echo "[!] --allow-dirty is not accepted for a publication batch" >&2; exit 2; }
else
  [[ "${MSEF_PUBLICATION:-}" != 1 ]] || { echo "[!] MSEF_PUBLICATION=1 with a rehearsal profile; unset it" >&2; exit 2; }
fi
RESULTS_ROOT="$("$PY" "$SCRIPT_DIR/lib/msef_common.py" results-root)"
export MSEF_RESULTS_ROOT="$RESULTS_ROOT"; RUNS="$RESULTS_ROOT/runs"; mkdir -p "$RUNS"
say() { echo "### $(date -u +%H:%M:%SZ) $*"; }

# ---- 1. preflight ------------------------------------------------------------
PF_ARGS=(); [[ "$PUBLICATION" == 1 ]] && PF_ARGS+=(--publication); [[ "$ALLOW_DIRTY" == 1 ]] && PF_ARGS+=(--allow-dirty)
PREFLIGHT="$("$PY" "$SCRIPT_DIR/check_batch.py" preflight ${PF_ARGS[@]+"${PF_ARGS[@]}"})" || { echo "$PREFLIGHT"; echo "[!] preflight failed: no batch was started" >&2; exit 1; }
COMMIT="$(jq -r .git_commit <<<"$PREFLIGHT")"
same_commit() {
  local now dirty
  now="$(git -C "$ROOT" rev-parse HEAD)"; dirty="$(git -C "$ROOT" status --porcelain -- . ':(exclude)results' | wc -l | tr -d ' ')"
  [[ "$now" == "$COMMIT" ]] || { echo "[!] HEAD changed during the batch ($COMMIT -> $now): stopping" >&2; exit 1; }
  [[ "$dirty" == 0 || "$ALLOW_DIRTY" == 1 ]] || { echo "[!] the working tree became dirty during the batch: stopping" >&2; git -C "$ROOT" status --short >&2; exit 1; }
}

# ---- 2. batch directory --------------------------------------------------------
if [[ -n "$RESUME" ]]; then
  BATCH_DIR="$(cd "$RESUME" && pwd)"; BATCH_ID="$(jq -r .batch_id "$BATCH_DIR/batch.json")"
  [[ "$(jq -r .git_commit "$BATCH_DIR/batch.json")" == "$COMMIT" ]] || { echo "[!] cannot resume: the batch was started at another commit" >&2; exit 1; }
  say "resuming $BATCH_ID"
else
  BATCH_ID="batch-$(date -u +%Y%m%dT%H%M%SZ)"; BATCH_DIR="$RUNS/$BATCH_ID"; mkdir "$BATCH_DIR"
  SCHEDULE="$("$PY" - "$SCHEDULE_SEED" "$BLOCKS" $CONFIGS <<'PYEOF'
import json, random, sys
rng = random.Random(int(sys.argv[1])); cfgs = sys.argv[3:]; out = []
for b in range(1, int(sys.argv[2]) + 1):
    o = cfgs[:]; rng.shuffle(o); out.append({"block": b, "order": o})
print(json.dumps(out))
PYEOF
)"
  jq -n --arg id "$BATCH_ID" --arg commit "$COMMIT" --argjson pub "$PUBLICATION" --argjson dirty "$ALLOW_DIRTY" --argjson sched "$SCHEDULE" \
    --arg profile "$(basename "$PROFILE")" --arg profile_text "$(grep -v '^\s*#' "$PROFILE" | grep -v '^\s*$')" \
    --argjson preflight "$PREFLIGHT" --arg started "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg root "$RESULTS_ROOT" \
    '{kind:"batch", batch_id:$id, git_commit:$commit, publication:($pub == 1), not_for_publication:($pub != 1), allow_dirty:($dirty == 1),
      profile:$profile, profile_settings:($profile_text | split("\n")), configs:($sched[0].order | sort), schedule_seed_blocks:$sched,
      preflight:$preflight, results_root:$root, started:$started, finished:null, excluded_runs:[]}' > "$BATCH_DIR/batch.json"
  say "started $BATCH_ID at commit ${COMMIT:0:12}"
fi
export MSEF_BATCH_ID="$BATCH_ID"
LOGS="$BATCH_DIR/logs"; mkdir -p "$LOGS"

member() {  # member <prefix> [jq filter on run.json] -> 0 if a run of this batch matches
  local f; for f in "$RUNS"/$1-*/run.json; do [[ -f "$f" ]] || continue
    jq -e --arg b "$BATCH_ID" "(.batch == \$b) and (${2:-true})" "$f" >/dev/null 2>&1 && return 0; done; return 1; }
exclude() {  # exclude <run dir> <reason>: take a failed attempt (and its children) out of the batch, keep it on disk
  local d="$1" c; [[ -f "$d/run.json" ]] || return 0
  for c in $(jq -r '.child_runs[]? // empty' "$d/run.json") ""; do
    local x="$d"; [[ -n "$c" ]] && x="$RUNS/$c"; [[ -f "$x/run.json" ]] || continue
    jq --arg b "$BATCH_ID" --arg r "$2" '. + {batch:null, excluded_from_batch:$b, excluded_reason:$r}' "$x/run.json" > "$x/run.json.tmp" && mv "$x/run.json.tmp" "$x/run.json"
    jq --arg run "$(basename "$x")" --arg r "$2" '.excluded_runs += [{run:$run, reason:$r}]' "$BATCH_DIR/batch.json" > "$BATCH_DIR/batch.json.tmp" && mv "$BATCH_DIR/batch.json.tmp" "$BATCH_DIR/batch.json"
  done
}
newest() { ls -d "$RUNS"/$1-* 2>/dev/null | sort | tail -1; }
twice() {  # twice <name> <run prefix> <cmd...>: run, and once more if it failed (the failed attempt leaves the batch)
  local name="$1" prefix="$2" n; shift 2
  for n in 1 2; do
    same_commit; say "$name (attempt $n)"
    if "$@" > "$LOGS/$name.$n.log" 2>&1; then say "$name ok"; return 0; fi
    say "$name FAILED (log: $LOGS/$name.$n.log)"; tail -5 "$LOGS/$name.$n.log" | sed 's/^/    /'
    exclude "$(newest "$prefix")" "failed attempt $n of $name"; sleep 2
  done
  say "STOP: $name failed twice; fix the cause and continue with --resume $BATCH_DIR"
  [[ "${NOEXIT:-0}" == 1 ]] && return 1
  exit 1
}
switch_to() {
  same_commit; say "switch to $1"
  "$SCRIPT_DIR/switch-ablation-config.sh" "$1" > "$LOGS/switch-$2-$1.log" 2>&1 || { say "STOP: switch to $1 failed (log: $LOGS/switch-$2-$1.log)"; tail -5 "$LOGS/switch-$2-$1.log"; exit 1; }
}

# ---- home state ----------------------------------------------------------------
# Start every batch from a verified C5. On a freshly bootstrapped cluster Argo CD
# creates the KRE pod before Kyverno serves, so the pod has no image digest and
# cannot be deleted later (the first switch of batch-20261201T191225Z hung on
# exactly that); the C5 branch of the switch script recreates it through Kyverno.
if [[ -z "$RESUME" ]]; then
  switch_to C5 start
  "$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA" > "$LOGS/verify-start.json" || { say "STOP: the cluster is not in C5 at the start of the batch (see $LOGS/verify-start.json)"; exit 1; }
  # The policies of this commit, checked on the live C5 cluster before anything is measured:
  #   they are the ones deployed; the platform's own ClusterRoles are covered by the exemptions
  #   and no exact-name exemption is unused; nothing that must be admitted is rejected.
  "$PY" "$SCRIPT_DIR/verify_policy_state.py" "$ROOT/k8s/policies" --label "start of $BATCH_ID" --out "$BATCH_DIR/policy-state-start.json" > "$LOGS/policy-state-start.log" 2>&1     || { say "STOP: the live policies are not those of this commit (see $BATCH_DIR/policy-state-start.json)"; tail -12 "$LOGS/policy-state-start.log"; exit 1; }
  "$PY" "$SCRIPT_DIR/audit_clusterrole_exemptions.py" --out "$BATCH_DIR/clusterrole-exemption-audit.json" > "$LOGS/clusterrole-exemption-audit.log" 2>&1     || { say "STOP: ClusterRole exemption audit failed (see $LOGS/clusterrole-exemption-audit.log)"; head -12 "$LOGS/clusterrole-exemption-audit.log"; exit 1; }
  "$SCRIPT_DIR/check-overblocking.sh" "$BATCH_DIR/overblocking-start.txt" || { say "STOP: over-blocking check failed (see $BATCH_DIR/overblocking-start.txt)"; grep REJECTED "$BATCH_DIR/overblocking-start.txt" | head -5; exit 1; }
  say "policies verified: $(jq -r .summary "$BATCH_DIR/policy-state-start.json"); $(tail -1 "$BATCH_DIR/overblocking-start.txt")"
fi
# Evidence for the "normalised" mutant class, once per batch, in C5 (the stored object is only returned when the request is admitted).
[[ -n "$RESUME" ]] || member normalisation-C5 || twice "normalisation-evidence" "normalisation-C5" "$PY" "$SCRIPT_DIR/record_normalisation.py" --config C5

# ---- 3. Layer 1 ----------------------------------------------------------------
if [[ "$LAYER1" == 1 ]] && ! member layer1; then
  same_commit; say "Layer 1"
  L1_DIR="$RUNS/layer1-$(date -u +%Y%m%dT%H%M%SZ)"
  if "$ROOT/pre-deployment/scripts/run-predeployment-evaluation.sh" --run-dir "$L1_DIR" > "$LOGS/layer1.log" 2>&1; then
    jq --arg b "$BATCH_ID" --argjson nfp "$([[ "$PUBLICATION" == 1 ]] && echo false || echo true)" '. + {batch:$b, kind:"layer1", not_for_publication:$nfp}' \
      "$L1_DIR/run.json" > "$L1_DIR/run.json.tmp" && mv "$L1_DIR/run.json.tmp" "$L1_DIR/run.json"
    say "Layer 1 ok"
  else say "STOP: Layer 1 failed (log: $LOGS/layer1.log)"; tail -8 "$LOGS/layer1.log"; exit 1; fi
fi

# ---- 4. blocks -----------------------------------------------------------------
ABL_COMMON=(--psa "$PSA" --client-location "$CLIENT_LOCATION" --requests "$REQUESTS" --warmup "$WARMUP" --trials 1 --settle-seconds "$SETTLE_SECONDS")
ABL_FULL=(--fuzz-seed "$FUZZ_SEED" --fuzz-count "$FUZZ_COUNT" --spr-repeats "$SPR_REPEATS" --nper-repeats "$NPER_REPEATS"
          --runtime-repeats "$RUNTIME_REPEATS" --bootstrap-seed "$BOOTSTRAP_SEED" --benign-repeats "$BENIGN_REPEATS")
# Optional profile settings: FUZZ_EXTRA="SEED:COUNT:SET ..." (more MBR runs per configuration),
# RUNTIME=0 (no runtime suite), PROBES=0 (no quarantine probe), STRESS_CONFIG=C4 (configuration
# in which the stress runs are made; default C5. Attack mode needs KRE: C4 or C5).
STRESS_CFG="${STRESS_CONFIG:-C5}"
[[ -z "$STRESS" || " $CONFIGS " == *" $STRESS_CFG "* ]] || { echo "[!] STRESS_CONFIG=$STRESS_CFG is not in CONFIGS" >&2; exit 2; }
for X in ${FUZZ_EXTRA:-}; do ABL_FULL+=(--extra-fuzz "$X"); done
[[ "${RUNTIME:-1}" == 1 ]] || ABL_FULL+=(--no-runtime)
for B in $(seq 1 "$BLOCKS"); do
  for CFG in $(jq -r --argjson b "$B" '.schedule_seed_blocks[] | select(.block == $b) | .order[]' "$BATCH_DIR/batch.json"); do
    FULL=0; [[ "$B" == "$FUNCTIONAL_BLOCK" ]] && FULL=1
    NEED_ABL=1; member "ablation-$CFG" "(.block == $B) and (.failed_steps == [])" && NEED_ABL=0
    NEED_EXTRA=0
    if [[ "$FULL" == 1 ]]; then
      [[ "${PROBES:-1}" == 0 ]] || member quarantine-probe "(.params.config == \"$CFG\")" || NEED_EXTRA=1
      if [[ "$CFG" == C5 ]]; then
        [[ "$ISOLATION_REPEATS" == 0 ]] || member "isolation-C5" || NEED_EXTRA=1
      fi
      if [[ "$CFG" == "$STRESS_CFG" ]]; then
        for S in $STRESS; do member "stress-$STRESS_CFG-${S%%:*}-${S##*:}pm" || NEED_EXTRA=1; done
      fi
    fi
    [[ "$NEED_ABL" == 1 || "$NEED_EXTRA" == 1 ]] || { say "block $B $CFG: already done"; continue; }
    switch_to "$CFG" "b$B"
    if [[ "$NEED_ABL" == 1 ]]; then
      if [[ "$FULL" == 1 ]]; then twice "ablation-b$B-$CFG" "ablation-$CFG" "$SCRIPT_DIR/benchmark-ablation.sh" "$CFG" --block "$B" "${ABL_COMMON[@]}" "${ABL_FULL[@]}"
      else twice "ablation-b$B-$CFG" "ablation-$CFG" "$SCRIPT_DIR/benchmark-ablation.sh" "$CFG" --block "$B" "${ABL_COMMON[@]}" --latency-only; fi
    fi
    [[ "$FULL" == 1 ]] || continue
    [[ "${PROBES:-1}" == 0 ]] || member quarantine-probe "(.params.config == \"$CFG\")" || \
      twice "quarantine-probe-$CFG" quarantine-probe "$PY" "$SCRIPT_DIR/probe_quarantine.py" --config "$CFG" --attempts "$PROBE_ATTEMPTS"
    if [[ "$CFG" == "$STRESS_CFG" ]]; then
      for S in $STRESS; do
        MODE="${S%%:*}"; RATE="${S##*:}"
        member "stress-$STRESS_CFG-$MODE-${RATE}pm" || twice "stress-$MODE-$RATE" "stress-$STRESS_CFG-$MODE-${RATE}pm" "$PY" "$SCRIPT_DIR/stress_runtime.py" \
          --config "$STRESS_CFG" --mode "$MODE" --rate-per-min "$RATE" --duration "$STRESS_DURATION" --pod-ttl "$STRESS_POD_TTL"
      done
    fi
    [[ "$CFG" == C5 ]] || continue
    if [[ "$ISOLATION_REPEATS" != 0 ]] && ! member "isolation-C5"; then
      # KRE must hold quarantined pods for the in-pod probes: set the hold on the
      # live Deployment with Argo CD self-heal paused, then let Argo CD restore it.
      same_commit; say "isolation probe: KRE hold ${ISOLATION_HOLD_SEC}s"
      # The two root applications must be paused as well: they self-heal the kre-handler Application
      # back to automated sync, which reverts the hold within seconds (batch-20261201T192556Z).
      for APP in dev-root-app dev-platform-root kre-handler; do
        kubectl -n argocd patch app "$APP" --type merge -p '{"spec":{"syncPolicy":{"automated":null}}}' >/dev/null
      done
      kubectl -n hardened set env deploy/msef-kre-handler "KRE_QUARANTINE_HOLD_SEC=$ISOLATION_HOLD_SEC" >/dev/null
      kubectl -n hardened rollout status deploy/msef-kre-handler --timeout=300s >/dev/null
      sleep 20   # the old pod must be gone before /healthz is read through deploy/...
      ISO_RC=0
      NOEXIT=1 twice "isolation-C5" "isolation-C5" "$SCRIPT_DIR/run-runtime-suite.sh" --config-label C5 --repeats "$ISOLATION_REPEATS" \
        --observe $((ISOLATION_HOLD_SEC + 30)) --no-benign --isolation-probe --min-hold 10 --bootstrap-seed "$BOOTSTRAP_SEED" || ISO_RC=$?
      kubectl apply -f "$ROOT/gitops/platform/dev/kre/application.yaml" >/dev/null
      "$SCRIPT_DIR/switch-ablation-config.sh" C5 > "$LOGS/switch-after-isolation.log" 2>&1 || { say "STOP: could not restore C5 after the isolation probe"; exit 1; }
      "$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA" > "$LOGS/verify-after-isolation.json" || { say "STOP: C5 not restored after the isolation probe (KRE hold?)"; exit 1; }
      [[ "$ISO_RC" == 0 ]] || exit "$ISO_RC"
    fi
  done
done

# ---- 5. home state, composites, analysis, audit, tables ------------------------
switch_to C5 final
"$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA" | jq -c '{config, verified, mismatches}'
same_commit
say "composites";  "$PY" "$SCRIPT_DIR/compute_composites.py" batch "$BATCH_DIR" > "$LOGS/composites.log" 2>&1 || { say "composites FAILED"; tail -5 "$LOGS/composites.log"; }
say "latency analysis"
"$PY" "$SCRIPT_DIR/analyze_latency.py" --baseline-config "$BASELINE_CONFIG" --bootstrap-B "$BOOTSTRAP_B" --bootstrap-seed "$BOOTSTRAP_SEED" \
  --batch "$BATCH_DIR" > "$LOGS/latency-analysis.log" 2>&1 || { say "latency analysis FAILED"; tail -5 "$LOGS/latency-analysis.log"; }
jq --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.finished = $t' "$BATCH_DIR/batch.json" > "$BATCH_DIR/batch.json.tmp" && mv "$BATCH_DIR/batch.json.tmp" "$BATCH_DIR/batch.json"
say "audit"; AUDIT_RC=0
"$PY" "$SCRIPT_DIR/check_batch.py" audit "$BATCH_DIR" > "$LOGS/audit.log" 2>&1 || AUDIT_RC=$?
jq '{passed, problems}' "$BATCH_DIR/audit.json"
TABLES="$RESULTS_ROOT/manuscript-tables.md"
if [[ "$AUDIT_RC" == 0 ]]; then
  "$PY" "$SCRIPT_DIR/export_results_tables.py" --batch "$BATCH_DIR" --out "$TABLES"
  say "done: $TABLES"; echo "BATCH_EXIT=0"
else
  # Tables of a failed batch are still written, for diagnosis, with the audit problems printed at the top.
  "$PY" "$SCRIPT_DIR/export_results_tables.py" --batch "$BATCH_DIR" --out "$TABLES" --allow-failed-audit --allow-mixed-commits || true
  say "AUDIT FAILED: $BATCH_DIR/audit.json. The tables carry the failure at the top and are not publishable."; echo "BATCH_EXIT=1"; exit 1
fi
