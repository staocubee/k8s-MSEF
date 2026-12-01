#!/usr/bin/env bash
# =============================================================================
# MSEF runtime evaluation harness (Layer 4): RDR, MTTD, RRSR, MTTC, OFPR.
#
# For each scenario in k8s/runtime-tests/scenarios.tsv and each repetition:
#   1. re-apply the dedicated attack identity (msef-attack-sa + RoleBinding)
#   2. deploy the attack pod and stream its logs with runtime timestamps. The pod
#      prints MSEF_PROBE_PRE (connectivity before the attack), MSEF_ATTACK_START
#      (attack time, used for MTTD) and then one MSEF_PROBE line per second
#   3. observe for --observe seconds, then record the end state: pod present?,
#      quarantine NetworkPolicy present?, attack RoleBinding present?
#   4. clean up and wait until the pod is really gone
# Then the benign phase deploys each k8s/benign workload alone, waits until it
# is Ready and keeps it for --benign-sec seconds; one such period is one
# "benign window" (the OFPR denominator). A workload that never becomes Ready
# is recorded as an invalid window, never as an alert-free one.
# Finally it collects all Falco logs and the KRE audit log and computes metrics.
#
# The harness never deletes an attack pod before the observation window ends,
# so pod absence at the end of the window is attributable to KRE.
#
# Modes:
#   default            KRE_QUARANTINE_HOLD_SEC must be 0 (MTTC is only valid then)
#   --isolation-probe  KRE must hold quarantined pods (>= --min-hold s) so the
#                      in-pod probes can show that traffic is actually cut.
#                      MTTC/E2EML from such a run are not reported.
#
# It only touches objects in namespace "hardened" that it created, and
# NetworkPolicies labelled msef.security/quarantine=true.
#
# Usage: scripts/run-runtime-suite.sh --config-label C5 --repeats N
#          [--observe SEC] [--benign-sec SEC] [--benign-repeats N] [--no-benign]
#          [--kre expected|absent] [--isolation-probe] [--min-hold SEC]
#          [--skew-tolerance SEC] [--bootstrap-B N] [--bootstrap-seed N]
# Output: $MSEF_RESULTS_ROOT/runs/runtime-<label>-<ts>/ (default results/)
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${MSEF_PYTHON:-python3}"
k() { ${MSEF_KUBECTL:-kubectl} "$@"; }

REPEATS=""; OBSERVE_SEC=60; BENIGN_SEC=120; BENIGN_REPEATS=1; RUN_BENIGN=1; CONFIG_LABEL=""
KRE_EXPECT=""; PROBE_MODE=0; MIN_HOLD=10; SKEW_TOL=2; BOOT_B=10000; BOOT_SEED=""
READY_TIMEOUT=120
NS=hardened; FALCO_NS=falco; KRE_DEPLOY=msef-kre-handler
while [[ $# -gt 0 ]]; do case "$1" in
  --repeats) REPEATS="$2"; shift 2;; --observe) OBSERVE_SEC="$2"; shift 2;;
  --benign-sec) BENIGN_SEC="$2"; shift 2;; --benign-repeats) BENIGN_REPEATS="$2"; shift 2;;
  --no-benign) RUN_BENIGN=0; shift;; --config-label) CONFIG_LABEL="$2"; shift 2;;
  --kre) KRE_EXPECT="$2"; shift 2;; --isolation-probe) PROBE_MODE=1; shift;;
  --min-hold) MIN_HOLD="$2"; shift 2;; --skew-tolerance) SKEW_TOL="$2"; shift 2;;
  --bootstrap-B) BOOT_B="$2"; shift 2;; --bootstrap-seed) BOOT_SEED="$2"; shift 2;;
  --ready-timeout) READY_TIMEOUT="$2"; shift 2;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done
[[ -n "$REPEATS" ]] || { echo "--repeats N is required (it is recorded in run.json)" >&2; exit 2; }
[[ -n "$CONFIG_LABEL" ]] || { echo "--config-label is required (C3, C4 or C5)" >&2; exit 2; }
[[ -n "$BOOT_SEED" ]] || { echo "--bootstrap-seed N is required (it is recorded in run.json)" >&2; exit 2; }
if [[ -z "$KRE_EXPECT" ]]; then case "$CONFIG_LABEL" in
  C4|C5) KRE_EXPECT=expected;; C3) KRE_EXPECT=absent;;
  *) echo "--kre expected|absent is required for config label '$CONFIG_LABEL'" >&2; exit 2;; esac; fi
[[ "$KRE_EXPECT" == expected || "$KRE_EXPECT" == absent ]] || { echo "--kre must be expected or absent" >&2; exit 2; }
[[ "$PROBE_MODE" == 1 && "$KRE_EXPECT" != expected ]] && { echo "--isolation-probe needs KRE" >&2; exit 2; }

for c in jq "$PY"; do command -v "$c" >/dev/null || { echo "missing $c" >&2; exit 1; }; done
k get ns "$NS" >/dev/null
now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ; }

# ---- preconditions that would otherwise silently distort the metrics --------
FALCO_PODS="$(k get pods -n "$FALCO_NS" -l app.kubernetes.io/name=falco -o jsonpath='{.items[*].metadata.name}')"
[[ -n "$FALCO_PODS" ]] || { echo "[!] no Falco pods (label app.kubernetes.io/name=falco) in namespace $FALCO_NS" >&2; exit 1; }
falco_restarts() { k get pods -n "$FALCO_NS" -l app.kubernetes.io/name=falco -o json | jq -c '[.items[] | {pod: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?.restartCount] | add)}]'; }
kre_health() { k exec -n "$NS" "deploy/$KRE_DEPLOY" -- python -c "import urllib.request;print(urllib.request.urlopen('http://localhost:8080/healthz').read().decode())"; }
KRE_HEALTH=null
if [[ "$KRE_EXPECT" == expected ]]; then
  KRE_HEALTH="$(kre_health)" || { echo "[!] KRE /healthz not reachable but --kre expected" >&2; exit 1; }
  HOLD="$(jq -r '.quarantine_hold_seconds' <<<"$KRE_HEALTH")"
  [[ "$HOLD" != null ]] || { echo "[!] KRE does not report quarantine_hold_seconds (image older than v2.2.0?)" >&2; exit 1; }
  if [[ "$PROBE_MODE" == 1 ]]; then
    jq -e --argjson m "$MIN_HOLD" '.quarantine_hold_seconds >= $m' <<<"$KRE_HEALTH" >/dev/null || {
      echo "[!] --isolation-probe needs KRE_QUARANTINE_HOLD_SEC >= $MIN_HOLD (live value: $HOLD)" >&2; exit 1; }
    jq -e --argjson o "$OBSERVE_SEC" '.quarantine_hold_seconds + 20 <= $o' <<<"$KRE_HEALTH" >/dev/null || {
      echo "[!] --observe ($OBSERVE_SEC s) must exceed the KRE hold ($HOLD s) by at least 20 s" >&2; exit 1; }
  else
    jq -e '.quarantine_hold_seconds == 0' <<<"$KRE_HEALTH" >/dev/null || {
      echo "[!] KRE_QUARANTINE_HOLD_SEC is $HOLD; it must be 0 for MTTC/RRSR runs (use --isolation-probe for the hold run)" >&2; exit 1; }
  fi
elif k get deploy -n "$NS" "$KRE_DEPLOY" >/dev/null 2>&1; then
  echo "[!] --kre absent but deployment $KRE_DEPLOY exists in $NS" >&2; exit 1
fi

PREFIX="runtime-$CONFIG_LABEL"; [[ "$PROBE_MODE" == 1 ]] && PREFIX="isolation-$CONFIG_LABEL"
RUN_ID="$PREFIX-$(date -u +%Y%m%dT%H%M%SZ)"
RESULTS_ROOT="${MSEF_RESULTS_ROOT:-$ROOT/results}"
RUN_DIR="$RESULTS_ROOT/runs/$RUN_ID"
[[ ! -e "$RUN_DIR" ]] || { echo "[!] $RUN_DIR already exists" >&2; exit 1; }
mkdir -p "$RUN_DIR/scenarios" "$RUN_DIR/benign" "$RUN_DIR/falco"
RUN_START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
N_BENIGN=0; [[ "$RUN_BENIGN" == 1 ]] && N_BENIGN="$(find "$ROOT/k8s/benign" -maxdepth 1 -name '*.yaml' | wc -l | tr -d ' ')"
"$PY" "$SCRIPT_DIR/lib/msef_common.py" runmeta --kind runtime --run-id "$RUN_ID" --out "$RUN_DIR/run.json" \
  --param "config=\"$CONFIG_LABEL\"" --param "repeats=$REPEATS" --param "observe_seconds=$OBSERVE_SEC" \
  --param "benign_seconds_after_ready=$BENIGN_SEC" --param "benign_repeats=$BENIGN_REPEATS" \
  --param "benign_phase=$RUN_BENIGN" --param "benign_workloads=$N_BENIGN" --param "kre=\"$KRE_EXPECT\"" \
  --param "isolation_probe=$PROBE_MODE" --param "min_hold_seconds=$MIN_HOLD" --param "skew_tolerance_seconds=$SKEW_TOL" \
  --param "bootstrap_B=$BOOT_B" --param "bootstrap_seed=$BOOT_SEED" --param "ready_timeout_seconds=$READY_TIMEOUT" \
  --param "kre_healthz=$KRE_HEALTH" --param "falco_pods_at_start=$(falco_restarts)"
cp "$ROOT/k8s/runtime-tests/scenarios.tsv" "$RUN_DIR/"
echo "[*] run $RUN_ID -> $RUN_DIR"

cleanup_quarantine() { k delete networkpolicy -n "$NS" -l msef.security/quarantine=true --ignore-not-found >/dev/null; }
wait_gone() { k wait --for=delete "pod/$1" -n "$NS" --timeout=90s >/dev/null 2>&1 || ! k get pod -n "$NS" "$1" >/dev/null 2>&1; }

# ---- probe target ------------------------------------------------------------
k apply -f "$ROOT/k8s/runtime-tests/_probe-target.yaml" >/dev/null
k wait --for=condition=Ready pod/msef-probe-target -n "$NS" --timeout="${READY_TIMEOUT}s" >/dev/null || {
  echo "[!] probe target did not become Ready; the connectivity probe would be meaningless" >&2; exit 1; }
k get pod -n "$NS" msef-probe-target -o json | jq '{name: .metadata.name, ip: .status.podIP, node: .spec.nodeName}' > "$RUN_DIR/probe-target.json"

# ---- attack scenarios --------------------------------------------------------
while IFS=$'\t' read -r SCEN MANIFEST POD RULE ACTION MITRE <&3; do
  for REP in $(seq 1 "$REPEATS"); do
    OUT="$RUN_DIR/scenarios/${SCEN}__rep${REP}"; mkdir -p "$OUT"
    MF="$ROOT/k8s/runtime-tests/$MANIFEST"
    base() { jq -n --arg s "$SCEN" --argjson r "$REP" --arg pod "$POD" --arg rule "$RULE" --arg action "$ACTION" --arg mitre "$MITRE" \
      '{scenario:$s, rep:$r, pod:$pod, expected_rule:$rule, expected_action:$action, mitre_candidate:$mitre}'; }
    if [[ ! -f "$MF" ]]; then base | jq '. + {error:"manifest_missing"}' > "$OUT/state.json"; continue; fi
    k delete pod -n "$NS" "$POD" --ignore-not-found --wait=false >/dev/null
    wait_gone "$POD" || { base | jq '. + {error:"previous_pod_not_deleted"}' > "$OUT/state.json"; continue; }
    cleanup_quarantine
    k apply -f "$ROOT/k8s/runtime-tests/_attack-identity.yaml" >/dev/null
    # A webhook call that fails in transport ("failed calling webhook ... EOF")
    # means the pod was never created, so the attack has not started: retry it.
    # A policy denial or any other error is not retried.
    APPLY_OK=0
    for _ in 1 2 3; do
      T_APPLY="$(now)"
      if APPLY_OUT="$(k apply -f "$MF" 2>&1)"; then APPLY_OK=1; break; fi
      grep -q "failed calling webhook" <<<"$APPLY_OUT" || break
      echo "[!] $SCEN rep $REP: webhook transport error on apply, retrying" >&2; sleep 5
    done
    if [[ "$APPLY_OK" != 1 ]]; then
      base | jq --arg t "$T_APPLY" --arg e "$APPLY_OUT" '. + {t_apply:$t, error:"apply_failed", apply_output:$e}' > "$OUT/state.json"; continue
    fi
    # Attach a timestamped log stream as soon as the container runs.
    PH=""; POD_JSON='{}'
    for _ in $(seq 1 $((READY_TIMEOUT * 2))); do
      POD_JSON="$(k get pod -n "$NS" "$POD" -o json 2>/dev/null || echo '{}')"
      PH="$(jq -r '.status.phase // ""' <<<"$POD_JSON")"
      [[ "$PH" == Running || "$PH" == Succeeded || "$PH" == Failed ]] && break; sleep 0.5
    done
    if [[ "$PH" != Running && "$PH" != Succeeded && "$PH" != Failed ]]; then
      base | jq --arg t "$T_APPLY" --arg ph "$PH" '. + {t_apply:$t, error:"pod_never_started", last_phase:$ph}' > "$OUT/state.json"
      k delete pod -n "$NS" "$POD" --ignore-not-found --wait=false >/dev/null; continue
    fi
    ( k logs -f --timestamps -n "$NS" "$POD" > "$OUT/pod.log" 2> "$OUT/pod.log.err" < /dev/null || true ) &
    LOGPID=$!
    sleep "$OBSERVE_SEC"
    END_JSON="$(k get pod -n "$NS" "$POD" -o json 2>/dev/null || echo '{}')"
    NETPOLS="$(k get networkpolicy -n "$NS" -l msef.security/quarantine=true -o json | jq '[.items[] | {name: .metadata.name, created: .metadata.creationTimestamp, pod_selector: .spec.podSelector}]')"
    RB_PRESENT=true; k get rolebinding -n "$NS" msef-attack-sa-probe >/dev/null 2>&1 || RB_PRESENT=false
    T_END="$(now)"
    kill "$LOGPID" 2>/dev/null || true; wait "$LOGPID" 2>/dev/null || true
    base | jq --arg t_apply "$T_APPLY" --arg t_end "$T_END" --argjson start "$POD_JSON" --argjson endpod "$END_JSON" \
      --argjson netpols "$NETPOLS" --argjson rb "$RB_PRESENT" \
      '. + {t_apply:$t_apply, t_observe_end:$t_end,
            pod_uid_at_start: $start.metadata.uid, pod_created: $start.metadata.creationTimestamp,
            pod_node: $start.spec.nodeName, pod_ip: $start.status.podIP,
            container_started: ($start.status.containerStatuses[0].state.running.startedAt // null),
            image_id: ($start.status.containerStatuses[0].imageID // null),
            pod_phase_at_end: ($endpod.status.phase // "absent"), pod_uid_at_end: ($endpod.metadata.uid // null),
            pod_deletion_timestamp_at_end: ($endpod.metadata.deletionTimestamp // null),
            quarantine_policies_at_end:$netpols, attack_rolebinding_present_at_end:$rb}' > "$OUT/state.json"
    k delete pod -n "$NS" "$POD" --ignore-not-found --wait=false >/dev/null
    wait_gone "$POD" || echo "[!] $POD still terminating after cleanup" >&2
    cleanup_quarantine
    echo "[*] $SCEN rep $REP: phase_at_end=$(jq -r .pod_phase_at_end "$OUT/state.json")"
  done
done 3< <(tail -n +2 "$ROOT/k8s/runtime-tests/scenarios.tsv")

# ---- benign windows (OFPR) -----------------------------------------------------
if [[ "$RUN_BENIGN" == 1 ]]; then
  # The probe target belongs to the attack phase. Remove it first, so a benign
  # window holds the benign workload and the standing workloads only.
  k delete -f "$ROOT/k8s/runtime-tests/_probe-target.yaml" --ignore-not-found --wait=true --timeout=60s >/dev/null
  for BREP in $(seq 1 "$BENIGN_REPEATS"); do
    for BF in "$ROOT"/k8s/benign/*.yaml; do
      B="$(basename "$BF" .yaml)"; W="${B}__rep${BREP}"; T0="$(now)"; VALID=true; REASON=""
      if ! k apply -f "$BF" > "$RUN_DIR/benign/$W.apply.log" 2>&1; then VALID=false; REASON="apply_failed"; fi
      T_READY=null
      if [[ "$VALID" == true ]]; then
        if k wait --for=condition=Ready pod -n "$NS" -l "app=$B" --timeout="${READY_TIMEOUT}s" >> "$RUN_DIR/benign/$W.apply.log" 2>&1; then
          T_READY="\"$(now)\""; sleep "$BENIGN_SEC"
        else VALID=false; REASON="workload_not_ready"; fi
      fi
      PODS="$(k get pods -n "$NS" -o json | jq '[.items[] | {name: .metadata.name, phase: .status.phase, app: (.metadata.labels.app // null), restarts: ([.status.containerStatuses[]?.restartCount] | add)}]')"
      T1="$(now)"
      k delete -f "$BF" --ignore-not-found --wait=true --timeout=90s >/dev/null 2>&1 || { VALID=false; REASON="${REASON:+$REASON,}delete_failed"; }
      jq -n --arg w "$W" --arg wl "$B" --argjson rep "$BREP" --arg t0 "$T0" --arg t1 "$T1" --argjson tr "$T_READY" \
        --argjson valid "$VALID" --arg reason "$REASON" --argjson pods "$PODS" --argjson dwell "$BENIGN_SEC" \
        '{window:$w, workload:$wl, rep:$rep, t_start:$t0, t_ready:$tr, t_end:$t1, dwell_seconds_after_ready:$dwell,
          valid:$valid, invalid_reason:(if $reason == "" then null else $reason end), pods_in_namespace_at_end:$pods}' > "$RUN_DIR/benign/$W.json"
      echo "[*] benign window $W valid=$VALID"
    done
  done
fi

# ---- collection: every input the metrics need, or fail -------------------------
k delete -f "$ROOT/k8s/runtime-tests/_probe-target.yaml" --ignore-not-found --wait=false >/dev/null
COLLECT_FAIL=0
for FP in $(k get pods -n "$FALCO_NS" -l app.kubernetes.io/name=falco -o jsonpath='{.items[*].metadata.name}'); do
  # --timestamps: the runtime's stamp on each line is when Falco wrote it (detection latency to Falco output)
  k logs -n "$FALCO_NS" "$FP" -c falco --timestamps --since-time="$RUN_START" > "$RUN_DIR/falco/$FP.log" 2> "$RUN_DIR/falco/$FP.err" || { echo "[!] could not read Falco log of $FP" >&2; COLLECT_FAIL=1; }
done
if [[ "$KRE_EXPECT" == expected ]]; then
  k exec -n "$NS" "deploy/$KRE_DEPLOY" -- cat /data/results/remediation-events.jsonl > "$RUN_DIR/kre-audit.jsonl" 2> "$RUN_DIR/kre-audit.err" \
    || { echo "[!] KRE audit log not retrieved (see kre-audit.err)" >&2; COLLECT_FAIL=1; }
  KRE_HEALTH_END="$(kre_health)" || { echo "[!] KRE /healthz not reachable at end of run" >&2; COLLECT_FAIL=1; KRE_HEALTH_END=null; }
else KRE_HEALTH_END=null; fi
"$PY" "$SCRIPT_DIR/lib/msef_common.py" finish "$RUN_DIR/run.json" --param "falco_pods_at_end=$(falco_restarts)" \
  --param "kre_healthz_at_end=$KRE_HEALTH_END" --param "collection_failed=$COLLECT_FAIL"
[[ "$COLLECT_FAIL" == 0 ]] || { echo "[!] collection incomplete: metrics are NOT computed for $RUN_ID" >&2; exit 1; }
echo "[+] collection complete: $RUN_DIR"
"$PY" "$SCRIPT_DIR/compute_runtime_metrics.py" "$RUN_DIR"
