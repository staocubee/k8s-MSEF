#!/usr/bin/env bash
# =============================================================================
# Refuse to evaluate a cluster that is not fully deployed in configuration C5.
# Read-only except for --probe, which creates and removes three probe pods and
# one NetworkPolicy in namespace hardened.
#
# Usage: scripts/preflight-cluster.sh --psa restricted [--probe] [--skip-argocd]
#
# Provider-specific checks are selected from the node providerID:
#   OKE   MSEF_INFRA_JSON must describe a BASIC_CLUSTER with the node count the
#         API reports, no cluster-autoscaler, Calico policy-only running
#   other only the generic checks
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${MSEF_PYTHON:-python3}"
k() { ${MSEF_KUBECTL:-kubectl} "$@"; }
PSA=""; PROBE=0; ARGO=1
while [[ $# -gt 0 ]]; do case "$1" in
  --psa) PSA="$2"; shift 2;; --probe) PROBE=1; shift;; --skip-argocd) ARGO=0; shift;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done
[[ -n "$PSA" ]] || { echo "--psa LEVEL is required (the Pod Security level expected on namespace hardened, or none)" >&2; exit 2; }
fail=0; ok() { echo "[ok]   $1"; }; bad() { echo "[FAIL] $1"; fail=1; }; info() { echo "[info] $1"; }
for c in jq "$PY"; do command -v "$c" >/dev/null || { echo "missing $c" >&2; exit 1; }; done

NODES="$(k get nodes -o json)" || { echo "[FAIL] cannot reach the cluster"; exit 1; }
N="$(jq '.items | length' <<<"$NODES")"
NOTREADY="$(jq -r '[.items[] | select(([.status.conditions[] | select(.type == "Ready")][0].status) != "True") | .metadata.name] | join(",")' <<<"$NODES")"
if [[ -z "$NOTREADY" ]]; then ok "$N nodes Ready"; else bad "nodes not Ready: $NOTREADY"; fi
PROVIDER=other
jq -e '[.items[].spec.providerID // ""] | any(startswith("ocid1.") or startswith("oci://"))' <<<"$NODES" >/dev/null && PROVIDER=oke
info "provider: $PROVIDER; kernels: $(jq -r '[.items[].status.nodeInfo.kernelVersion] | unique | join(", ")' <<<"$NODES"); os: $(jq -r '[.items[].status.nodeInfo.osImage] | unique | join(", ")' <<<"$NODES")"
ARCH="$(jq -r '[.items[].status.nodeInfo.architecture] | unique | join(",")' <<<"$NODES")"
if [[ "$ARCH" == amd64 ]]; then ok "all nodes x86-64"; else bad "node architectures: $ARCH (experiment profile is x86-64 only)"; fi
# Falco's modern_ebpf probe needs kernel >= 5.8 with BTF.
OLDK="$(jq -r '[.items[] | .status.nodeInfo.kernelVersion | select((split(".") | (.[0] | tonumber) * 1000 + (.[1] | tonumber)) < 5008)] | unique | join(", ")' <<<"$NODES")"
if [[ -z "$OLDK" ]]; then ok "kernel >= 5.8 on every node (modern eBPF probe)"; else bad "kernel too old for Falco modern_ebpf: $OLDK"; fi

if [[ "$PROVIDER" == oke ]]; then
  if [[ -z "${MSEF_INFRA_JSON:-}" || ! -f "${MSEF_INFRA_JSON:-/nonexistent}" ]]; then
    bad "MSEF_INFRA_JSON not set or not a file (terraform -chdir=terraform/oke output -json msef_infra > infra.json)"
  else
    CT="$(jq -r '.cluster_type // empty' "$MSEF_INFRA_JSON")"
    if [[ "$CT" == BASIC_CLUSTER ]]; then ok "OKE cluster type BASIC_CLUSTER (from Terraform output)"; else bad "OKE cluster type is '${CT:-unknown}', expected BASIC_CLUSTER"; fi
    WANT="$(jq -r '.node_count // empty' "$MSEF_INFRA_JSON")"
    if [[ "$WANT" == "$N" ]]; then ok "node count $N matches Terraform"; else bad "node count $N != Terraform node_count '${WANT:-unknown}'"; fi
    SHAPE="$(jq -r '.node_shape // empty' "$MSEF_INFRA_JSON")"
    LIVE_SHAPES="$(jq -r '[.items[].metadata.labels["node.kubernetes.io/instance-type"]] | unique | join(",")' <<<"$NODES")"
    if [[ -n "$SHAPE" && "$LIVE_SHAPES" == "$SHAPE" ]]; then ok "node shape $SHAPE"; else bad "node shapes '$LIVE_SHAPES' != Terraform '$SHAPE'"; fi
  fi
  if k get deploy -A -o name | grep -qi 'cluster-autoscaler'; then bad "a cluster-autoscaler deployment exists (node count must be fixed)"; else ok "no cluster autoscaler"; fi
fi

if [[ "$ARGO" == 1 ]]; then
  apps="$(k -n argocd get applications.argoproj.io -o json 2>/dev/null || echo '{"items":[]}')"
  n=$(jq '.items|length' <<<"$apps")
  notready=$(jq -r '[.items[]|select(.status.sync.status!="Synced" or .status.health.status!="Healthy")|.metadata.name] | join(",")' <<<"$apps")
  if [[ "$n" -gt 0 && -z "$notready" ]]; then ok "Argo CD: $n applications Synced/Healthy"; else bad "Argo CD apps not ready: ${notready:-none found}"; fi
fi

VERIFY_RC=0; VERIFY="$("$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA")" || VERIFY_RC=$?
if [[ "$VERIFY_RC" == 0 ]]; then ok "live state matches configuration C5 (gatekeeper, kyverno, falco, falcosidekick, KRE async, calico, PSA=$PSA)"
else bad "live state does not match C5:"; jq -r '(.mismatches // [.error])[] | "         - " + .' <<<"$VERIFY"; fi

if k get --raw /apis/metrics.k8s.io/v1beta1/namespaces/falco/pods >/dev/null 2>&1; then ok "metrics.k8s.io serves pod metrics"; else bad "metrics-server unavailable (resource metrics would be empty; OKE basic clusters do not ship it)"; fi
PVC="$(k -n hardened get pvc msef-kre-audit -o jsonpath='{.status.phase}' 2>/dev/null || true)"
if [[ "$PVC" == Bound ]]; then ok "KRE audit PVC Bound"; else bad "KRE audit PVC phase: ${PVC:-missing} (check the default StorageClass)"; fi
if k -n hardened exec deploy/msef-kre-handler -- sh -c 'test -w /data/results' >/dev/null 2>&1; then ok "KRE audit volume writable"; else bad "KRE cannot write /data/results"; fi
FERR=0
for FP in $(k get pods -n falco -l app.kubernetes.io/name=falco -o jsonpath='{.items[*].metadata.name}'); do
  LOG="$(k logs -n falco "$FP" -c falco 2>/dev/null || true)"
  grep -q 'Loading rules from' <<<"$LOG" || { bad "Falco $FP: no rule-loading line in log"; FERR=1; }
  if grep -Eiq 'rule.*(error|invalid)|LOAD_ERR|Error: ' <<<"$LOG"; then bad "Falco $FP reports rule or load errors: $(grep -Ei 'LOAD_ERR|Error: ' <<<"$LOG" | head -2 | tr '\n' ' ')"; FERR=1; fi
done
[[ "$FERR" == 0 ]] && ok "Falco pods loaded rules without errors"
JOUT="$(k get cm -n falco -o json | jq -r '[.items[].data // {} | to_entries[] | .value] | join("\n")' | grep -Ec 'json_output: *true' || true)"
if [[ "$JOUT" -ge 1 ]]; then ok "Falco json_output enabled"; else bad "Falco json_output: true not found in ConfigMaps (the harness parses JSON alerts)"; fi

if [[ "$PROBE" == 1 ]]; then
  if "$PY" "$SCRIPT_DIR/probe_quarantine.py" --attempts 3 >/dev/null; then ok "quarantine NetworkPolicy isolates a pod (probe_quarantine.py)"
  else bad "quarantine isolation probe did not return 'isolated' (see the newest quarantine-probe-* run)"; fi
else info "isolation probe skipped (pass --probe)"; fi

if [[ $fail != 0 ]]; then echo "Cluster NOT ready for evaluation."; exit 1; fi
echo "Cluster ready for evaluation."
