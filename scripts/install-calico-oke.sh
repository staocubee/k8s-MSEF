#!/usr/bin/env bash
# =============================================================================
# Install Calico in policy-only mode on an OKE cluster that uses the flannel
# overlay CNI, so that Kubernetes NetworkPolicies (including KRE's quarantine
# policies) are enforced. Flannel alone accepts NetworkPolicy objects and
# enforces none of them.
#
# The manifest is fetched from the Calico release at a pinned version and its
# SHA-256 is checked before anything is applied; the version, checksum and the
# resulting image digests end up in every run.json (component images of
# kube-system are recorded by scripts/lib/msef_common.py).
#
# Install Calico BEFORE deploying the workloads: pods created earlier have no
# Calico endpoint and are not policed until they are recreated. This script
# refuses to continue when non-system pods already exist unless
# --restart-existing is given, in which case it deletes them so their
# controllers recreate them (bare pods are listed, not deleted).
#
# Afterwards it runs scripts/probe_quarantine.py, which is the proof that a
# quarantined pod is isolated on this cluster. Exit status is the probe's.
#
# Usage: scripts/install-calico-oke.sh [--restart-existing] [--skip-probe]
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${MSEF_PYTHON:-python3}"
k() { ${MSEF_KUBECTL:-kubectl} "$@"; }
CALICO_VERSION="v3.28.2"
CALICO_SHA256="908c6248676651c31d234cbff96df30ba0dde69752b28085a342ed99ce955f09"
URL="https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico-policy-only.yaml"
RESTART=0; PROBE=1
while [[ $# -gt 0 ]]; do case "$1" in
  --restart-existing) RESTART=1; shift;; --skip-probe) PROBE=0; shift;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done

MANIFEST="$(mktemp)"; trap 'rm -f "$MANIFEST"' EXIT
curl -fsSL -o "$MANIFEST" "$URL"
GOT="$(sha256sum "$MANIFEST" | awk '{print $1}')"
[[ "$GOT" == "$CALICO_SHA256" ]] || { echo "[!] checksum mismatch for $URL: got $GOT, pinned $CALICO_SHA256" >&2; exit 1; }

EXISTING="$(k get pods -A -o json | jq -r '[.items[] | select(.metadata.namespace != "kube-system" and .spec.hostNetwork != true)] | length')"
if [[ "$EXISTING" -gt 0 && "$RESTART" != 1 ]]; then
  echo "[!] $EXISTING non-system pods already exist; they would not be policed. Re-run with --restart-existing or install Calico first." >&2; exit 1
fi

k apply -f "$MANIFEST"
k -n kube-system rollout status ds/calico-node --timeout=300s
k -n kube-system rollout status deploy/calico-typha --timeout=300s
k -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s
DES="$(k -n kube-system get ds calico-node -o jsonpath='{.status.desiredNumberScheduled}')"
NODES="$(k get nodes -o name | wc -l | tr -d ' ')"
[[ "$DES" == "$NODES" ]] || { echo "[!] calico-node scheduled on $DES of $NODES nodes" >&2; exit 1; }

if [[ "$RESTART" == 1 ]]; then
  # pods on the host network need no Calico endpoint; everything else is recreated
  k get pods -A -o json | jq -r '.items[] | select(.spec.hostNetwork != true) | select(.metadata.namespace != "kube-system" or (.metadata.labels["k8s-app"] // "" | test("^calico") | not))
      | [.metadata.namespace, .metadata.name, ((.metadata.ownerReferences // []) | length | tostring)] | @tsv' |
  while IFS=$'\t' read -r NS NAME OWNERS; do
    if [[ "$OWNERS" == 0 ]]; then echo "[!] bare pod $NS/$NAME has no controller: recreate it by hand" >&2
    else k delete pod -n "$NS" "$NAME" --wait=false; fi
  done
  echo "[*] waiting for recreated pods"; sleep 30
  k wait --for=condition=Ready pods --all -n kube-system --timeout=300s
fi
echo "[+] Calico ${CALICO_VERSION} (policy-only) installed"
if [[ "$PROBE" == 1 ]]; then
  k get ns hardened >/dev/null 2>&1 || { echo "[!] namespace hardened does not exist yet; run scripts/probe_quarantine.py --attempts 3 after deploying it" >&2; exit 1; }
  "$PY" "$SCRIPT_DIR/probe_quarantine.py" --attempts 3
fi
