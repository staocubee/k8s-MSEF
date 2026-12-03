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
# The policy-only manifest replaces the node's CNI config with the Calico plugin
# (host-local IPAM on the node's pod CIDR; flannel keeps providing the routes
# between nodes). Its calico-cni-plugin ClusterRole lacks read access to
# ClusterInformation, without which every pod sandbox fails with
# "clusterinformations ... is forbidden". Granted here in a separate role so a
# re-apply of the pinned manifest does not remove it.
k apply -f - <<'RBAC'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: msef-calico-cni-plugin-crd}
rules:
- apiGroups: ["crd.projectcalico.org"]
  resources: ["clusterinformations", "ippools"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: msef-calico-cni-plugin-crd}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: msef-calico-cni-plugin-crd}
subjects:
- {kind: ServiceAccount, name: calico-cni-plugin, namespace: kube-system}
RBAC
# Oracle Linux 8 workers use the nftables backend (Oracle's Calico guide for OKE).
# CALICO_MANAGE_CNI: the policy-only manifest sets it to "false", and then
# calico-node writes the CNI plugin's credential (/etc/cni/net.d/calico-kubeconfig)
# once, when it starts, and never renews it. The token expires after about 24
# hours and the node can no longer create a pod sandbox ("plugin type=calico
# failed (add): ... connection is unauthorized"); this stopped
# batch-20261202T205929Z. With "true" calico-node keeps the token renewed.
k -n kube-system set env ds/calico-node -c calico-node FELIX_IPTABLESBACKEND=NFT CALICO_MANAGE_CNI=true
k -n kube-system rollout status ds/calico-node --timeout=300s
k -n kube-system rollout status deploy/calico-typha --timeout=300s
k -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s
DES="$(k -n kube-system get ds calico-node -o jsonpath='{.status.desiredNumberScheduled}')"
NODES="$(k get nodes -o name | wc -l | tr -d ' ')"
[[ "$DES" == "$NODES" ]] || { echo "[!] calico-node scheduled on $DES of $NODES nodes" >&2; exit 1; }

# Pods created before the CNI switch (CoreDNS, the DNS autoscaler, ...) hold
# addresses from flannel's IPAM store, which the Calico plugin's store does not
# know: new pods would be given the same addresses. They are always recreated.
k get pods -n kube-system -o json | jq -r '.items[] | select(.spec.hostNetwork != true) | .metadata.name' |
  xargs -r ${MSEF_KUBECTL:-kubectl} -n kube-system delete pod --wait=false
sleep 30
k wait --for=condition=Ready pods --all -n kube-system --timeout=300s
k -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s

if [[ "$RESTART" == 1 ]]; then
  # pods on the host network need no Calico endpoint; everything else is recreated
  k get pods -A -o json | jq -r '.items[] | select(.spec.hostNetwork != true) | select(.metadata.namespace != "kube-system" or (.metadata.labels["k8s-app"] // "" | test("^calico") | not))
      | [.metadata.namespace, .metadata.name, ((.metadata.ownerReferences // []) | length | tostring)] | @tsv' |
  while IFS=$'\t' read -r NS NAME OWNERS; do
    if [[ "$OWNERS" == 0 ]]; then echo "[!] bare pod $NS/$NAME has no controller: recreate it by hand" >&2
    else
      # deleting Kyverno's own pods makes its fail-closed webhook unavailable for a while: retry
      for _ in $(seq 1 30); do k delete pod -n "$NS" "$NAME" --wait=false --ignore-not-found && break; sleep 10; done
    fi
  done
  echo "[*] waiting for recreated pods"; sleep 30
  k wait --for=condition=Ready pods --all -n kube-system --timeout=300s
fi
DUP="$(k get pods -A -o json | jq -r '[.items[] | select(.spec.hostNetwork != true) | .status.podIP // empty] | group_by(.) | map(select(length > 1) | .[0]) | join(", ")')"
[[ -z "$DUP" ]] || { echo "[!] duplicate pod IPs after the CNI switch: $DUP (recreate the older pod of each pair)" >&2; exit 1; }
echo "[+] Calico ${CALICO_VERSION} (policy-only) installed"
if [[ "$PROBE" == 1 ]]; then
  k get ns hardened >/dev/null 2>&1 || { echo "[!] namespace hardened does not exist yet; run scripts/probe_quarantine.py --attempts 3 after deploying it" >&2; exit 1; }
  "$PY" "$SCRIPT_DIR/probe_quarantine.py" --attempts 3
fi
