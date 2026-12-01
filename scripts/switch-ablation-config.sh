#!/usr/bin/env bash
# =============================================================================
# Put the cluster into one ablation configuration (operator tool).
#
#   scripts/switch-ablation-config.sh C5|C4|C3|C2|C1|C0
#
# benchmark-ablation.sh never reconfigures the cluster; this script does, on
# the cluster itself rather than through git, so every configuration is
# measured at the same commit. It pauses Argo CD auto-sync on the two root
# applications (otherwise they recreate what is removed here), then adds or
# removes the component Applications:
#
#   config  gatekeeper+kyverno  falco(+sidekick)  KRE
#   C5      on                  on                async
#   C4      on                  on                sync
#   C3      off                 on                off
#   C2      on                  off               off
#   C1      off                 off               off     (same cluster state as C0: C1 adds only the
#   C0      off                 off               off      Layer 1 pre-deployment scan, which runs outside the cluster)
#
# Removal is a cascading Application delete; Kyverno and Gatekeeper webhook
# configurations left behind are deleted explicitly (a leftover fail-closed
# webhook would block pod creation). C5 re-enables auto-sync and lets Argo CD
# rebuild everything from git. Afterwards check with
#   scripts/verify_config.py <config> --psa <level>
# KRE's audit volume is deleted with KRE: collect audit logs before switching
# (run-runtime-suite.sh does so at the end of every run).
# =============================================================================
set -euo pipefail
CFG="${1:?usage: switch-ablation-config.sh C5|C4|C3|C2|C1|C0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
A=argocd; P="$ROOT/gitops/platform/dev"
k() { kubectl "$@"; }
auto() { k -n $A patch app "$1" --type merge -p "{\"spec\":{\"syncPolicy\":{\"automated\":$2}}}" >/dev/null; }
pause_roots() { for a in dev-root-app dev-platform-root; do auto "$a" null; done; }
have() { k -n $A get app "$1" >/dev/null 2>&1; }
rm_apps() {
  for a in "$@"; do have "$a" || continue
    k -n $A patch app "$a" --type merge -p '{"metadata":{"finalizers":["resources-finalizer.argocd.argoproj.io"]}}' >/dev/null
    k -n $A delete app "$a" --wait=true --timeout=420s
  done
}
wait_apps() {
  for _ in $(seq 1 90); do
    local bad=0
    for a in "$@"; do
      [[ "$(k -n $A get app "$a" -o jsonpath='{.status.sync.status}/{.status.health.status}' 2>/dev/null)" == "Synced/Healthy" ]] || bad=1
    done
    [[ $bad == 0 ]] && return 0; sleep 10
  done
  echo "[!] applications not Synced/Healthy after 15 min: $*" >&2; return 1
}
admission_off() {
  rm_apps dev-kyverno-policies dev-gatekeeper-constraints dev-gatekeeper-templates dev-kyverno dev-gatekeeper
  for kind in validatingwebhookconfigurations mutatingwebhookconfigurations; do
    for w in $(k get $kind -o name | grep -E '/(kyverno|gatekeeper)-' || true); do k delete "$w" --ignore-not-found; done
  done
  k -n kyverno wait --for=delete pod --all --timeout=180s 2>/dev/null || true
  k -n gatekeeper-system wait --for=delete pod --all --timeout=180s 2>/dev/null || true
}
admission_on() {
  k apply -f "$P/gatekeeper/application.yaml" -f "$P/kyverno/application.yaml" -f "$P/policy/application.yaml"
  wait_apps dev-gatekeeper dev-kyverno dev-gatekeeper-templates dev-gatekeeper-constraints dev-kyverno-policies
}
falco_off() { rm_apps falco; k -n falco wait --for=delete pod --all --timeout=180s 2>/dev/null || true; }
falco_on() { k apply -f "$P/falco/application.yaml"; wait_apps falco; k -n falco rollout status ds/falco --timeout=300s; }
kre_off() { rm_apps kre-handler; k -n hardened wait --for=delete pod -l app=msef-kre-handler --timeout=180s 2>/dev/null || true; }
# The KRE pod must have been admitted through Kyverno: verify-signed-images then
# pins its image to a digest. A pod created before Kyverno was serving has no
# digest and Kyverno rejects every later update of it, including the garbage
# collector's when the pod is deleted (the next switch hung on this,
# 2026-12-01). Kyverno starts pinning a little after its policies report Ready,
# so recreate the pod until the running one carries a digest.
kre_pin_digest() {
  local IMG=""
  for _ in $(seq 1 12); do
    IMG="$(k -n hardened get pods -l app=msef-kre-handler --field-selector=status.phase=Running -o jsonpath='{.items[*].spec.containers[*].image}')"
    [[ "$IMG" == *@sha256:* && "$IMG" != *" "* ]] && return 0
    k -n hardened rollout restart deploy/msef-kre-handler >/dev/null
    k -n hardened rollout status deploy/msef-kre-handler --timeout=300s >/dev/null
    sleep 20
  done
  IMG="$(k -n hardened get pods -l app=msef-kre-handler --field-selector=status.phase=Running -o jsonpath='{.items[*].spec.containers[*].image}')"
  [[ "$IMG" == *@sha256:* && "$IMG" != *" "* ]] || { echo "[!] KRE pod image has no digest ($IMG): it was not admitted through Kyverno" >&2; exit 1; }
}
kre_on() {  # $1 = async|sync
  k apply -f "$P/kre/application.yaml"; wait_apps kre-handler
  if [[ "$1" == sync ]]; then
    auto kre-handler null
    k -n hardened set env deploy/msef-kre-handler KRE_MODE=sync
  fi
  k -n hardened rollout status deploy/msef-kre-handler --timeout=300s
  kre_pin_digest
}

case "$CFG" in
  C5) auto dev-root-app '{"prune":true,"selfHeal":true}'
      k -n $A annotate app dev-root-app argocd.argoproj.io/refresh=hard --overwrite >/dev/null
      sleep 30
      for a in dev-platform-root kre-handler; do have "$a" && k -n $A annotate app "$a" argocd.argoproj.io/refresh=hard --overwrite >/dev/null; done
      wait_apps dev-root-app dev-platform-root dev-gatekeeper dev-kyverno dev-gatekeeper-templates dev-gatekeeper-constraints dev-kyverno-policies falco kre-handler
      k -n hardened rollout status deploy/msef-kre-handler --timeout=300s
      kre_pin_digest;;
  C4) pause_roots; admission_on; falco_on; kre_on sync;;
  C3) pause_roots; kre_off; admission_off; falco_on;;
  C2) pause_roots; kre_off; falco_off; admission_on;;
  C0|C1) pause_roots; kre_off; falco_off; admission_off;;
  *) echo "unknown config $CFG" >&2; exit 2;;
esac
echo "[+] switched to $CFG; verify with scripts/verify_config.py $CFG --psa <level>"
