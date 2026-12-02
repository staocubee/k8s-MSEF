#!/usr/bin/env bash
# Guard against over-blocking after a policy change: every manifest that must be
# admitted is sent to the live cluster with --dry-run=server. Read-only.
# Run in configuration C5 (or C2 / C4). Exit 1 if anything is rejected.
#
#   scripts/check-overblocking.sh [output file]
#
# Covers the seven benign workloads, every runtime scenario and the probe target,
# the hardened namespace's own workloads and KRE. The positive controls of MBR,
# SMER and SPR are checked by their harnesses, which invalidate the run when a
# control is rejected. (Offline policy unit tests do not replace this: on
# 2026-12-02 a rule that errored on pods without volumes passed `kyverno test`
# and was caught only here.)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-/dev/stdout}"; BAD=0; N=0
{
  for f in "$ROOT"/k8s/benign/*.yaml "$ROOT"/k8s/runtime-tests/*.yaml "$ROOT"/k8s/hardened/*.yaml \
           "$ROOT"/gitops/platform/dev/kre/deployment.yaml "$ROOT"/gitops/platform/dev/kre/configmap.yaml; do
    N=$((N + 1))
    if out="$(${MSEF_KUBECTL:-kubectl} apply --dry-run=server -f "$f" 2>&1)"; then echo "admitted  ${f#$ROOT/}"
    else BAD=$((BAD + 1)); echo "REJECTED  ${f#$ROOT/}  $(tr '\n' ' ' <<<"$out" | cut -c1-400)"; fi
  done
  echo "$N manifests, $BAD rejected, commit $(git -C "$ROOT" rev-parse --short HEAD), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$OUT"
[[ "$BAD" == 0 ]]
