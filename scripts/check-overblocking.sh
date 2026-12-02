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
#
# A policy's verdict and a failed webhook CALL are different things. When the API
# server could not reach a webhook ("failed calling webhook": EOF, timeout,
# connection refused) no policy has judged the manifest, so the request is repeated
# (up to MSEF_OVERBLOCK_TRIES, default 3, 5 s apart). Every such transport error is
# counted and printed; a manifest that never gets a verdict is reported as ERROR and
# fails the check like a rejection. A denial by a policy is never repeated.
# (2026-12-02: one EOF from Kyverno's mutating webhook among 27 requests stopped a
# batch at its start; the same manifest was admitted before and after.)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-/dev/stdout}"; BAD=0; N=0; TRANSPORT=0; TRIES="${MSEF_OVERBLOCK_TRIES:-3}"; PAUSE="${MSEF_OVERBLOCK_PAUSE:-5}"
transport_error() { grep -q "failed calling webhook\|failed to call webhook" <<<"$1"; }
{
  for f in "$ROOT"/k8s/benign/*.yaml "$ROOT"/k8s/runtime-tests/*.yaml "$ROOT"/k8s/hardened/*.yaml \
           "$ROOT"/gitops/platform/dev/kre/deployment.yaml "$ROOT"/gitops/platform/dev/kre/configmap.yaml; do
    N=$((N + 1)); t=0; errs=0
    while :; do
      t=$((t + 1))
      if out="$(${MSEF_KUBECTL:-kubectl} apply --dry-run=server -f "$f" 2>&1)"; then
        echo "admitted  ${f#$ROOT/}$([[ $errs == 0 ]] || echo "  (after $errs webhook transport error(s))")"; break
      elif transport_error "$out"; then
        errs=$((errs + 1)); TRANSPORT=$((TRANSPORT + 1))
        echo "transport-error  ${f#$ROOT/}  attempt $t  $(tr '\n' ' ' <<<"$out" | cut -c1-300)"
        if [[ $t -ge $TRIES ]]; then BAD=$((BAD + 1)); echo "ERROR     ${f#$ROOT/}  no verdict after $t attempts"; break; fi
        sleep "$PAUSE"
      else BAD=$((BAD + 1)); echo "REJECTED  ${f#$ROOT/}  $(tr '\n' ' ' <<<"$out" | cut -c1-400)"; break; fi
    done
  done
  echo "$N manifests, $BAD rejected, $TRANSPORT webhook transport error(s) repeated, commit $(git -C "$ROOT" rev-parse --short HEAD), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$OUT"
[[ "$BAD" == 0 ]]
