#!/usr/bin/env bash
# Offline test of scripts/check-overblocking.sh: a failed webhook call is repeated,
# a policy denial is not, and a manifest without a verdict fails the check.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cat > "$T/kubectl" <<'EOF'
#!/usr/bin/env bash
# fake kubectl: behaviour chosen by FAKE_MODE; counts calls per manifest in $FAKE_STATE
f="${@: -1}"; for a in "$@"; do [[ "$prev" == "-f" ]] && f="$a"; prev="$a"; done
key="$(basename "$f")"; n=$(( $(cat "$FAKE_STATE/$key" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE_STATE/$key"
case "$FAKE_MODE:$key" in
  flaky:benign-http-server.yaml) [[ $n -ge 2 ]] || { echo 'Error from server (InternalError): Internal error occurred: failed calling webhook "mutate.kyverno.svc-fail": failed to call webhook: Post "https://x/mutate/fail?timeout=30s": EOF' >&2; exit 1; } ;;
  down:benign-http-server.yaml) echo 'Error from server (InternalError): Internal error occurred: failed calling webhook "mutate.kyverno.svc-fail": failed to call webhook: EOF' >&2; exit 1 ;;
  deny:benign-http-server.yaml) echo 'Error from server (Forbidden): admission webhook "validation.gatekeeper.sh" denied the request: [x] no' >&2; exit 1 ;;
esac
echo "ok (server dry run)"
EOF
chmod +x "$T/kubectl"; FAIL=0
run() { rm -rf "$T/state"; mkdir -p "$T/state"; FAKE_MODE="$1" FAKE_STATE="$T/state" MSEF_KUBECTL="$T/kubectl" MSEF_OVERBLOCK_PAUSE=0 "$ROOT/scripts/check-overblocking.sh" "$T/out.txt"; }
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; FAIL=1; cat "$T/out.txt" | tail -n 4; fi; }
run ok;    rc=$?; check "all admitted: exit 0, no transport errors" '[[ $rc == 0 ]] && grep -q " 0 rejected, 0 webhook transport" "$T/out.txt"'
run flaky; rc=$?; check "one failed webhook call is repeated and the manifest is admitted" '[[ $rc == 0 ]] && grep -q "admitted  k8s/benign/benign-http-server.yaml  (after 1 webhook transport" "$T/out.txt" && grep -q " 0 rejected, 1 webhook transport" "$T/out.txt"'
run down;  rc=$?; check "webhook never reachable: ERROR, exit 1" '[[ $rc == 1 ]] && grep -q "^ERROR     k8s/benign/benign-http-server.yaml  no verdict after 3 attempts" "$T/out.txt"'
run deny;  rc=$?; check "policy denial is not repeated: REJECTED after one request, exit 1" '[[ $rc == 1 ]] && grep -q "^REJECTED  k8s/benign/benign-http-server.yaml" "$T/out.txt" && [[ "$(cat "$T/state/benign-http-server.yaml")" == 1 ]]'
exit $FAIL
