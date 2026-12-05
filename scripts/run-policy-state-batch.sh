#!/usr/bin/env bash
# =============================================================================
# Admission measurements against the policies of ANOTHER git revision, with the
# harness at HEAD. Used to obtain a true "before" for corpora that did not
# exist when the old policies were deployed.
#
#   scripts/run-policy-state-batch.sh --policy-rev 'bef2689^' --label before-newseeds \
#       --config C2 --mbr "20261012:120:v1 20261202:120:v2 20261203:120:v2" --smer \
#       --same-corpora-as <results_root>/runs/batch-<ts>
#
# Steps:
#   1. preflight (clean tree, HEAD == upstream), switch to --config
#   2. export k8s/policies of --policy-rev into the batch directory and deploy
#      it by hand, with Argo CD's automatic sync of the three policy
#      applications paused; objects that do not exist in that revision are
#      deleted
#   3. verify_policy_state.py: the live templates, constraints and Kyverno
#      policies are exactly that revision's (evidence: policy-state-deployed.json)
#   4. MBR (one run per SEED:COUNT:SET) and SMER, started directly: the cluster
#      is deliberately NOT in a state verify_config.py knows, and every run
#      records that (ablation: null). They carry their own batch id; they are
#      never part of another batch.
#   5. --same-corpora-as: for every MBR run, the list of mutant hashes must equal
#      that of the run with the same configuration, seed, count and operator
#      set in the named batch (evidence: corpus-check.json)
#   6. restore: switch to C5, which hands the policies back to Argo CD at HEAD;
#      verify_policy_state.py against HEAD (policy-state-restored.json),
#      verify_config.py C5, scripts/check-overblocking.sh
# The script stops at the first failing step; step 6 runs in any case once the
# old policies have been deployed.
# =============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${MSEF_PYTHON:-python3}"
REV=""; LABEL=""; CFG=C2; MBR=""; SMER=0; SAME=""; PSA=restricted
while [[ $# -gt 0 ]]; do case "$1" in
  --policy-rev) REV="$2"; shift 2;; --label) LABEL="$2"; shift 2;; --config) CFG="$2"; shift 2;;
  --mbr) MBR="$2"; shift 2;; --smer) SMER=1; shift;; --same-corpora-as) SAME="$2"; shift 2;; --psa) PSA="$2"; shift 2;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done
[[ -n "$REV" && -n "$LABEL" ]] || { echo "usage: run-policy-state-batch.sh --policy-rev REV --label NAME [--config C2] [--mbr \"SEED:COUNT:SET ...\"] [--smer] [--same-corpora-as BATCH_DIR]" >&2; exit 2; }
case "$CFG" in C2|C4|C5) ;; *) echo "--config must be C2, C4 or C5 (the admission layer must be present)" >&2; exit 2;; esac
k() { kubectl "$@"; }
say() { echo "### $(date -u +%H:%M:%SZ) $*"; }
RESULTS_ROOT="$("$PY" "$SCRIPT_DIR/lib/msef_common.py" results-root)"; export MSEF_RESULTS_ROOT="$RESULTS_ROOT"; RUNS="$RESULTS_ROOT/runs"; mkdir -p "$RUNS"

PREFLIGHT="$("$PY" "$SCRIPT_DIR/check_batch.py" preflight --skip-cluster)" || { echo "$PREFLIGHT"; echo "[!] preflight failed" >&2; exit 1; }
HEAD_COMMIT="$(git -C "$ROOT" rev-parse HEAD)"; POLICY_COMMIT="$(git -C "$ROOT" rev-parse "$REV^{commit}")"
BATCH_ID="batch-policystate-$LABEL-$(date -u +%Y%m%dT%H%M%SZ)"; BATCH_DIR="$RUNS/$BATCH_ID"; mkdir "$BATCH_DIR"; LOGS="$BATCH_DIR/logs"; mkdir "$LOGS"
OLD="$BATCH_DIR/policies-at-${POLICY_COMMIT:0:12}"; mkdir "$OLD"
git -C "$ROOT" archive "$POLICY_COMMIT" k8s/policies | tar -x -C "$OLD"
OLD="$OLD/k8s/policies"
jq -n --arg id "$BATCH_ID" --arg commit "$HEAD_COMMIT" --arg rev "$REV" --arg pc "$POLICY_COMMIT" --arg cfg "$CFG" --arg lbl "$LABEL" \
  --arg started "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg mbr "$MBR" --argjson smer "$SMER" \
  '{kind:"batch", batch_id:$id, git_commit:$commit, publication:false, not_for_publication:true, allow_dirty:false, configs:[],
    policy_state:{deployed_from_revision:$rev, policy_commit:$pc, harness_commit:$commit, config:$cfg,
                  note:"policies of policy_commit deployed by hand with Argo CD auto-sync of the policy applications paused; the harness is at harness_commit"},
    "label":$lbl, mbr_runs:($mbr | split(" ")), smer:($smer == 1), started:$started, finished:null, excluded_runs:[]}' > "$BATCH_DIR/batch.json"
export MSEF_BATCH_ID="$BATCH_ID"
say "started $BATCH_ID: policies of ${POLICY_COMMIT:0:12}, harness at ${HEAD_COMMIT:0:12}"

say "switch to $CFG"; "$SCRIPT_DIR/switch-ablation-config.sh" "$CFG" > "$LOGS/switch-$CFG.log" 2>&1 || { say "STOP: switch failed"; tail -5 "$LOGS/switch-$CFG.log"; exit 1; }

restore() {
  say "restore: back to C5 with the policies of HEAD"
  "$SCRIPT_DIR/switch-ablation-config.sh" C5 > "$LOGS/switch-restore-C5.log" 2>&1 || { say "RESTORE FAILED: switch to C5 (log $LOGS/switch-restore-C5.log)"; return 1; }
  for a in dev-gatekeeper-templates dev-gatekeeper-constraints dev-kyverno-policies; do k -n argocd annotate app "$a" argocd.argoproj.io/refresh=hard --overwrite >/dev/null; done
  local ok=1
  for _ in $(seq 1 30); do
    if "$PY" "$SCRIPT_DIR/verify_policy_state.py" "$ROOT/k8s/policies" --label "restored: policies of HEAD ${HEAD_COMMIT:0:12}" --out "$BATCH_DIR/policy-state-restored.json" > "$LOGS/verify-restored.log" 2>&1; then ok=0; break; fi
    sleep 10
  done
  [[ "$ok" == 0 ]] || { say "RESTORE FAILED: live policies do not match HEAD (see $BATCH_DIR/policy-state-restored.json)"; return 1; }
  "$PY" "$SCRIPT_DIR/verify_config.py" C5 --psa "$PSA" > "$BATCH_DIR/verify-config-restored.json" || { say "RESTORE FAILED: C5 does not verify"; return 1; }
  "$SCRIPT_DIR/check-overblocking.sh" "$BATCH_DIR/overblocking-restored.txt" || { say "RESTORE FAILED: over-blocking check"; return 1; }
  say "restored and verified: $(tail -1 "$BATCH_DIR/overblocking-restored.txt")"
}

# ---- deploy the old policies ------------------------------------------------------
for a in dev-gatekeeper-templates dev-gatekeeper-constraints dev-kyverno-policies; do
  k -n argocd patch app "$a" --type merge -p '{"spec":{"syncPolicy":{"automated":null}}}' >/dev/null
done
RC=0
work() {
  say "deploy policies of ${POLICY_COMMIT:0:12}"
  # objects that do not exist in the old revision
  # names defined in the old revision (each file parsed on its own: the files do not end in a document separator)
  NAMES="import glob,sys,yaml; print(' '.join(n for f in sorted(glob.glob(sys.argv[1])) for d in yaml.safe_load_all(open(f)) if d for n in [(d['kind'].lower()+'/' if sys.argv[2]=='kind' else '')+d['metadata']['name']]))"
  WANT_T="$("$PY" -c "$NAMES" "$OLD/gatekeeper/templates/*.yaml" name)" || { say "STOP: could not read the old templates"; return 1; }
  WANT_C="$("$PY" -c "$NAMES" "$OLD/gatekeeper/constraints/*.yaml" kind)" || { say "STOP: could not read the old constraints"; return 1; }
  [[ -n "$WANT_T" && -n "$WANT_C" ]] || { say "STOP: the old revision defines no templates or constraints"; return 1; }
  for kind in $(k get constrainttemplates -o jsonpath='{.items[*].spec.crd.spec.names.kind}'); do
    for c in $(k get "${kind,,}" -o name 2>/dev/null); do
      n="${kind,,}/${c##*/}"; [[ " $WANT_C " == *" $n "* ]] || { say "delete constraint $n (not in that revision)"; k delete "${kind,,}" "${c##*/}" --wait=true --timeout=60s >/dev/null; }
    done
  done
  for t in $(k get constrainttemplates -o jsonpath='{.items[*].metadata.name}'); do
    [[ " $WANT_T " == *" $t "* ]] || { say "delete template $t (not in that revision)"; k delete constrainttemplate "$t" --wait=true --timeout=60s >/dev/null; }
  done
  k apply -f "$OLD/gatekeeper/templates" > "$LOGS/apply-old.log" 2>&1 || { say "STOP: could not apply the old policies (log $LOGS/apply-old.log)"; tail -5 "$LOGS/apply-old.log"; return 1; }
  # "apply" merges: where the live object carries no last-applied annotation, a field that only
  # the newer revision has (a parameter added later, for example) stays in place. "replace" after
  # it writes the whole object as the old revision has it; --save-config records it, so that the
  # sync of the restore removes in turn what only the old revision has.
  k replace --save-config -f "$OLD/gatekeeper/templates" >> "$LOGS/apply-old.log" 2>&1 || { say "STOP: could not replace the old templates (log $LOGS/apply-old.log)"; tail -5 "$LOGS/apply-old.log"; return 1; }
  sleep 15
  for _ in 1 2 3 4 5 6; do k apply -f "$OLD/gatekeeper/constraints" >> "$LOGS/apply-old.log" 2>&1 && break; sleep 10; done
  k replace --save-config -f "$OLD/gatekeeper/constraints" >> "$LOGS/apply-old.log" 2>&1 || { say "STOP: could not replace the old constraints (log $LOGS/apply-old.log)"; tail -5 "$LOGS/apply-old.log"; return 1; }
  k apply -k "$OLD/kyverno" >> "$LOGS/apply-old.log" 2>&1 || { say "STOP: could not apply the old policies (log $LOGS/apply-old.log)"; tail -5 "$LOGS/apply-old.log"; return 1; }
  k replace --save-config -k "$OLD/kyverno" >> "$LOGS/apply-old.log" 2>&1 || { say "STOP: could not replace the old Kyverno policies (log $LOGS/apply-old.log)"; tail -5 "$LOGS/apply-old.log"; return 1; }
  OK=1
  for _ in $(seq 1 30); do
    if "$PY" "$SCRIPT_DIR/verify_policy_state.py" "$OLD" --label "deployed: policies of $REV = ${POLICY_COMMIT:0:12}" --out "$BATCH_DIR/policy-state-deployed.json" > "$LOGS/verify-deployed.log" 2>&1; then OK=0; break; fi
    sleep 10
  done
  [[ "$OK" == 0 ]] || { say "STOP: live policies do not match the old revision (see $BATCH_DIR/policy-state-deployed.json)"; cat "$LOGS/verify-deployed.log" | tail -15; return 1; }
  say "verified: $(jq -r .summary "$BATCH_DIR/policy-state-deployed.json")"
  sleep 30   # let both webhooks pick the policies up before the first request
  for X in $MBR; do
    IFS=: read -r XS XC XO <<<"$X"
    say "MBR seed $XS ($XO, $XC mutants)"
    "$PY" "$SCRIPT_DIR/measure_admission.py" mbr --config "$CFG" --seed "$XS" --count "$XC" --operator-set "$XO" > "$LOGS/mbr-$XS-$XC-$XO.log" 2>&1 || { say "MBR $X FAILED (log $LOGS/mbr-$XS-$XC-$XO.log)"; tail -3 "$LOGS/mbr-$XS-$XC-$XO.log"; return 1; }
    sleep 1
  done
  if [[ "$SMER" == 1 ]]; then
    say "SMER"; "$PY" "$SCRIPT_DIR/measure_admission.py" smer --config "$CFG" > "$LOGS/smer.log" 2>&1 || { say "SMER FAILED"; tail -3 "$LOGS/smer.log"; return 1; }
  fi
  if [[ -n "$SAME" ]]; then
    say "corpus check against $(basename "$SAME")"
    MSEF_SCRIPT_DIR="$SCRIPT_DIR" "$PY" - "$BATCH_DIR" "$SAME" > "$LOGS/corpus-check.log" 2>&1 <<'PYEOF' || { say "STOP: corpora differ from the reference batch (see $BATCH_DIR/corpus-check.json)"; return 1; }
import json, os, sys
sys.path.insert(0, os.path.join(os.environ.get("MSEF_SCRIPT_DIR", "."), "lib"))
import msef_common as mc
def runs(batch_dir):
    b, members = mc.batch_members(batch_dir); out = {}
    for d, m in members:
        f = os.path.join(d, "mbr.json")
        if not os.path.exists(f): continue
        r = json.load(open(f))
        rows = [l.split("\t") for l in open(os.path.join(d, "corpus", "manifest_ground_truth.tsv")).read().splitlines()[1:]]
        out[(r["config"], r["seed"], r.get("count", r["corpus_size"]), r.get("operator_set", "v1"))] = (os.path.basename(d), [x[-1] for x in rows])
    return out
mine, ref = runs(sys.argv[1]), runs(sys.argv[2]); res, ok = [], True
for key, (rid, hashes) in sorted(mine.items()):
    other = ref.get(key)
    same = other is not None and other[1] == hashes
    ok = ok and same
    res.append({"config": key[0], "seed": key[1], "count": key[2], "operator_set": key[3], "run": rid, "reference_run": other[0] if other else None,
                "mutants": len(hashes), "identical_hash_list": same})
json.dump({"kind": "corpus-check", "reference_batch": os.path.basename(sys.argv[2].rstrip("/")), "all_identical": ok, "runs": res},
          open(os.path.join(sys.argv[1], "corpus-check.json"), "w"), indent=2)
print(json.dumps(res)); sys.exit(0 if ok else 1)
PYEOF
  fi
}
work || RC=$?
restore || RC=1
jq --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson rc "$RC" '.finished = $t | .exit_code = $rc' "$BATCH_DIR/batch.json" > "$BATCH_DIR/batch.json.tmp" && mv "$BATCH_DIR/batch.json.tmp" "$BATCH_DIR/batch.json"
[[ "$RC" == 0 ]] && { say "done: $BATCH_DIR"; echo "POLICYSTATE_EXIT=0"; } || { say "FAILED rc=$RC: $BATCH_DIR"; echo "POLICYSTATE_EXIT=$RC"; exit "$RC"; }
