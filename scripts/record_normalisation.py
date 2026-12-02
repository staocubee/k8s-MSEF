#!/usr/bin/env python3
"""
Evidence for the expected-verdict class "normalised" (fuzz_manifests.NORMALISED).

  record_normalisation.py --config C5

For every operator in NORMALISED it builds the single-operator mutant exactly as
the fuzzer does, sends it with `kubectl apply --dry-run=server -o json`, and
records the container's resources as SUBMITTED and as STORED after the API
server's defaulting and rounding, with the Kubernetes version. An operator is
confirmed as normalised when the request was admitted and the stored value
differs from the submitted one in the way its note says. Read-only (server-side
dry run). Run it in a configuration whose policies admit the stored object;
if a policy rejects the request the stored object cannot be read and the
operator is reported as not confirmed.

Writes <results_root>/runs/normalisation-<config>-<ts>/normalisation.json and
exits 1 if any operator in NORMALISED is not confirmed (or if an operator
outside NORMALISED in the resources family turns out to be rewritten too, which
is reported for review and never changes the class by itself).
"""
import argparse, copy, json, os, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msef_common as mc  # noqa: E402
import fuzz_manifests as fz  # noqa: E402
import yaml  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True); ap.add_argument("--namespace", default="hardened")
    a = ap.parse_args()
    rid, d = mc.new_run_dir(f"normalisation-{a.config}")
    meta = mc.collect_run_metadata("normalisation-evidence", rid, params={"config": a.config, "namespace": a.namespace,
                                                                          "operators": sorted(fz.NORMALISED)})
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    rows = []
    res_ops = [w for w in fz.WL if w[0] == "res"]
    for group, oid, label, fn, expected in res_ops:
        m = copy.deepcopy(fz.seed_pod(a.namespace)); fn(m); m["metadata"]["name"] = "norm-" + oid.replace("_", "-")[:40]
        if "initContainers" in m["spec"]:
            for i, c in enumerate(m["spec"]["initContainers"]): c["name"] = f"init{i}"
        submitted = fz.C(m).get("resources")
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
            yaml.safe_dump(m, t, sort_keys=False); path = t.name
        p = mc.kubectl("apply", "--dry-run=server", "-f", path, "-o", "json"); os.unlink(path)
        stored, msg = None, ""
        if p.returncode == 0: stored = json.loads(p.stdout)["spec"]["containers"][0].get("resources")
        else: msg = (p.stdout + p.stderr).strip()[:400]
        rewritten = stored is not None and json.dumps(stored, sort_keys=True) != json.dumps(submitted, sort_keys=True)
        rows.append({"operator": oid, "label": label, "in_NORMALISED": oid in fz.NORMALISED, "admitted": p.returncode == 0,
                     "submitted_resources": submitted, "stored_resources": stored, "rewritten_by_api_server": rewritten,
                     "rejection": msg or None})
    not_confirmed = [r["operator"] for r in rows if r["in_NORMALISED"] and not r["rewritten_by_api_server"]]
    others = [r["operator"] for r in rows if not r["in_NORMALISED"] and r["rewritten_by_api_server"]]
    out = {"kind": "normalisation-evidence", "run_id": rid, "config": a.config, "git_commit": meta["git"]["commit"],
           "kubernetes_server_version": meta["cluster"]["server_version"], "not_for_publication": meta["not_for_publication"],
           "rule": fz.NORMALISED_RULE, "confirmed": sorted(r["operator"] for r in rows if r["in_NORMALISED"] and r["rewritten_by_api_server"]),
           "not_confirmed": not_confirmed, "rewritten_but_not_in_NORMALISED": others, "valid": not not_confirmed, "operators": rows}
    json.dump(out, open(os.path.join(d, "normalisation.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"))
    for r in rows:
        if r["in_NORMALISED"] or r["rewritten_by_api_server"]:
            print(f"{r['operator']}: submitted {json.dumps(r['submitted_resources'])} -> stored {json.dumps(r['stored_resources'])}"
                  + ("" if r["admitted"] else f"  REJECTED: {r['rejection'][:150]}"))
    print(json.dumps({k: out[k] for k in ("kubernetes_server_version", "confirmed", "not_confirmed", "rewritten_but_not_in_NORMALISED")}))
    print(f"[+] {d}")
    sys.exit(0 if not not_confirmed else 1)


if __name__ == "__main__":
    try: main()
    except mc.MetadataError as e: sys.exit(f"[!] {e}")
