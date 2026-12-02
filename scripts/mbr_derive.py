#!/usr/bin/env python3
"""
Derived views of stored MBR runs. Reads results.tsv of MBR runs; never measures
and never changes a stored result.

  mbr_derive.py <batch dir> [<batch dir> ...] --out-dir DIR

writes DIR/mbr-derived-<batch id>.json and .md for every batch.

For every MBR run (configuration, seed, operator set, corpus size):

  as run            blocked by an intended policy / all decided deny-expected
                    mutants. This is the definition every stored mbr.json uses.
  excluding         the same, leaving out mutants of class "normalised": every
  normalised        operator in the mutant is one the API server rewrites
                    before admission (fuzz_manifests.NORMALISED, with evidence
                    in a normalisation-evidence run), so the policy is shown a
                    compliant object and "deny" cannot be expected. The
                    mutants stay in the corpus; only this figure leaves them out.
  by family         both counts per operator family (single-operator mutants
                    by their family, multi-operator mutants as "composed").
  not blocked by    among the mutants that the C0 run of the SAME corpus
  PSA               admitted (so PSA does not block them), the share an MSEF
                    policy blocks in this configuration. Needs a C0 run with
                    the same seed, operator set and corpus size in the batch;
                    otherwise it is reported as not available.
All proportions carry a Wilson 95 % interval and n.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msef_common as mc  # noqa: E402
import fuzz_manifests as fz  # noqa: E402

DECIDED = ("blocked_intended", "blocked_unintended", "bypass")


def read_results(run_dir):
    lines = open(os.path.join(run_dir, "results.tsv")).read().splitlines()
    cols = lines[0].split("\t")
    return [dict(zip(cols, l.split("\t"))) for l in lines[1:] if l.strip()]


def rate(k, n):
    lo, hi = mc.wilson(k, n)
    return {"blocked": k, "n": n, "score": round(k / n, 6) if n else None, "ci95_wilson": [lo, hi]}


def split(rows):
    """Counts for a set of decided deny-expected rows."""
    psa = sum(1 for r in rows if r["verdict"] != "bypass" and "psa:" in r["deniers"])
    msef = sum(1 for r in rows if r["verdict"] != "bypass" and "psa:" not in r["deniers"] and ("gatekeeper:" in r["deniers"] or "kyverno:" in r["deniers"]))
    n = len(rows)
    return {"blocked_by_intended_policy": rate(sum(r["verdict"] == "blocked_intended" for r in rows), n),
            "denied_by_psa": rate(psa, n), "denied_by_msef_policies_only": rate(msef, n),
            "admitted": sorted(r["operators"] for r in rows if r["verdict"] == "bypass")}


def derive_run(run_dir, mbr, c0_rows=None):
    rows = [r for r in read_results(run_dir) if r["expected"] == "deny" and r["verdict"] in DECIDED]
    for r in rows: r["class"] = fz.mutant_class(r["operators"]); r["family"] = fz.mutant_family(r["operators"])
    kept = [r for r in rows if r["class"] != "normalised"]
    out = {"run_id": mbr["run_id"], "config": mbr["config"], "seed": mbr["seed"], "operator_set": mbr.get("operator_set", "v1"),
           "corpus_size": mbr["corpus_size"], "git_commit": mbr["git_commit"],
           "as_run": split(rows), "excluding_normalised": split(kept),
           "normalised_mutants": {"count": len(rows) - len(kept), "operators": sorted(r["operators"] for r in rows if r["class"] == "normalised"),
                                  "admitted": sum(1 for r in rows if r["class"] == "normalised" and r["verdict"] == "bypass")},
           "by_family": {}}
    assert out["as_run"]["blocked_by_intended_policy"]["blocked"] == mbr["blocked_by_intended_policy"] and len(rows) == mbr["evaluated"], \
        f"{run_dir}: recomputed counts differ from the stored mbr.json"
    for fam in sorted({r["family"] for r in rows}):
        fr = [r for r in rows if r["family"] == fam]
        out["by_family"][fam] = {"as_run": rate(sum(r["verdict"] == "blocked_intended" for r in fr), len(fr)),
                                 "excluding_normalised": rate(sum(r["verdict"] == "blocked_intended" for r in fr if r["class"] != "normalised"),
                                                              sum(r["class"] != "normalised" for r in fr)),
                                 "denied_by_psa": sum(1 for r in fr if r["verdict"] != "bypass" and "psa:" in r["deniers"]),
                                 "admitted": sum(r["verdict"] == "bypass" for r in fr)}
    if c0_rows is None:
        out["not_blocked_by_psa"] = {"available": False, "reason": "no C0 run of the same corpus (seed, operator set, size) in this batch"}
    else:
        free = {r["file"] for r in c0_rows if r["expected"] == "deny" and r["verdict"] == "bypass"}
        sub = [r for r in rows if r["file"] in free]
        subk = [r for r in sub if r["class"] != "normalised"]
        msef = lambda rs: sum(1 for r in rs if r["verdict"] != "bypass")
        out["not_blocked_by_psa"] = {"available": True, "definition": "mutants the C0 run of the same corpus admitted",
                                     "blocked_by_msef_policies": rate(msef(sub), len(sub)),
                                     "blocked_by_msef_policies_excluding_normalised": rate(msef(subk), len(subk))}
    return out


def derive_members(members):
    """[derived run] for every valid MBR run among (run dir, run.json) pairs."""
    runs = []
    for d, m in members:
        f = os.path.join(d, "mbr.json")
        if os.path.basename(d).startswith("mbr-") and os.path.exists(f):
            r = json.load(open(f))
            if r.get("valid") is not False and "seed" in r: runs.append((d, r))
    key = lambda r: (r["seed"], r.get("operator_set", "v1"), r["corpus_size"])
    c0 = {key(r): read_results(d) for d, r in runs if r["config"] == "C0"}
    return [derive_run(d, r, c0.get(key(r))) for d, r in sorted(runs, key=lambda x: (x[1]["config"], x[1].get("operator_set", "v1"), x[1]["seed"], x[1]["corpus_size"]))]


def derive_batch(batch_dir):
    b, members = mc.batch_members(batch_dir)
    out = {"kind": "mbr-derived", "batch_id": b["batch_id"], "git_commit": b["git_commit"], "policy_state": b.get("policy_state"),
           "derived_at": mc.utcnow().isoformat(), "derived_by": "scripts/mbr_derive.py",
           "normalised_operators": sorted(fz.NORMALISED), "normalised_rule": fz.NORMALISED_RULE,
           "source": "results.tsv of each MBR run; no stored result was changed",
           "runs": derive_members(members)}
    return out


def cell(p):
    return "n=0" if not p["n"] else f"{p['blocked']}/{p['n']} = {p['score']:.3f} [{p['ci95_wilson'][0]:.3f}, {p['ci95_wilson'][1]:.3f}]"


def markdown(doc):
    ps = doc.get("policy_state")
    L = [f"# MBR, derived views: {doc['batch_id']}", "",
         f"Harness commit {doc['git_commit'][:12]}" + (f"; policies of commit {ps['policy_commit'][:12]} redeployed" if ps else "") + ".  ",
         "Computed by `scripts/mbr_derive.py` from the stored `results.tsv` of each run. No stored result was changed.", "",
         f"Normalised operators (the API server rewrites the value before admission): {', '.join(doc['normalised_operators'])}.", "",
         "## MBR as run and excluding normalised mutants", "",
         "| Config | Seed, set, mutants | As run: blocked | PSA | MSEF only | Excluding normalised: blocked | PSA | MSEF only | Normalised mutants (admitted) |",
         "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in doc["runs"]:
        a, e, nm = r["as_run"], r["excluding_normalised"], r["normalised_mutants"]
        L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | {cell(a['blocked_by_intended_policy'])} | {cell(a['denied_by_psa'])} | "
                 f"{cell(a['denied_by_msef_policies_only'])} | {cell(e['blocked_by_intended_policy'])} | {cell(e['denied_by_psa'])} | "
                 f"{cell(e['denied_by_msef_policies_only'])} | {nm['count']} ({nm['admitted']}) |")
    L += ["", "## MSEF policies on the mutants PSA does not block", "",
          "Mutants that the C0 run of the same corpus admitted; the share an MSEF policy blocks.", "",
          "| Config | Seed, set, mutants | Blocked by MSEF policies | Excluding normalised |", "| --- | --- | --- | --- |"]
    for r in doc["runs"]:
        n = r["not_blocked_by_psa"]
        L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | "
                 + (f"{cell(n['blocked_by_msef_policies'])} | {cell(n['blocked_by_msef_policies_excluding_normalised'])} |" if n["available"] else "not available (no C0 run of this corpus) | |"))
    L += ["", "## Blocking rate by operator family", "",
          "Single-operator mutants by family; mutants with several operators as \"composed\". Cell: blocked by an intended policy / mutants (of which denied by PSA).", ""]
    fams = sorted({f for r in doc["runs"] for f in r["by_family"]})
    L += ["| Config | Seed, set, mutants | " + " | ".join(fams) + " |", "| --- | --- | " + " | ".join("---" for _ in fams) + " |"]
    for r in doc["runs"]:
        cs = []
        for f in fams:
            x = r["by_family"].get(f)
            cs.append("" if not x else f"{x['as_run']['blocked']}/{x['as_run']['n']} ({x['denied_by_psa']})")
        L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | " + " | ".join(cs) + " |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("batches", nargs="+"); ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    for bdir in a.batches:
        doc = derive_batch(bdir)
        base = os.path.join(a.out_dir, f"mbr-derived-{doc['batch_id']}")
        json.dump(doc, open(base + ".json", "w"), indent=2)
        open(base + ".md", "w", encoding="utf-8", newline="\n").write(markdown(doc))
        print(f"[+] {base}.json / .md ({len(doc['runs'])} runs)")
