#!/usr/bin/env python3
"""
Composite scores PES and DES, computed only from already-measured metrics.

  compute_composites.py pes     PES = 0.40*MBR + 0.30*NPER + 0.30*SMER
  compute_composites.py des     DES = 0.35*RDR + 0.30*RRSR + 0.15*(1-OFPR) + 0.20*exp(-0.03*MTTD_mean_s)
  compute_composites.py batch <batch dir>
        the same two scores for every configuration of a batch, each from that
        configuration's own runs in the batch (not from <results_root>/json,
        which only holds the last run written). Written to
        <batch dir>/composites.json. PES needs valid MBR, NPER and SMER runs
        of the configuration; DES needs a valid runtime run with KRE (C4, C5).
        A configuration with two valid runs of the same kind is refused.

MTTD here is the detection latency published in mttd.json (attack action ->
KRE receipt; see compute_runtime_metrics.py), not the marker-to-kernel-event
delay. An mttd.json without an "endpoint" field predates that and is refused.

The weights and the decay constant are the MODEL DEFINITION from the manuscript
(they are parameters, not measurements) and are written into the output next
to the component values and the run each component came from. Change them only
together with the manuscript.

Fails, without writing anything, if a component file is missing, has no score,
comes from a rehearsal while others do not, or the components were measured at
different git commits or under different configurations. A composite has no
confidence interval of its own: report it with its components' intervals.
"""
import argparse, json, math, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

PES_WEIGHTS = {"mbr": 0.40, "nper": 0.30, "smer": 0.30}
DES_WEIGHTS = {"rdr": 0.35, "rrsr": 0.30, "ofpr_quality": 0.15, "mttd_latency": 0.20}
DES_LAMBDA = 0.03  # 1/s


def component(name, key="score"):
    path = os.path.join(mc.latest_dir(), f"{name}.json")
    if not os.path.exists(path): sys.exit(f"[!] missing input {path}: run its harness first")
    d = json.load(open(path)); v = d.get(key)
    if not isinstance(v, (int, float)) or isinstance(v, bool): sys.exit(f"[!] {path} has no numeric {key!r} (invalid or incomplete run)")
    for k in ("run_id", "git_commit", "config"):
        if not d.get(k): sys.exit(f"[!] {path} has no {k}: not produced by an MSEFv2 harness")
    return {"value": v, "run_id": d["run_id"], "git_commit": d["git_commit"], "config": d["config"],
            "ci95": d.get("ci95_wilson") or d.get("mean_ci95"), "n": d.get("evaluated") or d.get("total") or d.get("detected") or d.get("windows") or d.get("block_tests") or d.get("n"),
            "not_for_publication": bool(d.get("not_for_publication"))}


def consistent(comps):
    for k, label in (("git_commit", "git commits"), ("config", "configurations"), ("not_for_publication", "publication status")):
        vals = {str(c[k]) for c in comps.values()}
        if len(vals) > 1: sys.exit(f"[!] components come from different {label}: " + ", ".join(f"{n}={c[k]}" for n, c in comps.items()))


def one_valid(results, cfg, kind):
    ok = [(d, r) for d, r in results.get(cfg, []) if r.get("valid") is not False and (kind != "runtime" or r.get("valid"))]
    if len(ok) > 1 and kind == "mbr":
        # extra MBR runs (other seeds / operator set v2) are re-tests; the composite uses the v1 run with the lowest seed
        v1 = sorted((r for _, r in ok if r.get("operator_set", "v1") == "v1"), key=lambda r: r.get("seed", 0))
        if v1: return v1[0]
    if len(ok) > 1: sys.exit(f"[!] {cfg}: {len(ok)} valid {kind} runs in the batch ({[os.path.basename(d) for d, _ in ok]}); keep one")
    return ok[0][1] if ok else None


def batch(batch_dir):
    b, members = mc.batch_members(batch_dir)
    res = {k: mc.member_results(members, k, f) for k, f in (("mbr", "mbr.json"), ("nper", "nper.json"), ("smer", "smer.json"), ("runtime", "metrics.json"))}
    out = {"kind": "composites", "batch_id": b["batch_id"], "git_commit": b["git_commit"], "computed": mc.utcnow().isoformat(),
           "pes_model": "0.40*MBR + 0.30*NPER + 0.30*SMER", "pes_weights": PES_WEIGHTS,
           "des_model": "0.35*RDR + 0.30*RRSR + 0.15*(1-OFPR) + 0.20*exp(-lambda*MTTD_mean_s)", "des_weights": DES_WEIGHTS,
           "des_lambda_per_second": DES_LAMBDA, "ci": "none: report with the components' intervals", "configs": {}}
    for cfg in sorted({c for r in res.values() for c in r}):
        e = {}
        m, n, sm = (one_valid(res[k], cfg, k) for k in ("mbr", "nper", "smer"))
        if all(x and x.get("score") is not None for x in (m, n, sm)):
            e["pes"] = {"score": round(PES_WEIGHTS["mbr"] * m["score"] + PES_WEIGHTS["nper"] * n["score"] + PES_WEIGHTS["smer"] * sm["score"], 6),
                        "components": {"mbr": {"value": m["score"], "run_id": m["run_id"]}, "nper": {"value": n["score"], "run_id": n["run_id"]},
                                       "smer": {"value": sm["score"], "run_id": sm["run_id"]}}}
        else:
            e["pes"] = {"score": None, "missing": [k for k, x in (("mbr", m), ("nper", n), ("smer", sm)) if not (x and x.get("score") is not None)]}
        rt = one_valid(res["runtime"], cfg, "runtime")
        if rt and isinstance(rt.get("rrsr"), dict) and rt["rrsr"].get("score") is not None and rt["ofpr"].get("valid") \
                and rt.get("mttd_endpoint") == "kre_receipt" and rt["mttd_seconds"].get("mean") is not None:
            lat = math.exp(-DES_LAMBDA * rt["mttd_seconds"]["mean"]); q = 1 - rt["ofpr"]["score"]
            e["des"] = {"score": round(DES_WEIGHTS["rdr"] * rt["rdr"]["score"] + DES_WEIGHTS["rrsr"] * rt["rrsr"]["score"]
                                       + DES_WEIGHTS["ofpr_quality"] * q + DES_WEIGHTS["mttd_latency"] * lat, 6),
                        "components": {"rdr": rt["rdr"]["score"], "rrsr": rt["rrsr"]["score"], "ofpr": rt["ofpr"]["score"],
                                       "mttd_mean_s": rt["mttd_seconds"]["mean"], "mttd_median_s": rt["mttd_seconds"]["median"]},
                        "derived": {"latency_term": round(lat, 6), "quality_term": round(q, 6)}, "run_id": rt["run_id"]}
        else:
            e["des"] = {"score": None, "reason": "needs a valid runtime run with KRE (RRSR, OFPR and MTTD to KRE receipt)"}
        out["configs"][cfg] = e
    json.dump(out, open(os.path.join(batch_dir, "composites.json"), "w"), indent=2)
    print(json.dumps({c: {k: v.get("score") for k, v in e.items()} for c, e in out["configs"].items()}, indent=2))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("which", choices=["pes", "des", "batch"]); ap.add_argument("batch_dir", nargs="?"); a = ap.parse_args()
    if a.which == "batch":
        if not a.batch_dir: sys.exit("usage: compute_composites.py batch <batch dir>")
        return batch(a.batch_dir)
    if a.which == "pes":
        c = {"mbr": component("mbr"), "nper": component("nper"), "smer": component("smer")}
        consistent(c)
        score = sum(PES_WEIGHTS[k] * c[k]["value"] for k in PES_WEIGHTS)
        out = {"metric": "PES", "model": "0.40*MBR + 0.30*NPER + 0.30*SMER", "weights": PES_WEIGHTS}
    else:
        c = {"rdr": component("rdr"), "rrsr": component("rrsr"), "ofpr": component("fpr"), "mttd": component("mttd", "mean")}
        endpoint = json.load(open(os.path.join(mc.latest_dir(), "mttd.json"))).get("endpoint")
        if endpoint != "kre_receipt":
            sys.exit(f"[!] mttd.json endpoint is {endpoint!r}: DES needs the detection latency to KRE receipt (re-run the runtime suite)")
        c["mttd"]["endpoint"] = endpoint
        consistent(c)
        if len({x["run_id"] for x in c.values()}) > 1: sys.exit("[!] DES components must come from one runtime run: " + str({k: v["run_id"] for k, v in c.items()}))
        latency = math.exp(-DES_LAMBDA * c["mttd"]["value"]); quality = 1 - c["ofpr"]["value"]
        score = (DES_WEIGHTS["rdr"] * c["rdr"]["value"] + DES_WEIGHTS["rrsr"] * c["rrsr"]["value"]
                 + DES_WEIGHTS["ofpr_quality"] * quality + DES_WEIGHTS["mttd_latency"] * latency)
        out = {"metric": "DES", "model": "0.35*RDR + 0.30*RRSR + 0.15*(1-OFPR) + 0.20*exp(-lambda*MTTD_mean_s)",
               "weights": DES_WEIGHTS, "lambda_per_second": DES_LAMBDA,
               "derived": {"latency_term": round(latency, 6), "quality_term": round(quality, 6)}}
    first = next(iter(c.values()))
    out.update(score=round(score, 6), components=c, config=first["config"], git_commit=first["git_commit"],
               not_for_publication=first["not_for_publication"], run_id="+".join(sorted({x["run_id"] for x in c.values()})),
               computed=mc.utcnow().isoformat(), ci="none: report with the components' intervals")
    json.dump(out, open(os.path.join(mc.latest_dir(), f"{a.which}.json"), "w"), indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
