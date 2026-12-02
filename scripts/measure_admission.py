#!/usr/bin/env python3
"""
Admission-layer measurements with an explicit, attributed oracle.

  measure_admission.py mbr --seed N --count N --config C5      # Layer 2, mutation corpus
  measure_admission.py spr --repeats N --config C5             # Layer 3, image integrity (IES == SPR)
  measure_admission.py smer --config C5                        # secrets-management policies

Oracle, applied to every `kubectl apply --dry-run=server` request:
  ADMITTED  exit status 0
  DENIED    an admission controller explicitly rejected the request. The
            rejecting policies ("deniers") are parsed from the message:
              gatekeeper:<constraint>   [constraint-name] prefixes
              kyverno:<policy>          policy names in the Kyverno denial body
              psa:<level>               'violates PodSecurity "<level>:..."'
              vap:<policy>              ValidatingAdmissionPolicy
  ERROR     anything else: network, TLS, authentication/authorisation, schema
            validation, missing namespace, webhook unreachable/timeout
            ("failed calling webhook"). The error category is recorded.
            An ERROR is never a block and never a bypass.

A DENIED request counts as a *block* only if at least one denier is among the
policies the mutant was intended to trigger (column `intended` of the corpus
ground truth). A denial by any other policy is `blocked_by_unintended`: it is
not a bypass, but it is not credited to the policy under test either.
A *bypass* is an ADMITTED mutant whose expected decision is deny.

  MBR = blocked_by_intended / (blocked_by_intended + blocked_by_unintended + bypassed)

Attribution by layer (blocked_by): every denied deny-expected request is also
classified by who denied it, whatever the intended policy:
  psa_only       only Pod Security Admission (built into the API server and
                 enabled in every configuration, C0 included)
  msef_only      only Gatekeeper / Kyverno policies shipped by MSEF
  psa_and_msef   both appear in the denial
Kubernetes returns the first admission rejection it reaches, and PodSecurity
runs before the validating webhooks, so a request PSA rejects usually never
shows whether Gatekeeper would have rejected it too: "psa_only" is an upper
bound for PSA and "msef_only" a lower bound for the MSEF policies. The
marginal contribution of the MSEF policies is MBR(C2/C4/C5) - MBR(C0), which
is why MBR is also run in C0 and C3.

Positive controls (compliant manifests) must all be ADMITTED, otherwise the run
is INVALID and no score is written. Errors above --max-error-rate also
invalidate the run. Nothing is defaulted: a missing input aborts.
"""
import argparse, json, os, re, shutil, sys, tempfile, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

ROOT = mc.ROOT
WEBHOOK_DENY = re.compile(r'admission webhook "([^"]+)" denied the request:?(.*)', re.S)
PSA_DENY = re.compile(r'violates PodSecurity "([a-z]+):[^"]*"')
VAP_DENY = re.compile(r"ValidatingAdmissionPolicy '([^']+)'[^\n]*denied request")
GK_CONSTRAINT = re.compile(r"\[([a-z0-9][a-z0-9.-]*)\]")
KYVERNO_POLICY = re.compile(r"^\s*([a-z0-9][a-z0-9.-]*):\s*$", re.M)
ERROR_CATEGORIES = [  # first match wins
    ("webhook_unavailable", re.compile(r"failed calling webhook|failed to call webhook|context deadline exceeded", re.I)),
    ("tls", re.compile(r"x509|tls:|certificate", re.I)),
    ("auth", re.compile(r"Unauthorized|forbidden: User|cannot (create|get|patch) resource|You must be logged in", re.I)),
    ("network", re.compile(r"connection refused|i/o timeout|no such host|Unable to connect|EOF|dial tcp|network is unreachable", re.I)),
    ("not_found", re.compile(r"namespaces? \"[^\"]+\" not found|NotFound", re.I)),
    ("schema", re.compile(r"error validating|ValidationError|is invalid:|unknown field|strict decoding|quantities must match", re.I)),
]


def classify(returncode, output):
    """-> (outcome, deniers, error_category). Pure function; unit-tested offline."""
    out = output.strip()
    if returncode == 0:
        return "ADMITTED", [], None
    deniers = []
    m = WEBHOOK_DENY.search(out)
    if m:
        hook, body = m.group(1), m.group(2)
        if "gatekeeper" in hook:
            deniers = [f"gatekeeper:{c}" for c in dict.fromkeys(GK_CONSTRAINT.findall(body))] or ["gatekeeper:UNPARSED"]
        elif "kyverno" in hook:
            deniers = [f"kyverno:{p}" for p in dict.fromkeys(KYVERNO_POLICY.findall(body))] or ["kyverno:UNPARSED"]
        else:
            deniers = [f"webhook:{hook}"]
    m = PSA_DENY.search(out)
    if m:
        deniers.append(f"psa:{m.group(1)}")
    m = VAP_DENY.search(out)
    if m:
        deniers.append(f"vap:{m.group(1)}")
    if deniers:
        return "DENIED", deniers, None
    for name, rx in ERROR_CATEGORIES:
        if rx.search(out):
            return "ERROR", [], name
    return "ERROR", [], "other"


def dry_run(path):
    p = mc.kubectl("apply", "--dry-run=server", "-f", path)
    out = (p.stdout + p.stderr)
    return (*classify(p.returncode, out), out.strip())


def read_tsv(path):
    with open(path) as f:
        lines = f.read().splitlines()
    cols = lines[0].split("\t")
    rows = [dict(zip(cols, l.split("\t"))) for l in lines[1:] if l.strip()]
    for r in rows:
        if len(r) != len(cols):
            sys.exit(f"{path}: malformed row {r}")
    return cols, rows


def write_tsv(path, rows, cols):
    with open(path, "w") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(c, "")).replace("\t", " ").replace("\n", " | ")[:2000] for c in cols) + "\n")


def judge(outcome, deniers, intended):
    if outcome == "ADMITTED": return "bypass"
    if outcome == "ERROR": return "error"
    return "blocked_intended" if set(deniers) & set(intended) else "blocked_unintended"


def score_mbr(rows, controls, max_error_rate):
    """rows: deny-expected mutants with outcome/deniers/intended. Pure; unit-tested offline."""
    c = {k: sum(r["verdict"] == k for r in rows) for k in ("blocked_intended", "blocked_unintended", "bypass", "error")}
    n = c["blocked_intended"] + c["blocked_unintended"] + c["bypass"]
    failed_controls = [r["file"] for r in controls if r["outcome"] != "ADMITTED"]
    err_rate = c["error"] / len(rows) if rows else None
    reasons = []
    if not controls: reasons.append("no positive controls were evaluated")
    if failed_controls: reasons.append(f"positive controls not admitted: {failed_controls}")
    if not rows: reasons.append("empty corpus")
    if err_rate is not None and err_rate > max_error_rate:
        reasons.append(f"error rate {err_rate:.4f} exceeds --max-error-rate {max_error_rate}")
    if n == 0 and rows: reasons.append("no mutant produced an admission decision")
    valid = not reasons
    by_denier = {}
    for r in rows:
        for d in r["deniers"]: by_denier[d] = by_denier.get(d, 0) + 1
    by_cat = {}
    for r in rows:
        if r["verdict"] == "error": by_cat[r["error_category"]] = by_cat.get(r["error_category"], 0) + 1
    layer = {"psa_only": 0, "msef_only": 0, "psa_and_msef": 0, "other_only": 0}
    for r in rows:
        if r["verdict"] not in ("blocked_intended", "blocked_unintended"): continue
        psa = any(d.startswith("psa:") for d in r["deniers"])
        msef = any(d.startswith(("gatekeeper:", "kyverno:")) for d in r["deniers"])
        layer["psa_and_msef" if (psa and msef) else "psa_only" if psa else "msef_only" if msef else "other_only"] += 1
    rate = lambda k: {**mc.proportion(k, n, "blocked", "evaluated")} if (valid and n) else None
    by_set = {}
    for r in rows:
        if r["verdict"] == "error": continue
        e = by_set.setdefault(r.get("set") or "all", {"blocked_intended": 0, "evaluated": 0})
        e["evaluated"] += 1; e["blocked_intended"] += r["verdict"] == "blocked_intended"
    return {
        "valid": valid, "invalid_reasons": reasons,
        "blocked_by_intended_policy": c["blocked_intended"], "blocked_by_unintended_policy": c["blocked_unintended"],
        "bypassed": c["bypass"], "errors": c["error"], "errors_by_category": by_cat, "evaluated": n,
        "corpus_size": len(rows), "error_rate": (round(err_rate, 6) if err_rate is not None else None),
        "score": round(c["blocked_intended"] / n, 6) if (valid and n) else None,
        "ci95_wilson": mc.wilson(c["blocked_intended"], n) if valid else [None, None], "ci_method": "wilson",
        "any_denial_rate": round((c["blocked_intended"] + c["blocked_unintended"]) / n, 6) if (valid and n) else None,
        "denials_by_policy": dict(sorted(by_denier.items())),
        "blocked_by": {**layer, "note": "psa_only is an upper bound for PSA and msef_only a lower bound for the MSEF policies: "
                                        "the API server reports the first rejection and PodSecurity runs before the webhooks"},
        "blocked_by_psa": rate(layer["psa_only"] + layer["psa_and_msef"]),
        "blocked_by_msef_policy_only": rate(layer["msef_only"]),
        "by_set": {k: {**v, "score": round(v["blocked_intended"] / v["evaluated"], 6) if v["evaluated"] else None,
                       "ci95_wilson": mc.wilson(v["blocked_intended"], v["evaluated"])} for k, v in sorted(by_set.items())},
        "n_for_wilson_halfwidth_0.10": mc.n_for_halfwidth(c["blocked_intended"] / n) if (valid and n) else None,
        "bypassed_operators": sorted({r["operators"] for r in rows if r["verdict"] == "bypass"}),
        "unintended_block_operators": sorted({r["operators"] for r in rows if r["verdict"] == "blocked_unintended"}),
        "positive_controls": {"total": len(controls), "admitted": len(controls) - len(failed_controls)},
    }


def cmd_mbr(a):
    rid, d = mc.new_run_dir(f"mbr-{a.config}")
    meta = mc.collect_run_metadata("mbr", rid, seed=a.seed, params={
        "config": a.config, "count": a.count, "namespace": a.namespace, "max_order": a.max_order,
        "rbac_share": a.rbac_share, "pause_seconds": a.pause, "max_error_rate": a.max_error_rate, "operator_set": a.operator_set})
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    corpus = os.path.join(d, "corpus")
    import subprocess
    gen = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "fuzz_manifests.py"), "--seed", str(a.seed),
                          "--count", str(a.count), "--namespace", a.namespace, "--max-order", str(a.max_order),
                          "--rbac-share", str(a.rbac_share), "--operator-set", a.operator_set, "--outdir", corpus], capture_output=True, text=True)
    if gen.returncode: sys.exit(f"corpus generation failed: {gen.stderr}")
    _, controls = read_tsv(os.path.join(corpus, "controls.tsv"))
    for r in controls:
        r["outcome"], dn, r["error_category"], r["message"] = dry_run(os.path.join(corpus, r["file"]))
        r["deniers"] = ",".join(dn)
    write_tsv(os.path.join(d, "controls-results.tsv"), controls, ["file", "kind", "expected", "outcome", "deniers", "error_category", "message"])
    cols, rows = read_tsv(os.path.join(corpus, "manifest_ground_truth.tsv"))
    for r in rows:
        if r["expected"] not in ("deny", "admit"): sys.exit(f"corpus row {r['file']}: unknown expected {r['expected']!r}")
        if r["expected"] == "deny" and not r["intended"]: sys.exit(f"corpus row {r['file']}: deny-expected mutant has no intended policy")
        r["t_request"] = mc.utcnow().isoformat()
        r["outcome"], r["deniers"], r["error_category"], r["message"] = dry_run(os.path.join(corpus, r["file"]))
        r["verdict"] = judge(r["outcome"], r["deniers"], r["intended"].split(",")) if r["expected"] == "deny" else \
            ("admitted_as_expected" if r["outcome"] == "ADMITTED" else "error" if r["outcome"] == "ERROR" else "false_denial")
        time.sleep(a.pause)
    deny = [r for r in rows if r["expected"] == "deny"]
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import fuzz_manifests as fz
    for r in rows: r["expected_class"] = fz.mutant_class(r["operators"]) if r["expected"] == "deny" else ""
    kept = [r for r in deny if r["expected_class"] != "normalised"]
    ex = score_mbr(kept, controls, a.max_error_rate)
    res = {"metric": "MBR", "run_id": rid, "config": a.config, "seed": a.seed, "count": a.count, "operator_set": a.operator_set,
           **score_mbr(deny, controls, a.max_error_rate),
           # Second figure: without the mutants the API server normalises before admission (fuzz_manifests.NORMALISED).
           # "score" above stays the figure over ALL deny-expected mutants, as in every earlier run.
           "excluding_normalised": {k: ex[k] for k in ("blocked_by_intended_policy", "bypassed", "evaluated", "score", "ci95_wilson",
                                                       "blocked_by", "blocked_by_psa", "blocked_by_msef_policy_only", "bypassed_operators")},
           "normalised_mutants": {"count": len(deny) - len(kept), "operators": sorted(r["operators"] for r in deny if r["expected_class"] == "normalised"),
                                  "admitted": sum(1 for r in deny if r["expected_class"] == "normalised" and r["verdict"] == "bypass"),
                                  "rule": fz.NORMALISED_RULE},
           "git_commit": meta["git"]["commit"], "not_for_publication": meta["not_for_publication"]}
    for r in rows: r["deniers"] = ",".join(r["deniers"])
    write_tsv(os.path.join(d, "results.tsv"), rows, cols + ["expected_class", "t_request", "outcome", "deniers", "error_category", "verdict", "message"])
    json.dump(res, open(os.path.join(d, "mbr.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"), corpus=json.load(open(os.path.join(corpus, "corpus.json"))))
    print(json.dumps(res, indent=2))
    if not res["valid"]:
        sys.exit(f"INVALID RUN {rid}: {'; '.join(res['invalid_reasons'])} (no score written to {mc.latest_dir()})")
    shutil.copy(os.path.join(d, "mbr.json"), os.path.join(mc.latest_dir(), "mbr.json"))


SIGNATURE_POLICY = "kyverno:verify-signed-images"


def score_spr(rows, max_error_rate):
    """rows: one per (rep, manifest) with expected/outcome/deniers. Pure; unit-tested offline.
    The unit of analysis is the distinct manifest: repeated dry-runs of the same
    image are not independent trials (Kyverno caches verification results), so a
    manifest counts as rejected only if every repetition was rejected by the
    signature policy, and n is the number of distinct deny-expected manifests."""
    ctl = [r for r in rows if r["expected"] == "admit"]
    deny = [r for r in rows if r["expected"] == "deny"]
    errors = [r for r in rows if r["outcome"] == "ERROR"]
    reasons = []
    if not ctl: reasons.append("no signed positive control in expected.tsv")
    if any(r["outcome"] != "ADMITTED" for r in ctl): reasons.append("signed positive control not admitted in every repetition")
    if not deny: reasons.append("no deny-expected manifests")
    err_rate = len(errors) / len(rows) if rows else None
    if err_rate is not None and err_rate > max_error_rate:
        reasons.append(f"error rate {err_rate:.4f} exceeds --max-error-rate {max_error_rate}")
    per = {}
    for r in deny:
        p = per.setdefault(r["manifest"], {"sig": 0, "other": 0, "admitted": 0, "error": 0, "reps": 0})
        p["reps"] += 1
        if r["outcome"] == "ERROR": p["error"] += 1
        elif r["outcome"] == "ADMITTED": p["admitted"] += 1
        elif SIGNATURE_POLICY in r["deniers"]: p["sig"] += 1
        else: p["other"] += 1
    decided = {m: p for m, p in per.items() if p["error"] < p["reps"]}
    k = sum(1 for p in decided.values() if p["sig"] == p["reps"])
    inconsistent = sorted(m for m, p in decided.items() if len([v for v in (p["sig"], p["other"], p["admitted"]) if v]) > 1)
    valid = not reasons
    n = len(decided)
    return {
        "valid": valid, "invalid_reasons": reasons, "unit_of_analysis": "distinct deny-expected manifest",
        "rejected_by_signature_policy": k, "evaluated": n,
        "blocked_by_other_policy_only": sum(1 for p in decided.values() if p["other"] and not p["sig"] and not p["admitted"]),
        "admitted_unsigned": sum(1 for p in decided.values() if p["admitted"]),
        "manifests_all_errors": sorted(m for m, p in per.items() if p["error"] == p["reps"]),
        "inconsistent_across_repetitions": inconsistent,
        "requests": len(rows), "errors": len(errors),
        "errors_by_category": {c: sum(r["error_category"] == c for r in errors) for c in sorted({r["error_category"] for r in errors})},
        "out_of_scope_admitted": sum(r["expected"] == "out_of_scope" and r["outcome"] == "ADMITTED" for r in rows),
        "out_of_scope_requests": sum(r["expected"] == "out_of_scope" for r in rows),
        "score": round(k / n, 6) if (valid and n) else None,
        "ci95_wilson": mc.wilson(k, n) if valid else [None, None], "ci_method": "wilson",
        "n_for_wilson_halfwidth_0.10": mc.n_for_halfwidth(k / n) if (valid and n) else None,
        "distinct_images": sorted({r.get("image", "") for r in deny if r.get("image")}),
        "per_manifest": per,
    }


def cmd_spr(a):
    rid, d = mc.new_run_dir(f"spr-{a.config}")
    tdir = os.path.join(ROOT, "k8s", "integrity-tests")
    _, exp = read_tsv(os.path.join(tdir, "expected.tsv"))
    meta = mc.collect_run_metadata("spr", rid, params={"config": a.config, "repeats": a.repeats, "max_error_rate": a.max_error_rate,
                                                        "expected": exp})
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    shutil.copy(os.path.join(tdir, "expected.tsv"), d)
    rows = []
    for rep in range(1, a.repeats + 1):
        for e in exp:
            if e["expected"] not in ("admit", "deny", "out_of_scope"): sys.exit(f"expected.tsv: unknown expectation {e}")
            src = open(os.path.join(tdir, e["manifest"])).read()
            # unique pod name per attempt so repetitions are separate API requests
            src, nsub = re.subn(r"(\n  name:\s*)(\S+)", lambda m: f"{m.group(1)}{m.group(2)}-r{rep}", src, count=1)
            if nsub != 1: sys.exit(f"{e['manifest']}: could not find metadata.name")
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
                t.write(src); path = t.name
            t_req = mc.utcnow().isoformat()
            outcome, deniers, cat, out = dry_run(path); os.unlink(path)
            rows.append({"rep": rep, "manifest": e["manifest"], "expected": e["expected"], "image": e.get("image", ""),
                         "t_request": t_req, "outcome": outcome,
                         "deniers": deniers, "error_category": cat or "", "note": e["note"], "message": out})
    res = {"metric": "SPR", "run_id": rid, "config": a.config, "repeats": a.repeats, **score_spr(rows, a.max_error_rate),
           "git_commit": meta["git"]["commit"], "not_for_publication": meta["not_for_publication"]}
    for r in rows: r["deniers"] = ",".join(r["deniers"])
    write_tsv(os.path.join(d, "results.tsv"), rows,
              ["rep", "manifest", "expected", "image", "t_request", "outcome", "deniers", "error_category", "note", "message"])
    json.dump(res, open(os.path.join(d, "spr.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"))
    print(json.dumps(res, indent=2))
    if not res["valid"]:
        sys.exit(f"INVALID RUN {rid}: {'; '.join(res['invalid_reasons'])} (no score written to {mc.latest_dir()})")
    jd = mc.latest_dir()
    shutil.copy(os.path.join(d, "spr.json"), os.path.join(jd, "spr.json"))
    # IES is defined in the manuscript as the SPR of the integrity corpus; it is the same measurement.
    json.dump({"metric": "IES", "definition": "IES := SPR (same run, same value)", "score": res["score"],
               "ci95_wilson": res["ci95_wilson"], "evaluated": res["evaluated"], "run_id": rid, "config": a.config,
               "git_commit": res["git_commit"], "not_for_publication": res["not_for_publication"]},
              open(os.path.join(jd, "ies.json"), "w"), indent=2)


def cmd_smer(a):
    """SMER: secrets-management policies. Same oracle as MBR, corpus = k8s/secrets-test/expected.tsv."""
    rid, d = mc.new_run_dir(f"smer-{a.config}")
    tdir = os.path.join(ROOT, "k8s", "secrets-test")
    _, exp = read_tsv(os.path.join(tdir, "expected.tsv"))
    meta = mc.collect_run_metadata("smer", rid, params={"config": a.config, "max_error_rate": a.max_error_rate, "expected": exp})
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    shutil.copy(os.path.join(tdir, "expected.tsv"), d)
    for r in exp:
        if r["expected"] not in ("admit", "deny"): sys.exit(f"expected.tsv: unknown expectation {r}")
        if r["expected"] == "deny" and not r["intended"]: sys.exit(f"expected.tsv: {r['manifest']} has no intended policy")
        r["file"] = r["operators"] = r["manifest"]; r["t_request"] = mc.utcnow().isoformat()
        r["outcome"], r["deniers"], r["error_category"], r["message"] = dry_run(os.path.join(tdir, r["manifest"]))
        r["verdict"] = judge(r["outcome"], r["deniers"], r["intended"].split(",")) if r["expected"] == "deny" else r["outcome"]
    res = {"metric": "SMER", "run_id": rid, "config": a.config,
           **score_mbr([r for r in exp if r["expected"] == "deny"], [r for r in exp if r["expected"] == "admit"], a.max_error_rate),
           "git_commit": meta["git"]["commit"], "not_for_publication": meta["not_for_publication"]}
    for k_old, k_new in (("bypassed_operators", "bypassed_manifests"), ("unintended_block_operators", "unintended_block_manifests")):
        res[k_new] = res.pop(k_old)
    for r in exp: r["deniers"] = ",".join(r["deniers"])
    write_tsv(os.path.join(d, "results.tsv"), exp, ["manifest", "set", "expected", "intended", "t_request", "outcome", "deniers", "error_category", "verdict", "note", "message"])
    json.dump(res, open(os.path.join(d, "smer.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"))
    print(json.dumps(res, indent=2))
    if not res["valid"]:
        sys.exit(f"INVALID RUN {rid}: {'; '.join(res['invalid_reasons'])} (no score written to {mc.latest_dir()})")
    shutil.copy(os.path.join(d, "smer.json"), os.path.join(mc.latest_dir(), "smer.json"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("mbr")
    m.add_argument("--seed", type=int, required=True); m.add_argument("--count", type=int, required=True)
    m.add_argument("--config", required=True, help="ablation configuration label, e.g. C5")
    m.add_argument("--namespace", default="hardened"); m.add_argument("--max-order", type=int, default=3)
    m.add_argument("--rbac-share", type=float, default=0.25); m.add_argument("--pause", type=float, default=0.0)
    m.add_argument("--max-error-rate", type=float, default=0.0, help="run is INVALID above this share of ERROR outcomes")
    m.add_argument("--operator-set", choices=["v1", "v2"], default="v1", help="see scripts/fuzz_manifests.py; v1 reproduces earlier corpora")
    s = sub.add_parser("spr")
    s.add_argument("--repeats", type=int, required=True); s.add_argument("--config", required=True)
    s.add_argument("--max-error-rate", type=float, default=0.0)
    e = sub.add_parser("smer"); e.add_argument("--config", required=True); e.add_argument("--max-error-rate", type=float, default=0.0)
    a = ap.parse_args()
    try:
        {"mbr": cmd_mbr, "spr": cmd_spr, "smer": cmd_smer}[a.cmd](a)
    except mc.MetadataError as e:
        sys.exit(f"[!] {e}")
