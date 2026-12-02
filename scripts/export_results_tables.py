#!/usr/bin/env python3
"""
Export manuscript tables from measured results only.

  export_results_tables.py --batch results/runs/batch-<ts> --out results/manuscript-tables.md
  export_results_tables.py --all-runs --out results/rehearsal/manuscript-tables.md     (offline rehearsal only)

--batch reads exactly the runs that record that batch id (run-ablation-batch.sh)
plus the batch's composites.json and audit.json; nothing is taken from
<results_root>/json, which only holds the last run written per metric and
cannot show one value per configuration. --all-runs takes every run under the
results root instead; it exists for tests/rehearse_offline.sh and is refused
outside a rehearsal tree.

Every row carries value, 95% interval, n, configuration and the run it came
from. Proportions also show the n needed for a Wilson half-width of 0.10 at
the observed proportion. A metric that has not been measured is printed as
NOT MEASURED; no number in the output is typed by hand.

Refuses to write
  * rehearsal data anywhere but under results/rehearsal/. A run is a
    rehearsal if it says so OR is stored under a "rehearsal" directory;
  * a batch whose audit (check_batch.py audit) is missing or failed, unless
    --allow-failed-audit; the problems are then printed at the top;
  * runs from more than one git commit, unless --allow-mixed-commits; the
    commits are then listed under a warning at the top of the tables.
"""
import argparse, glob, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msef_common as mc  # noqa: E402
import mbr_derive  # noqa: E402
import yaml  # noqa: E402


def policy_parameters():
    """Values in force in the policy files of the working tree (the batch commit; the driver checks HEAD has not moved)."""
    P = os.path.join(mc.ROOT, "k8s", "policies")
    c = lambda f: (yaml.safe_load(open(os.path.join(P, "gatekeeper", "constraints", f)))["spec"].get("parameters") or {})
    res, esc, wc = c("require-resource-constraint.yaml"), c("restrict-escalation-rbac-constraint.yaml"), c("k8s-restrict-wildcardRBAC-constraint.yaml")
    cm = yaml.safe_load(open(os.path.join(P, "kyverno", "restrict-configmap.yaml")))["spec"]["rules"][0]
    pat = next((x["variable"]["value"] for x in cm.get("context", []) if x.get("name") == "credentialNamePattern"), None)
    return {"resources": res, "escalation": esc, "wildcard": wc, "credential_name_pattern": pat,
            "configmap_values_scanned": any("values(request.object.data" in x["key"] for x in cm["validate"]["deny"]["conditions"]["any"])}

NM = "NOT MEASURED"
NA = "n/a"
ORDER = ["C0", "C1", "C2", "C3", "C4", "C5"]


def f4(v, fmt="{:.4f}"):
    return NM if v is None else fmt.format(v)


def ci(c, fmt="{:.4f}", scale=1):
    return "" if (not c or c[0] is None) else f"[{fmt.format(c[0] * scale)}, {fmt.format(c[1] * scale)}]"


def prop(p):
    """(value, ci, n-for-0.10) cells for a {score, ci95_wilson} proportion."""
    if not p or p.get("score") is None: return NM, "", ""
    return f4(p["score"]), ci(p.get("ci95_wilson")), str(mc.n_for_halfwidth(p["score"]))


def dur(d, stat, fmt="{:.3f}", scale=1):
    if not isinstance(d, dict) or "not_applicable" in d or "not_reported" in d: return NA
    if not d.get("n"): return NM
    return f"{fmt.format(d[stat] * scale)} {ci(d.get(stat + '_ci95'), fmt, scale)} (n={d['n']})"


def first_valid(results, cfg):
    ok = [(d, r) for d, r in results.get(cfg, []) if r.get("valid") is not False]
    return ok[-1] if ok else (None, None)


def subprocess_head():
    import subprocess
    p = subprocess.run(["git", "-C", mc.ROOT, "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else "unknown"


def mbr_runs(results, cfg):
    """Valid MBR runs of a configuration: the primary one (operator set v1, lowest seed) first, then the re-tests."""
    ok = [r for _, r in results.get(cfg, []) if r.get("valid") is not False]
    return sorted(ok, key=lambda r: (r.get("operator_set", "v1") != "v1", r.get("seed", 0), r["run_id"]))


def cfgs(*results):
    seen = {c for r in results for c in r}
    return [c for c in ORDER if c in seen] + sorted(seen - set(ORDER))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True); ap.add_argument("--batch"); ap.add_argument("--all-runs", action="store_true")
    ap.add_argument("--allow-mixed-commits", action="store_true"); ap.add_argument("--allow-failed-audit", action="store_true")
    a = ap.parse_args()
    if bool(a.batch) == bool(a.all_runs): sys.exit("give exactly one of --batch DIR or --all-runs")
    warnings, batch, audit, composites = [], None, None, None
    if a.batch:
        batch, members = mc.batch_members(a.batch); runs_dir = os.path.dirname(os.path.abspath(a.batch.rstrip("/\\")))
        ap_ = os.path.join(a.batch, "audit.json")
        audit = json.load(open(ap_)) if os.path.exists(ap_) else None
        if not audit or not audit.get("passed"):
            msg = "the batch has no audit (run check_batch.py audit)" if not audit else f"the batch audit FAILED: {audit['problems']}"
            if not a.allow_failed_audit: sys.exit(f"[!] {msg}; fix the batch or pass --allow-failed-audit")
            warnings.append("**BATCH AUDIT NOT PASSED: " + msg + "**")
        cp = os.path.join(a.batch, "composites.json")
        composites = json.load(open(cp)) if os.path.exists(cp) else None
    else:
        if not mc.is_rehearsal(): sys.exit("[!] --all-runs is for the offline rehearsal only; use --batch for real runs")
        runs_dir = os.path.join(mc.results_root(), "runs"); members = mc.all_members(runs_dir)
    analyses = []
    for f in sorted(glob.glob(os.path.join(runs_dir, "latency-analysis-*", "analysis.json"))):
        an = json.load(open(f))
        if not batch or an.get("batch") == batch["batch_id"]: analyses.append((os.path.dirname(f), an))
    R = {k: mc.member_results(members, k, fn) for k, fn in (("mbr", "mbr.json"), ("spr", "spr.json"), ("smer", "smer.json"),
                                                               ("nper", "nper.json"), ("runtime", "metrics.json"), ("isolation", "metrics.json"))}
    probes = [(d, json.load(open(os.path.join(d, "probe.json")))) for d, m in members if os.path.exists(os.path.join(d, "probe.json"))]
    stress = [(d, json.load(open(os.path.join(d, "summary.json")))) for d, m in members
              if os.path.basename(d).startswith("stress-") and os.path.exists(os.path.join(d, "summary.json"))]
    layer1 = [(d, m) for d, m in members if os.path.basename(d).startswith("layer1-") and os.path.exists(os.path.join(d, "comparison", "comparison.json"))]

    # ---- gates -------------------------------------------------------------------
    rehearsal = mc.is_rehearsal() or any(mc.run_is_rehearsal(d, m) for d, m in members) or any(mc.run_is_rehearsal(d, an) for d, an in analyses)
    out_abs = os.path.abspath(a.out)
    if rehearsal and not out_abs.startswith(os.path.join(mc.ROOT, "results", "rehearsal")):
        sys.exit("[!] inputs include rehearsal data (not_for_publication, or stored under a rehearsal directory); "
                 "tables may only be written under results/rehearsal/")
    commits = sorted({str(mc.run_commit(m)) for _, m in members if mc.run_commit(m)} | {c for _, an in analyses for c in an.get("git_commits", [an.get("git_commit")]) if c})
    if len(commits) > 1:
        if not a.allow_mixed_commits:
            sys.exit(f"[!] results come from different git commits {commits}; re-run on one commit or pass --allow-mixed-commits")
        warnings.append(f"**WARNING: THESE TABLES COMBINE RUNS FROM {len(commits)} GIT COMMITS ({', '.join(c[:12] for c in commits)}). "
                        "Values from different commits are not comparable; do not publish.**")
    dirty = [os.path.basename(d) for d, m in members if mc.run_dirty(m)]
    if dirty: warnings.append(f"**WARNING: {len(dirty)} run(s) were recorded from a dirty working tree: {dirty[:6]}{' ...' if len(dirty) > 6 else ''}**")

    L = ["<!-- generated by scripts/export_results_tables.py; do not edit numbers by hand -->", ""]
    if rehearsal: L += ["> **REHEARSAL OUTPUT - NOT FOR PUBLICATION.** Rehearsal data: offline (synthetic / fake kubectl) or reduced-size "
                        "runs on a cluster; see each run's run.json.", ""]
    for w in warnings: L += [w, ""]
    L += [f"Batch: {batch['batch_id'] if batch else 'none (--all-runs)'}  ", f"Git commit(s): {', '.join(commits) or NM}  ",
          f"Audit: {'passed' if (audit and audit.get('passed')) else ('FAILED' if audit else 'not run')}", ""]

    # ---- policy parameters in force ----------------------------------------------
    try: pp = policy_parameters()
    except (OSError, KeyError, IndexError, yaml.YAMLError) as e: pp = None; L += [f"Policy parameters: could not be read from k8s/policies ({e!r}).", ""]
    if pp:
        r, e = pp["resources"], pp["escalation"]
        head = subprocess_head()
        L += ["## Admission policy parameters in force", "",
              f"Read from `k8s/policies` at the commit of the working tree ({head[:12]}"
              + (")." if (len(commits) == 1 and commits[0] == head) else "), **which is not the commit of the runs above**: check before citing."), "",
              "| Policy | Parameter | Value |", "| --- | --- | --- |",
              f"| Gatekeeper `require-container-resources` | CPU request and limit, minimum to maximum | {r.get('cpuMin')} to {r.get('cpuMax')} |",
              f"| Gatekeeper `require-container-resources` | memory request and limit, minimum to maximum | {r.get('memoryMin')} to {r.get('memoryMax')} |",
              f"| Gatekeeper `restrict-escalation-rbac` | denied verbs | {', '.join(e.get('escalationVerbs', []))} |",
              f"| Gatekeeper `restrict-escalation-rbac` | pod subresources counted as running commands | {', '.join('pods/' + x for x in e.get('interactiveSubresources', []))} |",
              f"| Gatekeeper `restrict-escalation-rbac` | verbs on those subresources that are denied (get included: websocket exec) | {', '.join(e.get('interactiveVerbs', []))} |",
              f"| Kyverno `disallow-sensitive-configmaps` | credential name pattern (case-insensitive) | `{(pp['credential_name_pattern'] or NM).replace('|', ' / ')}` |",
              f"| Kyverno `disallow-sensitive-configmaps` | values scanned for assignments to such a name | {'yes' if pp['configmap_values_scanned'] else 'no'} |",
              f"| Both RBAC constraints | ClusterRoles exempted by exact name | {', '.join(e.get('exemptClusterRoles', []))} |",
              f"| Both RBAC constraints | ClusterRoles exempted by name prefix | {', '.join(e.get('exemptClusterRolePrefixes', []))} |", ""]
        ap2 = os.path.join(a.batch, "clusterrole-exemption-audit.json") if a.batch else ""
        if ap2 and os.path.exists(ap2):
            au = json.load(open(ap2)); need = au["would_be_denied_without_exemption"]
            L += [f"Exempted ClusterRoles on this cluster (`scripts/audit_clusterrole_exemptions.py`, {au['audited_at'][:19]}Z, "
                  f"{au['clusterroles_total']} ClusterRoles, Kubernetes {au['kubernetes_server_version']}): {len(need)} would be denied without an exemption; "
                  f"uncovered: {', '.join(au['uncovered']) or 'none'}; exact-name exemptions matching nothing: {', '.join(au['unused_exact_exemptions']) or 'none'}.", "",
                  "| Exempted ClusterRole | What it grants that the rules deny |", "| --- | --- |"]
            L += [f"| {n} | {', '.join(v)} |" for n, v in sorted(need.items())] + [""]
        else:
            L += ["Exempted ClusterRoles on this cluster: " + NM + " (no clusterrole-exemption-audit.json in the batch).", ""]

    # ---- admission ---------------------------------------------------------------
    L += ["## Admission-layer proportions by configuration (Wilson 95% intervals)", "",
          "n for +/-0.10 = sample size at which the Wilson interval would have a half-width of 0.10 if the proportion stayed as observed.", "",
          "| Config | Metric | Value | 95% CI | n | n for +/-0.10 | Run |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for c in cfgs(R["mbr"], R["spr"], R["smer"], R["nper"]):
        for key, label, nkey in (("mbr", "MBR (blocked by an intended policy / decided mutants)", "evaluated"),
                                 ("spr", "SPR = IES (rejected by the signature policy / deny-expected manifests)", "evaluated"),
                                 ("smer", "SMER (blocked by the intended policy / deny-expected manifests)", "evaluated"),
                                 ("nper", "NPER (enforced with passing control / block tests)", "block_tests")):
            if key == "mbr":
                runs = mbr_runs(R["mbr"], c)
                if not runs: L.append(f"| {c} | {label} | {NM} | | | | |")
                for r in runs:
                    tag = f"seed {r.get('seed')}, operator set {r.get('operator_set', 'v1')}"
                    v, i, need = prop(r)
                    L.append(f"| {c} | {label}; {tag} | {v} | {i} | {r.get(nkey)} | {need} | {r['run_id']} |")
                    for sub, lab in (("blocked_by_psa", "MBR part: denied by Pod Security Admission (upper bound, see note)"),
                                     ("blocked_by_msef_policy_only", "MBR part: denied by MSEF policies only (lower bound, see note)")):
                        v, i, need = prop(r.get(sub))
                        L.append(f"| {c} | {lab}; {tag} | {v} | {i} | {r.get(nkey)} | {need} | {r['run_id']} |")
                    L.append(f"| {c} | MBR part: admitted (bypass); {tag} | {f4(r['bypassed'] / r['evaluated']) if r.get('evaluated') else NM} | "
                             f"{ci(mc.wilson(r['bypassed'], r['evaluated'])) if r.get('evaluated') else ''} | {r.get('evaluated')} | | {r['run_id']} |")
                continue
            d, r = first_valid(R[key], c)
            if r is None: L.append(f"| {c} | {label} | {NM} | | | | |"); continue
            v, i, need = prop(r)
            L.append(f"| {c} | {label} | {v} | {i} | {r.get(nkey)} | {need} | {r['run_id']} |")
    # ---- MBR two ways, by family, and on the mutants PSA does not block ------------
    try: derived = mbr_derive.derive_members(members)
    except (OSError, KeyError, AssertionError) as e: derived = None; L += ["", f"MBR derived views: could not be computed ({e!r})."]
    if derived:
        cellp = mbr_derive.cell
        L += ["", "### MBR as run and excluding normalised mutants", "",
              "\"As run\" counts every deny-expected mutant (the definition of all earlier results). \"Excluding normalised\" leaves out the mutants "
              "whose every operator is rewritten by the API server before admission (" + ", ".join(sorted(mbr_derive.fz.NORMALISED)) + "), "
              "so that the policy is shown a compliant object.", "",
              "| Config | Seed, set, mutants | As run: blocked | of which PSA | MSEF only | Excluding normalised: blocked | of which PSA | MSEF only | Normalised mutants (admitted) |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for r in derived:
            x, e, nm = r["as_run"], r["excluding_normalised"], r["normalised_mutants"]
            L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | {cellp(x['blocked_by_intended_policy'])} | {cellp(x['denied_by_psa'])} | "
                     f"{cellp(x['denied_by_msef_policies_only'])} | {cellp(e['blocked_by_intended_policy'])} | {cellp(e['denied_by_psa'])} | "
                     f"{cellp(e['denied_by_msef_policies_only'])} | {nm['count']} ({nm['admitted']}) |")
        L += ["", "### MSEF policies on the mutants PSA does not block", "",
              "The mutants that the C0 run of the same corpus admitted, and the share an MSEF policy blocks in each configuration.", "",
              "| Config | Seed, set, mutants | Blocked by MSEF policies | Excluding normalised |", "| --- | --- | --- | --- |"]
        for r in derived:
            n = r["not_blocked_by_psa"]
            L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | "
                     + (f"{cellp(n['blocked_by_msef_policies'])} | {cellp(n['blocked_by_msef_policies_excluding_normalised'])} |" if n["available"]
                        else "not available (no C0 run of this corpus) | |"))
        fams = sorted({f for r in derived for f in r["by_family"]})
        L += ["", "### MBR by operator family", "",
              "Single-operator mutants by family, mutants with several operators as \"composed\". Cell: blocked by an intended policy / mutants (of which denied by PSA).", "",
              "| Config | Seed, set, mutants | " + " | ".join(fams) + " |", "| --- | --- | " + " | ".join("---" for _ in fams) + " |"]
        for r in derived:
            cs_ = []
            for f in fams:
                x = r["by_family"].get(f)
                cs_.append("" if not x else f"{x['as_run']['blocked']}/{x['as_run']['n']} ({x['denied_by_psa']})")
            L.append(f"| {r['config']} | {r['seed']}, {r['operator_set']}, {r['corpus_size']} | " + " | ".join(cs_) + " |")
    norm = [(d, json.load(open(os.path.join(d, "normalisation.json")))) for d, m in members if os.path.exists(os.path.join(d, "normalisation.json"))]
    L += ["", "### Evidence for the normalised operators", ""]
    if not norm: L.append(f"{NM}: no normalisation-evidence run (scripts/record_normalisation.py).")
    for d, nv in norm:
        L += [f"Run {nv['run_id']}, configuration {nv['config']}, Kubernetes {nv['kubernetes_server_version']}. Server-side dry run; confirmed: "
              f"{len(nv['confirmed'])} of {len(nv['confirmed']) + len(nv['not_confirmed'])}; other resource operators rewritten: "
              f"{', '.join(nv['rewritten_but_not_in_NORMALISED']) or 'none'}.", "",
              "| Operator | Resources as submitted | Resources as stored by the API server |", "| --- | --- | --- |"]
        L += [f"| {o['operator']} | `{json.dumps(o['submitted_resources'])}` | `{json.dumps(o['stored_resources'])}` |" for o in nv["operators"] if o["in_NORMALISED"]]
    L += ["", "_PSA is built into the API server and enforced on the namespace in every configuration, C0 included. The API server returns the "
          "first rejection, and PodSecurity runs before the validating webhooks, so a mutant PSA rejects never shows whether Gatekeeper would "
          "have rejected it too. The marginal contribution of the MSEF policies is MBR(C2, C4, C5) minus MBR(C0)._", ""]
    deniers = sorted({k for c in R["mbr"] for _, r in R["mbr"][c] for k in (r.get("denials_by_policy") or {})})
    cs = cfgs(R["mbr"])
    L += ["### MBR denials per denying policy (count of mutants on which the policy appears in the denial; primary MBR run of each configuration)", ""]
    if not deniers: L.append(f"{NM}")
    else:
        prim = {c: (mbr_runs(R["mbr"], c) or [None])[0] for c in cs}
        L += ["| Denier | " + " | ".join(cs) + " |", "| --- | " + " | ".join("---" for _ in cs) + " |"]
        for dn in deniers:
            L.append(f"| {dn} | " + " | ".join(str(prim[c].get("denials_by_policy", {}).get(dn, 0)) if prim[c] else NM for c in cs) + " |")
        L += ["", "| Config | MBR run | Admitted deny-expected mutants (operators) |", "| --- | --- | --- |"]
        for c in cs:
            for r in mbr_runs(R["mbr"], c):
                L.append(f"| {c} | seed {r.get('seed')}, set {r.get('operator_set', 'v1')}, n={r.get('evaluated')} | {', '.join(r.get('bypassed_operators') or []) or 'none'} |")
    L += ["", "### SMER by corpus set", "", "v1 = the four original manifests; v2 = added variants that the policies name directly; "
          "v2-intent = added variants that probe the policy's stated intent beyond its literal match.", "",
          "| Config | Set | Blocked by intended policy | n | 95% CI | Admitted manifests |", "| --- | --- | --- | --- | --- | --- |"]
    for c in cfgs(R["smer"]):
        r = first_valid(R["smer"], c)[1]
        if not r: continue
        for st, e in (r.get("by_set") or {}).items():
            L.append(f"| {c} | {st} | {f4(e['score'])} | {e['evaluated']} | {ci(e['ci95_wilson'])} | |")
        L.append(f"| {c} | all | {f4(r.get('score'))} | {r.get('evaluated')} | {ci(r.get('ci95_wilson'))} | {', '.join(r.get('bypassed_manifests') or []) or 'none'} |")
    L += ["", "### SPR detail", "", "| Config | Deny-expected manifests | Distinct test images behind them | Rejected by signature policy | Admitted | Blocked by another policy only |",
          "| --- | --- | --- | --- | --- | --- |"]
    for c in cfgs(R["spr"]):
        r = first_valid(R["spr"], c)[1]
        if r: L.append(f"| {c} | {r.get('evaluated')} | {len(r.get('distinct_images') or []) or NM} | {r.get('rejected_by_signature_policy')} | {r.get('admitted_unsigned')} | {r.get('blocked_by_other_policy_only')} |")

    # ---- runtime -----------------------------------------------------------------
    rcs = cfgs(R["runtime"])
    L += ["", "## Runtime detection and response by configuration (Wilson 95% intervals)", "",
          "C0, C1 and C2 have no runtime sensor: no runtime run exists for them and nothing is reported.", "",
          "| Config | Metric | Value | 95% CI | n | n for +/-0.10 | Run |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for c in rcs:
        d, r = first_valid(R["runtime"], c)
        if not r: L.append(f"| {c} | runtime suite | {NM} (no valid run) | | | | |"); continue
        for key, label, nkey in (("rdr", "RDR (detected / scenario repetitions)", "total"), ("rrsr", "RRSR (contained / detected)", "detected")):
            p = r.get(key)
            if isinstance(p, dict) and "not_applicable" in p: L.append(f"| {c} | {label} | {NA} (no KRE) | | | | {r['run_id']} |"); continue
            v, i, need = prop(p); L.append(f"| {c} | {label} | {v} | {i} | {p.get(nkey)} | {need} | {r['run_id']} |")
        o = r["ofpr"]
        if o.get("valid"):
            v, i, need = prop(o); L.append(f"| {c} | OFPR, MSEF rules only (benign windows with an alert / windows) | {v} | {i} | {o['windows']} | {need} | {r['run_id']} |")
            v, i, need = prop(o.get("any_falco_rule")); L.append(f"| {c} | OFPR, any Falco rule, stock rules included | {v} | {i} | {o['any_falco_rule']['windows']} | {need} | {r['run_id']} |")
        else: L.append(f"| {c} | OFPR | {NM} ({'; '.join(o.get('invalid_reasons') or ['no benign phase'])}) | | | | {r['run_id']} |")
    L += ["", "| Config | Stock-rule alerts on the benign workloads (rule @ pod: count) | Stock-rule alerts on the harness's probe target, whole run | Attempts discarded and repeated (no attack-start marker) |",
          "| --- | --- | --- | --- |"]
    for c in rcs:
        r = first_valid(R["runtime"], c)[1]
        if not r: continue
        st = {}
        for w in r["ofpr"].get("windows_detail", []):
            for k, v in (w.get("stock_rule_alerts_in_namespace") or {}).items():
                if k.endswith("@ " + str(w["workload"])) or ("@ " + str(w["workload"])) in k: st[k] = st.get(k, 0) + v
        inv = r.get("invalid_attempts_repeated")
        L.append(f"| {c} | {'; '.join(f'{k}: {v}' for k, v in st.items()) or 'none'} | {r.get('probe_target_stock_rule_alerts', NM)} | "
                 f"{'; '.join(x['dir'] for x in inv) if inv else ('none' if inv is not None else NM)} |")
    DUR = (("detection_latency_falco_output_seconds", "Detection latency, attack action -> Falco output line (comparable across C3, C4, C5)", "{:.3f}", 1, "s"),
           ("detection_latency_kre_receipt_seconds", "Detection latency, attack action -> KRE receipt (MTTD where KRE exists)", "{:.3f}", 1, "s"),
           ("pipeline_latency_falco_output_seconds", "Pipeline latency, kernel event -> Falco output line", "{:.4f}", 1, "s"),
           ("pipeline_latency_kre_receipt_seconds", "Pipeline latency, kernel event -> KRE receipt", "{:.4f}", 1, "s"),
           ("marker_to_kernel_event_seconds", "Attack marker -> kernel event (time the simulated attack needs; not a detection latency)", "{:.4f}", 1, "s"),
           ("mttc_seconds", "MTTC, KRE receipt -> confirmed containment", "{:.1f}", 1000, "ms"),
           ("e2eml_seconds", "E2EML, attack action -> confirmed containment", "{:.3f}", 1, "s"))
    for stat, title in (("median", "## Durations: MEDIAN (headline) with percentile-bootstrap 95% interval"),
                        ("mean", "### Durations: mean (secondary; MTTD is bimodal, see the class breakdown)")):
        L += ["", title, "", "| Metric | Unit | " + " | ".join(rcs) + " |", "| --- | --- | " + " | ".join("---" for _ in rcs) + " |"]
        for key, label, fmt, scale, unit in DUR:
            L.append(f"| {label} | {unit} | " + " | ".join(dur((first_valid(R['runtime'], c)[1] or {}).get(key), stat, fmt, scale) if first_valid(R['runtime'], c)[1] else NM for c in rcs) + " |")
    L += ["", "### Detection time by scenario class (median, n)", "",
          "Classes are fixed in k8s/runtime-tests/scenarios.tsv: non-network; network-answered (the peer answers at once); "
          "network-unanswered (the attack is a connect that returns only at its 1-2 s timeout, which is the whole of the extra delay).", "",
          "| Config | Class | Scenarios | Repetitions | Detected | Attack -> Falco output (s) | Attack -> KRE receipt (s) | Marker -> kernel event (s) | Kernel event -> Falco output (s) |",
          "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in rcs:
        r = first_valid(R["runtime"], c)[1]
        for cl, e in ((r or {}).get("by_class") or {}).items():
            m = lambda k: (f"{e[k]['median']:.4f} (n={e[k]['n']})" if e[k].get("n") else NM)
            L.append(f"| {c} | {cl} | {len(e['scenarios'])} | {e['repetitions']} | {e['detected']} | {m('detection_latency_falco_output_seconds')} | "
                     f"{m('detection_latency_kre_receipt_seconds') if 'not_applicable' not in (r.get('detection_latency_kre_receipt_seconds') or {}) else NA} | "
                     f"{m('marker_to_kernel_event_seconds')} | {m('pipeline_latency_falco_output_seconds')} |")

    # ---- isolation ---------------------------------------------------------------
    L += ["", "## Quarantine isolation", "", "### Standalone probe (probe_quarantine.py: a policy of the shape KRE creates, applied by hand)", ""]
    if not probes: L.append(f"{NM}: no probe run.")
    else:
        L += ["| Config | Probe runs isolated / conclusive | 95% CI | n for +/-0.10 | Blocked / observed connection attempts under quarantine | Inconclusive runs | Commit | Runs |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        byc = {}
        for d, p in probes: byc.setdefault(p.get("config") or "unrecorded", []).append(p)
        for c in [x for x in ORDER if x in byc] + sorted(set(byc) - set(ORDER)):
            ps = byc[c]; k = sum(p["verdict"] == "isolated" for p in ps); n = sum(p["verdict"] in ("isolated", "not_isolated") for p in ps)
            ob, obb = sum(p.get("during_observations", 0) for p in ps), sum(p.get("during_observations_blocked", 0) for p in ps)
            L.append(f"| {c} | {k} / {n} | {ci(mc.wilson(k, n))} | {mc.n_for_halfwidth(k / n) if n else ''} | {obb} / {ob} | {len(ps) - n} | "
                     f"{', '.join(sorted({str(p.get('git_commit'))[:12] for p in ps}))} | {', '.join(p['run_id'] for p in ps)} |")
    L += ["", "### KRE-driven (run-runtime-suite.sh --isolation-probe: quarantined scenario pods probe a target)", ""]
    iso = [(c, first_valid(R["isolation"], c)[1]) for c in cfgs(R["isolation"])]
    iso = [(c, r) for c, r in iso if r and isinstance(r.get("isolation"), dict) and "score" in r["isolation"]]
    if not iso: L.append(f"{NM}: no isolation-probe run.")
    else:
        L += ["| Config | Isolated / conclusive pods | 95% CI | n for +/-0.10 | Inconclusive | Commit | Run |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for c, r in iso:
            i = r["isolation"]; v, ci_, need = prop(i)
            L.append(f"| {c} | {i['isolated']} / {i['conclusive']} ({v}) | {ci_} | {need} | {i.get('inconclusive')} | {str(r.get('git_commit'))[:12]} | {r['run_id']} |")

    # ---- composites --------------------------------------------------------------
    L += ["", "## Composites (no interval of their own; see components)", ""]
    if not composites: L.append(f"{NM}: no composites.json in the batch (compute_composites.py batch).")
    else:
        L += [f"PES = {composites['pes_model']}; DES = {composites['des_model']}, lambda = {composites['des_lambda_per_second']} per second.", "",
              "| Config | PES | PES components | DES | DES components |", "| --- | --- | --- | --- | --- |"]
        for c in [x for x in ORDER if x in composites["configs"]]:
            e = composites["configs"][c]; p, d = e["pes"], e["des"]
            pes = f4(p["score"]) if p["score"] is not None else NM + " (missing " + ", ".join(p.get("missing", [])) + ")"
            pes_c = "; ".join(k + "=" + str(v["value"]) for k, v in p.get("components", {}).items())
            des = f4(d["score"]) if d["score"] is not None else NA
            des_c = "; ".join(k + "=" + str(v) for k, v in d.get("components", {}).items())
            if d.get("derived"): des_c += "; latency term=" + str(d["derived"]["latency_term"])
            L.append(f"| {c} | {pes} | {pes_c} | {des} | {des_c} |")

    # ---- latency -----------------------------------------------------------------
    L += ["", "## Admission latency", ""]
    if not analyses: L.append(f"{NM}: no latency analysis has been run.")
    for _, an in analyses:
        base = an["baseline_config"]
        L += [f"### {an['run_id']} (baseline {base}, client {an['client_location']}, bootstrap B={an['bootstrap_B']}, seed={an['bootstrap_seed']})", ""]
        if an.get("mixed_commits"): L += [f"**WARNING: this analysis mixes git commits {an.get('git_commits')}.**", ""]
        if an.get("includes_forced_trials"): L += ["**Includes trials taken with --force: cluster state did not match the configuration.**", ""]
        L += ["Primary comparison: per-trial medians against the baseline, paired by block (the unit is the trial).", "",
              f"| Config vs {base} | Blocks | Trial medians ms ({base}) | Trial medians ms (config) | Difference per block ms | Mean difference ms [95% CI, t] | Blocks slower | Wilcoxon p (minimum attainable) |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for c, e in an["configs"].items():
            v = e.get("per_trial_vs_baseline")
            if not v: continue
            if not v.get("paired_by_block"):
                L.append(f"| {c} | not paired | {v['baseline_trial_medians_ms']} | {v['config_trial_medians_ms']} | | {v.get('delta_of_mean_trial_medians_ms')} | | |"); continue
            L.append(f"| {c} | {v['n_blocks']} | {v['baseline_trial_medians_ms']} | {v['config_trial_medians_ms']} | {v['delta_ms_per_block']} | "
                     f"{v['mean_delta_ms']} {v.get('mean_delta_ci95_t', '')} | {v['blocks_slower_than_baseline']}/{v['n_blocks']} | "
                     f"{('%.3g' % v['wilcoxon_signed_rank_p']) if 'wilcoxon_signed_rank_p' in v else NA} ({v.get('wilcoxon_min_attainable_p', NA)}) |")
        L += ["", "Pooled requests per configuration (secondary: requests within a trial are autocorrelated).", "",
              "| Config | trials | n | failed | Mean ms | SD | P50 [95% CI] | P95 [95% CI] | P99 [95% CI] |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for c, e in an["configs"].items():
            L.append(f"| {c} | {e['trials']} | {e['n']} | {e['failed']} | {e.get('mean_ms')} | {e.get('sd_ms')} | "
                     + " | ".join(f"{e.get(f'p{q}_ms')} {e.get(f'p{q}_ci95')}" for q in (50, 95, 99)) + " |")
        L += ["", f"| Config vs {base} (pooled) | n ({base}) | n | Mann-Whitney p | Cliff delta | d median ms [95% CI] | d P99 ms [95% CI] |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for c, e in an["configs"].items():
            v = e.get("vs_baseline")
            if v: L.append(f"| {c} | {v['n_baseline']} | {v['n_config']} | {v['mannwhitney_p']:.3g} | {v['cliffs_delta']} | "
                           f"{v['delta_p50_ms']} {v['delta_p50_ci95_bootstrap']} | {v['delta_p99_ms']} {v['delta_p99_ci95_bootstrap']} |")
        hook_hdr = ["| Config | Client P50 ms | API round trip P50 ms | Webhook | Type | Calls | Rejected | Mean ms | P50 est | P95 est | P99 est |",
                    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for key, title in (("platform_webhooks", "Platform webhooks (not part of MSEF; called in every configuration, the baseline included)"),
                           ("msef_webhooks", "MSEF webhooks (Gatekeeper, Kyverno)")):
            L += ["", f"{title}. API server histogram for CREATE during the measured requests; P50/P95/P99 are bucket estimates.", ""] + hook_hdr
            for c, e in an["configs"].items():
                hooks = e.get(key) if key in e else [w for w in e.get("apiserver_webhooks", [])]
                lead = f"| {c} | {e.get('p50_ms')} | {e.get('api_rtt_ms', {}).get('median', NM)} |"
                if not hooks: L.append(f"{lead} (none called) | | 0 | | | | | |")
                for w in hooks or []:
                    L.append(f"{lead} {w['webhook']} | {w['type']} | {w['calls']} | {w['calls_rejected']} | {w['mean_ms']} | {w['p50_ms_est']} | {w['p95_ms_est']} | {w['p99_ms_est']} |")
        L += ["", "Settle step per trial.", "", "| Trial | Config | Block | Fixed wait s | Warm-up requests until stable | Time to stable s | Ablation run | Commit |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        st = {s["run_id"]: s for e in an["configs"].values() for s in e.get("settle", [])}
        for i in an.get("inputs", []):
            if isinstance(i, str): L.append(f"| {i} | | | | | | | |"); continue
            s = st.get(i["run_id"], {})
            L.append(f"| {i['run_id']} | {i['config']} | {i['block']} | {s.get('settle_seconds', '')} | {s.get('warmup_requests_sent', '')} | {s.get('time_to_stable_seconds', '')} | {i.get('ablation_index') or ''} | {str(i['git_commit'])[:12]} |")
        L += ["", f"_{an['caveat']}_", ""]

    # ---- stress ------------------------------------------------------------------
    L += ["## Resource footprint under pod-creation stress", ""]
    if not stress: L.append(f"{NM}: no stress run.")
    else:
        L += ["Achieved pods/min counts accepted create calls. \"Running at end of lifetime\" is the number of those pods whose phase was Running when the harness "
              "retired them (in attack mode KRE may have removed a pod before that; such pods are not counted as Running). "
              "Runs made before the generator became concurrent have no such count and were limited to about 50 pods/min by the generator itself.", "",
              "| Run | Config | Mode | Target pods/min | Achieved pods/min | Duration s | Pods created | Create errors | Running at end of lifetime | Max create calls in flight | Falco CPU m (mean / max) | Falco mem MiB (max) | KRE CPU m (mean / max) | KRE mem MiB (max) | Falco drops | KRE lost |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for _, s in stress:
            f, k = s["resources"].get("falco"), s["resources"].get("kre")
            g = lambda r, key, stat: NM if not r or r[key]["n_samples"] == 0 else r[key][stat]
            L.append(f"| {s['run_id']} | {s['config']} | {s.get('mode')} | {s['target_rate_per_min']} | {s['achieved_rate_per_min']} | {s['duration_s']} | {s['pods_created']} | {s['create_errors']} | {s.get('pods_running_at_ttl', NM)} | {s.get('max_calls_in_flight', NM)} | "
                     f"{g(f, 'cpu_millicores', 'mean')} / {g(f, 'cpu_millicores', 'max')} | {g(f, 'memory_mib', 'max')} | {g(k, 'cpu_millicores', 'mean')} / {g(k, 'cpu_millicores', 'max')} | {g(k, 'memory_mib', 'max')} | "
                     f"{s['falco_drops'] if s['falco_drops'] is not None else NM} | {s['kre_events_lost'] if s['kre_events_lost'] is not None else NM} |")

    # ---- Layer 1 -----------------------------------------------------------------
    L += ["", "## Layer 1 pre-deployment scanners (detected ground-truth entries / ground truth, Wilson 95%)", ""]
    if not layer1: L.append(f"{NM}: no Layer 1 run in this batch.")
    for d, m in layer1:
        c = json.load(open(os.path.join(d, "comparison", "comparison.json"))); tools = c["tools"]
        import glob as _glob
        gts = []
        for gtv in sorted(_glob.glob(os.path.join(d, "image-ground-truth-verification*.json"))):
            v = json.load(open(gtv))
            gts.append(f"{v.get('category') or 'image'} ({v.get('image')}): {v.get('summary')}"
                       + ("".join(f"; stratum {st} {b['confirmed']}/{b['entries']}" for st, b in sorted((v.get('by_stratum') or {}).items()))))
        L += [f"Run {os.path.basename(d)}, commit {str(mc.run_commit(m))[:12]}. Image ground truth verified against each image's own package database: "
              f"{' | '.join(gts) if gts else NM}.", ""]
        gdir = os.path.join(mc.ROOT, "pre-deployment", "ground-truth")
        drows = []
        for cat, e in c["categories"].items():
            gf = os.path.join(gdir, e.get("ground_truth_file") or "")
            dv = (json.load(open(gf)).get("derivation") if os.path.isfile(gf) else None)
            if dv: drows.append(f"| {cat} | {dv['release']} | {dv['candidates']['A']} / {dv['selected']['A']} | {dv['candidates']['B']} / {dv['selected']['B']} | "
                                f"{dv['oval_file']} | `{dv['oval_sha256']}` | {dv['oval_generator_timestamp']} |")
        if drows:
            L += ["Ground truth of the image categories as derived (files of the exporting commit; stratum A is a census, stratum B a random sample):", "",
                  "| Category | Release | Stratum A candidates / selected | Stratum B candidates / selected | OVAL file | OVAL sha256 | OVAL generated |",
                  "| --- | --- | --- | --- | --- | --- | --- |"] + drows + [""]
        L += [
              "| Metric | Category | Ground truth n | " + " | ".join(tools) + " |", "| --- | --- | --- | " + " | ".join("---" for _ in tools) + " |"]
        for cat, e in c["categories"].items():
            cells = []
            for t in tools:
                x = e["tools"].get(t, {})
                if x.get("status") != "ok": cells.append("not applicable (tool supports nothing in the target)"); continue
                dd = x["detection"]; cells.append(f"{dd['numerator']}/{dd['n']} = {dd['rate']:.3f} [{dd['wilson95'][0]:.3f}, {dd['wilson95'][1]:.3f}]; n for +/-0.10: {mc.n_for_halfwidth(dd['rate'])}")
            L.append(f"| {e['metric'].upper()} | {cat} | {e['ground_truth_n']} | " + " | ".join(cells) + " |")
        fr = lambda b: "n=0" if (not b or b.get("rate") is None) else f"{b['numerator']}/{b['n']} = {b['rate']:.3f} [{b['wilson95'][0]:.3f}, {b['wilson95'][1]:.3f}]"
        for cat, e in c["categories"].items():
            strata = sorted({st for x in e["tools"].values() if x.get("status") == "ok" for st in (x.get("detection_by_stratum") or {})})
            if not strata: continue
            L += ["", f"{e['metric'].upper()} by ground-truth stratum, default scanner settings (strata are defined in the ground-truth file):", "",
                  "| Stratum | " + " | ".join(tools) + " |", "| --- | " + " | ".join("---" for _ in tools) + " |"]
            for st in strata + ["pooled"]:
                L.append(f"| {st} | " + " | ".join(("not applicable" if e["tools"][t].get("status") != "ok" else
                         fr(e["tools"][t]["detection"] if st == "pooled" else e["tools"][t]["detection_by_stratum"].get(st))) for t in tools) + " |")
        if c.get("variants"):
            L += ["", "Non-default scanner settings, reported separately and not part of the comparison above. For Trivy, `--distro` is an "
                  "experimental flag, and Trivy's documentation does not describe using it to reach the ESM advisories:", "",
                  "| Tool | Category | Setting | Pooled | By stratum |", "| --- | --- | --- | --- | --- |"]
            for v in c["variants"]:
                L.append(f"| {v['tool']} | {v['category']} | {v['variant']} | {fr(v['detection'])} | "
                         + "; ".join(f"{k}: {fr(b)}" for k, b in sorted(v["detection_by_stratum"].items())) + " |")
        L += ["", "Findings outside the ground truth are not false positives: the ground truth is a sample and is not exhaustive.", ""]

    # ---- inputs ------------------------------------------------------------------
    L += ["## Input runs", "", "| Run | Kind | Config | Commit | Dirty tree |", "| --- | --- | --- | --- | --- |"]
    for d, m in members:
        L.append(f"| {os.path.basename(d)} | {m.get('kind') or ('layer1' if m.get('layer') else '?')} | {m.get('config') or (m.get('params') or {}).get('config') or ''} | "
                 f"{str(mc.run_commit(m))[:12]} | {'YES' if mc.run_dirty(m) else 'no'} |")
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    open(out_abs, "w", encoding="utf-8", newline="\n").write("\n".join(L) + "\n")
    print(f"[+] {out_abs}")


if __name__ == "__main__":
    main()
