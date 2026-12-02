#!/usr/bin/env python3
"""
Check that the admission policies live on the cluster are exactly the ones in a
policy directory (k8s/policies of some git revision). Read-only.

  verify_policy_state.py <policy dir> [--label TEXT] [--out evidence.json]

<policy dir> contains gatekeeper/templates, gatekeeper/constraints and kyverno
(with its kustomization.yaml). Three checks, all must hold:

  names     the live ConstraintTemplates, constraints and Kyverno ClusterPolicies
            are exactly the ones defined in the directory: nothing missing,
            nothing extra
  content   templates: the live Rego and parameter schema equal the file's
            (SHA-256 of both recorded); constraints: the live spec equals the
            file's; Kyverno: every rule field the file writes (match, exclude,
            validate, verifyImages) equals the live one, and the policy-level
            settings the file writes are equal. Fields the API server or the
            controllers add are not compared. `kubectl diff` is recorded for
            information only: it also reports metadata that Argo CD manages.
  ready     Gatekeeper reports every template as created and observed at its
            current generation by every pod; Kyverno reports every policy Ready

The evidence (per object: name, generation, resourceVersion, Rego / spec hash,
diff result) is printed as JSON and written to --out. Exit 0 = the live state
matches, 1 = it does not, 2 = could not tell.
"""
import argparse, glob, hashlib, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402
import yaml  # noqa: E402


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def canon(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":")))


def norm_rego(text):
    """Rego with trailing blanks and blank lines at either end removed (YAML block scalars and the API server differ there)."""
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def subset(want, have):
    """True if everything the file writes is present, with the same value, in the live object.
    The API server and Kyverno add defaulted fields; those are not differences."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(k in have and subset(v, have[k]) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(have, list) and len(want) == len(have) and all(subset(w, h) for w, h in zip(want, have))
    return want == have


def docs(path):
    return [d for d in yaml.safe_load_all(open(path)) if d]


def live(*args):
    p = mc.kubectl("get", *args, "-o", "json")
    if p.returncode != 0:
        if "NotFound" in p.stderr or "doesn't have a resource type" in p.stderr or "No resources found" in p.stderr: return []
        raise mc.MetadataError(f"kubectl get {' '.join(args)}: {p.stderr.strip()[:300]}")
    d = json.loads(p.stdout)
    return d.get("items", [d])


def diff(path, kustomize=False):
    p = mc.kubectl("diff", "-k" if kustomize else "-f", path, timeout=300)
    # kubectl diff: 0 = no differences, 1 = differences, >1 = error
    return {"exit_code": p.returncode, "identical": p.returncode == 0,
            "output_head": (p.stdout + p.stderr).strip()[:1500] if p.returncode != 0 else ""}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("policy_dir"); ap.add_argument("--label", default=""); ap.add_argument("--out")
    a = ap.parse_args()
    root = a.policy_dir.rstrip("/\\")
    problems, ev = [], {"kind": "policy-state-verification", "label": a.label, "policy_dir": os.path.abspath(root),
                        "checked_at": mc.utcnow().isoformat(), "templates": [], "constraints": [], "kyverno_policies": []}
    try:
        # ---- Gatekeeper templates --------------------------------------------------
        want_t = {}
        for f in sorted(glob.glob(os.path.join(root, "gatekeeper", "templates", "*.yaml"))):
            for d in docs(f): want_t[d["metadata"]["name"]] = (f, d)
        live_t = {t["metadata"]["name"]: t for t in live("constrainttemplates")}
        for n in sorted(set(want_t) | set(live_t)):
            if n not in live_t: problems.append(f"template {n}: missing on the cluster"); continue
            if n not in want_t: problems.append(f"template {n}: on the cluster but not in the policy directory"); continue
            f, d = want_t[n]; t = live_t[n]
            rego_file, rego_live = norm_rego(d["spec"]["targets"][0]["rego"]), norm_rego(t["spec"]["targets"][0]["rego"])
            by_pod = t.get("status", {}).get("byPod", [])
            ready = bool(t.get("status", {}).get("created")) and bool(by_pod) and all(
                p.get("observedGeneration") == t["metadata"]["generation"] and not p.get("errors") for p in by_pod)
            df = diff(f)
            ev["templates"].append({"name": n, "file": os.path.relpath(f, root), "generation": t["metadata"]["generation"],
                                    "resourceVersion": t["metadata"]["resourceVersion"], "rego_sha256_file": sha(rego_file),
                                    "rego_sha256_live": sha(rego_live), "rego_identical": rego_file == rego_live,
                                    "kubectl_diff": df, "ready_on_all_pods": ready, "pods": len(by_pod)})
            if rego_file != rego_live: problems.append(f"template {n}: live Rego differs from the file")
            sch = lambda x: canon(((x["spec"]["crd"]["spec"].get("validation") or {}).get("openAPIV3Schema") or {}).get("properties") or {})
            if sch(d) != sch(t): problems.append(f"template {n}: live parameter schema differs from the file")
            if not ready: problems.append(f"template {n}: not created/observed by every Gatekeeper pod")
        # ---- Gatekeeper constraints ------------------------------------------------
        want_c = {}
        for f in sorted(glob.glob(os.path.join(root, "gatekeeper", "constraints", "*.yaml"))):
            for d in docs(f): want_c[(d["kind"], d["metadata"]["name"])] = (f, d)
        live_c = {}
        for t in live_t.values():
            kind = t["spec"]["crd"]["spec"]["names"]["kind"]
            for c in live(kind.lower()): live_c[(kind, c["metadata"]["name"])] = c
        for k in sorted(set(want_c) | set(live_c)):
            name = f"{k[0]}/{k[1]}"
            if k not in live_c: problems.append(f"constraint {name}: missing on the cluster"); continue
            if k not in want_c: problems.append(f"constraint {name}: on the cluster but not in the policy directory"); continue
            f, d = want_c[k]; c = live_c[k]; df = diff(f)
            same = canon(d["spec"]) == canon(c["spec"])
            ev["constraints"].append({"name": name, "file": os.path.relpath(f, root), "generation": c["metadata"]["generation"],
                                      "resourceVersion": c["metadata"]["resourceVersion"], "spec_sha256_file": canon(d["spec"]),
                                      "spec_sha256_live": canon(c["spec"]), "spec_identical": same, "kubectl_diff": df})
            if not same: problems.append(f"constraint {name}: live spec differs from the file")
        # ---- Kyverno ---------------------------------------------------------------
        kdir = os.path.join(root, "kyverno")
        kust = yaml.safe_load(open(os.path.join(kdir, "kustomization.yaml")))
        want_k = {}
        for r in kust["resources"]:
            for d in docs(os.path.join(kdir, r)): want_k[d["metadata"]["name"]] = (os.path.join(kdir, r), d)
        live_k = {p["metadata"]["name"]: p for p in live("clusterpolicies.kyverno.io")}
        for n in sorted(set(want_k) | set(live_k)):
            if n not in live_k: problems.append(f"kyverno policy {n}: missing on the cluster"); continue
            if n not in want_k: problems.append(f"kyverno policy {n}: on the cluster but not in the policy directory"); continue
            f, d = want_k[n]; p = live_k[n]; df = diff(f)
            cond = {c["type"]: c["status"] for c in p.get("status", {}).get("conditions", [])}
            # the rules as written, compared with the live rules restricted to the written fields
            written = [{k: v for k, v in r.items()} for r in d["spec"]["rules"]]
            live_rules = {r["name"]: r for r in p["spec"]["rules"]}
            rules_same = all(r["name"] in live_rules and subset(r, live_rules[r["name"]]) for r in written)
            ev["kyverno_policies"].append({"name": n, "file": os.path.relpath(f, root), "generation": p["metadata"]["generation"],
                                           "resourceVersion": p["metadata"]["resourceVersion"], "rules_sha256_file": canon(d["spec"]["rules"]),
                                           "written_rule_fields_identical_live": rules_same, "kubectl_diff": df, "ready": cond.get("Ready")})
            if not rules_same: problems.append(f"kyverno policy {n}: live rules differ from the file")
            top = [k for k, v in d["spec"].items() if k != "rules" and not subset(v, p["spec"].get(k))]
            if top: problems.append(f"kyverno policy {n}: live spec differs from the file in {top}")
            if len(p["spec"]["rules"]) != len(written): problems.append(f"kyverno policy {n}: {len(p['spec']['rules'])} live rules, {len(written)} in the file")
            if cond.get("Ready") != "True": problems.append(f"kyverno policy {n}: not Ready")
    except (mc.MetadataError, KeyError, OSError, yaml.YAMLError) as e:
        ev.update(matches=False, error=repr(e)); print(json.dumps(ev, indent=2)); sys.exit(2)
    ev.update(matches=not problems, problems=problems,
              summary=f"{len(ev['templates'])} templates, {len(ev['constraints'])} constraints, {len(ev['kyverno_policies'])} Kyverno policies; "
                      + ("live state matches the directory" if not problems else f"{len(problems)} difference(s)"))
    if a.out: json.dump(ev, open(a.out, "w"), indent=2)
    print(json.dumps({k: ev[k] for k in ("label", "matches", "summary", "problems")}, indent=2))
    sys.exit(0 if not problems else 1)


if __name__ == "__main__":
    main()
