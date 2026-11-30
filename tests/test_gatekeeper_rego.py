#!/usr/bin/env python3
"""
Offline check of the Gatekeeper ConstraintTemplates with OPA (gator has no
Windows build; on Linux/macOS also run `gator verify`/`gator test`).

1. every template's Rego compiles (opa check, v0 syntax as Gatekeeper uses);
2. every positive control of the fuzzer produces NO violation in any template;
3. it prints, per single-operator mutant, which constraint the Rego would fire.
   This is a static prediction from the policy source, shown for review only:
   it is never written to results and is not a measurement of the cluster
   (PSA, webhook configuration and match rules are not modelled).

Usage: python tests/test_gatekeeper_rego.py   (needs `opa` on PATH)
"""
import glob, json, os, shutil, subprocess, sys, tempfile
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
OPA = shutil.which("opa")
if not OPA: sys.exit("opa not found on PATH")
_ver = subprocess.run([OPA, "version"], capture_output=True, text=True).stdout.split()[1]
V0 = [] if _ver.startswith("0.") else ["--v0-compatible"]   # Gatekeeper templates use Rego v0 syntax

templates, constraints = {}, {}
for f in sorted(glob.glob(os.path.join(ROOT, "k8s", "policies", "gatekeeper", "templates", "*.yaml"))):
    t = yaml.safe_load(open(f)); templates[t["spec"]["crd"]["spec"]["names"]["kind"]] = t["spec"]["targets"][0]["rego"]
for f in sorted(glob.glob(os.path.join(ROOT, "k8s", "policies", "gatekeeper", "constraints", "*.yaml"))):
    c = yaml.safe_load(open(f)); constraints[c["kind"]] = c
fails = 0
tmp = tempfile.mkdtemp()
paths = {}
for kind, rego in templates.items():
    p = os.path.join(tmp, kind + ".rego"); open(p, "w").write(rego); paths[kind] = p
    r = subprocess.run([OPA, "check", *V0, p], capture_output=True, text=True)
    print(("PASS" if r.returncode == 0 else "FAIL"), "rego compiles:", kind, r.stderr.strip()[:300]); fails += r.returncode != 0
    if kind not in constraints: print("FAIL no constraint for template", kind); fails += 1
for kind in constraints:
    if kind not in templates: print("FAIL constraint without template:", kind); fails += 1


def violations(kind, obj):
    pkg = [l.split()[1] for l in templates[kind].splitlines() if l.strip().startswith("package ")][0]
    inp = {"review": {"kind": {"kind": obj["kind"]}, "object": obj}, "parameters": constraints[kind].get("spec", {}).get("parameters", {})}
    ip = os.path.join(tmp, "in.json"); json.dump(inp, open(ip, "w"))
    r = subprocess.run([OPA, "eval", *V0, "-d", paths[kind], "-i", ip, "-f", "json", f"data.{pkg}.violation"], capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr)
    res = json.loads(r.stdout).get("result", [])
    return res[0]["expressions"][0]["value"] if res else []


import fuzz_manifests as fz  # noqa: E402
for name, m in fz.positive_controls("hardened"):
    fired = {constraints[k]["metadata"]["name"]: violations(k, m) for k in templates}
    fired = {k: v for k, v in fired.items() if v}
    print(("PASS" if not fired else "FAIL"), f"positive control {name} violates no template", fired or ""); fails += bool(fired)
print("\nStatic prediction (policy source only; NOT a cluster result):")
singles = [("Pod", c) for c in fz.candidates(1) if c[0] == "Pod"] + [c for c in fz.candidates(1) if c[0] == "RBAC"]
seen = set()
for cand in fz.candidates(1):
    m, ops, labels, expected, intended = fz.build(cand, "hardened")
    if ops[0] in seen: continue
    seen.add(ops[0])
    fired = sorted("gatekeeper:" + constraints[k]["metadata"]["name"] for k in templates if violations(k, m))
    hit = sorted(set(fired) & set(intended))
    print(f"  {ops[0]:34s} rego fires: {','.join(fired) or '-':60s} intended gatekeeper policy fires: {'yes' if hit else 'NO'}")
print(f"\n{'FAILED' if fails else 'OK'} ({fails} failures)")
sys.exit(1 if fails else 0)
