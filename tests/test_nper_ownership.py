#!/usr/bin/env python3
"""
Offline test: the NPER harness creates and deletes only what it owns.

  1. every namespace of k8s/network-test/network-environment.yaml carries the
     owner label, and every object of the file lives in one of them
  2. nothing under gitops/ declares or uses those namespaces
  3. the check itself works: a copy of the environment that uses a namespace
     Argo CD manages (the situation up to 2026-12-02) is reported

Usage: python tests/test_nper_ownership.py
"""
import os, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import measure_network as mn  # noqa: E402

fails = 0


def check(name, ok, detail=""):
    global fails
    print(("PASS" if ok else "FAIL"), name, detail if not ok else "")
    fails += not ok


nss = mn.env_namespaces()
check("the environment defines its own namespaces", len(nss) == 2, nss)
check("every namespace carries the owner label", all(l.get(mn.OWNER_LABEL[0]) == mn.OWNER_LABEL[1] for l in nss.values()), nss)
check("no ownership problem in the repository", mn.ownership_problems() == [], mn.ownership_problems())
env = open(mn.ENV_FILE).read()
for old in ("connectivity-tests", "isolated-target"):
    name = sorted(nss)[0] if old == "connectivity-tests" else sorted(nss)[1]
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
        t.write(env.replace(name, old)); path = t.name
    probs = mn.ownership_problems(path)
    os.unlink(path)
    check(f"an environment that uses the Argo CD namespace {old} is refused", any("gitops" in p.replace(os.sep, "/") and old in p for p in probs), probs)
with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
    t.write(env.replace("    msef.security/owner: nper-harness\n", "")); path = t.name
probs = mn.ownership_problems(path); os.unlink(path)
check("an environment whose namespaces lack the owner label is refused", len([p for p in probs if "not labelled" in p]) == 2, probs)
print(f"\n{4 + 2 - fails}/{4 + 2} passed" if True else "")
sys.exit(1 if fails else 0)
