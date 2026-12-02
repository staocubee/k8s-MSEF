#!/usr/bin/env python3
"""
Reproduce the audit behind the ClusterRole exemptions of the two RBAC constraints
(restrict-wildcard-rbac, restrict-escalation-rbac).

  audit_clusterrole_exemptions.py [--out FILE.json]        (cluster in C5; read-only)

ClusterRoles are cluster-scoped, so a constraint's namespace selector cannot
tell the platform's own roles from a tenant's. This script lists every live
ClusterRole and evaluates the two templates' rules against it, ignoring the
exemptions: it re-implements the same conditions in Python and takes the verb
and subresource lists from the constraint parameters, so it follows the policy
files. It then compares the result with the exemptions written in the
constraints:

  needed      ClusterRoles that would be denied when created or reconciled
  exempted    names matched by exemptClusterRoles / exemptClusterRolePrefixes
  uncovered   needed but not exempted: the platform would be blocked
  unused      exemption entries that match no violating ClusterRole: wider
              than necessary

Exit 0 when nothing is uncovered and no exact-name exemption is unused, 1 otherwise.
The tightness of a PREFIX exemption is reported (how many roles it covers, how
many of those violate) but does not fail the audit.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402
import yaml  # noqa: E402

CDIR = os.path.join(mc.ROOT, "k8s", "policies", "gatekeeper", "constraints")


def wild(s): return s == "*" or s.startswith("*/") or s.endswith("/*")


def violations(rules, esc):
    v = set()
    for r in rules or []:
        verbs, res = r.get("verbs") or [], r.get("resources") or []
        if any(wild(x) for x in res): v.add("wildcard resources")
        if "*" in verbs: v.add("wildcard verbs")
        if "*" in (r.get("apiGroups") or []): v.add("wildcard apiGroups")
        if "*" in (r.get("nonResourceURLs") or []): v.add("wildcard nonResourceURLs")
        for verb in sorted(set(verbs) & set(esc["escalationVerbs"])): v.add(f"verb {verb}")
        for x in res:
            p = x.split("/")
            if len(p) == 2 and p[0] in ("pods", "*") and (p[1] in esc["interactiveSubresources"] or p[1] == "*") and set(verbs) & set(esc["interactiveVerbs"]):
                v.add(f"{'/'.join(p)} with {sorted(set(verbs) & set(esc['interactiveVerbs']))}")
    return sorted(v)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out"); a = ap.parse_args()
    cons = {}
    for f in ("k8s-restrict-wildcardRBAC-constraint.yaml", "restrict-escalation-rbac-constraint.yaml"):
        c = yaml.safe_load(open(os.path.join(CDIR, f))); cons[c["metadata"]["name"]] = c["spec"].get("parameters") or {}
    esc = cons["restrict-escalation-rbac"]
    for k in ("escalationVerbs", "interactiveSubresources", "interactiveVerbs"):
        if k not in esc: sys.exit(f"[!] constraint restrict-escalation-rbac has no parameter {k}")
    lists = {n: (tuple(p.get("exemptClusterRolePrefixes") or []), tuple(p.get("exemptClusterRoles") or [])) for n, p in cons.items()}
    if len(set(lists.values())) != 1: sys.exit(f"[!] the two RBAC constraints carry different exemption lists: {lists}")
    prefixes, exact = next(iter(lists.values()))
    crs = mc.kubectl_json("get", "clusterroles")["items"]
    needed = {c["metadata"]["name"]: violations(c.get("rules"), esc) for c in crs if violations(c.get("rules"), esc)}
    exempt = lambda n: n in exact or any(n.startswith(p) for p in prefixes)
    uncovered = sorted(n for n in needed if not exempt(n))
    unused_exact = sorted(n for n in exact if n not in needed)
    prefix_use = {p: {"clusterroles_with_prefix": sum(c["metadata"]["name"].startswith(p) for c in crs),
                      "of_which_violating": sorted(n for n in needed if n.startswith(p))} for p in prefixes}
    ver = mc.kubectl_json("version")["serverVersion"]["gitVersion"]
    out = {"kind": "clusterrole-exemption-audit", "audited_at": mc.utcnow().isoformat(), "git": mc.git_info(), "kubernetes_server_version": ver,
           "clusterroles_total": len(crs), "would_be_denied_without_exemption": needed,
           "exemptClusterRoles": list(exact), "exemptClusterRolePrefixes": list(prefixes), "prefix_use": prefix_use,
           "uncovered": uncovered, "unused_exact_exemptions": unused_exact,
           "unused_prefix_exemptions": sorted(p for p, u in prefix_use.items() if not u["of_which_violating"]),
           "passed": not uncovered and not unused_exact}
    if a.out: json.dump(out, open(a.out, "w"), indent=2)
    print(json.dumps({k: out[k] for k in ("clusterroles_total", "exemptClusterRoles", "exemptClusterRolePrefixes", "uncovered",
                                          "unused_exact_exemptions", "unused_prefix_exemptions", "passed")}, indent=2))
    print(f"{len(needed)} ClusterRoles would be denied without an exemption:")
    for n, v in sorted(needed.items()): print(f"  {n}: {', '.join(v)}")
    sys.exit(0 if out["passed"] else 1)


if __name__ == "__main__":
    try: main()
    except mc.MetadataError as e: sys.exit(f"[!] {e}")
