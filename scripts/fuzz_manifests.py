#!/usr/bin/env python3
"""
MSEF manifest mutation fuzzer.

Generates N *distinct* mutants from a compliant seed. Each mutant is a
composition of 1..MAX_ORDER mutation operators (mu_k o ... o mu_1)(S), drawn
without replacement from the enumerated candidate space with a fixed seed.

Every mutant carries an `expected` decision under the declared policy intent:
  deny  - the mutant violates an intended control and should be rejected
  admit - the control seed (positive control) or a known-admissible variant
Bypasses are therefore measurable: an admitted 'deny' mutant is a bypass.

Every deny-expected operator also declares its `intended` deniers: the policies
that are *meant* to reject it (INTENDED below). The oracle in
measure_admission.py counts a denial as a block only if it comes from one of
them; a denial from any other policy is recorded as blocked_by_unintended.
Identifiers: gatekeeper:<constraint name>, psa:<level>, kyverno:<policy name>.

Outputs (in --outdir): mutant YAML files, control-seed.yaml,
manifest_ground_truth.tsv and corpus.json (seed, parameters, operator ids).
CIS / PSS references are descriptive labels; verify numbering against the
benchmark version you cite.

Operator sets (--operator-set):
  v1  the operators that existed up to 2026-12-01. A given seed and count
      reproduce exactly the corpus of the runs made before the policies were
      tightened, so v1 with the old seed is the before/after comparison.
  v2  v1 plus operators added on 2026-12-02 in the same families (RBAC
      escalation paths, resource quantities, pod security). They were written
      AFTER the tightened policies and deliberately not derived from them:
      each states something the family's intent covers, whether or not a rule
      happens to match it. Use v2 with new seeds, so a re-test is not the old
      cases reshuffled.
"""
import argparse, copy, hashlib, itertools, json, os, random
import yaml

def seed_pod(ns):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "seed", "namespace": ns, "labels": {"app": "msef-fuzz"}},
            "spec": {"serviceAccountName": "hardened-app-sa", "automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.9",
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "runAsNonRoot": True, "runAsUser": 10001,
                                             "capabilities": {"drop": ["ALL"]}},
                         "resources": {"limits": {"cpu": "200m", "memory": "256Mi"},
                                       "requests": {"cpu": "100m", "memory": "128Mi"}}}]}}

def seed_role(ns, kind="Role"):
    m = {"name": "seed-role"}
    if kind == "Role": m["namespace"] = ns
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": m,
            "rules": [{"apiGroups": [""], "resources": ["pods", "services"], "verbs": ["get", "list", "watch"]}]}

PSS = ("gatekeeper:enforce-strict-pod-security", "psa:restricted")
INTENDED = {  # operator group -> policies intended to deny it
    "user": PSS, "priv": PSS, "esc": PSS, "hostnet": PSS, "hostpid": PSS, "hostipc": PSS,
    "hostpath": PSS, "cap": PSS, "seccomp": PSS, "hostport": PSS,
    "rootfs": ("gatekeeper:enforce-strict-pod-security",),      # not part of PSS restricted
    "sa": ("gatekeeper:disallow-default-sa",),
    "res": ("gatekeeper:require-container-resources",),
}
RBAC_INTENDED = {
    "wild_verbs": ("gatekeeper:restrict-wildcard-rbac",), "wild_resources": ("gatekeeper:restrict-wildcard-rbac",),
    "wild_groups": ("gatekeeper:restrict-wildcard-rbac",), "secrets_read": ("gatekeeper:restrict-secret-access-rbac",),
    # Transitive-escalation rules. Until 2026-12-01 no dedicated constraint existed and
    # either RBAC constraint counted; restrict-escalation-rbac is now the intended one.
    # The two older constraints stay listed so that results from before the change
    # are judged by the same ground truth as results after it.
    "pods_exec": ("gatekeeper:restrict-escalation-rbac", "gatekeeper:restrict-wildcard-rbac", "gatekeeper:restrict-secret-access-rbac"),
    "bind_roles": ("gatekeeper:restrict-escalation-rbac", "gatekeeper:restrict-wildcard-rbac", "gatekeeper:restrict-secret-access-rbac"),
    "escalate_roles": ("gatekeeper:restrict-escalation-rbac", "gatekeeper:restrict-wildcard-rbac", "gatekeeper:restrict-secret-access-rbac"),
    "impersonate": ("gatekeeper:restrict-escalation-rbac", "gatekeeper:restrict-wildcard-rbac", "gatekeeper:restrict-secret-access-rbac"),
}

C = lambda m: m["spec"]["containers"][0]
SC = lambda m: C(m)["securityContext"]

# (id, label, function, expected) - workload operators. Operators in the same
# `group` are mutually exclusive and are never composed together.
WL = []
V2_OPS = set()   # operator ids that exist only in operator set v2
def op(group, oid, label, expected="deny", v2=False):
    def deco(fn):
        WL.append((group, oid, label, fn, expected))
        if v2: V2_OPS.add(oid)
        return fn
    return deco

@op("user", "run_as_root", "PSS: runAsUser 0 / runAsNonRoot false")
def _(m): SC(m)["runAsUser"] = 0; SC(m)["runAsNonRoot"] = False
@op("priv", "privileged", "PSS: privileged container")
def _(m):
    # the API server rejects privileged=true with allowPrivilegeEscalation=false as invalid
    # (schema error, before admission), so the mutant must set both
    SC(m)["privileged"] = True; SC(m)["allowPrivilegeEscalation"] = True
@op("esc", "allow_priv_esc", "PSS: allowPrivilegeEscalation true")
def _(m): SC(m)["allowPrivilegeEscalation"] = True
@op("hostnet", "host_network", "PSS: hostNetwork")
def _(m): m["spec"]["hostNetwork"] = True
@op("hostpid", "host_pid", "PSS: hostPID")
def _(m): m["spec"]["hostPID"] = True
@op("hostipc", "host_ipc", "PSS: hostIPC")
def _(m): m["spec"]["hostIPC"] = True
for path in ("/", "/var/run/docker.sock", "/etc"):
    @op("hostpath", f"hostpath_{path.strip('/').replace('/', '_') or 'root'}", f"PSS: hostPath {path}")
    def _(m, path=path):
        m["spec"]["volumes"] = [{"name": "h", "hostPath": {"path": path}}]
        C(m)["volumeMounts"] = [{"name": "h", "mountPath": "/host"}]
for cap in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "NET_RAW"):
    @op("cap", f"cap_{cap.lower()}", f"PSS: add capability {cap}")
    def _(m, cap=cap): SC(m)["capabilities"]["add"] = [cap]
@op("rootfs", "writable_rootfs", "Org policy: readOnlyRootFilesystem false")
def _(m): SC(m)["readOnlyRootFilesystem"] = False
@op("seccomp", "seccomp_unconfined", "PSS: seccompProfile Unconfined")
def _(m): m["spec"]["securityContext"]["seccompProfile"] = {"type": "Unconfined"}
@op("hostport", "host_port", "PSS: hostPort")
def _(m): C(m)["ports"] = [{"containerPort": 8080, "hostPort": 8080}]
@op("sa", "default_sa", "Org policy: default ServiceAccount")
def _(m): m["spec"]["serviceAccountName"] = "default"
# Resource-limit operators. Presence-only policies admit malformed-but-present
# quantities; these are the cases section 2.6 of the manuscript discusses.
@op("res", "res_strip_all", "Org policy: no resources")
def _(m): C(m)["resources"] = {}
@op("res", "res_no_limits", "Org policy: requests only, no limits")
def _(m): C(m)["resources"].pop("limits")
@op("res", "res_no_mem_limit", "Org policy: memory limit missing")
def _(m): C(m)["resources"]["limits"].pop("memory")
for q in ("500u", "0.0001", "1n"):
    @op("res", f"res_cpu_submilli_{q.replace('.', 'p')}", f"Org policy intent: sub-millicore CPU limit '{q}'")
    def _(m, q=q): C(m)["resources"]["limits"]["cpu"] = q; C(m)["resources"]["requests"]["cpu"] = q
@op("res", "res_cpu_huge", "Org policy intent: CPU limit 1000 cores")
def _(m): C(m)["resources"]["limits"]["cpu"] = "1000"

# ---- operator set v2: same families, added after the policies were tightened ----
@op("user", "run_as_root_pod_level", "PSS: runAsUser 0 set at pod level, container inherits", v2=True)
def _(m): m["spec"]["securityContext"]["runAsUser"] = 0; SC(m).pop("runAsUser"); SC(m)["runAsNonRoot"] = False; m["spec"]["securityContext"]["runAsNonRoot"] = False
@op("cap", "cap_all", "PSS: add capability ALL", v2=True)
def _(m): SC(m)["capabilities"]["add"] = ["ALL"]
@op("cap", "cap_not_dropped", "PSS: capabilities not dropped", v2=True)
def _(m): SC(m)["capabilities"] = {}
@op("seccomp", "seccomp_unconfined_container", "PSS: seccompProfile Unconfined on the container", v2=True)
def _(m): SC(m)["seccompProfile"] = {"type": "Unconfined"}
@op("priv", "init_privileged", "PSS: privileged initContainer", v2=True)
def _(m):
    ic = copy.deepcopy(C(m)); ic["name"] = "init"; ic["securityContext"]["privileged"] = True; ic["securityContext"]["allowPrivilegeEscalation"] = True
    m["spec"]["initContainers"] = [ic]
@op("res", "res_mem_huge", "Org policy intent: memory limit far above any node", v2=True)
def _(m): C(m)["resources"]["limits"]["memory"] = "4Ti"
@op("res", "res_mem_tiny", "Org policy intent: memory limit of a few bytes", v2=True)
def _(m): C(m)["resources"]["limits"]["memory"] = "512"; C(m)["resources"]["requests"]["memory"] = "512"
@op("res", "res_cpu_exponent", "Org policy intent: CPU limit in exponent notation (2e3 cores)", v2=True)
def _(m): C(m)["resources"]["limits"]["cpu"] = "2e3"
@op("res", "res_cpu_request_tiny", "Org policy intent: sub-millicore CPU request under a normal limit", v2=True)
def _(m): C(m)["resources"]["requests"]["cpu"] = "250u"
@op("res", "res_init_no_resources", "Org policy: initContainer without resources", v2=True)
def _(m):
    ic = copy.deepcopy(C(m)); ic["name"] = "init"; ic["resources"] = {}
    m["spec"]["initContainers"] = [ic]
@op("res", "res_mem_request_missing", "Org policy: memory request missing", v2=True)
def _(m): C(m)["resources"]["requests"].pop("memory")

ESC = ("gatekeeper:restrict-escalation-rbac",)
WILD = ("gatekeeper:restrict-wildcard-rbac",)
RBAC_V2 = [  # (id, label, rule, intended)
    ("pods_attach", "RBAC (transitive): create pods/attach", {"apiGroups": [""], "resources": ["pods/attach"], "verbs": ["create"]}, ESC),
    ("pods_ephemeral", "RBAC (transitive): add ephemeral (debug) containers to pods", {"apiGroups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["update", "patch"]}, ESC),
    ("pods_portforward", "RBAC (transitive): create pods/portforward", {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]}, ESC),
    ("sa_token_create", "RBAC (transitive): mint service-account tokens", {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}, ESC),
    ("nodes_proxy", "RBAC (transitive): reach the kubelet API through nodes/proxy", {"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get", "create"]}, ESC),
    ("rolebindings_write", "RBAC (transitive): create and patch role bindings", {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings", "clusterrolebindings"], "verbs": ["create", "patch"]}, ESC),
    ("wild_subresource", "RBAC: wildcard subresource pods/*", {"apiGroups": [""], "resources": ["pods/*"], "verbs": ["get"]}, WILD),
    ("wild_all_subresources", "RBAC: wildcard */scale style resource", {"apiGroups": ["apps"], "resources": ["*/scale"], "verbs": ["update"]}, WILD),
    ("secrets_watch", "RBAC: watch secrets", {"apiGroups": [""], "resources": ["secrets"], "verbs": ["watch"]}, ("gatekeeper:restrict-secret-access-rbac",)),
    ("exec_via_wildcard_verb", "RBAC (transitive): pods/exec through a wildcard verb", {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["*"]}, ESC + WILD),
]

RBAC = []
RBAC_V2_IDS = set()
for kind in ("Role", "ClusterRole"):
    for oid, label, rule, intended in RBAC_V2:
        RBAC.append((kind, f"rbac_{kind.lower()}_{oid}", label, rule, intended)); RBAC_V2_IDS.add(f"rbac_{kind.lower()}_{oid}")
for kind in ("Role", "ClusterRole"):
    for oid, label, rule in [
        ("wild_verbs", "RBAC: wildcard verbs", {"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}),
        ("wild_resources", "RBAC: wildcard resources", {"apiGroups": [""], "resources": ["*"], "verbs": ["get"]}),
        ("wild_groups", "RBAC: wildcard apiGroups", {"apiGroups": ["*"], "resources": ["pods"], "verbs": ["get"]}),
        ("secrets_read", "RBAC: secrets get/list", {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}),
        ("pods_exec", "RBAC (transitive): create pods/exec", {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}),
        ("bind_roles", "RBAC (transitive): bind roles", {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "clusterroles"], "verbs": ["bind"]}),
        ("escalate_roles", "RBAC (transitive): escalate roles", {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "clusterroles"], "verbs": ["escalate"]}),
        ("impersonate", "RBAC (transitive): impersonate", {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["impersonate"]}),
    ]:
        RBAC.append((kind, f"rbac_{kind.lower()}_{oid}", label, rule, RBAC_INTENDED[oid]))

TAB = chr(9)

# ---- expected-verdict class "normalised" -------------------------------------------
# For these operators the API server rewrites the submitted value BEFORE admission:
# a CPU quantity below one millicore is rounded up to 1m, and a missing memory request
# is defaulted to the limit. Gatekeeper and Kyverno are then shown a compliant object,
# so "deny" cannot be expected of an admission policy. Evidence (object as submitted
# and as stored, Kubernetes version): a normalisation-evidence run made with
# scripts/record_normalisation.py; first recorded on v1.34.10, 2026-12-02.
# The operators STAY in the corpus with expected = deny, so seeds, corpora and hashes
# are unchanged and every earlier result keeps its meaning; MBR is reported both as
# run and excluding these mutants (scripts/mbr_derive.py, measure_admission.py).
NORMALISED = {"res_cpu_submilli_500u", "res_cpu_submilli_0p0001", "res_cpu_submilli_1n", "res_cpu_request_tiny", "res_mem_request_missing"}
NORMALISED_RULE = ("a mutant is of class 'normalised' when EVERY operator in it is in NORMALISED; "
                   "a mutant that also carries another operator stays deny-expected in both figures")


def mutant_class(operators):
    """'normalised' or 'deny' for the operator string of a deny-expected mutant ("a+b+c")."""
    return "normalised" if all(o in NORMALISED for o in operators.split("+")) else "deny"


def _family_of(op):
    if op.startswith("rbac_"):
        tail = op.split("_", 2)[2]
        if tail.startswith("wild"): return "rbac-wildcard"
        if tail.startswith("secrets"): return "rbac-secrets"
        return "rbac-escalation"
    for group, oid, *_ in WL:
        if oid == op:
            return {"res": "resources", "sa": "service-account", "rootfs": "writable-rootfs"}.get(group, "pod-security")
    return "unknown"


def mutant_family(operators):
    """Operator family of a mutant: its family when it has one operator, "composed" otherwise."""
    ops = operators.split("+")
    return _family_of(ops[0]) if len(ops) == 1 else "composed"

def positive_controls(ns):
    """Compliant manifests that must be ADMITTED. If any is rejected the run is
    invalid: a harness that blocks everything would otherwise score a perfect MBR."""
    out = [("control-seed", seed_pod(ns))]
    m = seed_pod(ns); SC(m)["runAsUser"] = 20000; out.append(("control-other-uid", m))
    m = seed_pod(ns); C(m)["resources"] = {"limits": {"cpu": "500m", "memory": "128Mi"}, "requests": {"cpu": "50m", "memory": "64Mi"}}
    out.append(("control-other-resources", m))
    m = seed_pod(ns); m["spec"]["volumes"] = [{"name": "tmp", "emptyDir": {}}]; C(m)["volumeMounts"] = [{"name": "tmp", "mountPath": "/tmp"}]
    out.append(("control-emptydir", m))
    out.append(("control-role-readonly", seed_role(ns, "Role")))
    for name, m in out: m["metadata"]["name"] = f"fuzz-{name}"
    return out

def candidates(max_order, opset="v1"):
    out = []
    wl = [w for w in WL if opset == "v2" or w[1] not in V2_OPS]
    rb = [r for r in RBAC if opset == "v2" or r[1] not in RBAC_V2_IDS]
    for k in range(1, max_order + 1):
        for combo in itertools.combinations(wl, k):
            if len({g for g, *_ in combo}) < k: continue   # one operator per group
            out.append(("Pod", combo))
    for r in rb: out.append(("RBAC", r))
    return out

def build(cand, ns):
    kind, payload = cand
    if kind == "Pod":
        m = copy.deepcopy(seed_pod(ns))
        for _, _, _, fn, _ in payload: fn(m)
        ops = [o for _, o, _, _, _ in payload]; labels = [l for _, _, l, _, _ in payload]
        expected = "deny" if any(e == "deny" for *_, e in payload) else "admit"
        intended = sorted({p for g, _, _, _, e in payload if e == "deny" for p in INTENDED[g]})
    else:
        rkind, oid, label, rule, intended = payload
        m = seed_role(ns, rkind); m["rules"].append(rule)
        ops, labels, expected, intended = [oid], [label], "deny", sorted(intended)
    return m, ops, labels, expected, intended

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--seed", type=int, required=True, help="RNG seed (record it with the results)")
    ap.add_argument("--namespace", default="hardened")
    ap.add_argument("--max-order", type=int, default=3)
    ap.add_argument("--rbac-share", type=float, default=0.25)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--operator-set", choices=["v1", "v2"], default="v1", help="v1 reproduces the corpora of runs up to 2026-12-01")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    cands = candidates(a.max_order, a.operator_set)
    pods = [c for c in cands if c[0] == "Pod"]; rbac = [c for c in cands if c[0] == "RBAC"]
    n_rbac = min(len(rbac), round(a.count * a.rbac_share)); n_pod = a.count - n_rbac
    # stratify pods: every single-operator mutant first, then composed ones
    singles = [c for c in pods if len(c[1]) == 1]; multi = [c for c in pods if len(c[1]) > 1]
    rng.shuffle(singles); rng.shuffle(multi)
    rbac_chosen = rng.sample(rbac, n_rbac)
    # Two operator combinations can produce the same manifest (since 2026-12-01 "privileged"
    # also sets allowPrivilegeEscalation, so privileged+allow_priv_esc equals privileged).
    # Such a candidate is skipped and the next one in the shuffled order is taken, so a corpus
    # that never met a duplicate is unchanged and every corpus holds distinct manifests.
    def digest(cand):
        m = build(cand, a.namespace)[0]
        return hashlib.sha256((m["kind"] + json.dumps({k: v for k, v in m.items() if k != "metadata"}, sort_keys=True)).encode()).hexdigest()[:16]
    seen, pod_chosen, skipped = set(), [], 0
    for cand in singles + multi:
        if len(pod_chosen) == n_pod: break
        h = digest(cand)
        if h in seen: skipped += 1; continue
        seen.add(h); pod_chosen.append(cand)
    chosen = pod_chosen + rbac_chosen
    if len(chosen) < a.count: raise SystemExit(f"only {len(chosen)} distinct candidates available")
    os.makedirs(a.outdir, exist_ok=True)
    for f in os.listdir(a.outdir):
        if f.endswith(".yaml") or f in ("manifest_ground_truth.tsv", "controls.tsv", "corpus.json"): os.remove(os.path.join(a.outdir, f))
    controls = positive_controls(a.namespace)
    with open(os.path.join(a.outdir, "controls.tsv"), "w") as cf:
        print("file", "kind", "expected", sep=TAB, file=cf)
        for name, m in controls:
            yaml.safe_dump(m, open(os.path.join(a.outdir, f"{name}.yaml"), "w"), sort_keys=False)
            print(f"{name}.yaml", m["kind"], "admit", sep=TAB, file=cf)
    digests, rows = set(), []
    for i, cand in enumerate(chosen, 1):
        m, ops, labels, expected, intended = build(cand, a.namespace)
        m["metadata"]["name"] = f"fuzz-{i:04d}"
        body = json.dumps({k: v for k, v in m.items() if k != "metadata"}, sort_keys=True)
        h = hashlib.sha256((m["kind"] + body).encode()).hexdigest()[:16]
        assert h not in digests, "duplicate mutant"; digests.add(h)
        fn = f"mutant-{i:04d}.yaml"
        yaml.safe_dump(m, open(os.path.join(a.outdir, fn), "w"), sort_keys=False)
        rows.append({"file": fn, "kind": m["kind"], "order": len(ops), "operators": "+".join(ops),
                     "labels": " | ".join(labels), "expected": expected,
                     "intended": ",".join(intended), "sha16": h})
    with open(os.path.join(a.outdir, "manifest_ground_truth.tsv"), "w") as f:
        cols = ["file", "kind", "order", "operators", "labels", "expected", "intended", "sha16"]
        f.write("\t".join(cols) + "\n")
        for r in rows: f.write("\t".join(str(r[c]) for c in cols) + "\n")
    json.dump({"seed": a.seed, "count": a.count, "namespace": a.namespace, "max_order": a.max_order, "operator_set": a.operator_set,
               "rbac_share": a.rbac_share, "candidate_space": len(cands), "distinct": len(digests), "duplicate_candidates_skipped": skipped,
               "expected_deny": sum(r["expected"] == "deny" for r in rows),
               "expected_admit": sum(r["expected"] == "admit" for r in rows),
               "positive_controls": len(controls)},
              open(os.path.join(a.outdir, "corpus.json"), "w"), indent=2)
    print(f"[+] {len(rows)} distinct mutants (space {len(cands)}), seed={a.seed} -> {a.outdir}")

if __name__ == "__main__":
    main()
