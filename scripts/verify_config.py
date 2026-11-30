#!/usr/bin/env python3
"""
Verify that the live cluster is in the state an ablation configuration claims.
Read-only. Prints one JSON document; exit 0 = match, 1 = mismatch, 2 = cannot tell.

  verify_config.py C5 --psa restricted

  config  gatekeeper  kyverno  falco  falcosidekick  kre      kre mode
  C0/C1   absent      absent   absent absent         absent   -      (C1 == C0 in-cluster by design)
  C2      active      active   absent absent         absent   -
  C3      absent      absent   active any            absent   -
  C4      active      active   active active         active   sync
  C5      active      active   active active         active   async

"active" is stricter than "installed":
  gatekeeper  validating webhook registered, controller pods Ready, and every
              constraint under k8s/policies/gatekeeper/constraints present with
              enforcementAction deny
  kyverno     validating AND mutating webhooks registered, admission controller
              Ready, ClusterPolicy verify-signed-images present, Enforce, Ready
  falco       DaemonSet scheduled on every node and all pods Ready, and the MSEF
              rule names from the Helm values are present in the rules ConfigMaps
  kre         Deployment Ready, /healthz mode matches, rule-plan count equals
              the repo ConfigMap, quarantine hold as requested (--kre-hold)
"absent" means no webhook registration and no pods of that component.
For C4/C5 a NetworkPolicy engine (Calico) must be running, otherwise KRE's
quarantine policies are not enforced. --psa states the Pod Security Admission
level expected on namespace hardened ("none" = label absent); it is always
explicit because it changes what MBR measures.
"""
import argparse, glob, json, os, re, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402
import yaml  # noqa: E402

ROOT = mc.ROOT
EXPECT = {  # gatekeeper, kyverno, falco, sidekick, kre, mode
    "C0": ("absent", "absent", "absent", "absent", "absent", None),
    "C1": ("absent", "absent", "absent", "absent", "absent", None),
    "C2": ("active", "active", "absent", "absent", "absent", None),
    "C3": ("absent", "absent", "active", "any", "absent", None),
    "C4": ("active", "active", "active", "active", "active", "sync"),
    "C5": ("active", "active", "active", "active", "active", "async"),
}


def items(*args):
    p = mc.kubectl("get", *args, "-o", "json")
    if p.returncode != 0:
        if re.search(r"NotFound|not found|doesn't have a resource type|No resources found", p.stderr): return []
        raise mc.MetadataError(f"kubectl get {' '.join(args)}: {p.stderr.strip()[:300]}")
    d = json.loads(p.stdout)
    return d.get("items", [d])


def ready_pods(ns, selector=None):
    args = ["pods", "-n", ns] + (["-l", selector] if selector else [])
    pods = items(*args)
    ok = [p for p in pods if p.get("status", {}).get("phase") == "Running"
          and all(c.get("ready") for c in p["status"].get("containerStatuses", [{"ready": False}]))]
    return len(pods), len(ok)


def webhooks(kind, needle):
    return sorted(w["metadata"]["name"] for w in items(kind) if needle in w["metadata"]["name"].lower())


def repo_constraints():
    out = []
    for f in sorted(glob.glob(os.path.join(ROOT, "k8s", "policies", "gatekeeper", "constraints", "*.yaml"))):
        for d in yaml.safe_load_all(open(f)):
            if d: out.append((d["kind"], d["metadata"]["name"]))
    return out


def repo_rule_names():
    v = yaml.safe_load(open(os.path.join(ROOT, "gitops", "platform", "dev", "falco", "values.yaml")))
    rules = []
    for body in v["customRules"].values():
        rules += [r["rule"] for r in yaml.safe_load(body) if "rule" in r]
    return rules


def repo_rule_plans():
    cm = yaml.safe_load(open(os.path.join(ROOT, "gitops", "platform", "dev", "kre", "configmap.yaml")))
    return json.loads(cm["data"]["rule-plans.json"])


def live_state():
    s = {}
    gk_total, gk_ready = ready_pods("gatekeeper-system")
    cons = {}
    for kind, name in repo_constraints():
        got = items(kind.lower(), name)
        cons[f"{kind}/{name}"] = (got[0].get("spec", {}).get("enforcementAction", "deny") if got else "missing")
    s["gatekeeper"] = {"validating_webhooks": webhooks("validatingwebhookconfigurations", "gatekeeper"),
                       "pods": gk_total, "pods_ready": gk_ready, "constraints": cons}
    ky_total, ky_ready = ready_pods("kyverno", "app.kubernetes.io/component=admission-controller")
    pol = items("clusterpolicy", "verify-signed-images")
    pol_state = None
    if pol:
        sp = pol[0]["spec"]
        cond = {c["type"]: c["status"] for c in pol[0].get("status", {}).get("conditions", [])}
        pol_state = {"validationFailureAction": sp.get("validationFailureAction"), "ready": cond.get("Ready")}
    s["kyverno"] = {"validating_webhooks": webhooks("validatingwebhookconfigurations", "kyverno"),
                    "mutating_webhooks": webhooks("mutatingwebhookconfigurations", "kyverno"),
                    "admission_pods": ky_total, "admission_pods_ready": ky_ready, "verify_signed_images": pol_state}
    ds = items("ds", "-n", "falco", "-l", "app.kubernetes.io/name=falco")
    nodes = len(items("nodes"))
    rules_text = " ".join(json.dumps(cm.get("data", {})) for cm in items("configmap", "-n", "falco"))
    s["falco"] = {"daemonsets": len(ds), "desired": sum(d["status"].get("desiredNumberScheduled", 0) for d in ds),
                  "ready": sum(d["status"].get("numberReady", 0) for d in ds), "nodes": nodes,
                  "msef_rules_missing_from_configmaps": [r for r in repo_rule_names() if r not in rules_text] if ds else None}
    sk_total, sk_ready = ready_pods("falco", "app.kubernetes.io/name=falcosidekick,app.kubernetes.io/component=core")
    s["falcosidekick"] = {"pods": sk_total, "pods_ready": sk_ready}
    kre = items("deploy", "-n", "hardened", "msef-kre-handler")
    health = None
    if kre and kre[0].get("status", {}).get("readyReplicas", 0) >= 1:
        p = mc.kubectl("exec", "-n", "hardened", "deploy/msef-kre-handler", "--", "python", "-c",
                       "import urllib.request;print(urllib.request.urlopen('http://localhost:8080/healthz').read().decode())")
        if p.returncode == 0:
            health = json.loads(p.stdout)
    s["kre"] = {"deployment": bool(kre), "ready_replicas": (kre[0].get("status", {}).get("readyReplicas", 0) if kre else 0),
                "image": (kre[0]["spec"]["template"]["spec"]["containers"][0]["image"] if kre else None), "healthz": health}
    psa = mc.kubectl("get", "ns", "hardened", "-o", r"jsonpath={.metadata.labels.pod-security\.kubernetes\.io/enforce}")
    if psa.returncode != 0: raise mc.MetadataError("namespace hardened not found")
    s["psa_enforce_hardened"] = psa.stdout.strip() or "none"
    cal = [d for ns in ("kube-system", "calico-system") for d in items("ds", "-n", ns) if d["metadata"]["name"] == "calico-node"]
    s["calico_node"] = {"daemonsets": len(cal), "desired": sum(d["status"].get("desiredNumberScheduled", 0) for d in cal),
                        "ready": sum(d["status"].get("numberReady", 0) for d in cal)}
    return s


def check(cfg, s, psa, kre_hold):
    gk_w, ky_w, fa_w, sk_w, kre_w, mode_w = EXPECT[cfg]
    bad = []
    gk = s["gatekeeper"]
    if gk_w == "active":
        if not gk["validating_webhooks"]: bad.append("gatekeeper: no validating webhook registered")
        if gk["pods_ready"] < 1 or gk["pods_ready"] != gk["pods"]: bad.append(f"gatekeeper: {gk['pods_ready']}/{gk['pods']} pods ready")
        bad += [f"gatekeeper constraint {k}: {v}" for k, v in gk["constraints"].items() if v != "deny"]
    elif gk["validating_webhooks"] or gk["pods"]:
        bad.append(f"gatekeeper should be absent: webhooks={gk['validating_webhooks']} pods={gk['pods']}")
    ky = s["kyverno"]
    if ky_w == "active":
        if not ky["validating_webhooks"] or not ky["mutating_webhooks"]: bad.append("kyverno: validating and/or mutating webhook missing")
        if ky["admission_pods_ready"] < 1 or ky["admission_pods_ready"] != ky["admission_pods"]: bad.append("kyverno: admission controller not fully ready")
        v = ky["verify_signed_images"]
        if not v: bad.append("kyverno: ClusterPolicy verify-signed-images missing")
        elif v["validationFailureAction"] != "Enforce" or v["ready"] != "True": bad.append(f"kyverno: verify-signed-images not enforcing/ready: {v}")
    elif ky["validating_webhooks"] or ky["mutating_webhooks"] or ky["admission_pods"]:
        bad.append("kyverno should be absent but webhooks or admission pods exist")
    fa = s["falco"]
    if fa_w == "active":
        if fa["daemonsets"] != 1: bad.append(f"falco: expected exactly one DaemonSet, found {fa['daemonsets']}")
        if fa["desired"] != fa["nodes"] or fa["ready"] != fa["desired"]: bad.append(f"falco: ready {fa['ready']}/desired {fa['desired']} on {fa['nodes']} nodes")
        if fa["msef_rules_missing_from_configmaps"]: bad.append(f"falco: MSEF rules not in the deployed ConfigMaps: {fa['msef_rules_missing_from_configmaps']}")
    elif fa["daemonsets"]:
        bad.append("falco should be absent but a DaemonSet exists")
    sk = s["falcosidekick"]
    if sk_w == "active" and sk["pods_ready"] < 1: bad.append("falcosidekick: no ready pod (alerts would not reach KRE)")
    if sk_w == "active" and sk["pods"] > 1: bad.append(f"falcosidekick: {sk['pods']} pods; run exactly one instance so each alert reaches KRE once")
    if sk_w == "absent" and sk["pods"]: bad.append("falcosidekick should be absent")
    kre = s["kre"]
    if kre_w == "active":
        h = kre["healthz"]
        if kre["ready_replicas"] != 1: bad.append(f"kre: ready replicas {kre['ready_replicas']} (expected exactly 1)")
        if not h: bad.append("kre: /healthz not readable")
        else:
            if h.get("mode") != mode_w: bad.append(f"kre: live mode {h.get('mode')} != {mode_w}")
            if h.get("rule_plans") != len(repo_rule_plans()): bad.append(f"kre: {h.get('rule_plans')} rule plans loaded, repo has {len(repo_rule_plans())}")
            if h.get("quarantine_hold_seconds") != kre_hold: bad.append(f"kre: quarantine hold {h.get('quarantine_hold_seconds')} != expected {kre_hold}")
        c = s["calico_node"]
        if c["daemonsets"] < 1 or c["ready"] != c["desired"] or c["desired"] < 1:
            bad.append(f"calico-node not fully ready ({c}); quarantine NetworkPolicies would not be enforced")
    elif kre["deployment"]:
        bad.append("kre should be absent but the Deployment exists")
    if s["psa_enforce_hardened"] != psa: bad.append(f"PSA enforce on hardened is {s['psa_enforce_hardened']!r}, expected {psa!r}")
    return bad


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", choices=sorted(EXPECT)); ap.add_argument("--psa", required=True, choices=["none", "privileged", "baseline", "restricted"])
    ap.add_argument("--kre-hold", type=float, default=0.0)
    a = ap.parse_args()
    try:
        s = live_state(); bad = check(a.config, s, a.psa, a.kre_hold)
    except (mc.MetadataError, json.JSONDecodeError, KeyError) as e:
        print(json.dumps({"config": a.config, "verified": False, "error": repr(e)})); sys.exit(2)
    print(json.dumps({"config": a.config, "psa_expected": a.psa, "kre_hold_expected": a.kre_hold, "verified": not bad,
                      "mismatches": bad, "live": s, "checked_at": mc.utcnow().isoformat()}, indent=2))
    sys.exit(1 if bad else 0)
